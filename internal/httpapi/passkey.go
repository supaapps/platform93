package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-webauthn/webauthn/protocol"
	wa "github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/kernel"
)

func (s *Server) passkeysEnabled(r *http.Request) bool {
	var p assurancePolicy
	return s.app.DB.QueryRow(r.Context(), `SELECT assurance_policy FROM applications WHERE id=$1 AND deleted_at IS NULL`, chi.URLParam(r, "application_id")).Scan(&p) == nil && p.Discover
}

// Discovery has no account identifier. Scope both limiter buckets by tenant
// and use the request source rather than an attacker-chosen ceremony ID.
func (s *Server) allowPasskeyAttempt(w http.ResponseWriter, r *http.Request, phase string, limit int) bool {
	app, err := uuid.Parse(chi.URLParam(r, "application_id"))
	if err != nil {
		kernel.WriteProblem(w, r, 404, "application_not_found", "The application was not found.")
		return false
	}
	return s.allowAuthAttempt(w, r, "passkey_"+phase+":"+app.String(), fmt.Sprint(requestIPAddress(r)), limit, 5*time.Minute)
}

func (s *Server) beginPasskey(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Origin string `json:"origin,omitempty"`
	}
	if !kernel.DecodeJSON(w, r, &in) || !s.allowPasskeyAttempt(w, r, "begin", 60) {
		return
	}
	if !s.passkeysEnabled(r) {
		stepUp(w, r)
		return
	}
	provider, origin, err := s.webAuthnForOrigin(r, in.Origin)
	if err != nil {
		kernel.WriteProblem(w, r, 422, "untrusted_webauthn_origin", "Untrusted passkey origin.")
		return
	}
	options, session, err := provider.BeginDiscoverableLogin(wa.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		stepUp(w, r)
		return
	}
	id := kernel.NewID()
	data, _ := json.Marshal(session)
	sealed, err := s.app.Vault.Encrypt(data, "webauthn-ceremony:"+id.String())
	if err == nil {
		_, err = s.app.DB.Exec(r.Context(), `INSERT INTO webauthn_ceremonies(id,application_id,intent,origin,session_ciphertext,expires_at) VALUES($1,$2,'discover',$3,$4,$5)`, id, chi.URLParam(r, "application_id"), origin, sealed, session.Expires)
	}
	if err != nil {
		kernel.WriteProblem(w, r, 503, "passkey_unavailable", "Cannot start passkey sign-in.")
		return
	}
	kernel.WriteJSON(w, 201, map[string]any{"ceremony_id": id, "options": options, "expires_at": session.Expires})
}

func (s *Server) finishPasskey(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID         string          `json:"ceremony_id"`
		Credential json.RawMessage `json:"credential"`
	}
	if !kernel.DecodeJSON(w, r, &in) || !s.allowPasskeyAttempt(w, r, "finish", 60) {
		return
	}
	reject := func() { kernel.WriteProblem(w, r, 401, "invalid_passkey", "Passkey sign-in failed. Start again.") }
	ctx, app := r.Context(), chi.URLParam(r, "application_id")
	var sealed, origin string
	// Consume before parsing: even a failed assertion cannot be retried.
	if !s.passkeysEnabled(r) || s.app.DB.QueryRow(ctx, `UPDATE webauthn_ceremonies SET consumed_at=now() WHERE application_id=$1 AND id=$2 AND intent='discover' AND consumed_at IS NULL AND expires_at>now() RETURNING session_ciphertext,origin`, app, in.ID).Scan(&sealed, &origin) != nil {
		reject()
		return
	}
	provider, _, err := s.webAuthnForOrigin(r, origin)
	parsed, parseErr := protocol.ParseCredentialRequestResponseBytes(in.Credential)
	data, openErr := s.app.Vault.Decrypt(sealed, "webauthn-ceremony:"+in.ID)
	var session wa.SessionData
	if err != nil || parseErr != nil || openErr != nil || json.Unmarshal(data, &session) != nil || session.UserVerification != protocol.VerificationRequired || session.RelyingPartyID != provider.Config.RPID {
		reject()
		return
	}
	tx, err := s.app.DB.Begin(ctx)
	if err != nil {
		reject()
		return
	}
	defer rollback(tx, ctx)
	var user, method string
	var epoch int64
	_, credential, err := provider.ValidatePasskeyLogin(func(raw, handle []byte) (wa.User, error) {
		id, e := uuid.FromBytes(handle)
		if e != nil {
			return nil, e
		}
		user = id.String()
		e = tx.QueryRow(ctx, `SELECT m.id,u.authentication_epoch FROM user_authentication_methods m JOIN users u ON u.application_id=m.application_id AND u.id=m.user_id WHERE m.application_id=$1 AND m.user_id=$2 AND m.credential_id=$3 AND m.webauthn_rp_id=$4 AND m.status='active' AND m.method_type='webauthn' AND u.status='active' FOR UPDATE OF m`, app, user, raw, session.RelyingPartyID).Scan(&method, &epoch)
		if e != nil {
			return nil, pgx.ErrNoRows
		}
		return s.loadWebAuthnUser(ctx, tx, app, user, session.RelyingPartyID)
	}, session, parsed)
	if err != nil || credential == nil || !credential.Flags.UserVerified {
		reject()
		return
	}
	encoded, _ := json.Marshal(credential)
	ciphertext, err := s.app.Vault.Encrypt(encoded, "webauthn:"+app+":"+user+":"+method)
	if err == nil {
		_, err = tx.Exec(ctx, `UPDATE user_authentication_methods SET credential_ciphertext=$1,discoverable_verified_at=now(),last_used_at=now() WHERE id=$2 AND application_id=$3 AND user_id=$4`, ciphertext, method, app, user)
	}
	if err != nil || tx.Commit(ctx) != nil {
		reject()
		return
	}
	s.finishProof(w, withAuthenticationEpoch(r, epoch), user, []string{"webauthn", "passkey_uv"})
}
