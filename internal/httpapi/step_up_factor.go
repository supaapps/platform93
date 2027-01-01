package httpapi

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-webauthn/webauthn/protocol"
	wa "github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/identity"
	"github.com/supaapps/platform93/internal/kernel"
	"github.com/supaapps/platform93/internal/secure"
)

type stepChallenge struct {
	op                        stepOperation
	id, nonce, origin, sealed string
	limits                    stepLimits
}

func pendingStep(r *http.Request, tx pgx.Tx) (c stepChallenge, ok bool) {
	ctx, current := r.Context(), actor(r)
	rules, ok := stepPolicy(ctx, tx, current)
	if !ok {
		return c, false
	}
	c.id = chi.URLParam(r, "challenge_id")
	err := tx.QueryRow(ctx, `SELECT operation,nonce,COALESCE(origin,''),COALESCE(options_ciphertext,'') FROM step_up_challenges
 WHERE id=$1 AND application_id=$2 AND user_id=$3 AND session_id=$4 AND expires_at>clock_timestamp()
 AND assertion_digest IS NULL AND cancelled_at IS NULL AND consumed_at IS NULL AND attempts<6 FOR UPDATE`,
		c.id, current.ApplicationID, current.ID, current.SessionID).Scan(&c.op, &c.nonce, &c.origin, &c.sealed)
	if err != nil {
		return c, false
	}
	c.limits, ok = limitsFor(ctx, tx, current, c.op, rules)
	return c, ok
}

func (s *Server) stepOptions(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Origin string `json:"origin,omitempty"`
	}
	if !kernel.DecodeJSON(w, r, &in) || !s.allowAuthAttempt(w, r, "step_options", actor(r).ID, 30, 5*time.Minute) {
		return
	}
	provider, origin, err := s.webAuthnForOrigin(r, in.Origin)
	if err != nil {
		rejectStep(w, r)
		return
	}
	ctx := r.Context()
	tx, err := s.app.DB.Begin(ctx)
	if err != nil {
		rejectStep(w, r)
		return
	}
	defer rollback(tx, ctx)
	c, ok := pendingStep(r, tx)
	if !ok || !c.limits.passkey {
		rejectStep(w, r)
		return
	}
	options, session, err := provider.BeginDiscoverableLogin(wa.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		rejectStep(w, r)
		return
	}
	data, _ := json.Marshal(session)
	sealed, err := s.app.Vault.Encrypt(data, "step-options:"+c.nonce)
	if err == nil {
		_, err = tx.Exec(ctx, `UPDATE step_up_challenges SET origin=$2,options_ciphertext=$3 WHERE id=$1`, c.id, origin, sealed)
	}
	if err != nil || tx.Commit(ctx) != nil {
		rejectStep(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	kernel.WriteJSON(w, 200, map[string]any{"options": options})
}

func (s *Server) stepPasskey(r *http.Request, tx pgx.Tx, c stepChallenge, response json.RawMessage) string {
	ctx, current := r.Context(), actor(r)
	if c.sealed == "" || !c.limits.passkey {
		return ""
	}
	provider, _, err := s.webAuthnForOrigin(r, c.origin)
	data, openErr := s.app.Vault.Decrypt(c.sealed, "step-options:"+c.nonce)
	parsed, parseErr := protocol.ParseCredentialRequestResponseBytes(response)
	var session wa.SessionData
	if err != nil || openErr != nil || parseErr != nil || json.Unmarshal(data, &session) != nil || session.UserVerification != protocol.VerificationRequired || session.RelyingPartyID != provider.Config.RPID {
		return ""
	}
	var method string
	_, credential, err := provider.ValidatePasskeyLogin(func(raw, handle []byte) (wa.User, error) {
		id, e := uuid.FromBytes(handle)
		if e != nil || id.String() != current.ID {
			return nil, pgx.ErrNoRows
		}
		e = tx.QueryRow(ctx, `SELECT id FROM user_authentication_methods WHERE application_id=$1 AND user_id=$2 AND credential_id=$3 AND webauthn_rp_id=$4 AND method_type='webauthn' AND status='active' FOR UPDATE`, current.ApplicationID, current.ID, raw, session.RelyingPartyID).Scan(&method)
		if e != nil {
			return nil, e
		}
		return s.loadWebAuthnUser(ctx, tx, current.ApplicationID, current.ID, session.RelyingPartyID)
	}, session, parsed)
	if err != nil || credential == nil || !credential.Flags.UserVerified || credential.Authenticator.CloneWarning {
		return ""
	}
	encoded, _ := json.Marshal(credential)
	ciphertext, err := s.app.Vault.Encrypt(encoded, "webauthn:"+current.ApplicationID+":"+current.ID+":"+method)
	if err != nil {
		return ""
	}
	if _, err = tx.Exec(ctx, `UPDATE user_authentication_methods SET credential_ciphertext=$1,last_used_at=now(),discoverable_verified_at=now() WHERE id=$2`, ciphertext, method); err != nil {
		return ""
	}
	return method
}

func (s *Server) stepTOTP(r *http.Request, tx pgx.Tx, code string) string {
	ctx, current := r.Context(), actor(r)
	rows, err := tx.Query(ctx, `SELECT id,secret_ciphertext FROM user_authentication_methods WHERE application_id=$1 AND user_id=$2 AND method_type='totp' AND status='active' ORDER BY id FOR UPDATE`, current.ApplicationID, current.ID)
	if err != nil {
		return ""
	}
	type candidate struct{ ID, Secret string }
	methods, err := pgx.CollectRows(rows, pgx.RowToStructByPos[candidate])
	if err != nil {
		return ""
	}
	for _, method := range methods {
		secret, err := s.app.Vault.Decrypt(method.Secret, "totp:"+current.ApplicationID+":"+current.ID+":"+method.ID)
		if err != nil {
			continue
		}
		counter, ok := identity.MatchTOTP(string(secret), code, s.app.Now())
		if !ok {
			continue
		}
		result, err := tx.Exec(ctx, `UPDATE user_authentication_methods SET last_used_at=clock_timestamp(),last_step_up_counter=$2
 WHERE id=$1 AND COALESCE(last_step_up_counter,-1)<$2 AND (last_used_at IS NULL OR last_used_at<to_timestamp($2::bigint*30))`, method.ID, counter)
		if err == nil && result.RowsAffected() == 1 {
			return method.ID
		}
	}
	return ""
}

func (s *Server) proveStep(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Nonce      string          `json:"nonce"`
		Code       string          `json:"code,omitempty"`
		Credential json.RawMessage `json:"credential,omitempty"`
	}
	if !kernel.DecodeJSON(w, r, &in) || !s.allowAuthAttempt(w, r, "step_verify", actor(r).ID, 12, 5*time.Minute) {
		return
	}
	ctx := r.Context()
	tx, err := s.app.DB.Begin(ctx)
	if err != nil {
		rejectStep(w, r)
		return
	}
	defer rollback(tx, ctx)
	c, ok := pendingStep(r, tx)
	if !ok || in.Nonce != c.nonce || (in.Code == "") == (len(in.Credential) == 0) {
		rejectStep(w, r)
		return
	}
	method, factor := "", "totp"
	if len(in.Credential) > 0 {
		factor = "passkey_uv"
		method = s.stepPasskey(r, tx, c, in.Credential)
	} else if c.limits.totp {
		method = s.stepTOTP(r, tx, in.Code)
	}
	if method == "" {
		_, _ = tx.Exec(ctx, `UPDATE step_up_challenges SET attempts=attempts+1,options_ciphertext=NULL WHERE id=$1`, c.id)
		_ = tx.Commit(ctx)
		rejectStep(w, r)
		return
	}
	token, err := secure.RandomToken("p93_step_", 32)
	if err != nil {
		rejectStep(w, r)
		return
	}
	var at, expires time.Time
	err = tx.QueryRow(ctx, `UPDATE step_up_challenges SET assertion_digest=$2,factor_id=$3,factor=$4,authenticated_at=clock_timestamp(),options_ciphertext=NULL,
 expires_at=least(expires_at,clock_timestamp()+make_interval(secs=>$5)) WHERE id=$1 AND expires_at>clock_timestamp() RETURNING authenticated_at,expires_at`, c.id, s.app.Vault.Digest(token), method, factor, c.limits.rule.Age).Scan(&at, &expires)
	if err != nil || tx.Commit(ctx) != nil {
		rejectStep(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	kernel.WriteJSON(w, 200, map[string]any{"assertion": token, "auth_time": at.Unix(), "amr": []string{factor}, "expires_at": expires})
}
