package httpapi

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/kernel"
	"github.com/supaapps/platform93/internal/secure"
)

func (s *Server) finishProof(w http.ResponseWriter, r *http.Request, user string, amr []string) {
	app := chi.URLParam(r, "application_id")
	a, ok := assurance(r.Context(), s.app.DB, app, user, "", "")
	epoch, bound := authenticationEpoch(r)
	if !ok || !bound {
		stepUp(w, r)
		return
	}
	proved := achieved(amr) != "urn:platform93:primary" || containsString(amr, "recovery_code")
	if a.allows(amr) {
		s.issueSession(w, r, user, amr)
		return
	}
	if !proved && len(a.active) > 0 || a.ready() && !containsString(amr, "recovery_code") {
		stepUp(w, r)
		return
	}
	token, err := secure.RandomToken("p93_enroll_", 32)
	if err != nil {
		stepUp(w, r)
		return
	}
	result, err := s.app.DB.Exec(r.Context(), `INSERT INTO mfa_login_challenges(id,application_id,user_id,primary_amr,expires_at,authentication_epoch,enrollment_only,enrollment_digest)
 SELECT $1,$2,id,$4,now()+interval '5 minutes',$5,true,$6 FROM users WHERE application_id=$2 AND id=$3 AND authentication_epoch=$5 AND status='active'`, kernel.NewID(), app, user, amr, epoch, s.app.Vault.Digest(token))
	if err != nil || result.RowsAffected() != 1 {
		stepUp(w, r)
		return
	}
	methods := a.Methods
	if a.Minimum > 0 {
		methods = []string{"webauthn"}
	}
	w.Header().Set("Cache-Control", "no-store")
	kernel.WriteJSON(w, 202, map[string]any{"enrollment_token": token, "methods": methods, "expires_in": 300})
}

func (s *Server) enrollmentHandler(method string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		app := chi.URLParam(r, "application_id")
		if !ok || !strings.HasPrefix(token, "p93_enroll_") {
			stepUp(w, r)
			return
		}
		if !s.allowAuthAttempt(w, r, "factor_enrollment", token, 15, 5*time.Minute) {
			return
		}
		var user, id string
		err := s.app.DB.QueryRow(r.Context(), `SELECT m.user_id,m.id FROM mfa_login_challenges m JOIN users u ON u.application_id=m.application_id AND u.id=m.user_id AND u.status='active' AND u.authentication_epoch=m.authentication_epoch WHERE m.enrollment_digest=$1 AND m.application_id=$2 AND m.enrollment_only AND m.consumed_at IS NULL AND m.expires_at>now()`, s.app.Vault.Digest(token), app).Scan(&user, &id)
		if err != nil {
			stepUp(w, r)
			return
		}
		a, ok := assurance(r.Context(), s.app.DB, app, user, "", "")
		if !ok || !a.Mandatory || !containsString(a.Methods, method) || method == "totp" && a.Minimum > 0 {
			stepUp(w, r)
			return
		}
		actor := kernel.Actor{Type: "enrollment", ApplicationID: app, ID: user, SessionID: id}
		w.Header().Set("Cache-Control", "no-store")
		next(w, r.WithContext(kernel.WithActor(r.Context(), actor)))
	}
}
func enrollmentID(r *http.Request) any {
	if actor(r).Type == "enrollment" {
		return actor(r).SessionID
	}
	return nil
}

// Serialize mutations even when different credentials are being changed.
func lockFactors(r *http.Request, tx pgx.Tx) bool {
	app, user := chi.URLParam(r, "application_id"), actor(r).ID
	var epoch int64
	if tx.QueryRow(r.Context(), `SELECT authentication_epoch FROM users WHERE application_id=$1 AND id=$2 AND status='active' FOR UPDATE`, app, user).Scan(&epoch) != nil {
		return false
	}
	a, ok := assurance(r.Context(), tx, app, user, "", actor(r).SessionID)
	if !ok {
		return false
	}
	proof := a.evidence
	if actor(r).Type == "enrollment" {
		if tx.QueryRow(r.Context(), `UPDATE mfa_login_challenges SET consumed_at=now() WHERE application_id=$1 AND user_id=$2 AND id=$3 AND enrollment_only AND authentication_epoch=$4 AND expires_at>now() AND consumed_at IS NULL RETURNING primary_amr`, app, user, actor(r).SessionID, epoch).Scan(&proof) != nil {
			return false
		}
	} else if len(proof) == 0 {
		return false
	}
	return len(a.active) == 0 || achieved(proof) != "urn:platform93:primary" || containsString(proof, "recovery_code")
}

// CheckMFARemoval locks the account until the caller commits or rolls back.
// Disable the same method in this transaction only on success.
func CheckMFARemoval(ctx context.Context, tx pgx.Tx, appID, userID, methodID string) bool {
	app, user := appID, userID
	var id string
	if tx.QueryRow(ctx, `SELECT id FROM users WHERE application_id=$1 AND id=$2 FOR UPDATE`, app, user).Scan(&id) != nil {
		return false
	}
	if tx.QueryRow(ctx, `SELECT id FROM user_authentication_methods WHERE application_id=$1 AND user_id=$2 AND id=$3 AND status<>'disabled' FOR UPDATE`, app, user, methodID).Scan(&id) != nil {
		return false
	}
	rows, err := tx.Query(ctx, `SELECT id FROM workspaces w WHERE application_id=$1 AND deleted_at IS NULL AND assurance_tier<>'inherit' AND (owner_user_id=$2 OR EXISTS(SELECT FROM workspace_memberships WHERE application_id=$1 AND workspace_id=w.id AND user_id=$2))`, app, user)
	if err != nil {
		return false
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return false
	}
	for _, workspace := range append(ids, "") {
		a, ok := scanAssurance(tx.QueryRow(ctx, assuranceSQL, app, user, nullableActorID(workspace), nil, methodID))
		if !ok || !a.ready() {
			return false
		}
	}
	return true
}
