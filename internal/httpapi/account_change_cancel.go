package httpapi

import (
	"context"
	"errors"
	"fmt"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/kernel"
	"net/http"
	"strings"
	"time"
)

func (s *Server) myChanges(w http.ResponseWriter, r *http.Request) {
	tx, err := s.app.DB.Begin(r.Context())
	if err != nil {
		changeFailure(w, r)
		return
	}
	defer rollback(tx, r.Context())
	a := actor(r)
	if err = s.lockCredentialMutation(r, tx, a.ID); credentialSessionProblem(w, r, err) {
		return
	}
	if err != nil {
		changeFailure(w, r)
		return
	}
	rows, err := tx.Query(r.Context(), `SELECT id,action,status,apply_after FROM account_changes WHERE application_id=$1 AND user_id=$2 ORDER BY created_at DESC LIMIT 50`, chi.URLParam(r, "application_id"), a.ID)
	if err != nil {
		changeFailure(w, r)
		return
	}
	changes, err := pgx.CollectRows(rows, pgx.RowToStructByPos[changeStatus])
	if err != nil {
		changeFailure(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	kernel.WriteJSON(w, 200, map[string]any{"items": changes})
}

func (s *Server) cancelMyChange(w http.ResponseWriter, r *http.Request) {
	s.cancelChange(w, r, true, "")
}

func (s *Server) cancelByCode(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
	w.Header().Set("X-Frame-Options", "DENY")
	if r.Method == http.MethodGet {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Cancel account change</title>
  <style>body{font:1rem/1.5 sans-serif;background:#f4f7fa;color:#111927}main{max-width:28rem;margin:10vh auto;padding:2rem;background:white;border-top:4px solid #21bc90}input,button{box-sizing:border-box;width:100%;margin:1rem 0;padding:.85rem;font:inherit}button{background:#111927;color:white}</style>
  <main><h1>Cancel account change</h1><p>No change has been cancelled yet. Enter the cancellation code from your security alert. This will not sign you in.</p>
  <form method="post"><label>Cancellation code<input required name="code" maxlength="128" autocomplete="off"></label><button>Cancel this change</button></form></main></html>`))
		return
	}
	// A requester who knows the change ID must not exhaust the owner's budget from another network.
	bucket := fmt.Sprintf("%s:%s:%v", chi.URLParam(r, "application_id"), chi.URLParam(r, "change_id"), requestIPAddress(r))
	if !s.allowAuthAttempt(w, r, "account_change_cancel", bucket, 20, 10*time.Minute) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if r.ParseForm() != nil {
		kernel.WriteProblem(w, r, 400, "invalid_form", "Invalid cancellation form.")
		return
	}
	s.cancelChange(w, r, false, strings.TrimSpace(r.PostForm.Get("code")))
}

func (s *Server) cancelChange(w http.ResponseWriter, r *http.Request, direct bool, code string) {
	ctx := r.Context()
	app, id := chi.URLParam(r, "application_id"), chi.URLParam(r, "change_id")
	unavailable := func() {
		kernel.WriteProblem(w, r, 404, "change_unavailable", "The pending change or cancellation code is unavailable.")
	}
	if _, err := uuid.Parse(id); err != nil {
		unavailable()
		return
	}
	tx, err := s.app.DB.Begin(ctx)
	if err != nil {
		changeFailure(w, r)
		return
	}
	defer rollback(tx, ctx)
	user, source := "", "contact"
	if direct {
		source, user = "user", actor(r).ID
		if err = s.lockCredentialMutation(r, tx, user); credentialSessionProblem(w, r, err) {
			return
		}
		if err != nil {
			changeFailure(w, r)
			return
		}
	}
	c := changeStatus{ID: id, Status: "cancelled"}
	var digest []byte
	var owner string
	err = tx.QueryRow(ctx, `SELECT user_id,action,cancel_digest FROM account_changes WHERE application_id=$1 AND id=$2 AND status='pending' AND (NOT $3::boolean OR user_id=NULLIF($4,'')::uuid) FOR UPDATE`, app, id, direct, user).Scan(&owner, &c.Action, &digest)
	if errors.Is(err, pgx.ErrNoRows) {
		unavailable()
		return
	}
	if err != nil {
		changeFailure(w, r)
		return
	}
	if !direct && (code == "" || !equalBytes(s.app.Vault.Digest(code), digest)) {
		unavailable()
		return
	}
	if s.finishChange(ctx, tx, app, owner, c, source) != nil || tx.Commit(ctx) != nil {
		changeFailure(w, r)
		return
	}
	if direct {
		w.WriteHeader(204)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("Account change cancelled. You can close this page."))
}

func (s *Server) finishChange(ctx context.Context, tx pgx.Tx, app, user string, c changeStatus, source string) error {
	result, err := tx.Exec(ctx, `UPDATE account_changes SET status=$4,completed_at=now(),cancel_digest=NULL,evidence_ciphertext=NULL WHERE application_id=$1 AND user_id=$2 AND id=$3 AND status='pending'`, app, user, c.ID, c.Status)
	if err != nil {
		return err
	}
	if result.RowsAffected() != 1 {
		return pgx.ErrNoRows
	}
	if c.Action == "security_contact" && c.Status == "cancelled" {
		// At most one verified, held contact can exist for the account.
		if _, err := tx.Exec(ctx, `UPDATE security_contacts SET removed_at=now(),destination_ciphertext=''
 WHERE application_id=$1 AND user_id=$2 AND verified_at IS NOT NULL AND active_at IS NULL AND removed_at IS NULL`, app, user); err != nil {
			return err
		}
	}
	return s.recordChange(ctx, tx, app, user, c, source)
}
