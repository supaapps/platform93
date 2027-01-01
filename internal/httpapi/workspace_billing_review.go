package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/kernel"
)

func customerReviewRequired(w http.ResponseWriter, r *http.Request) {
	kernel.WriteProblem(w, r, 409, "billing_customer_review_required", "An administrator must confirm the same legal customer. A different customer requires a separate account.")
}

// Check before recovery/provider I/O and again under lock at reservation.
// The second check must use the existing transaction, not another pool slot.
func (s *Server) workspacePaymentOpen(w http.ResponseWriter, r *http.Request, id string, tx pgx.Tx) bool {
	query := `SELECT billing_review_required FROM workspaces WHERE application_id=$1 AND id=$2 AND deleted_at IS NULL`
	if tx != nil {
		r = r.WithContext(context.WithValue(r.Context(), tokenTransactionKey{}, tx))
		query += " FOR SHARE"
	}
	var held bool
	if err := s.tokenQueryer(r.Context()).QueryRow(r.Context(), query, chi.URLParam(r, "application_id"), id).Scan(&held); err != nil {
		kernel.WriteProblem(w, r, 503, "billing_unavailable", "Workspace payment authority could not be verified.")
		return false
	}
	if held {
		customerReviewRequired(w, r)
		return false
	}
	if tx != nil && !s.canManageWorkspaceBillingFor(r, id) {
		kernel.WriteProblem(w, r, 403, "workspace_billing_required", "Workspace billing permission is required.")
		return false
	}
	return true
}

func (s *Server) workspaceBillingReview(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Version  int64  `json:"version"`
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	}
	write := r.Method == http.MethodPut
	if write {
		if !kernel.DecodeJSON(w, r, &in) {
			return
		}
		in.Reason = strings.TrimSpace(in.Reason)
		if in.Version < 1 || in.Reason == "" || utf8.RuneCountInString(in.Reason) > 500 || in.Decision != "different_customer" && in.Decision != "same_customer" {
			kernel.WriteProblem(w, r, 422, "invalid_customer_review", "Supply the workspace version, decision and review reason.")
			return
		}
	}
	app, id := chi.URLParam(r, "application_id"), chi.URLParam(r, "workspace_id")
	ctx := r.Context()
	unavailable := func() {
		kernel.WriteProblem(w, r, 503, "billing_review_unavailable", "The customer review could not be completed.")
	}
	tx, err := s.app.DB.Begin(ctx)
	if err != nil {
		unavailable()
		return
	}
	defer rollback(tx, ctx)
	query := `SELECT version,billing_review_required,owner_user_id FROM workspaces
 WHERE application_id=$1 AND id=$2 AND deleted_at IS NULL`
	if write {
		query += " FOR UPDATE"
	}
	var version int64
	var held bool
	var owner string
	err = tx.QueryRow(ctx, query, app, id).Scan(&version, &held, &owner)
	if errors.Is(err, pgx.ErrNoRows) {
		kernel.WriteProblem(w, r, 404, "workspace_not_found", "Workspace not found.")
		return
	}
	if err != nil {
		unavailable()
		return
	}
	if !write {
		kernel.WriteJSON(w, 200, map[string]any{"version": version, "review_required": held})
		return
	}
	next := in.Decision == "different_customer"
	if in.Version != version || next == held {
		kernel.WriteProblem(w, r, 409, "billing_review_conflict", "Reload the workspace review before changing its state.")
		return
	}
	var generation int64
	err = tx.QueryRow(ctx, `UPDATE workspaces SET billing_review_required=$3,version=version+1,updated_at=now()
 WHERE application_id=$1 AND id=$2 RETURNING payer_generation`, app, id, next).Scan(&generation)
	if err == nil {
		// Fail closed: the review and its evidence must commit together.
		_, err = tx.Exec(ctx, `INSERT INTO audit_records
   (organization_id,application_id,actor_type,actor_id,action,target_type,target_id,reason,request_id,changes)
   VALUES ((SELECT organization_id FROM applications WHERE id=$1),$1,'control_user',$2,
   'workspace.billing_customer_review','workspace',$3,$4,$5,
   jsonb_build_object('decision',$6::text,'previous_version',$7::bigint,'owner_user_id',$8::text,
    'payer_generation',$9::bigint,'billing_profile_id',(SELECT id FROM billing_profiles
      WHERE application_id=$1 AND subject_type='workspace' AND subject_id=$3)))`,
			app, actor(r).ID, id, in.Reason, kernel.RequestID(ctx), in.Decision, version, owner, generation)
	}
	if err != nil || tx.Commit(ctx) != nil {
		unavailable()
		return
	}
	w.WriteHeader(204)
}
