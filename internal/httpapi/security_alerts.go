package httpapi

import (
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/kernel"
)

func (s *Server) customSecurityAlert(w http.ResponseWriter, r *http.Request) {
	if !requireApplicationPermission(w, r, "security-alerts/send") {
		return
	}
	if !slices.Contains(actor(r).Permissions, applicationPermission(r, "security-alerts/send")) {
		kernel.WriteProblem(w, r, 403, "application_permission_required", "An explicit security alert scope is required.")
		return
	}
	var input struct {
		User     uuid.UUID `json:"user_id"`
		Event    uuid.UUID `json:"event_id"`
		Template string    `json:"template"`
	}
	if !kernel.DecodeJSON(w, r, &input) {
		return
	}
	if input.Template != "suspicious_activity" || input.User == uuid.Nil || input.Event == uuid.Nil {
		kernel.WriteProblem(w, r, 422, "invalid_security_alert", "An approved security template, user and event are required.")
		return
	}
	ctx, app, client := r.Context(), chi.URLParam(r, "application_id"), actor(r).ID
	if !s.allowAuthAttempt(w, r, "security_alerts", app, 60, time.Hour) || !s.allowAuthAttempt(w, r, "security_alert_user", app+":"+input.User.String(), 3, time.Hour) {
		return
	}
	tx, err := s.app.DB.Begin(ctx)
	if err != nil {
		changeFailure(w, r)
		return
	}
	defer rollback(tx, ctx)
	var exists bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM users WHERE application_id=$1 AND id=$2 AND status='active' FOR SHARE)`, app, input.User).Scan(&exists)
	if err != nil {
		changeFailure(w, r)
		return
	}
	if !exists {
		kernel.WriteProblem(w, r, 404, "subject_unavailable", "The subject is unavailable.")
		return
	}
	// Reserve the event even for an empty recipient set. Replays must not
	// disclose an earlier event to contacts enrolled after the first request.
	_, err = tx.Exec(ctx, `WITH receipt AS (
 INSERT INTO audit_records(application_id,actor_type,actor_id,action,target_type,target_id,changes)
 VALUES($1,'client',$3,'security_alert.suspicious_activity','user',$2,jsonb_build_object('event_id',$4::uuid))
 ON CONFLICT DO NOTHING RETURNING id)
 INSERT INTO security_deliveries(application_id,contact_id,kind,event_key)
 SELECT c.application_id,c.id,'suspicious_activity',receipt.id::text FROM security_contacts c CROSS JOIN receipt
 WHERE c.application_id=$1 AND c.user_id=$2 AND c.active_at IS NOT NULL AND c.removed_at IS NULL AND c.verified_at IS NOT NULL`, app, input.User, client, input.Event)
	if err != nil || tx.Commit(ctx) != nil {
		changeFailure(w, r)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (e stripeEvent) securityObject() map[string]any {
	if e.Type == "payment_method.detached" && e.Data.Object["customer"] == nil {
		e.Data.Object["customer"] = e.Data.Previous["customer"]
	}
	return e.Data.Object
}

func paymentMethodAlert(_ *Server, ctx context.Context, tx pgx.Tx, app, connection string, object map[string]any) error {
	_, err := tx.Exec(ctx, `INSERT INTO security_deliveries(application_id,contact_id,kind,event_key)
 SELECT c.application_id,c.id,'payment_method',$4 FROM security_contacts c
 WHERE c.application_id=$1 AND c.user_id IN (
 SELECT subject_id FROM billing_customers WHERE application_id=$1 AND provider_connection_id=$2 AND provider_customer_id=$3 AND subject_type='user'
 UNION SELECT payer_id FROM payment_method_consents WHERE application_id=$1 AND provider_connection_id=$2 AND provider_customer_id=$3 AND payment_method_id=$5)
 AND c.active_at IS NOT NULL AND c.verified_at IS NOT NULL AND c.removed_at IS NULL ON CONFLICT DO NOTHING`, app, connection, stripeObjectID(object["customer"]), object["receipt_id"], object["id"])
	return err
}
