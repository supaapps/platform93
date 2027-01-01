package httpapi

import (
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/supaapps/platform93/internal/kernel"
)

func (s *Server) createBillingMerchant(w http.ResponseWriter, r *http.Request) {
	var request struct {
		LegalName string `json:"legal_name"`
	}
	if !requireApplicationPermission(w, r, "billing/write") || !kernel.DecodeJSON(w, r, &request) {
		return
	}
	name := strings.TrimSpace(request.LegalName)
	if name == "" || utf8.RuneCountInString(name) > 200 {
		kernel.WriteProblem(w, r, 422, "invalid_merchant", "A legal seller name is required.")
		return
	}
	id := kernel.NewID()
	if _, err := s.app.DB.Exec(r.Context(), `INSERT INTO billing_merchants(id,application_id,legal_name) VALUES($1,$2,$3)`, id, chi.URLParam(r, "application_id"), name); err != nil {
		kernel.WriteProblem(w, r, 503, "billing_unavailable", "The seller could not be registered.")
		return
	}
	kernel.WriteJSON(w, 201, map[string]any{"id": id, "legal_name": name})
}

func (s *Server) bindBillingMerchant(w http.ResponseWriter, r *http.Request) {
	var request struct {
		MerchantID          uuid.UUID `json:"merchant_id"`
		AccountingReference *string   `json:"accounting_reference"`
		Version             int64     `json:"version"`
	}
	if !requireApplicationPermission(w, r, "billing/write") || !kernel.DecodeJSON(w, r, &request) {
		return
	}
	app, kind, subject := chi.URLParam(r, "application_id"), chi.URLParam(r, "subject_type"), chi.URLParam(r, "subject_id")
	if (kind != "user" && kind != "workspace") || request.MerchantID == uuid.Nil || request.Version < 1 || request.AccountingReference != nil && utf8.RuneCountInString(*request.AccountingReference) > 200 {
		kernel.WriteProblem(w, r, 422, "invalid_binding", "A subject, seller and current profile version are required.")
		return
	}
	ctx := r.Context()
	tx, err := s.app.DB.Begin(ctx)
	if err != nil {
		kernel.WriteProblem(w, r, 503, "billing_unavailable", "The seller could not be assigned.")
		return
	}
	defer tx.Rollback(ctx)
	profile, err := s.ensureBillingProfile(ctx, tx, app, kind, subject)
	if err != nil {
		kernel.WriteProblem(w, r, 404, "billing_subject_not_found", "The billing subject was not found.")
		return
	}
	result, err := tx.Exec(ctx, `UPDATE billing_profiles p
 SET merchant_id=$1, accounting_reference=NULLIF(trim(COALESCE($2,accounting_reference)),''),
 version=version+1,updated_at=now()
 WHERE p.application_id=$3 AND p.id=$4 AND p.version=$5 AND (p.merchant_id IS NULL OR p.merchant_id=$1)
 AND EXISTS (SELECT FROM billing_merchants m WHERE m.application_id=p.application_id AND m.id=$1)`,
		request.MerchantID, request.AccountingReference, app, profile, request.Version)
	if err != nil {
		kernel.WriteProblem(w, r, 503, "billing_unavailable", "The seller could not be assigned.")
		return
	}
	if result.RowsAffected() != 1 {
		kernel.WriteProblem(w, r, 409, "billing_binding_conflict", "Check the seller and current billing profile version.")
		return
	}
	if err := tx.Commit(ctx); err != nil {
		kernel.WriteProblem(w, r, 503, "billing_unavailable", "The seller could not be assigned.")
		return
	}
	w.WriteHeader(204)
}
