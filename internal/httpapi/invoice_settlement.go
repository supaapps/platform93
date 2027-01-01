package httpapi

import (
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/supaapps/platform93/internal/externalinvoice"
	"github.com/supaapps/platform93/internal/kernel"
)

func (s *Server) accountingSettlement(w http.ResponseWriter, r *http.Request) {
	if !requireApplicationPermission(w, r, "billing/settlements/sync") {
		return
	}
	s.invoiceSettlement(w, r)
}

func (s *Server) invoiceSettlement(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	tenant, err := uuid.Parse(chi.URLParam(r, "application_id"))
	id, idErr := uuid.Parse(chi.URLParam(r, "invoice_id"))
	if err != nil || idErr != nil {
		invoiceProblem(w, r, externalinvoice.ErrScope)
		return
	}
	var input *externalinvoice.Settlement
	if r.Method == http.MethodPost {
		input = new(externalinvoice.Settlement)
		if !kernel.DecodeJSON(w, r, input) {
			return
		}
		if input.Kind == "waiver" && actor(r).Type != "control_user" {
			kernel.WriteProblem(w, r, 403, "waiver_forbidden", "Waivers require billing administrator authorization.")
			return
		}
	}
	result, err := externalinvoice.Reconcile(r.Context(), s.app, tenant, id, actor(r), input)
	switch {
	case errors.Is(err, externalinvoice.ErrInvalid):
		kernel.WriteProblem(w, r, 422, "invalid_settlement", "Check the reference, amount, invoice currency, source and authorization details.")
	case errors.Is(err, externalinvoice.ErrConflict):
		kernel.WriteProblem(w, r, 409, "settlement_conflict", "Check the outstanding amount, stable reference or original settlement.")
	case err != nil:
		invoiceProblem(w, r, err)
	default:
		kernel.WriteJSON(w, 200, result)
	}
}
