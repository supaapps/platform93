package httpapi

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/supaapps/platform93/internal/kernel"
	"github.com/supaapps/platform93/internal/ledger"
)

func (s *Server) ledgerHistory(w http.ResponseWriter, r *http.Request) {
	if !requireApplicationPermission(w, r, "billing/read") {
		return
	}
	invalid := func() {
		kernel.WriteProblem(w, r, 422, "invalid_ledger_query", "Provide a valid seller, subject, filters and cursor.")
	}
	params := r.URL.Query()
	if params.Has("external_reference") && params.Get("external_reference") == "" {
		invalid()
		return
	}
	q := ledger.HistoryQuery{
		Partition: ledger.Partition{SubjectType: chi.URLParam(r, "subject_type"), Unit: params.Get("unit")},
		Kind:      ledger.Kind(params.Get("kind")), Reference: params.Get("external_reference"), Limit: 50,
	}
	var err error
	if q.ApplicationID, err = uuid.Parse(chi.URLParam(r, "application_id")); err != nil {
		invalid()
		return
	}
	if q.SubjectID, err = uuid.Parse(chi.URLParam(r, "subject_id")); err != nil {
		invalid()
		return
	}
	if q.MerchantID, err = uuid.Parse(params.Get("merchant_id")); err != nil {
		invalid()
		return
	}
	if params.Has("limit") {
		if q.Limit, err = strconv.Atoi(params.Get("limit")); err != nil {
			invalid()
			return
		}
	}
	for key, target := range map[string]**uuid.UUID{"order_id": &q.OrderID, "attempt_id": &q.AttemptID, "entry_id": &q.EntryID, "cursor": &q.Cursor} {
		if params.Has(key) {
			id, err := uuid.Parse(params.Get(key))
			if err != nil || id == uuid.Nil {
				invalid()
				return
			}
			*target = &id
		}
	}
	page, err := (ledger.Service{App: s.app}).History(r.Context(), q)
	if errors.Is(err, ledger.ErrInvalid) {
		invalid()
		return
	}
	if err != nil {
		kernel.WriteProblem(w, r, 503, "billing_unavailable", "Ledger history could not be loaded.")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	kernel.WriteJSON(w, 200, page)
}
