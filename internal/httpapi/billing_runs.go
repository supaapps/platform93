package httpapi

import (
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/supaapps/platform93/internal/billingrun"
	"github.com/supaapps/platform93/internal/kernel"
)

func billingRunProblem(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, billingrun.ErrInvalid):
		kernel.WriteProblem(w, r, 422, "invalid_billing_run", "Check the report format, account, currency, dates and timezone.")
	case errors.Is(err, billingrun.ErrConflict):
		kernel.WriteProblem(w, r, 409, "billing_preview_changed", "Preview the current uninvoiced services again.")
	default:
		billingUnavailable(w, r)
	}
}

func (s *Server) previewBillingRuns(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	var in billingrun.Filter
	if !kernel.DecodeJSON(w, r, &in) {
		return
	}
	app, err := uuid.Parse(chi.URLParam(r, "application_id"))
	if err != nil {
		billingRunProblem(w, r, billingrun.ErrInvalid)
		return
	}
	reports, err := billingrun.Preview(r.Context(), s.app, app, in)
	if err != nil {
		billingRunProblem(w, r, err)
		return
	}
	kernel.WriteJSON(w, 200, map[string]any{"items": reports})
}

func (s *Server) finalizeBillingRun(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	var in billingrun.Filter
	if !kernel.DecodeJSON(w, r, &in) {
		return
	}
	app, err := uuid.Parse(chi.URLParam(r, "application_id"))
	id, idErr := uuid.Parse(chi.URLParam(r, "run_id"))
	if err != nil || idErr != nil {
		billingRunProblem(w, r, billingrun.ErrInvalid)
		return
	}
	if err = billingrun.Finalize(r.Context(), s.app, app, id, in, actor(r).ID); err != nil {
		billingRunProblem(w, r, err)
		return
	}
	w.WriteHeader(204)
}

func (s *Server) exportBillingRun(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	app, err := uuid.Parse(chi.URLParam(r, "application_id"))
	id, idErr := uuid.Parse(chi.URLParam(r, "run_id"))
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "json"
	}
	if err != nil || idErr != nil || (format != "csv" && format != "json") {
		billingRunProblem(w, r, billingrun.ErrInvalid)
		return
	}
	body, err := billingrun.Download(r.Context(), s.app, app, id, format)
	if errors.Is(err, pgx.ErrNoRows) {
		kernel.WriteProblem(w, r, 404, "billing_run_not_found", "The requested report is not available.")
		return
	}
	if err != nil {
		billingRunProblem(w, r, err)
		return
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", `attachment; filename="billing-run-`+id.String()+"."+format+`"`)
	w.Header().Set("Content-Type", "application/json")
	if format == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	}
	_, _ = w.Write(body)
}
