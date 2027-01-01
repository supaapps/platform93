package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/supaapps/platform93/internal/externalinvoice"
	"github.com/supaapps/platform93/internal/kernel"
)

func invoiceProblem(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, externalinvoice.ErrInvalid):
		kernel.WriteProblem(w, r, 422, "invalid_external_invoice", "Check the document, original and line amounts.")
	case errors.Is(err, externalinvoice.ErrScope):
		kernel.WriteProblem(w, r, 404, "invoice_link_not_found", "The requested billing record is not available.")
	case errors.Is(err, externalinvoice.ErrConflict):
		kernel.WriteProblem(w, r, 409, "invoice_conflict", "The external identifier, number or run line has already been used.")
	default:
		billingUnavailable(w, r)
	}
}

func (s *Server) importExternalInvoice(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	tenant, err := uuid.Parse(chi.URLParam(r, "application_id"))
	user, userErr := uuid.Parse(actor(r).ID)
	if err != nil || userErr != nil {
		invoiceProblem(w, r, externalinvoice.ErrInvalid)
		return
	}
	// Allow the base64 expansion of an 8 MiB original without increasing
	// the JSON limit of other API operations.
	var in externalinvoice.Import
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 12<<20))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&in) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		kernel.WriteProblem(w, r, 400, "invalid_json", "Expected a single invoice import within the size limit.")
		return
	}
	result, err := externalinvoice.Store(r.Context(), s.app, tenant, user, in)
	if err != nil {
		invoiceProblem(w, r, err)
		return
	}
	kernel.WriteJSON(w, 200, result)
}

func (s *Server) externalInvoice(w http.ResponseWriter, r *http.Request) {
	s.readExternalInvoice(w, r, false)
}
func (s *Server) externalInvoiceOriginal(w http.ResponseWriter, r *http.Request) {
	s.readExternalInvoice(w, r, true)
}

func (s *Server) readExternalInvoice(w http.ResponseWriter, r *http.Request, original bool) {
	w.Header().Set("Cache-Control", "private, no-store")
	tenant, err := uuid.Parse(chi.URLParam(r, "application_id"))
	id, idErr := uuid.Parse(chi.URLParam(r, "invoice_id"))
	if err != nil || idErr != nil {
		invoiceProblem(w, r, externalinvoice.ErrInvalid)
		return
	}
	result, body, err := externalinvoice.Read(r.Context(), s.app, tenant, id, original)
	if err != nil {
		invoiceProblem(w, r, err)
		return
	}
	if !original {
		kernel.WriteJSON(w, 200, result)
		return
	}
	mime, ext := "application/pdf", "pdf"
	switch result.Format {
	case "xrechnung":
		mime, ext = "application/xml", "xml"
	case "reference":
		kernel.WriteJSON(w, 200, map[string]string{"reference": string(body)})
		return
	}
	w.Header().Set("Content-Type", mime)
	w.Header().Set("Content-Disposition", `attachment; filename="original-`+id.String()+"."+ext+`"`)
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(body)
}
