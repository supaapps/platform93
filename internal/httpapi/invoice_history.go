package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/supaapps/platform93/internal/externalinvoice"
	"github.com/supaapps/platform93/internal/generated"
	"github.com/supaapps/platform93/internal/kernel"
)

type invoiceScope struct {
	app, subject uuid.UUID
	kind         string
	generation   int64
	admin        bool
}

type invoiceRequest struct {
	Invoice   uuid.UUID  `json:"invoice_id"`
	Workspace *uuid.UUID `json:"workspace_id,omitempty"`
	Grant     string     `json:"grant,omitempty"`
}

func (s *Server) adminInvoiceHistory(w http.ResponseWriter, r *http.Request) {
	s.readInvoices(w, r, true)
}
func (s *Server) invoiceHistory(w http.ResponseWriter, r *http.Request)  { s.readInvoices(w, r, false) }
func (s *Server) invoiceAccess(w http.ResponseWriter, r *http.Request)   { s.invoiceFile(w, r, false) }
func (s *Server) invoiceDownload(w http.ResponseWriter, r *http.Request) { s.invoiceFile(w, r, true) }

func (s *Server) invoiceScope(w http.ResponseWriter, r *http.Request, tx pgx.Tx, admin bool, workspace *uuid.UUID) (invoiceScope, bool) {
	app, err := applicationID(r)
	a := actor(r)
	scope := invoiceScope{app: app, kind: "user", admin: admin}
	deny := func() (invoiceScope, bool) {
		kernel.WriteProblem(w, r, 403, "invoice_access_denied", "Invoice access is unavailable.")
		return scope, false
	}
	if err != nil {
		return deny()
	}
	if admin {
		scope.kind = chi.URLParam(r, "subject_type")
		scope.subject, err = uuid.Parse(chi.URLParam(r, "subject_id"))
		if err != nil || (scope.kind != "user" && scope.kind != "workspace") {
			return deny()
		}
		return scope, true
	}
	if a.Type != "user" || a.DelegatedBy != "" {
		return deny()
	}
	user, err := uuid.Parse(a.ID)
	if err != nil {
		return deny()
	}
	if workspace == nil {
		scope.subject = user
		return scope, true
	}
	scope.kind, scope.subject = "workspace", *workspace
	ctx := context.WithValue(r.Context(), tokenTransactionKey{}, tx)
	var owner bool
	err = tx.QueryRow(ctx, `SELECT owner_user_id=$3,payer_generation FROM workspaces
 WHERE application_id=$1 AND id=$2 AND deleted_at IS NULL AND NOT billing_review_required FOR SHARE`, app, *workspace, user).Scan(&owner, &scope.generation)
	if err != nil {
		return deny()
	}
	if !routeAssured(ctx, tx, app.String(), a.ID, workspace.String(), a.SessionID) {
		stepUp(w, r)
		return scope, false
	}
	if owner {
		return scope, true
	}
	// A token alone may predate a role removal or ownership transfer.
	var member uuid.UUID
	err = tx.QueryRow(ctx, `SELECT user_id FROM workspace_memberships WHERE application_id=$1 AND workspace_id=$2 AND user_id=$3 FOR SHARE`, app, *workspace, user).Scan(&member)
	permission := "/applications/" + app.String() + "/workspaces/" + workspace.String() + "/billing/manage"
	if err != nil || !actorHasPermission(a, permission) {
		return deny()
	}
	live, err := s.userEffectiveAccess(r.WithContext(ctx), app, a.ID)
	if err != nil || !actorHasPermission(kernel.Actor{Permissions: live.Scopes}, permission) {
		return deny()
	}
	return scope, true
}

// A matched invoice belongs to the subject of every frozen allocation.
// The live profile alone must never transfer history to a new customer.
// A settlement credit note uses its original invoice's allocations.
const invoiceBelongsToCustomer = `i.status='matched' AND (
 i.kind='invoice' OR EXISTS (SELECT FROM billing_external_invoices original
 WHERE original.application_id=i.application_id AND original.id=i.corrects_id
 AND original.profile_id=p.id AND original.merchant_id=p.merchant_id
 AND original.kind='invoice' AND original.status='matched')) AND (
 SELECT bool_and((e.subject_type,e.subject_id,e.merchant_id)=(p.subject_type,p.subject_id,p.merchant_id))
 FROM billing_invoice_allocations a JOIN billing_ledger_entries e
 ON e.application_id=a.application_id AND e.id=a.entry_id
 WHERE a.application_id=i.application_id
 AND a.invoice_id=CASE WHEN i.kind='credit_note' THEN i.corrects_id ELSE i.id END)`

func (s *Server) readInvoices(w http.ResponseWriter, r *http.Request, admin bool) {
	w.Header().Set("Cache-Control", "private, no-store")
	ctx := r.Context()
	var workspace, cursor *uuid.UUID
	for name, target := range map[string]**uuid.UUID{"workspace_id": &workspace, "cursor": &cursor} {
		if r.URL.Query().Has(name) {
			id, err := uuid.Parse(r.URL.Query().Get(name))
			if err != nil || id == uuid.Nil {
				invoiceProblem(w, r, externalinvoice.ErrInvalid)
				return
			}
			*target = &id
		}
	}
	tx, err := s.app.DB.Begin(ctx)
	if err != nil {
		billingUnavailable(w, r)
		return
	}
	defer rollback(tx, ctx)
	scope, ok := s.invoiceScope(w, r, tx, admin, workspace)
	if !ok {
		return
	}
	rows, err := tx.Query(ctx, `SELECT i.id,i.metadata_ciphertext,
 CASE WHEN i.status='review' THEN 'review' WHEN i.kind='credit_note' THEN 'credited' ELSE coalesce(st.status,'review') END,
 st.open_minor::text,st.paid_minor::text,st.credited_minor::text,st.waived_minor::text
 FROM billing_profiles p JOIN billing_external_invoices i ON i.application_id=p.application_id AND i.profile_id=p.id AND i.merchant_id=p.merchant_id
 LEFT JOIN invoice_settlement_status st ON st.application_id=i.application_id AND st.invoice_id=i.id
 WHERE p.application_id=$1 AND p.subject_type=$2 AND p.subject_id=$3 AND i.metadata_ciphertext IS NOT NULL
 AND ($4 OR (`+invoiceBelongsToCustomer+`)) AND ($5::uuid IS NULL OR i.id<$5)
 ORDER BY i.id DESC LIMIT 26 FOR SHARE OF p,i`, scope.app, scope.kind, scope.subject, scope.admin, cursor)
	if err != nil {
		billingUnavailable(w, r)
		return
	}
	defer rows.Close()
	items := make([]generated.InvoiceSummary, 0, 25)
	var last, next *uuid.UUID
	for rows.Next() {
		if len(items) == 25 {
			next = last
			break
		}
		var id uuid.UUID
		var cipher, status string
		var open, paid, credited, waived *string
		if rows.Scan(&id, &cipher, &status, &open, &paid, &credited, &waived) != nil {
			billingUnavailable(w, r)
			return
		}
		rec, err := externalinvoice.Metadata(s.app, scope.app, id, cipher)
		if err != nil {
			billingUnavailable(w, r)
			return
		}
		d := rec.Document
		items = append(items, generated.InvoiceSummary{
			Id: id, Kind: generated.InvoiceSummaryKind(d.Kind), Source: d.Source, ExternalId: d.External,
			Number: d.Number, Currency: d.Currency, IssuedOn: d.Issued, DueOn: d.Due,
			NetMinor: strconv.FormatInt(*d.Net, 10), TaxMinor: strconv.FormatInt(*d.Tax, 10), GrossMinor: strconv.FormatInt(*d.Gross, 10),
			Status: generated.InvoiceSummaryStatus(status), OpenMinor: open, PaidMinor: paid, CreditedMinor: credited, WaivedMinor: waived,
			Format: generated.InvoiceSummaryFormat(rec.Format), Downloadable: rec.Format != "reference" && rec.Status == "matched",
		})
		last = &id
	}
	rows.Close()
	if rows.Err() != nil || tx.Commit(ctx) != nil {
		billingUnavailable(w, r)
		return
	}
	kernel.WriteJSON(w, 200, generated.InvoiceHistoryPage{Items: items, NextCursor: next})
}

func (s *Server) invoiceFile(w http.ResponseWriter, r *http.Request, download bool) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	var in invoiceRequest
	if !kernel.DecodeJSON(w, r, &in) {
		return
	}
	if in.Invoice == uuid.Nil || download != (in.Grant != "") || len(in.Grant) > 512 {
		invoiceProblem(w, r, externalinvoice.ErrInvalid)
		return
	}
	ctx := r.Context()
	tx, err := s.app.DB.Begin(ctx)
	if err != nil {
		billingUnavailable(w, r)
		return
	}
	defer rollback(tx, ctx)
	scope, ok := s.invoiceScope(w, r, tx, false, in.Workspace)
	if !ok {
		return
	}
	var profile uuid.UUID
	var cipher string
	err = tx.QueryRow(ctx, `SELECT p.id,i.metadata_ciphertext FROM billing_profiles p JOIN billing_external_invoices i
 ON i.application_id=p.application_id AND i.profile_id=p.id AND i.merchant_id=p.merchant_id
 WHERE p.application_id=$1 AND p.subject_type=$2 AND p.subject_id=$3 AND i.id=$4
 AND (`+invoiceBelongsToCustomer+`) AND i.metadata_ciphertext IS NOT NULL FOR SHARE OF p,i`, scope.app, scope.kind, scope.subject, in.Invoice).Scan(&profile, &cipher)
	if errors.Is(err, pgx.ErrNoRows) {
		invoiceProblem(w, r, externalinvoice.ErrScope)
		return
	}
	if err != nil {
		billingUnavailable(w, r)
		return
	}
	rec, err := externalinvoice.Metadata(s.app, scope.app, in.Invoice, cipher)
	if err != nil {
		billingUnavailable(w, r)
		return
	}
	if rec.Format == "reference" {
		invoiceProblem(w, r, externalinvoice.ErrScope)
		return
	}
	a := actor(r)
	binding := fmt.Sprintf("invoice-download:%s:%s:%s:%s:%s:%s:%d:%s", scope.app, a.ID, a.SessionID, scope.kind, scope.subject, profile, scope.generation, in.Invoice)
	if !download {
		expires := s.app.Now().UTC().Add(time.Minute).Truncate(time.Second)
		grant, err := s.app.Vault.Encrypt([]byte(expires.Format(time.RFC3339)), binding)
		if err != nil || tx.Commit(ctx) != nil {
			billingUnavailable(w, r)
			return
		}
		kernel.WriteJSON(w, 200, map[string]any{"grant": grant, "expires_at": expires})
		return
	}
	raw, err := s.app.Vault.Decrypt(in.Grant, binding)
	expires, parseErr := time.Parse(time.RFC3339, string(raw))
	if err != nil || parseErr != nil || !s.app.Now().Before(expires) {
		kernel.WriteProblem(w, r, 403, "invalid_invoice_grant", "Request new invoice access.")
		return
	}
	var encrypted string
	err = tx.QueryRow(ctx, "SELECT original_ciphertext FROM billing_external_invoices WHERE application_id=$1 AND id=$2 AND profile_id=$3", scope.app, in.Invoice, profile).Scan(&encrypted)
	if err != nil {
		billingUnavailable(w, r)
		return
	}
	data, err := externalinvoice.Original(s.app, scope.app, in.Invoice, encrypted)
	if err != nil || tx.Commit(ctx) != nil {
		billingUnavailable(w, r)
		return
	}
	kernel.WriteJSON(w, 200, map[string]any{"format": rec.Format, "content_base64": data})
}
