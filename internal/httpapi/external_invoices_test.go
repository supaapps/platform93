package httpapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/supaapps/platform93/internal/billingrun"
	"github.com/supaapps/platform93/internal/database"
	"github.com/supaapps/platform93/internal/externalinvoice"
	"github.com/supaapps/platform93/internal/ledger"
)

func invoiceFixture(t *testing.T) (*routeFixture, billingrun.Report) {
	f, token, in := runAccount(t)
	order := f.input()
	var items []any
	for _, amount := range []int{2000, 3000} {
		items = append(items, map[string]any{"description": "Custom service", "unit_amount_minor": amount, "quantity": 1, "unit": "job", "tax_behavior": "exclusive", "currency_exponent": 2})
	}
	order["lines"] = items
	f.operation(token, f.servicePath(token, order), "purchase", uuid.NewString(), 200)
	r := f.runs(in)[0]
	f.customerAdmin("POST", "runs/"+r.ID.String()+"/finalize", in, 204)
	return f, r
}

func invoiceTotals(net int64) externalinvoice.Totals {
	tax := net / 10
	gross := net + tax
	return externalinvoice.Totals{Net: &net, Tax: &tax, Gross: &gross}
}

func invoiceBody(r billingrun.Report, index int, external string) externalinvoice.Import {
	line := r.Lines[index]
	totals := invoiceTotals(line.Amount)
	return externalinvoice.Import{Document: externalinvoice.Document{Run: r.ID, Merchant: r.Filter.Merchant, Profile: r.Filter.Profile, Source: "accounting",
		External: external, Number: "N-" + external, Kind: "invoice", Issued: "2026-03-01", Due: "2026-04-01", Currency: "EUR", Totals: totals,
		Lines: []externalinvoice.Line{{ID: line.ID, External: "row-1", Totals: totals}}}, Format: "pdf", Bytes: []byte("%PDF-1.7\r\nprivate\x00\xff\n%%EOF")}
}

func (f *routeFixture) invoiceCall(app, path string, in *externalinvoice.Import) *httptest.ResponseRecorder {
	method := "GET"
	if in != nil {
		method = "POST"
	}
	b, _ := json.Marshal(in)
	r := httptest.NewRequest(method, "/v1/control/applications/"+app+"/billing/external-invoices"+path, bytes.NewReader(b))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", f.app.PublicURL)
	r.AddCookie(&http.Cookie{Name: "p93_control_access", Value: f.controlToken})
	w := httptest.NewRecorder()
	f.billingReviewFixture.router.ServeHTTP(w, r)
	return w
}

func (f *routeFixture) ingest(in externalinvoice.Import, status int) externalinvoice.Record {
	f.t.Helper()
	w := f.invoiceCall(f.application, "", &in)
	if w.Code != status {
		f.t.Fatalf("expected %d, got %d: %s", status, w.Code, w.Body)
	}
	var rec externalinvoice.Record
	if status == 200 {
		if err := json.Unmarshal(w.Body.Bytes(), &rec); err != nil || rec.ID == uuid.Nil {
			f.t.Fatal(rec, err)
		}
		if strings.Contains(w.Body.String(), "content_base64") || strings.Contains(w.Body.String(), "https://archive") {
			f.t.Fatal("private original in metadata")
		}
	}
	return rec
}

func (f *routeFixture) invoiceBalance(unbilled, billed, allocations int) {
	f.t.Helper()
	var ok bool
	err := f.app.DB.QueryRow(f.ctx, `SELECT
 coalesce(sum(balance) FILTER(WHERE account='postpaid_receivable'),0)=$2
 AND coalesce(sum(balance) FILTER(WHERE account='postpaid_invoiced'),0)=$3
 AND (SELECT count(*) FROM billing_invoice_allocations WHERE application_id=$1)=$4
 AND NOT EXISTS(SELECT FROM payments WHERE application_id=$1)
 FROM billing_ledger_balances WHERE application_id=$1`, f.application, unbilled, billed, allocations).Scan(&ok)
	if err != nil || !ok {
		f.t.Fatal("incorrect exposure or allocation count", unbilled, billed, allocations, err)
	}
}

func TestExternalInvoiceLinesAndCredit(t *testing.T) {
	f, r := invoiceFixture(t)
	in := invoiceBody(r, 0, "original")
	first := f.ingest(in, 200)
	if first.Status != "matched" || first.Checksum != fmt.Sprintf("%x", sha256.Sum256(in.Bytes)) || first.Links[0].Order != r.Lines[0].Order || first.Links[0].OrderLine != r.Lines[0].Item.ID {
		t.Fatal(first)
	}
	if f.ingest(in, 200).ID != first.ID {
		t.Fatal("retry changed id")
	}
	f.invoiceBalance(3000, 2000, 1)
	path := "/" + first.ID.String()
	if w := f.invoiceCall(f.application, path+"/original", nil); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), in.Bytes) || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") || !strings.HasPrefix(w.Header().Get("Content-Disposition"), "attachment") {
		t.Fatal(w.Code, w.Header())
	}
	in.Bytes = append(in.Bytes, '!')
	f.ingest(in, 409)
	f.ingest(invoiceBody(r, 0, "overlap"), 409)
	second := invoiceBody(r, 1, "second")
	second.Format = "xrechnung"
	second.Bytes = []byte("\xef\xbb\xbf<?xml version=\"1.0\"?><Invoice>\r\n</Invoice>")
	next := f.ingest(second, 200)
	if w := f.invoiceCall(f.application, "/"+next.ID.String()+"/original", nil); !bytes.Equal(w.Body.Bytes(), second.Bytes) {
		t.Fatal(w.Code)
	}
	f.invoiceBalance(0, 5000, 2)
	page, err := f.router.Book.History(f.ctx, ledger.HistoryQuery{Partition: f.p, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range page.Items {
		if item.Kind == "invoice_transfer" {
			t.Fatal("new internal kind exposed")
		}
	}
	waiver := f.correct(r.Lines[0].Charge, ledger.PostpaidWaiver)
	f.invoiceBalance(0, 0, 2)
	f.correct(waiver, ledger.Reversal)
	f.invoiceBalance(0, 5000, 2)
	// A second correction of the restored service still belongs to the original invoice.
	var latest string
	if err = f.app.DB.QueryRow(f.ctx, `SELECT id FROM billing_ledger_entries WHERE original_id=$1`, waiver).Scan(&latest); err != nil {
		t.Fatal(err)
	}
	f.correct(latest, ledger.Reversal)
	f.invoiceBalance(0, 0, 2)
	correction := f.runs(r.Filter)[0]
	f.customerAdmin("POST", "runs/"+correction.ID.String()+"/finalize", r.Filter, 204)
	note := invoiceBody(correction, 0, "credit")
	note.Kind = "credit_note"
	note.Corrects = &next.ID
	f.ingest(note, 404)
	note.Corrects = &first.ID
	credit := f.ingest(note, 200)
	if credit.Status != "matched" || f.ingest(note, 200).ID != credit.ID {
		t.Fatal(credit)
	}
	f.invoiceBalance(0, 0, 3)
	if w := f.invoiceCall(f.application, path+"/original", nil); !bytes.Equal(w.Body.Bytes(), invoiceBody(r, 0, "original").Bytes) {
		t.Fatal("replaced original")
	}
}

func TestExternalInvoiceReviewAndIsolation(t *testing.T) {
	f, r := invoiceFixture(t)
	in := invoiceBody(r, 0, "review")
	in.Currency = "USD"
	in.Lines[0].Totals = invoiceTotals(1500)
	in.Format = "reference"
	in.Bytes = nil
	in.Reference = "https://archive.example.test/records/private"
	review := f.ingest(in, 200)
	if review.Status != "review" || len(review.Reasons) != 3 {
		t.Fatal(review)
	}
	path := "/" + review.ID.String()
	var reference map[string]string
	if w := f.invoiceCall(f.application, path+"/original", nil); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &reference) != nil || reference["reference"] != in.Reference || w.Header().Get("Location") != "" {
		t.Fatal(w.Code)
	}
	f.invoiceBalance(5000, 0, 0)
	fixed := invoiceBody(r, 0, "replacement")
	fixed.Format = "zugferd"
	fixed.Corrects = &review.ID
	sameNumber := fixed
	sameNumber.Number = in.Number
	f.ingest(sameNumber, 409)
	f.invoiceBalance(5000, 0, 0)
	matched := f.ingest(fixed, 200)
	if matched.Status != "matched" {
		t.Fatal(matched)
	}
	f.invoiceBalance(3000, 2000, 1)
	for _, change := range []func(*externalinvoice.Import){
		func(x *externalinvoice.Import) { x.Merchant = uuid.New() }, func(x *externalinvoice.Import) { x.Profile = uuid.New() }, func(x *externalinvoice.Import) { x.Run = uuid.New() },
		func(x *externalinvoice.Import) { x.Lines[0].ID = "foreign" }, func(x *externalinvoice.Import) { x.Corrects = &matched.ID },
	} {
		x := invoiceBody(r, 1, "invalid")
		change(&x)
		f.ingest(x, 404)
	}
	other := uuid.NewString()
	f.exec(`INSERT INTO applications(id,organization_id,name,slug) SELECT $1,organization_id,'Other','other' FROM applications WHERE id=$2`, other, f.application)
	for _, p := range []string{path, path + "/original"} {
		if w := f.invoiceCall(other, p, nil); w.Code != 404 {
			t.Fatal(w.Code, w.Body)
		}
	}
	if w := f.invoiceCall(other, "", &fixed); w.Code != 404 {
		t.Fatal(w.Code)
	}
	var visible bool
	if err := f.httpApp.DB.QueryRow(database.Application(t.Context(), other), `SELECT EXISTS(SELECT FROM billing_external_invoices) OR EXISTS(SELECT FROM billing_invoice_allocations)`).Scan(&visible); err != nil || visible {
		t.Fatal(visible, err)
	}
	if _, err := f.app.DB.Exec(f.ctx, `UPDATE billing_external_invoices SET original_ciphertext='changed' WHERE id=$1`, matched.ID); err == nil {
		t.Fatal("changed original")
	}
	f.exec(`UPDATE organization_memberships SET role='auditor' WHERE control_user_id=$1`, f.controlUser)
	if w := f.invoiceCall(f.application, "", &fixed); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := f.invoiceCall(f.application, path+"/original", nil); w.Code != 403 {
		t.Fatal(w.Code)
	}
}

func TestExternalInvoiceForeignLinks(t *testing.T) {
	f, r := invoiceFixture(t)
	other, seller, profile, run, review := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	f.exec(`INSERT INTO applications(id,organization_id,name,slug) SELECT $1,organization_id,'Other','other' FROM applications WHERE id=$2`, other, f.application)
	f.exec(`INSERT INTO billing_merchants(id,application_id,legal_name) VALUES($1,$2,'Other seller')`, seller, other)
	// Only the foreign keys are needed. Neither foreign document may be opened.
	f.exec(`INSERT INTO billing_runs(application_id,id,merchant_id,profile_id,currency,timezone,starts_at,ends_at,json_ciphertext,csv_ciphertext)
 VALUES($1,$2,$3,$4,'EUR','UTC','2026-01-01','2026-02-01','private','private')`, other, run, seller, profile)
	f.exec(`INSERT INTO billing_external_invoices(application_id,id,run_id,merchant_id,profile_id,source,external_key,number_key,request_hash,kind,status,imported_by,metadata_ciphertext,original_ciphertext)
 VALUES($1,$2,$3,$4,$5,'accounting','external','number','hash','invoice','review',$6,'private','private')`, other, review, run, seller, profile, f.controlUser)
	local := invoiceBody(r, 0, "local")
	foreignRun, foreignReview := local, local
	foreignRun.Run = run
	foreignReview.Corrects = &review
	for _, in := range []externalinvoice.Import{foreignRun, foreignReview} {
		w := f.invoiceCall(f.application, "", &in)
		if w.Code != 404 || !strings.Contains(w.Body.String(), "invoice_link_not_found") {
			t.Fatal(w.Code, w.Body)
		}
	}
	f.invoiceBalance(5000, 0, 0)
	if rec := f.ingest(local, 200); rec.Status != "matched" {
		t.Fatal(rec)
	}
}

func TestExternalInvoiceErasedKeys(t *testing.T) {
	f, r := invoiceFixture(t)
	in := invoiceBody(r, 0, "erased")
	rec := f.ingest(in, 200)
	f.exec("DELETE FROM billing_profiles WHERE id=$1", r.Filter.Profile)
	for _, suffix := range []string{"", "/original"} {
		if w := f.invoiceCall(f.application, "/"+rec.ID.String()+suffix, nil); w.Code != 404 {
			t.Fatal(w.Code, w.Body)
		}
	}
	// The erased run is unavailable before the replay lookup.
	f.ingest(in, 404)
	var erased bool
	if err := f.app.DB.QueryRow(f.ctx, `SELECT metadata_ciphertext IS NULL AND original_ciphertext IS NULL
 FROM billing_external_invoices WHERE application_id=$1 AND id=$2`, f.application, rec.ID).Scan(&erased); err != nil || !erased {
		t.Fatal("invoice not redacted", err)
	}

	// A live run for a different customer of this seller reaches both unique keys.
	path := "customers/user/" + f.user
	f.customerAdmin("PATCH", path, map[string]any{"version": 0, "merchant_id": f.p.MerchantID, "customer_type": "business", "legal_name": "Another business", "billing_email": "another@example.test"}, 204)
	f.customerAdmin("PUT", path+"/postpaid", approval(0, 5000), 204)
	customer := f.customerAdmin("GET", path, nil, 200)
	f.customerAdmin("PATCH", path, map[string]any{"version": customer["version"], "default_strategy": "postpaid", "permitted_strategies": []string{"postpaid"}}, 204)
	f.p.SubjectType, f.p.SubjectID = "user", uuid.MustParse(f.user)
	f.readiness(true, nil)
	order := f.input()
	order["subject_type"], order["subject_id"] = "user", f.user
	token := f.machineToken()
	f.operation(token, f.servicePath(token, order), "purchase", uuid.NewString(), 200)
	filter := r.Filter
	filter.Profile = uuid.MustParse(customer["profile_id"].(string))
	next := f.runs(filter)[0]
	f.customerAdmin("POST", "runs/"+next.ID.String()+"/finalize", filter, 204)
	fresh := invoiceBody(next, 0, "fresh")
	// This catalog price does not specify a tax treatment.
	*fresh.Tax, *fresh.Gross = 0, *fresh.Net
	fresh.Lines[0].Totals = fresh.Totals
	sameID, sameNumber := fresh, fresh
	sameID.External, sameNumber.Number = in.External, in.Number
	f.ingest(sameID, 409)
	f.ingest(sameNumber, 409)
	f.invoiceBalance(8000, 2000, 1)
	if got := f.ingest(fresh, 200); got.ID == rec.ID || got.Status != "matched" {
		t.Fatal(got)
	}
	f.invoiceBalance(3000, 7000, 2)
}

func TestExternalInvoiceAtomicImport(t *testing.T) {
	f, r := invoiceFixture(t)
	in := invoiceBody(r, 0, "combined")
	second := invoiceBody(r, 1, "combined").Lines[0]
	second.External = "row-2"
	in.Lines = append(in.Lines, second)
	in.Totals = invoiceTotals(5000)
	// Fail during allocation, after the document and transfer have been inserted.
	f.exec(`ALTER TABLE billing_invoice_allocations ADD CONSTRAINT reject_allocation CHECK (amount_minor<>3000)`)
	f.ingest(in, 503)
	f.invoiceBalance(5000, 0, 0)
	var leaked bool
	if err := f.app.DB.QueryRow(f.ctx, `SELECT EXISTS(SELECT FROM billing_external_invoices)
 OR EXISTS(SELECT FROM billing_ledger_entries WHERE kind='invoice_transfer')`).Scan(&leaked); err != nil || leaked {
		t.Fatal(leaked, err)
	}
	f.exec(`ALTER TABLE billing_invoice_allocations DROP CONSTRAINT reject_allocation`)
	rec := f.ingest(in, 200)
	if rec.Status != "matched" || len(rec.Links) != 2 {
		t.Fatal(rec)
	}
	in.Lines[0], in.Lines[1] = in.Lines[1], in.Lines[0]
	if f.ingest(in, 200).ID != rec.ID {
		t.Fatal("line order changed import identity")
	}
	f.invoiceBalance(0, 5000, 2)
	path := "/" + rec.ID.String()
	w := f.invoiceCall(f.application, path, nil)
	var got externalinvoice.Record
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.ID != rec.ID || got.Document.External != "combined" {
		t.Fatal(w.Code, w.Body)
	}
	for _, token := range []string{f.accessToken(false), f.machineToken()} {
		req := httptest.NewRequest("GET", "/v1/control/applications/"+f.application+"/billing/external-invoices"+path+"/original", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		out := httptest.NewRecorder()
		f.billingReviewFixture.router.ServeHTTP(out, req)
		if out.Code != 401 && out.Code != 403 {
			t.Fatal("application access to private file", out.Code)
		}
	}
}

func TestExternalInvoiceConcurrent(t *testing.T) {
	f, r := invoiceFixture(t)
	for i := range 2 {
		a, b := invoiceBody(r, i, "a"+fmt.Sprint(i)), invoiceBody(r, i, "a"+fmt.Sprint(i))
		if i == 1 {
			b.External = "competing"
			b.Number = "N-competing"
		}
		results := make(chan *httptest.ResponseRecorder, 2)
		for _, in := range []externalinvoice.Import{a, b} {
			go func() { results <- f.invoiceCall(f.application, "", &in) }()
		}
		one, two := <-results, <-results
		if one.Code == 409 {
			one, two = two, one
		}
		if one.Code != 200 || i == 0 && (two.Code != 200 || one.Body.String() != two.Body.String()) || i == 1 && two.Code != 409 {
			t.Fatal(one.Code, one.Body, two.Code, two.Body)
		}
	}
	f.invoiceBalance(0, 5000, 2)
}

func TestExternalInvoiceOverlapAndSourceKeys(t *testing.T) {
	f, r := invoiceFixture(t)
	first := invoiceBody(r, 0, "original")
	f.ingest(first, 200)
	second := invoiceBody(r, 1, "original")
	second.Number = "another"
	f.ingest(second, 409)
	second.External = "another"
	second.Number = first.Number
	f.ingest(second, 409)
	both := invoiceBody(r, 1, "both")
	both.Totals = invoiceTotals(5000)
	extra := first.Lines[0]
	extra.External = "row-2"
	both.Lines = append(both.Lines, extra)
	f.ingest(both, 409)
	f.invoiceBalance(3000, 2000, 1)
	second.External = first.External
	second.Source = "another"
	f.ingest(second, 200)
	f.invoiceBalance(0, 5000, 2)
}

func TestExternalInvoiceBalanceAndStaleRun(t *testing.T) {
	f, r := invoiceFixture(t)
	id, err := f.router.Book.Post(f.ctx, ledger.Command{Partition: f.p, Kind: ledger.Payment, From: "postpaid_receivable", To: "clearing",
		Amount: 4500, ActorType: "client", ActorID: f.client, Reason: "Existing payment", IdempotencyKey: "existing", ExternalReference: "payment"})
	if err != nil {
		t.Fatal(err)
	}
	if rec := f.ingest(invoiceBody(r, 0, "insufficient"), 200); rec.Status != "review" || rec.Reasons[0] != "balance_mismatch" {
		t.Fatal(rec)
	}
	f.invoiceBalance(500, 0, 0)
	f.correct(id.String(), ledger.Reversal)
	f.correct(r.Lines[0].Charge, ledger.PostpaidWaiver)
	if rec := f.ingest(invoiceBody(r, 0, "stale"), 200); rec.Status != "review" || rec.Reasons[0] != "service_corrected" {
		t.Fatal(rec)
	}
	f.invoiceBalance(0, 0, 0)
}

func TestExternalInvoicePartialWaiver(t *testing.T) {
	f, r := invoiceFixture(t)
	f.ingest(invoiceBody(r, 0, "partial"), 200)
	f.invoiceBalance(3000, 2000, 1)
	waiver := f.correct(r.Lines[0].Charge, ledger.PostpaidWaiver)
	f.invoiceBalance(0, 0, 1)
	f.correct(waiver, ledger.Reversal)
	f.invoiceBalance(3000, 2000, 1)
}

func TestExternalInvoiceOwnerChange(t *testing.T) {
	f, r := invoiceFixture(t)
	path := r.ID.String()
	before := f.runRequest("GET", f.application, path, r.Filter)
	next := successor(f.workspaceHTTPFixture)
	if w := f.controlJSON("POST", "/workspaces/"+f.workspace+"/owner-transfer", map[string]any{"new_owner_user_id": next}); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	f.exec(`UPDATE billing_profiles SET legal_name='Later name' WHERE id=$1`, r.Filter.Profile)
	f.exec(`UPDATE billing_merchants SET legal_name='Later seller' WHERE id=$1`, r.Filter.Merchant)
	doc := f.ingest(invoiceBody(r, 0, "same-account"), 200)
	if doc.Links[0].Snapshot != r.Lines[0].Snapshot {
		t.Fatal(doc)
	}
	after := f.runRequest("GET", f.application, path, r.Filter)
	if before.Code != 200 || !bytes.Equal(before.Body.Bytes(), after.Body.Bytes()) {
		t.Fatal("snapshot changed")
	}
	f.exec(`DELETE FROM billing_profiles WHERE id=$1`, r.Filter.Profile)
	if w := f.invoiceCall(f.application, "/"+doc.ID.String()+"/original", nil); w.Code != 404 {
		t.Fatal(w.Code)
	}
	f.invoiceBalance(3000, 2000, 1)
}
