package httpapi

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/pressly/goose/v3"

	"github.com/supaapps/platform93/internal/billingrun"
	"github.com/supaapps/platform93/internal/database"
	"github.com/supaapps/platform93/internal/externalinvoice"
	"github.com/supaapps/platform93/internal/identity"
	"github.com/supaapps/platform93/internal/ledger"
	"github.com/supaapps/platform93/migrations"
)

type settlementFixture struct {
	*routeFixture
	report billingrun.Report
	id     uuid.UUID
	token  string
}

func newSettlement(t *testing.T) *settlementFixture {
	f, r := invoiceFixture(t)
	doc := invoiceBody(r, 0, "original")
	doc.Due = "2099-12-31"
	return &settlementFixture{routeFixture: f, report: r, id: f.ingest(doc, 200).ID}
}

func (f *settlementFixture) callSettlement(in *externalinvoice.Settlement) *httptest.ResponseRecorder {
	method := "GET"
	if in != nil {
		method = "POST"
	}
	path := "/applications/" + f.application + "/billing/external-invoices/" + f.id.String() + "/settlements"
	if f.token == "" {
		path = "/control" + path
	}
	body, _ := json.Marshal(in)
	req := httptest.NewRequest(method, "/v1"+path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if f.token == "" {
		req.AddCookie(&http.Cookie{Name: "p93_control_access", Value: f.controlToken})
		req.Header.Set("Origin", f.app.PublicURL)
	} else {
		req.Header.Set("Authorization", "Bearer "+f.token)
	}
	w := httptest.NewRecorder()
	f.billingReviewFixture.router.ServeHTTP(w, req)
	return w
}
func (f *settlementFixture) settle(in *externalinvoice.Settlement, code int) externalinvoice.Status {
	f.t.Helper()
	w := f.callSettlement(in)
	if w.Code != code {
		f.t.Fatalf("expected %d, got %d: %s", code, w.Code, w.Body)
	}
	var status externalinvoice.Status
	if code == 200 {
		if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil || status.Invoice != f.id || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
			f.t.Fatal(err, status)
		}
	}
	return status
}

func (f *settlementFixture) expect(state string, open, paid, credited, waived int64) {
	f.t.Helper()
	s := f.settle(nil, 200)
	if s.State != state || s.Open != open || s.Paid != paid || s.Credited != credited || s.Waived != waived {
		f.t.Fatalf("want %s, got %+v", state, s)
	}
	var ok bool
	if err := f.httpApp.DB.QueryRow(f.ctx, `SELECT count(*)=1 FROM invoice_settlement_status
 WHERE application_id=$1 AND invoice_id=$2 AND status=$3 AND open_minor=$4 AND paid_minor=$5 AND credited_minor=$6 AND waived_minor=$7`,
		f.application, f.id, state, open, paid, credited, waived).Scan(&ok); err != nil || !ok {
		f.t.Fatal(ok, err)
	}
}

func payment(ref string, amount int64) *externalinvoice.Settlement {
	return &externalinvoice.Settlement{Kind: "payment", Source: "accounting", Reference: ref, Amount: amount, Currency: "EUR", Reason: "Private reconciliation reason"}
}
func undo(ref string, amount int64, id *uuid.UUID) *externalinvoice.Settlement {
	in := payment(ref, amount)
	in.Kind = "reversal"
	in.Reverses = id
	return in
}
func waiver(ref string, amount int64) *externalinvoice.Settlement {
	in := payment(ref, amount)
	in.Kind = "waiver"
	in.ConfirmWaiver = true
	return in
}
func (f *settlementFixture) note(ref string, net int64) externalinvoice.Import {
	in := invoiceBody(f.report, 0, ref)
	in.Kind = "credit_note"
	in.Corrects = &f.id
	in.Totals = invoiceTotals(-net)
	in.Lines[0].Totals = in.Totals
	return in
}

func (f *settlementFixture) upgrade(t *testing.T) {
	t.Helper()
	db, err := sql.Open("pgx", f.app.DB.Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// Rebuild the settlement projection without discarding frozen fulfillment terms.
	provider, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS)
	if err != nil {
		t.Fatal(err)
	}
	// Overdue views depend on the projection, not on the independent fulfillment schema.
	for _, step := range []struct {
		version int64
		up      bool
	}{{45, false}, {42, false}, {42, true}, {45, true}} {
		if _, err = provider.ApplyVersion(t.Context(), step.version, step.up); err != nil {
			t.Fatal(err)
		}
	}
	if f.httpApp.DB.Pool != f.app.DB.Pool {
		if err = database.GrantRuntime(t.Context(), f.app.DB.Config().ConnString(), f.httpApp.DB.Config().ConnConfig.User); err != nil {
			t.Fatal(err)
		}
	}
}

func TestInvoiceSettlementUpgrade(t *testing.T) {
	f := newSettlement(t)
	queued := func() uuid.UUID {
		t.Helper()
		var id uuid.UUID
		err := f.app.DB.QueryRow(f.ctx, `SELECT (SELECT e.id FROM domain_events e JOIN outbox o ON o.event_id=e.id
 WHERE e.application_id=$1 AND e.event_type='billing.invoice.status_changed' AND e.data->>'invoice_id'=$2)`,
			f.application, f.id.String()).Scan(&id)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	before := queued()
	f.upgrade(t)
	path := invoicePath + "?workspace_id=" + f.workspace
	token := f.accessToken(false)
	for range 2 {
		page := f.profileCall("GET", path, token, nil, 200)
		item := page["items"].([]any)[0].(map[string]any)
		if item["status"] != "open" || item["open_minor"] != "2200" || item["paid_minor"] != "0" {
			t.Fatal(item)
		}
	}
	f.expect("open", 2200, 0, 0, 0)
	if queued() != before {
		t.Fatal("upgrade or read replaced the import event")
	}
	f.settle(payment("backfilled", 2200), 200)
	f.expect("paid", 0, 2200, 0, 0)
	f.invoiceBalance(3000, 0, 1)
}

func TestInvoiceUpgradeSettlementFirst(t *testing.T) {
	f := newSettlement(t)
	f.upgrade(t)
	f.profileCall("GET", invoicePath+"?workspace_id="+f.workspace, f.accessToken(true), nil, 403)
	var empty bool
	if err := f.app.DB.QueryRow(f.ctx, "SELECT NOT EXISTS(SELECT FROM billing_settlement_lines WHERE application_id=$1)", f.application).Scan(&empty); err != nil || !empty {
		t.Fatal(empty, err)
	}
	f.expect("open", 2200, 0, 0, 0)
}

func TestInvoiceUpgradeIncompleteProjection(t *testing.T) {
	f := newSettlement(t)
	f.upgrade(t)
	f.exec(`INSERT INTO billing_settlement_lines(application_id,invoice_id,order_line_id,gross_minor)
 SELECT application_id,invoice_id,order_line_id,1 FROM billing_invoice_allocations WHERE application_id=$1 AND invoice_id=$2`,
		f.application, f.id)
	f.profileCall("GET", invoicePath+"?workspace_id="+f.workspace, f.accessToken(false), nil, 503)
}

func TestInvoiceUpgradeHistoryPage(t *testing.T) {
	f := newSettlement(t)
	for range 24 {
		doc := invoiceBody(f.report, 1, uuid.NewString())
		doc.Currency = "USD"
		f.ingest(doc, 200)
	}
	doc := invoiceBody(f.report, 1, "second")
	doc.Issued, doc.Due = "2000-01-01", "2000-02-01"
	second := f.ingest(doc, 200)
	f.upgrade(t)
	path := f.path + "/invoices"
	page := f.customerAdmin("GET", path, nil, 200)
	items := page["items"].([]any)
	first := items[0].(map[string]any)
	if len(items) != 25 || first["id"] != second.ID.String() || first["status"] != "overdue" || first["open_minor"] != "3300" {
		t.Fatal(first)
	}
	var count int
	if err := f.app.DB.QueryRow(f.ctx, "SELECT count(*) FROM billing_settlement_lines WHERE application_id=$1", f.application).Scan(&count); err != nil || count != 1 {
		t.Fatal(count, err)
	}
	page = f.customerAdmin("GET", path+"?cursor="+page["next_cursor"].(string), nil, 200)
	last := page["items"].([]any)[0].(map[string]any)
	if last["id"] != f.id.String() || last["status"] != "open" || last["open_minor"] != "2200" {
		t.Fatal(last)
	}
}

func TestInvoiceUpgradeConcurrentHistory(t *testing.T) {
	f := newSettlement(t)
	f.correct(f.report.Lines[0].Charge, ledger.PostpaidWaiver)
	f.upgrade(t)
	token := f.accessToken(false)
	path := "/v1/applications/" + f.application + invoicePath + "?workspace_id=" + f.workspace
	responses := make(chan *httptest.ResponseRecorder, 4)
	for range cap(responses) {
		go func() {
			r := httptest.NewRequest("GET", path, nil)
			r.Header.Set("Authorization", "Bearer "+token)
			w := httptest.NewRecorder()
			f.billingReviewFixture.router.ServeHTTP(w, r)
			responses <- w
		}()
	}
	for range cap(responses) {
		w := <-responses
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"waived"`) || !strings.Contains(w.Body.String(), `"waived_minor":"2200"`) {
			t.Error(w.Code, w.Body)
		}
	}
	f.expect("waived", 0, 0, 0, 2200)
}

func TestInvoiceSettlementOverdueAndReview(t *testing.T) {
	f, r := invoiceFixture(t)
	doc := invoiceBody(r, 0, "overdue")
	doc.Issued, doc.Due = "2000-01-01", "2000-02-01"
	s := &settlementFixture{routeFixture: f, report: r, id: uuid.New()}
	s.settle(payment("delayed", 100), 404)
	s.id = f.ingest(doc, 200).ID
	s.expect("overdue", 2200, 0, 0, 0)
	s.settle(payment("delayed", 100), 200)
	s.expect("overdue", 2100, 100, 0, 0)
	s.settle(payment("excess", 2200), 409)
	s.settle(payment("finish", 2100), 200)
	s.expect("paid", 0, 2200, 0, 0)
	doc = invoiceBody(r, 1, "review")
	doc.Totals = invoiceTotals(20)
	s.id = f.ingest(doc, 200).ID
	s.expect("review", 0, 0, 0, 0)
	s.settle(payment("forbidden", 1), 409)
}

func TestInvoiceSettlementRounding(t *testing.T) {
	f, r := invoiceFixture(t)
	doc := invoiceBody(r, 0, "multi")
	doc.Due = ""
	doc.Totals = invoiceTotals(5000)
	extra := invoiceBody(r, 1, "multi").Lines[0]
	extra.External = "row-2"
	doc.Lines = append(doc.Lines, extra)
	s := &settlementFixture{routeFixture: f, report: r, id: f.ingest(doc, 200).ID}
	first := s.settle(payment("first", 1), 200)
	s.invoiceBalance(0, 5000, 2)
	next := s.settle(payment("middle", 3300), 200)
	s.settle(payment("final", 2199), 200)
	s.expect("paid", 0, 5500, 0, 0)
	s.invoiceBalance(0, 0, 2)
	s.settle(undo("middle-back", 3300, next.Entry), 200)
	s.settle(undo("first-back", 1, first.Entry), 200)
	s.expect("partially_paid", 3301, 2199, 0, 0)
	s.settle(payment("again", 3301), 200)
	s.invoiceBalance(0, 0, 2)
}

func TestInvoiceSettlementUnlinkedReduction(t *testing.T) {
	f := newSettlement(t)
	entry, err := f.router.Book.Post(f.ctx, ledger.Command{Partition: f.p, Kind: ledger.Payment, From: "postpaid_invoiced", To: "clearing",
		Amount: 1200, ActorType: "client", ActorID: f.client, Reason: "Earlier payment", ExternalReference: "unlinked", IdempotencyKey: "unlinked"})
	if err != nil {
		t.Fatal(err)
	}
	f.settle(payment("full", 2200), 409)
	f.invoiceBalance(3000, 800, 1)
	f.correct(entry.String(), ledger.Reversal)
	f.settle(payment("full", 2200), 200)
	f.invoiceBalance(3000, 0, 1)
}

func TestInvoiceSettlementPayment(t *testing.T) {
	f := newSettlement(t)
	f.expect("open", 2200, 0, 0, 0)
	f.settle(payment("over", 2201), 409)
	in := payment("bank-1", 1100)
	in.Currency = "USD"
	f.settle(in, 422)
	in.Currency = "EUR"
	in.Source = "foreign"
	f.settle(in, 422)
	in.Source = "accounting"
	pending := uuid.New()
	f.settle(undo("unknown", 1100, &pending), 409)
	first := f.settle(in, 200)
	if *f.settle(in, 200).Entry != *first.Entry {
		t.Fatal("different settlement")
	}
	f.settle(payment("bank-1", 100), 409)
	f.expect("partially_paid", 1100, 1100, 0, 0)
	f.invoiceBalance(3000, 1000, 1)
	f.settle(payment("bank-2", 1100), 200)
	f.expect("paid", 0, 2200, 0, 0)
	f.invoiceBalance(3000, 0, 1)
	f.settle(undo("bad", 100, first.Entry), 409)
	reverse := undo("undo", 1100, first.Entry)
	f.settle(reverse, 200)
	f.settle(reverse, 200)
	f.settle(undo("again", 1100, first.Entry), 409)
	f.settle(in, 200)
	f.expect("partially_paid", 1100, 1100, 0, 0)
	f.invoiceBalance(3000, 1000, 1)
	var ok bool
	if err := f.app.DB.QueryRow(f.ctx, `SELECT count(*)=4 AND bool_and(e.data=jsonb_build_object('invoice_id',$2::text,'status',e.data->>'status'))
 FROM domain_events e JOIN outbox o ON o.event_id=e.id WHERE e.application_id=$1 AND e.event_type='billing.invoice.status_changed'`, f.application, f.id.String()).Scan(&ok); err != nil || !ok {
		t.Fatal(ok, err)
	}
}

func TestInvoiceStatusSnapshots(t *testing.T) {
	f := newSettlement(t)
	f.settle(payment("first", 100), 200)
	f.settle(payment("second", 100), 200)
	f.settle(payment("second", 100), 200)
	f.expect("partially_paid", 2000, 200, 0, 0)
	var count int
	if err := f.app.DB.QueryRow(f.ctx, `SELECT count(*) FROM domain_events WHERE application_id=$1
 AND event_type='billing.invoice.status_changed' AND data->>'invoice_id'=$2 AND data->>'status'='partially_paid'`,
		f.application, f.id.String()).Scan(&count); err != nil || count != 2 {
		t.Fatal(count, err)
	}
}

func TestInvoiceSettlementWaiver(t *testing.T) {
	f := newSettlement(t)
	in := waiver("approved", 1100)
	in.ConfirmWaiver = false
	f.settle(in, 422)
	in.ConfirmWaiver = true
	first := f.settle(in, 200)
	f.expect("open", 1100, 0, 0, 1100)
	f.invoiceBalance(3000, 1000, 1)
	f.settle(undo("withdraw", 1100, first.Entry), 200)
	f.expect("open", 2200, 0, 0, 0)
	applied := f.settle(waiver("replacement", 1100), 200)
	note := f.note("waiver-evidence", 1000)
	f.ingest(note, 409)
	note.Waiver = first.Entry
	f.ingest(note, 409)
	note.Waiver = applied.Entry
	saved := f.ingest(note, 200)
	if f.ingest(note, 200).ID != saved.ID {
		t.Fatal("duplicate note")
	}
	f.settle(undo("invalid", 1100, applied.Entry), 409)
	f.expect("open", 1100, 0, 0, 1100)
	f.invoiceBalance(3000, 1000, 1)
	f.settle(waiver("remaining", 1100), 200)
	f.expect("waived", 0, 0, 0, 2200)
	f.invoiceBalance(3000, 0, 1)
	var ok bool
	if err := f.app.DB.QueryRow(f.ctx, `SELECT count(*)=3 AND bool_and(e.kind='postpaid_waiver' AND s.actor_type='control_user' AND e.reason NOT LIKE '%Private%')
 FROM billing_settlements s JOIN billing_ledger_entries e ON e.id=s.ledger_id WHERE s.kind='waiver'`).Scan(&ok); err != nil || !ok {
		t.Fatal(ok, err)
	}
}

func TestInvoiceSettlementCredit(t *testing.T) {
	f := newSettlement(t)
	note := f.note("accounting-credit", 1000)
	f.ingest(note, 200)
	f.ingest(note, 200)
	f.expect("open", 1100, 0, 1100, 0)
	f.invoiceBalance(3000, 1000, 1)
	f.ingest(f.note("excess", 1100), 409)
	f.settle(payment("final", 1100), 200)
	f.expect("credited", 0, 1100, 1100, 0)
	f.invoiceBalance(3000, 0, 1)
	if _, err := f.router.Book.Post(f.ctx, ledger.Command{Partition: f.p, Kind: ledger.PostpaidWaiver, OriginalID: uuid.MustParse(f.report.Lines[0].Charge), ActorType: "client", ActorID: f.client, Reason: "conflict", ExternalReference: "conflict", IdempotencyKey: "conflict"}); err == nil {
		t.Fatal("double release")
	}
}

func TestInvoiceSettlementServiceCorrection(t *testing.T) {
	f := newSettlement(t)
	f.correct(f.report.Lines[0].Charge, ledger.PostpaidWaiver)
	f.expect("waived", 0, 0, 0, 2200)
	f.invoiceBalance(0, 0, 1)
	correction := f.runs(f.report.Filter)[0]
	f.customerAdmin("POST", "runs/"+correction.ID.String()+"/finalize", f.report.Filter, 204)
	note := invoiceBody(correction, 0, "corrected")
	note.Kind = "credit_note"
	note.Corrects = &f.id
	f.ingest(note, 200)
	f.expect("waived", 0, 0, 0, 2200)
	f.invoiceBalance(0, 0, 2)
}

func TestInvoiceSettlementRaceRollback(t *testing.T) {
	f := newSettlement(t)
	f.exec(`UPDATE event_type_definitions SET status='archived' WHERE name='billing.invoice.status_changed'`)
	f.settle(payment("rollback", 1100), 503)
	f.expect("open", 2200, 0, 0, 0)
	f.invoiceBalance(3000, 2000, 1)
	f.exec(`UPDATE event_type_definitions SET status='active' WHERE name='billing.invoice.status_changed'`)
	for _, refs := range [][]string{{"same", "same"}, {"left", "right"}} {
		results := make(chan *httptest.ResponseRecorder, 2)
		for _, ref := range refs {
			go func() { results <- f.callSettlement(payment(ref, 1100)) }()
		}
		a, b := <-results, <-results
		if b.Code == 200 {
			a, b = b, a
		}
		if a.Code != 200 || refs[0] == refs[1] && (b.Code != 200 || a.Body.String() != b.Body.String()) || refs[0] != refs[1] && b.Code != 409 {
			t.Fatal(a.Code, a.Body, b.Code, b.Body)
		}
	}
	f.expect("paid", 0, 2200, 0, 0)
	f.invoiceBalance(3000, 0, 1)
}

func TestInvoiceSettlementPermissions(t *testing.T) {
	f := newSettlement(t)
	in := payment("sync", 2200)
	in.Reason = ""
	f.settle(in, 422)
	f.token = f.machineToken()
	f.settle(in, 403)
	kid, key, err := f.app.ActiveSigningKey(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	f.token, err = identity.Sign(key, kid, identity.Claims{Issuer: f.app.Issuer(), Subject: f.client, Audience: []string{"platform93:application:" + f.application}, ApplicationID: f.application, ActorType: "client", TokenKind: "machine", Scope: f.scope("billing/settlements/sync"), Roles: emptyRoleClaims(), IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix(), JWTID: uuid.NewString()})
	if err != nil {
		t.Fatal(err)
	}
	f.settle(waiver("forbidden", 2200), 403)
	f.settle(in, 200)
	f.expect("paid", 0, 2200, 0, 0)
	f.token = ""
	other := uuid.NewString()
	f.exec(`INSERT INTO applications(id,organization_id,name,slug) SELECT $1,organization_id,'Other','other' FROM applications WHERE id=$2`, other, f.application)
	var visible bool
	if err = f.httpApp.DB.QueryRow(database.Application(t.Context(), other), `SELECT EXISTS(SELECT FROM invoice_settlement_status) OR EXISTS(SELECT FROM billing_settlements)`).Scan(&visible); err != nil || visible {
		t.Fatal(err, visible)
	}
	f.exec(`UPDATE organization_memberships SET role='auditor' WHERE control_user_id=$1`, f.controlUser)
	f.settle(nil, 403)
	f.settle(waiver("denied", 2200), 403)
}
