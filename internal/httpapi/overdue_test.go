package httpapi

import (
	"database/sql"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/pressly/goose/v3"

	"github.com/supaapps/platform93/internal/database"
	"github.com/supaapps/platform93/internal/identity"
	"github.com/supaapps/platform93/internal/postpaid"
)

func (f *routeFixture) overdueTerms(version, days int, unlimited bool) {
	req := approval(version, 12000)
	terms := req["terms"].(map[string]any)
	if unlimited {
		delete(terms, "credit_limit_minor")
		terms["limit_mode"] = "unlimited"
	}
	if days >= 0 {
		terms["suspension_enabled"] = true
		terms["grace_period_days"] = days
	}
	f.customerAdmin("PUT", f.path+"/postpaid", req, 204)
}

func (f *routeFixture) breakdown() map[string]any {
	return f.customerAdmin("GET", f.path+"/postpaid", nil, 200)["exposure"].(map[string]any)
}

func (f *routeFixture) sweep(want int) {
	f.t.Helper()
	n, err := f.httpApp.SweepOverdue(database.Installation(f.ctx), 100)
	if err != nil || n != want {
		f.t.Fatalf("expected %d notices, got %d: %v", want, n, err)
	}
}

func (f *routeFixture) sources(want int) {
	f.t.Helper()
	req := httptest.NewRequest("GET", "/v1/applications/"+f.application+"/me/entitlements?workspace_id="+f.workspace, nil)
	req.Header.Set("Authorization", "Bearer "+f.accessToken(false))
	w := httptest.NewRecorder()
	f.billingReviewFixture.router.ServeHTTP(w, req)
	var response struct {
		Sources []struct {
			Type string `json:"source_type"`
		}
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &response) != nil || len(response.Sources) != want+2 {
		f.t.Fatal(w.Code, w.Body)
	}
	counts := map[string]int{}
	for _, s := range response.Sources {
		counts[s.Type]++
	}
	if counts["manual"] != 1 || counts["one_time"] != 1 || counts["system"] != want {
		f.t.Fatal(counts)
	}
}

func (f *routeFixture) serviceGrants(want int) {
	f.t.Helper()
	kid, key, err := f.app.ActiveSigningKey(f.ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	now := time.Now()
	token, err := identity.Sign(key, kid, identity.Claims{
		Issuer: f.app.Issuer(), Subject: f.client, Audience: []string{"platform93:application:" + f.application},
		ApplicationID: f.application, ActorType: "client", TokenKind: "machine", Scope: f.scope("entitlements/read"),
		Roles: emptyRoleClaims(), IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix(), JWTID: uuid.NewString(),
	})
	if err != nil {
		f.t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "/v1/applications/"+f.application+"/subjects/workspace/"+f.workspace+"/entitlements", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	f.billingReviewFixture.router.ServeHTTP(w, req)
	var response struct{ Items []json.RawMessage }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &response) != nil || len(response.Items) != want {
		f.t.Fatal(w.Code, w.Body)
	}
}

func TestOverdueUnlimitedRestoration(t *testing.T) {
	f, token, in := runAccount(t)
	f.overdueTerms(3, 0, true)
	f.exec("UPDATE prices SET tax_behavior='exclusive' WHERE id=$1", f.price)
	for range 2 {
		f.operation(token, f.servicePath(token, f.input()), "purchase", uuid.NewString(), 200)
	}
	pending := f.servicePath(token, f.input())
	f.exec(`INSERT INTO entitlement_grants(application_id,subject_type,subject_id,source_type,source_id,starts_at)
 SELECT $1,'workspace',$2,s,gen_random_uuid(),now() FROM unnest(ARRAY['one_time','manual']) s`, f.application, f.workspace)
	f.sources(2)
	r := f.runs(in)[0]
	f.customerAdmin("POST", "runs/"+r.ID.String()+"/finalize", in, 204)
	var invoices []*settlementFixture
	for i, name := range []string{"first", "second"} {
		doc := invoiceBody(r, i, name)
		doc.Issued, doc.Due = "2000-01-01", "2000-02-01"
		s := &settlementFixture{routeFixture: f, report: r, id: f.ingest(doc, 200).ID}
		invoices = append(invoices, s)
		s.expect("overdue", 5500, 0, 0, 0)
		f.sources(1 - i)
	}
	e := f.breakdown()
	if e["remaining_minor"] != nil || e["restricted"] != true || e["invoiced_minor"] != "10000" || e["overdue_minor"] != "11000" {
		t.Fatal(e)
	}
	if !strings.Contains(f.operation(token, pending, "purchase", uuid.NewString(), 409), "order_routing_required") {
		t.Fatal("unexpected refusal")
	}
	f.exposure(0, 10000, 4)
	f.exec("UPDATE event_type_definitions SET status='archived' WHERE name='billing.invoice.overdue'")
	if _, err := f.httpApp.SweepOverdue(database.Installation(f.ctx), 1); err == nil {
		t.Fatal("missing outbox failure")
	}
	f.exec("UPDATE event_type_definitions SET status='active' WHERE name='billing.invoice.overdue'")
	results := make(chan error, 4)
	for range 4 {
		go func() { _, err := f.httpApp.SweepOverdue(database.Installation(f.ctx), 100); results <- err }()
	}
	for range 4 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	f.sweep(0)
	a, b := invoices[0], invoices[1]
	partial := payment("partial", 2750)
	a.settle(partial, 200)
	a.settle(partial, 200)
	a.expect("overdue", 2750, 2750, 0, 0)
	f.sweep(0)
	f.sources(0)
	f.serviceGrants(2)
	if got := f.breakdown(); got["grace_ends_at"] != e["grace_ends_at"] || got["total_minor"] != "7500" {
		t.Fatal(got)
	}
	a.ingest(a.note("credit", 2500), 200)
	a.expect("credited", 0, 2750, 2750, 0)
	f.sources(1)
	f.spend(f.p, 1, postpaid.InvoiceReady, postpaid.ErrEligibility)
	f.sweep(1)
	b.settle(payment("late", 5500), 200)
	f.sources(2)
	f.serviceGrants(4)
	f.spend(f.p, 1, postpaid.InvoiceReady, nil)
	f.sweep(1)
	f.sweep(0)
	if got := f.breakdown(); got["restricted"] != false || got["total_minor"] != "0" || got["grace_ends_at"] != nil {
		t.Fatal(got)
	}
	var ok bool
	if err := f.app.DB.QueryRow(f.ctx, `SELECT count(*)=6 AND count(distinct (subject,data->>'stage'))=6
 AND bool_and(data=jsonb_build_object('invoice_id',split_part(subject,'/',2),'stage',data->>'stage'))
 FROM domain_events e JOIN outbox o ON o.event_id=e.id WHERE application_id=$1 AND event_type='billing.invoice.overdue'`, f.application).Scan(&ok); err != nil || !ok {
		t.Fatal("duplicate or missing transition", err)
	}
	f.exposure(0, 10000, 4)
}

func TestOverdueStatementUpgrade(t *testing.T) {
	f, r := invoiceFixture(t)
	f.overdueTerms(3, 0, false)
	db, err := sql.Open("pgx", f.app.DB.Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = goose.DownTo(db, ".", 44); err != nil {
		t.Fatal(err)
	}

	doc := invoiceBody(r, 0, "prior")
	doc.Issued, doc.Due = "2000-01-01", "2000-02-01"
	s := &settlementFixture{routeFixture: f, report: r, id: f.ingest(doc, 200).ID}
	s.settle(payment("before", 1100), 200)
	statement := func(status, open, paid string) {
		t.Helper()
		page := f.customerAdmin("GET", f.path+"/invoices", nil, 200)
		items := page["items"].([]any)
		if len(items) != 1 {
			t.Fatalf("expected one statement item, got %d", len(items))
		}
		item := items[0].(map[string]any)
		if item["id"] != s.id.String() || item["status"] != status || item["open_minor"] != open || item["paid_minor"] != paid {
			t.Fatalf("unexpected statement: %v", item)
		}
	}
	statement("overdue", "1100", "1100")
	f.spend(f.p, 1, postpaid.InvoiceReady, nil)
	if err = goose.Up(db, "."); err != nil {
		t.Fatal(err)
	}
	if f.httpApp.DB.Pool != f.app.DB.Pool {
		if err = database.GrantRuntime(t.Context(), f.app.DB.Config().ConnString(), f.httpApp.DB.Config().ConnConfig.User); err != nil {
			t.Fatal(err)
		}
	}
	f.spend(f.p, 1, postpaid.InvoiceReady, postpaid.ErrEligibility)
	f.sweep(1)
	statement("overdue", "1100", "1100")
	if e := f.breakdown(); e["overdue_minor"] != "1100" || e["invoiced_minor"] != "1000" || e["remaining_minor"] != "8000" {
		t.Fatal(e)
	}
	s.settle(payment("after", 1100), 200)
	f.spend(f.p, 1, postpaid.InvoiceReady, nil)
	statement("paid", "0", "2200")
	f.sweep(1)
}

func TestOverdueScheduledStatus(t *testing.T) {
	f, r := invoiceFixture(t)
	f.overdueTerms(3, 0, false)
	doc := invoiceBody(r, 0, "scheduled")
	doc.Issued, doc.Due = "2000-01-01", "2000-02-01"
	s := &settlementFixture{routeFixture: f, report: r, id: f.ingest(doc, 200).ID}
	// Seed the last published status as it was before midnight. The immutable
	// invoice is already past its due date when the worker first observes it.
	f.exec(`UPDATE domain_events SET data=jsonb_set(data,'{status}','"open"')
 WHERE application_id=$1 AND event_type='billing.invoice.status_changed' AND subject=$2`, f.application, "invoices/"+s.id.String())
	f.sweep(1)
	f.sweep(0)
	paid := s.settle(payment("full", 2200), 200)
	f.sweep(1)
	s.settle(undo("reopened", 2200, paid.Entry), 200)
	f.spend(f.p, 1, postpaid.InvoiceReady, postpaid.ErrEligibility)
	f.sweep(1)
	f.sweep(0)
	var ok bool
	if err := f.app.DB.QueryRow(f.ctx, `SELECT
 count(*) FILTER(WHERE event_type='billing.invoice.status_changed' AND data->>'status'='overdue')=2
 AND count(*) FILTER(WHERE data->>'stage'='reminder')=1
 AND count(*) FILTER(WHERE data->>'stage'='restricted')=2
 AND count(*) FILTER(WHERE data->>'stage'='restored')=1
 FROM domain_events e JOIN outbox o ON o.event_id=e.id WHERE application_id=$1 AND subject=$2`,
		f.application, "invoices/"+s.id.String()).Scan(&ok); err != nil || !ok {
		t.Fatal("incorrect overdue status sequence", err)
	}
}

func TestOverduePublishedSDK(t *testing.T) {
	if os.Getenv("PLATFORM93_RELEASED_SDK") == "" {
		t.Skip("set PLATFORM93_RELEASED_SDK to an installed release")
	}
	f, token, in := runAccount(t)
	f.exec("UPDATE prices SET tax_behavior='exclusive' WHERE id=$1", f.price)
	f.operation(token, f.servicePath(token, f.input()), "purchase", uuid.NewString(), 200)
	server := httptest.NewServer(f.billingReviewFixture.router)
	defer server.Close()
	check := func(count int) {
		t.Helper()
		cmd := exec.Command("node", "--input-type=module", "-e", `
 import assert from "node:assert/strict";
 const {Platform93Client}=await import(process.env.PLATFORM93_RELEASED_SDK+"/dist/index.js");
 const app=new Platform93Client({baseUrl:process.env.API,applicationId:process.env.APP_ID,accessToken:()=>process.env.SESSION}).application();
 const result=await app.listEntitlements(process.env.WORKSPACE);
 assert.equal(result.sources.length,Number(process.env.EXPECT));
 assert.ok(result.effective && result.provenance);
 `)
		cmd.Env = append(os.Environ(), "API="+server.URL, "APP_ID="+f.application, "SESSION="+f.accessToken(false), "WORKSPACE="+f.workspace, "EXPECT="+strconv.Itoa(count))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	check(1)
	r := f.runs(in)[0]
	f.customerAdmin("POST", "runs/"+r.ID.String()+"/finalize", in, 204)
	doc := invoiceBody(r, 0, "legacy")
	doc.Issued, doc.Due = "2000-01-01", "2000-02-01"
	s := &settlementFixture{routeFixture: f, report: r, id: f.ingest(doc, 200).ID}
	check(1)
	f.overdueTerms(3, 0, true)
	check(0)
	s.settle(payment("paid", 5500), 200)
	check(1)
}

func TestOverdueReadinessRestriction(t *testing.T) {
	f, _ := invoiceFixture(t)
	due := time.Now().UTC().Add(-72 * time.Hour)
	f.readiness(true, &due)
	if got := f.breakdown(); got["restricted"] != false || got["grace_ends_at"] != nil {
		t.Fatal("disabled suspension", got)
	}
	f.spend(f.p, 1, postpaid.InvoiceReady, nil)
	f.overdueTerms(3, 1, false)
	if got := f.breakdown(); got["restricted"] != true || got["grace_ends_at"] == nil {
		t.Fatal("active suspension", got)
	}
	f.spend(f.p, 1, postpaid.InvoiceReady, postpaid.ErrEligibility)
	f.customerAdmin("PUT", f.path+"/postpaid", map[string]any{"version": 4, "approved": false, "reason": "Review ended"}, 204)
	if got := f.breakdown(); got["restricted"] != false || got["grace_ends_at"] != nil {
		t.Fatal("revoked approval with no overdue lines", got)
	}
}

func TestOverdueGrace(t *testing.T) {
	f, r := invoiceFixture(t)
	doc := invoiceBody(r, 0, "grace")
	today := time.Now().UTC().Truncate(24 * time.Hour)
	doc.Issued, doc.Due = "2000-01-01", today.Add(-48*time.Hour).Format(time.DateOnly)
	s := &settlementFixture{routeFixture: f, report: r, id: f.ingest(doc, 200).ID}
	f.sweep(1)
	f.spend(f.p, 1, postpaid.InvoiceReady, nil)
	if os.Getenv("PLATFORM93_TEST_RUNTIME_URL") != "" {
		ctx := database.Application(t.Context(), uuid.NewString())
		var visible bool
		if err := f.httpApp.DB.QueryRow(ctx, `SELECT EXISTS(SELECT FROM billing_overdue_notices) OR EXISTS(SELECT FROM postpaid_overdue_lines)`).Scan(&visible); err != nil || visible {
			t.Fatal("cross-tenant overdue state", err)
		}
	}
	f.overdueTerms(3, 2, false)
	e := f.breakdown()
	end, err := time.Parse(time.RFC3339, e["grace_ends_at"].(string))
	if err != nil || !end.Equal(today.Add(24*time.Hour)) || e["restricted"] != false || e["remaining_minor"] != "7000" || e["uninvoiced_minor"] != "3000" {
		t.Fatal(e, err)
	}
	f.spend(f.p, 1, postpaid.InvoiceReady, nil)
	f.sweep(0)
	f.overdueTerms(4, 1, false)
	f.spend(f.p, 1, postpaid.InvoiceReady, postpaid.ErrEligibility)
	f.sweep(1)
	f.overdueTerms(5, -1, false)
	f.spend(f.p, 1, postpaid.InvoiceReady, nil)
	f.sweep(1)
	s.expect("overdue", 2200, 0, 0, 0)
	if got := f.breakdown(); got["restricted"] != false || got["overdue_minor"] != "2200" {
		t.Fatal(got)
	}
}
