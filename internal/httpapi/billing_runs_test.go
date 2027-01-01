package httpapi

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/supaapps/platform93/internal/billingorder"
	"github.com/supaapps/platform93/internal/billingrun"
	"github.com/supaapps/platform93/internal/database"
	"github.com/supaapps/platform93/internal/ledger"
)

func runAccount(t *testing.T) (*routeFixture, string, billingrun.Filter) {
	f, token := readyAccount(t)
	req := approval(2, 1)
	terms := req["terms"].(map[string]any)
	delete(terms, "credit_limit_minor")
	terms["limit_mode"] = "unlimited"
	f.customerAdmin("PUT", f.path+"/postpaid", req, 204)
	filter := billingrun.Filter{Merchant: f.p.MerchantID, Currency: "EUR", Start: "2000-01-01", End: "2100-01-01"}
	customer := f.customerAdmin("GET", f.path, nil, 200)
	filter.Profile = uuid.MustParse(customer["profile_id"].(string))
	return f, token, filter
}

func (f *routeFixture) runs(in billingrun.Filter) []billingrun.Report {
	f.t.Helper()
	result := f.customerAdmin("POST", "runs/preview", in, 200)
	raw, _ := json.Marshal(result["items"])
	var reports []billingrun.Report
	if err := json.Unmarshal(raw, &reports); err != nil {
		f.t.Fatal(err)
	}
	return reports
}

func (f *routeFixture) runRequest(method, app, path string, in billingrun.Filter) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(in)
	r := httptest.NewRequest(method, "/v1/control/applications/"+app+"/billing/runs/"+path, bytes.NewReader(raw))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", f.app.PublicURL)
	r.AddCookie(&http.Cookie{Name: "p93_control_access", Value: f.controlToken})
	w := httptest.NewRecorder()
	f.billingReviewFixture.router.ServeHTTP(w, r)
	return w
}

func (f *routeFixture) correct(entry string, kind ledger.Kind) string {
	f.t.Helper()
	id, err := f.router.Book.Post(f.ctx, ledger.Command{Partition: f.p, Kind: kind, OriginalID: uuid.MustParse(entry), ActorType: "client", ActorID: f.client, Reason: "Adjustment", ExternalReference: "correction", IdempotencyKey: uuid.NewString()})
	if err != nil {
		f.t.Fatal(err)
	}
	return id.String()
}

func TestBillingRunExcludesPrepaid(t *testing.T) {
	f := newRouteFixture(t, "prepaid")
	f.fund("20", "second-funding")
	w := f.jsonCall("/billing/orders", f.input(), f.machineToken(), "prepaid-order")
	var order struct{ ID uuid.UUID }
	if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &order) != nil {
		t.Fatal(w.Code, w.Body)
	}
	attempt, _, err := f.collect(billingorder.Approval{ApplicationID: f.p.ApplicationID, OrderID: order.ID, ID: uuid.New(), Strategy: ledger.Prepaid, ActorType: "client", ActorID: f.client})
	if err != nil || attempt.Status != "charged" {
		t.Fatal(attempt, err)
	}
	customer := f.customerAdmin("GET", f.path, nil, 200)
	in := billingrun.Filter{Merchant: f.p.MerchantID, Profile: uuid.MustParse(customer["profile_id"].(string)), Currency: "EUR", Start: "2000-01-01", End: "2100-01-01"}
	if len(f.runs(in)) != 0 {
		t.Fatal("prepaid services billed twice")
	}
}

func TestBillingRunRollback(t *testing.T) {
	f, token, in := runAccount(t)
	f.operation(token, f.servicePath(token, f.input()), "purchase", uuid.NewString(), 200)
	r := f.runs(in)[0]
	f.exec(`UPDATE event_type_definitions SET status='archived' WHERE name='billing.run.ready'`)
	f.customerAdmin("POST", "runs/"+r.ID.String()+"/finalize", in, 503)
	if f.runs(in)[0].ID != r.ID {
		t.Fatal("failed run consumed lines")
	}
	f.customerAdmin("GET", "runs/"+r.ID.String(), nil, 404)
}

func TestBillingRunAllocation(t *testing.T) {
	f, token, in := runAccount(t)
	if len(f.runs(in)) != 0 {
		t.Fatal("included prepaid funding")
	}
	f.operation(token, f.servicePath(token, f.input()), "purchase", uuid.NewString(), 200)
	reports := f.runs(in)
	if len(reports) != 1 || reports[0].Total != "5000" || len(reports[0].Lines) != 1 || reports[0].Filter.Zone != "UTC" {
		t.Fatal(reports)
	}
	report := reports[0]
	line := report.Lines[0]
	if line.Item.ProductID != f.product || line.Item.ID == "" || line.ID != line.Entry+":"+line.Item.ID || line.Order == "" {
		t.Fatal(line)
	}
	overlap := in
	overlap.Start = "2001-01-01"
	second := f.runs(overlap)[0]
	if second.ID == report.ID || second.Lines[0].ID != line.ID {
		t.Fatal("unstable allocation")
	}
	results := make(chan *httptest.ResponseRecorder, 2)
	for _, r := range []billingrun.Report{report, second} {
		go func() { results <- f.runRequest("POST", f.application, r.ID.String()+"/finalize", r.Filter) }()
	}
	a, b := <-results, <-results
	if a.Code == 409 {
		a, b = b, a
	}
	if a.Code != 204 || b.Code != 409 {
		t.Fatal(a.Code, a.Body, b.Code, b.Body)
	}
	var id string
	if err := f.app.DB.QueryRow(f.ctx, `SELECT r.id FROM billing_runs r JOIN billing_run_entries e ON e.run_id=r.id AND e.application_id=r.application_id WHERE e.entry_id=$1`, line.Entry).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if id == second.ID.String() {
		report = second
	}
	f.customerAdmin("POST", "runs/"+id+"/finalize", report.Filter, 204)
	if len(f.runs(in)) != 0 {
		t.Fatal("duplicate preview")
	}
	var events int
	if err := f.app.DB.QueryRow(f.ctx, `SELECT count(*) FROM domain_events e JOIN outbox o ON e.id=o.event_id
 WHERE e.application_id=$1 AND e.event_type='billing.run.ready' AND e.data=jsonb_build_object('run_id',$2::text)`, f.application, id).Scan(&events); err != nil || events != 1 {
		t.Fatal(events, err)
	}
	f.exposure(0, 5000, 1)
	original := f.runRequest("GET", f.application, id, in)
	if original.Code != 200 || !strings.Contains(original.Body.String(), "NOT AN INVOICE") {
		t.Fatal(original.Code, original.Body)
	}
	waiver := f.correct(line.Charge, ledger.PostpaidWaiver)
	credit := f.runs(in)
	if len(credit) != 1 || credit[0].Total != "-5000" || credit[0].Lines[0].Previous != id || credit[0].Lines[0].Entry != waiver {
		t.Fatal(credit)
	}
	f.customerAdmin("POST", "runs/"+credit[0].ID.String()+"/finalize", in, 204)
	f.correct(waiver, ledger.Reversal)
	if f.runs(in)[0].Total != "5000" {
		t.Fatal("missing correction reversal")
	}
	if got := f.runRequest("GET", f.application, id, in); got.Body.String() != original.Body.String() {
		t.Fatal("historical report changed")
	}
	other := uuid.NewString()
	f.exec(`INSERT INTO applications(id,organization_id,name,slug) SELECT $1,organization_id,'Other','other' FROM applications WHERE id=$2`, other, f.application)
	if w := f.runRequest("GET", other, id, in); w.Code != 404 {
		t.Fatal(w.Code, w.Body)
	}
	var visible bool
	if err := f.httpApp.DB.QueryRow(database.Application(t.Context(), other), `SELECT EXISTS(SELECT FROM billing_run_entries) OR EXISTS(SELECT FROM billing_runs)`).Scan(&visible); err != nil || visible {
		t.Fatal(visible, err)
	}
	f.exec(`UPDATE organization_memberships SET role='auditor' WHERE control_user_id=$1`, f.controlUser)
	f.customerAdmin("POST", "runs/preview", in, 403)
	f.customerAdmin("POST", "runs/"+id+"/finalize", in, 403)
	f.customerAdmin("GET", "runs/"+id, nil, 403)
}

func TestBillingRunCustomAndLate(t *testing.T) {
	f, token, in := runAccount(t)
	f.exec(`UPDATE billing_profiles SET tax_id='private-tax-value' WHERE id=$1`, in.Profile)
	order := f.input()
	order["external_reference"] = "@external"
	order["lines"] = []any{map[string]any{"description": " =SUM(2,3)", "unit_amount_minor": 2500, "quantity": 2, "unit": "hour", "tax_behavior": "exclusive", "currency_exponent": 2,
		"reference": "+ref", "invoice_line_reference": "-example", "service_start": "2024-01-01T00:00:00Z", "service_end": "2024-02-01T00:00:00Z"}}
	path, attempt := f.servicePath(token, order), uuid.NewString()
	f.operation(token, path, "reserve", attempt, 200)
	if len(f.runs(in)) != 0 {
		t.Fatal("included hold")
	}
	f.operation(token, path, "capture", attempt, 200, map[string]any{"amount_minor": 750})
	r := f.runs(in)[0]
	l := r.Lines[0]
	if l.Amount != 750 || l.Adjustment != -4250 || l.Item.Quantity != 2 || l.Item.UnitAmountMinor != 2500 || l.Item.ServiceStart == nil || l.Item.TaxBehavior != "exclusive" {
		t.Fatal(l)
	}
	before := in
	before.End = l.Posted.UTC().Format(time.DateOnly)
	if len(f.runs(before)) != 0 {
		t.Fatal("exclusive end")
	}
	in.Start = before.End
	in.End = l.Posted.UTC().AddDate(0, 0, 1).Format(time.DateOnly)
	r = f.runs(in)[0]
	id := r.ID.String()
	f.customerAdmin("POST", "runs/"+id+"/finalize", in, 204)
	for _, format := range []string{"json", "csv"} {
		get := func() string {
			w := f.runRequest("GET", f.application, id+"?format="+format, in)
			if w.Code != 200 || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
				t.Fatal(w.Code, w.Body)
			}
			return w.Body.String()
		}
		body := get()
		if body != get() || strings.Contains(body, "private-tax-value") || !strings.Contains(body, "****") {
			t.Fatal("unsafe or changed output")
		}
		if format == "json" {
			var out billingrun.Report
			if json.Unmarshal([]byte(body), &out) != nil || out.Lines[0].Item.Description != " =SUM(2,3)" || out.Lines[0].ExternalReference != "@external" {
				t.Fatal(body)
			}
		} else {
			records, err := csv.NewReader(strings.NewReader(body)).ReadAll()
			if err != nil || len(records) != 2 {
				t.Fatal(records, err)
			}
			row := map[string]string{}
			for i, k := range records[0] {
				row[k] = records[1][i]
			}
			if row["description"] != "' =SUM(2,3)" || row["external_reference"] != "'@external" || row["reference"] != "'+ref" || row["invoice_line_reference"] != "'-example" || row["amount_minor"] != "750" {
				t.Fatal(row)
			}
		}
	}
	f.exposure(0, 750, 0)
	f.operation(token, f.servicePath(token, f.input()), "purchase", uuid.NewString(), 200)
	late := f.runs(in)[0]
	if late.Total != "5000" || late.ID == r.ID {
		t.Fatal(late)
	}
	f.correct(late.Lines[0].Charge, ledger.PostpaidWaiver)
	if len(f.runs(in)) != 0 {
		t.Fatal("included waived service")
	}
	f.customerAdmin("POST", "runs/"+late.ID.String()+"/finalize", in, 409)
	f.exec(`DELETE FROM billing_profiles WHERE application_id=$1 AND id=$2`, f.application, in.Profile)
	f.customerAdmin("GET", "runs/"+id, nil, 404)
	var retained bool
	if err := f.app.DB.QueryRow(f.ctx, `SELECT EXISTS(SELECT FROM billing_runs r JOIN billing_run_entries e
 ON e.application_id=r.application_id AND e.run_id=r.id
 WHERE r.id=$1 AND r.json_ciphertext IS NULL AND r.csv_ciphertext IS NULL)`, id).Scan(&retained); err != nil || !retained {
		t.Fatal(retained, err)
	}
}

func TestBillingRunSplits(t *testing.T) {
	f, token, in := runAccount(t)
	for _, name := range []string{"First", "Second"} {
		f.exec(`UPDATE billing_profiles SET legal_name=$2 WHERE id=$1`, in.Profile, name)
		f.operation(token, f.servicePath(token, f.input()), "purchase", uuid.NewString(), 200)
	}
	if len(f.runs(in)) != 2 {
		t.Fatal("mixed customers")
	}
	f.exec(`UPDATE billing_merchants SET legal_name='New seller' WHERE id=$1`, in.Merchant)
	f.operation(token, f.servicePath(token, f.input()), "purchase", uuid.NewString(), 200)
	if len(f.runs(in)) != 3 {
		t.Fatal("mixed sellers")
	}
	in.Currency = "USD"
	if len(f.runs(in)) != 0 {
		t.Fatal("mixed currencies")
	}
	in.Zone = "Local"
	f.customerAdmin("POST", "runs/preview", in, 422)
}
