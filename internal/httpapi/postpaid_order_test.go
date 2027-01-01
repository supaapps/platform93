package httpapi

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/ledger"
	"github.com/supaapps/platform93/internal/postpaid"
)

func readyAccount(t *testing.T) (*routeFixture, string) {
	f := newRouteFixture(t, "postpaid")
	f.exec("DELETE FROM billing_customers WHERE application_id=$1", f.application)
	f.customerAdmin("PUT", f.path+"/postpaid", approval(1, 5000), 204)
	f.readiness(true, nil)
	return f, f.machineToken()
}

func (f *routeFixture) readiness(ready bool, due *time.Time) {
	f.t.Helper()
	if err := pgx.BeginFunc(f.ctx, f.httpApp.DB, func(tx pgx.Tx) error {
		return postpaid.SetReadinessTx(f.ctx, tx, f.p, ready, due)
	}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *routeFixture) servicePath(token string, in map[string]any) string {
	f.t.Helper()
	w := f.jsonCall("/billing/orders", in, token, uuid.NewString())
	var o struct{ ID string }
	if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &o) != nil || o.ID == "" {
		f.t.Fatal(w.Code, w.Body)
	}
	return "/billing/orders/" + o.ID + "/postpaid"
}

func (f *routeFixture) operation(token, path, action, id string, want int, extra ...map[string]any) string {
	f.t.Helper()
	body := map[string]any{"action": action, "attempt_id": id}
	for _, opts := range extra {
		for k, v := range opts {
			body[k] = v
		}
	}
	w := f.jsonCall(path, body, token, "")
	if w.Code != want {
		f.t.Fatal(action, w.Code, w.Body)
	}
	return w.Body.String()
}

func (f *routeFixture) exposure(reserved, charged, grants int) {
	f.t.Helper()
	var ok bool
	err := f.app.DB.QueryRow(f.ctx, `SELECT
 coalesce((SELECT sum(balance) FROM billing_ledger_balances WHERE account='postpaid_reserved'),0)=$1 AND
 coalesce((SELECT sum(amount) FROM billing_ledger_entries WHERE kind='charge'),0)=$2 AND
 coalesce((SELECT sum(amount_minor) FROM billing_postpaid_services),0)=$2 AND
 (SELECT count(*) FROM entitlement_grants)=$3 AND
 NOT EXISTS(SELECT FROM payments) AND NOT EXISTS(SELECT FROM checkout_sessions)`, reserved, charged, grants).Scan(&ok)
	if err != nil || !ok {
		f.t.Fatal("incorrect reservation, debt, service, grant or payment", err)
	}
}

func TestPostpaidOrderPrecision(t *testing.T) {
	for _, tc := range []struct {
		code          string
		digits, wrong int
	}{{"JPY", 0, 2}, {"EUR", 2, 0}, {"KWD", 3, 2}, {"CLF", 4, 3}} {
		t.Run(tc.code, func(t *testing.T) {
			f := newRouteFixture(t, "postpaid")
			token := f.machineToken()
			f.p.Unit = tc.code
			req := approval(1, 5000)
			req["terms"].(map[string]any)["currency"] = tc.code
			f.customerAdmin("PUT", f.path+"/postpaid", req, 204)
			f.readiness(true, nil)
			f.exec("UPDATE prices SET currency=$1,currency_exponent=$2 WHERE id=$3", tc.code, tc.wrong, f.price)
			catalog, custom := f.input(), f.input()
			catalog["currency"], custom["currency"] = tc.code, tc.code
			line := map[string]any{"description": "Service", "unit": "job", "quantity": 1, "unit_amount_minor": 5000,
				"currency_exponent": tc.wrong, "tax_behavior": "unspecified"}
			custom["lines"] = []any{line}
			for _, w := range []*httptest.ResponseRecorder{
				f.jsonCall("/billing/orders", catalog, token, "bad-catalog"),
				f.jsonCall("/billing/orders", custom, token, "bad-custom"),
				f.jsonCall("/billing/checkout-sessions", f.checkoutBody(true), f.accessToken(false), "bad-legacy"),
			} {
				if w.Code != 409 || !strings.Contains(w.Body.String(), "order_routing_required") {
					t.Fatal(w.Code, w.Body)
				}
			}
			f.noCollection()
			f.exec("UPDATE prices SET currency_exponent=$1 WHERE id=$2", tc.digits, f.price)
			line["currency_exponent"] = tc.digits
			first := f.servicePath(token, catalog)
			second := f.servicePath(token, custom)
			id := uuid.NewString()
			f.operation(token, first, "reserve", id, 200)
			if !strings.Contains(f.operation(token, second, "purchase", uuid.NewString(), 409), "credit_limit_exceeded") {
				t.Fatal("missing limit denial")
			}
			for range 2 {
				f.operation(token, first, "capture", id, 200)
			}
			f.exposure(0, 5000, 1)
		})
	}
}

func TestPostpaidPriorPrecisionMismatch(t *testing.T) {
	f, token := readyAccount(t)
	path, id := f.servicePath(token, f.input()), uuid.NewString()
	unattempted := f.servicePath(token, f.input())
	f.operation(token, path, "reserve", id, 200)
	// Reproduce a pre-upgrade reservation in this disposable database.
	f.exec("ALTER TABLE billing_snapshots DISABLE TRIGGER snapshot_guard")
	f.exec(`UPDATE billing_snapshots SET lines=jsonb_set(lines,'{0,currency_exponent}','0') WHERE source_type='order'`)
	f.exec("ALTER TABLE billing_snapshots ENABLE TRIGGER snapshot_guard")
	f.operation(token, path, "reserve", id, 200)
	for _, response := range []string{
		f.operation(token, path, "capture", id, 409),
		f.operation(token, unattempted, "purchase", uuid.NewString(), 409),
		f.operation(token, unattempted, "reserve", uuid.NewString(), 409),
	} {
		if !strings.Contains(response, "order_routing_required") {
			t.Fatal(response)
		}
	}
	order := f.profileCall("GET", strings.TrimSuffix(unattempted, "/postpaid"), token, nil, 200)
	if len(order["attempts"].([]any)) != 0 {
		t.Fatal(order)
	}
	f.exposure(5000, 0, 0)
	f.operation(token, path, "release", id, 200)
	f.exposure(0, 0, 0)
}

func TestPostpaidOrderRace(t *testing.T) {
	f, token := readyAccount(t)
	paths := []string{f.servicePath(token, f.input()), f.servicePath(token, f.input())}
	ids := []string{uuid.NewString(), uuid.NewString()}
	f.operation(f.accessToken(false), paths[0], "purchase", ids[0], 403)
	type response struct {
		i int
		w *httptest.ResponseRecorder
	}
	results := make(chan response, 2)
	for i, path := range paths {
		go func() {
			results <- response{i, f.jsonCall(path, map[string]any{"action": "purchase", "attempt_id": ids[i]}, token, "")}
		}()
	}
	a, b := <-results, <-results
	if a.w.Code != 200 {
		a, b = b, a
	}
	if a.w.Code != 200 || b.w.Code != 409 || !strings.Contains(b.w.Body.String(), "credit_limit_exceeded") {
		t.Fatal(a.w.Code, a.w.Body, b.w.Code, b.w.Body)
	}
	if f.operation(token, paths[a.i], "purchase", ids[a.i], 200) != a.w.Body.String() {
		t.Fatal("purchase replay changed")
	}
	f.operation(token, paths[b.i], "purchase", ids[b.i], 409)
	f.operation(token, paths[a.i], "purchase", uuid.NewString(), 409)
	f.operation(token, paths[b.i], "purchase", uuid.NewString(), 403, map[string]any{"previous_id": ids[b.i]})
	f.exposure(0, 5000, 1)
}

func TestPostpaidOrderCapture(t *testing.T) {
	f, token := readyAccount(t)
	path, id := f.servicePath(token, f.input()), uuid.NewString()
	other := f.servicePath(token, f.input())
	receipt := f.operation(token, path, "reserve", id, 200)
	if !strings.Contains(receipt, "expires_at") || f.operation(token, path, "reserve", id, 200) != receipt {
		t.Fatal(receipt)
	}
	f.operation(token, path, "purchase", id, 409)
	f.operation(token, other, "capture", id, 404)
	f.operation(token, other, "reserve", uuid.NewString(), 409)
	var hold uuid.UUID
	if err := f.app.DB.QueryRow(f.ctx, "SELECT hold_id FROM billing_route_attempts WHERE id=$1", id).Scan(&hold); err != nil {
		t.Fatal(err)
	}
	if _, err := f.router.Book.ApplyHold(f.ctx, ledger.HoldCommand{Partition: f.p, Strategy: ledger.Postpaid, Action: ledger.Capture, HoldID: hold,
		Amount: 5000, IdempotencyKey: "outside-order", ActorType: "client", ActorID: f.client, Reason: "Unlinked capture", ExternalReference: id}); err == nil || !strings.Contains(err.Error(), "missing order fulfillment") {
		t.Fatal("unlinked capture", err)
	}
	f.operation(token, path, "capture", id, 422, map[string]any{"amount_minor": 100})
	f.readiness(false, nil)
	f.operation(token, path, "capture", id, 409)
	f.readiness(true, nil)
	f.exec("ALTER TABLE entitlement_grants ADD CONSTRAINT reject_grant CHECK(false) NOT VALID")
	f.operation(token, path, "capture", id, 503)
	f.exposure(5000, 0, 0)
	f.exec("ALTER TABLE entitlement_grants DROP CONSTRAINT reject_grant")
	result := f.operation(token, path, "capture", id, 200)
	if !strings.Contains(result, "charge_id") || f.operation(token, path, "capture", id, 200) != result {
		t.Fatal(result)
	}
	f.operation(token, path, "release", id, 409)
	f.exposure(0, 5000, 1)
	order := f.profileCall("GET", strings.TrimSuffix(path, "/postpaid"), token, nil, 200)
	if order["status"] != "completed" || order["settled_attempt_id"] != id {
		t.Fatal(order)
	}
}

func TestPostpaidOrderCustom(t *testing.T) {
	f, token := readyAccount(t)
	in := f.input()
	in["lines"] = []any{map[string]any{"description": "Metered work", "unit_amount_minor": 5000, "quantity": 1, "unit": "job", "tax_behavior": "unspecified", "currency_exponent": 2}}
	path, id := f.servicePath(token, in), uuid.NewString()
	f.operation(token, path, "reserve", id, 200)
	f.operation(token, path, "release", id, 200)
	f.operation(token, path, "release", id, 200)
	f.operation(token, path, "capture", id, 409)
	f.exposure(0, 0, 0)
	next := uuid.NewString()
	f.operation(token, path, "reserve", next, 409)
	f.customerAdmin("PUT", "payment-choices", map[string]any{"version": 0, "allowlist": []string{"postpaid"}}, 204)
	f.operation(token, path, "reserve", next, 200, map[string]any{"previous_id": id})
	f.operation(token, path, "capture", next, 422, map[string]any{"amount_minor": 5001})
	for range 2 {
		f.operation(token, path, "capture", next, 200, map[string]any{"amount_minor": 750})
	}
	f.operation(token, path, "capture", next, 409)
	f.exposure(0, 750, 0)
	f.spend(f.p, 4250, postpaid.InvoiceReady, nil)
}

func TestPostpaidOrderExpired(t *testing.T) {
	f, token := readyAccount(t)
	path, id := f.servicePath(token, f.input()), uuid.NewString()
	f.exec(`CREATE FUNCTION short_hold() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN NEW.ttl_ms:=1; RETURN NEW; END $$`)
	f.exec("CREATE TRIGGER fast_expiry BEFORE INSERT ON billing_holds FOR EACH ROW EXECUTE FUNCTION short_hold()")
	f.operation(token, path, "reserve", id, 200)
	f.exec("SELECT pg_sleep(0.01)")
	f.spend(f.p, 5000, postpaid.InvoiceReady, nil)
	f.operation(token, path, "capture", id, 409)
	if n, err := f.router.Book.ExpireDue(f.ctx, 1); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	f.exposure(0, 0, 0)
	f.customerAdmin("PUT", "payment-choices", map[string]any{"version": 0, "allowlist": []string{"postpaid"}}, 204)
	f.operation(token, path, "purchase", uuid.NewString(), 200, map[string]any{"previous_id": id})
	f.exposure(0, 5000, 1)
}

func TestPostpaidOrderLimitReduced(t *testing.T) {
	f, token := readyAccount(t)
	path, id := f.servicePath(token, f.input()), uuid.NewString()
	f.operation(token, path, "reserve", id, 200)
	f.customerAdmin("PUT", f.path+"/postpaid", approval(2, 4500), 204)
	if !strings.Contains(f.operation(token, path, "capture", id, 409), "credit_limit_exceeded") {
		t.Fatal("missing capacity denial")
	}
	f.exposure(5000, 0, 0)
	f.customerAdmin("PUT", f.path+"/postpaid", map[string]any{"version": 3, "approved": false, "reason": "Review ended"}, 204)
	f.operation(token, path, "capture", id, 403)
	f.operation(token, path, "release", id, 200)
	f.exposure(0, 0, 0)
}

func TestPostpaidOrderCapacity(t *testing.T) {
	f, token := readyAccount(t)
	for account, amount := range map[string]int64{"postpaid_reserved": 250, "postpaid_receivable": 750, "postpaid_invoiced": 1200} {
		_, err := f.router.Book.Post(f.ctx, ledger.Command{Partition: f.p, Kind: ledger.Payment, From: "offset", To: account, Amount: amount, ActorType: "client", ActorID: f.client, Reason: "Existing exposure", IdempotencyKey: account, ExternalReference: account})
		if err != nil {
			t.Fatal(err)
		}
	}
	f.spend(f.p, 2800, postpaid.InvoiceReady, nil)
	f.spend(f.p, 2801, postpaid.InvoiceReady, postpaid.ErrLimit)
	req := approval(2, 1)
	terms := req["terms"].(map[string]any)
	delete(terms, "credit_limit_minor")
	terms["limit_mode"] = "unlimited"
	terms["suspension_enabled"] = true
	terms["grace_period_days"] = 2
	f.customerAdmin("PUT", f.path+"/postpaid", req, 204)
	due := time.Now().Add(-72 * time.Hour)
	f.readiness(true, &due)
	f.spend(f.p, 5000, postpaid.InvoiceReady, postpaid.ErrEligibility)
	due = time.Now().Add(-24 * time.Hour)
	f.readiness(true, &due)
	f.operation(token, f.servicePath(token, f.input()), "purchase", uuid.NewString(), 200)
	f.exposure(250, 5000, 1)
}
