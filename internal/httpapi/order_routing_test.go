package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/billingorder"
	"github.com/supaapps/platform93/internal/billingsnapshot"
	"github.com/supaapps/platform93/internal/database"
	"github.com/supaapps/platform93/internal/ledger"
	"github.com/supaapps/platform93/internal/postpaid"
)

type routeFixture struct {
	*billingReviewFixture
	p       ledger.Partition
	ctx     context.Context
	router  billingorder.Router
	account ledger.PrepaidAccount
	path    string
}

func newRouteFixture(t *testing.T, def string) *routeFixture {
	b, path, p := postpaidAccount(t)
	f := &routeFixture{billingReviewFixture: b, p: p, path: path, ctx: database.Application(t.Context(), b.application),
		router:  billingorder.Router{Book: ledger.Service{App: b.httpApp}},
		account: ledger.PrepaidAccount{Partition: p, Denomination: ledger.Currency, Precision: 2}}
	b.exec("UPDATE prices SET amount_minor=5000,checkout_config='{}' WHERE id=$1", b.price)
	permitted := []string{"direct", "prepaid"}
	if def == "postpaid" {
		b.customerAdmin("PUT", path+"/postpaid", approval(0, 3000), 204)
		permitted = append(permitted, "postpaid")
	}
	b.customerAdmin("PATCH", path, map[string]any{"version": b.customerAdmin("GET", path, nil, 200)["version"], "default_strategy": def, "permitted_strategies": permitted}, 204)
	if err := f.router.Book.ConfigurePrepaid(f.ctx, f.account); err != nil {
		t.Fatal(err)
	}
	f.fund("30.00", "initial")
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		t.Error("unexpected provider call", r.URL.Path)
		return billingProviderJSON(nil, 500), nil
	})
	return f
}

func (f *routeFixture) fund(amount, key string) {
	f.t.Helper()
	_, err := f.router.Book.ApplyPrepaid(f.ctx, ledger.PrepaidCommand{Account: f.account, Action: ledger.Purchased, Amount: amount,
		ActorType: "client", ActorID: f.client, Reason: "Separate recharge", IdempotencyKey: key, ExternalReference: key})
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *routeFixture) input() map[string]any {
	return map[string]any{"subject_type": "workspace", "subject_id": f.workspace, "merchant_id": f.p.MerchantID,
		"currency": "EUR", "total_minor": 5000, "lines": []any{map[string]any{"product_id": f.product, "price_id": f.price, "quantity": 1, "unit": "seat"}}}
}

func (f *routeFixture) noCollection() {
	f.t.Helper()
	bal, err := f.router.Book.PrepaidBalance(f.ctx, f.account)
	if err != nil || bal.Available != 3000 {
		f.t.Fatal(bal, err)
	}
	var n int
	if err = f.app.DB.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM billing_ledger_entries WHERE kind<>'prepaid_credit')+
 (SELECT count(*) FROM checkout_sessions)+(SELECT count(*) FROM entitlement_grants)+(SELECT count(*) FROM payments)+
 (SELECT count(*) FROM billing_route_attempts)+(SELECT count(*) FROM billing_orders)+(SELECT count(*) FROM billing_snapshots)`).Scan(&n); err != nil || n != 0 {
		f.t.Fatal("denial had side effects", n, err)
	}
}

func TestRoutingDenials(t *testing.T) {
	for def, code := range map[string]string{"prepaid": "insufficient_balance", "postpaid": "credit_limit_exceeded"} {
		t.Run(def, func(t *testing.T) {
			f := newRouteFixture(t, def)
			token, user := f.machineToken(), f.accessToken(false)
			for range 2 {
				for _, w := range []*httptest.ResponseRecorder{
					f.jsonCall("/billing/checkout-sessions", f.checkoutBody(true), user, "legacy-denial"),
					f.jsonCall("/billing/orders", f.input(), token, "order-denial"),
				} {
					if w.Code != 409 || !strings.Contains(w.Body.String(), code) {
						t.Fatal(w.Code, w.Body)
					}
				}
			}
			for _, strategy := range []string{"direct", "complimentary", "prepaid+direct", "postpaid"} {
				body := f.input()
				body["strategy"] = strategy
				w := f.jsonCall("/billing/orders", body, token, "forged-choice")
				if w.Code != 403 {
					t.Fatal(w.Code, w.Body)
				}
				legacy := f.checkoutBody(true)
				legacy["strategy"] = strategy
				if w = f.jsonCall("/billing/checkout-sessions", legacy, user, "forged-"+strategy); w.Code != 400 {
					t.Fatal(w.Code, w.Body)
				}
			}
			f.noCollection()
		})
	}
}

func TestRoutingPublishedSDKDenials(t *testing.T) {
	if os.Getenv("PLATFORM93_RELEASED_SDK") == "" {
		t.Skip("requires released SDK")
	}
	for def, code := range map[string]string{"prepaid": "insufficient_balance", "postpaid": "credit_limit_exceeded"} {
		t.Run(def, func(t *testing.T) {
			f := newRouteFixture(t, def)
			server := httptest.NewServer(f.billingReviewFixture.router)
			defer server.Close()
			body, _ := json.Marshal(f.checkoutBody(true))
			cmd := exec.CommandContext(t.Context(), "node", "--input-type=module", "-e", `
 import assert from "node:assert/strict";
 const {Platform93Client}=await import(process.env.PLATFORM93_RELEASED_SDK+"/dist/index.js");
 const client=new Platform93Client({baseUrl:process.env.API,applicationId:process.env.APP_ID,accessToken:()=>process.env.SESSION}).application();
 await assert.rejects(client.checkout(JSON.parse(process.env.CHECKOUT),"legacy-checkout"),e=>e.problem.status===409 && e.problem.code===process.env.CODE);
 `)
			cmd.Env = append(os.Environ(), "API="+server.URL, "APP_ID="+f.application, "CHECKOUT="+string(body), "SESSION="+f.accessToken(false), "CODE="+code)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatal(err, string(out))
			}
			f.noCollection()
		})
	}
}

func (f *routeFixture) collect(a billingorder.Approval) (billingorder.Attempt, bool, error) {
	var result billingorder.Attempt
	var replay bool
	err := pgx.BeginFunc(f.ctx, f.httpApp.DB, func(tx pgx.Tx) error {
		var e error
		result, replay, e = f.router.CollectTx(f.ctx, tx, a)
		return e
	})
	return result, replay, err
}

func TestRoutingCompetingOrders(t *testing.T) {
	f := newRouteFixture(t, "direct")
	f.fund("20", "recharge")
	f.customerAdmin("PUT", "payment-choices", map[string]any{"version": 0, "allowlist": []string{"prepaid"}}, 204)
	token := f.machineToken()
	in := f.input()
	in["strategy"] = "prepaid"
	create := func(key string) billingorder.Approval {
		w := f.jsonCall("/billing/orders", in, token, key)
		var order struct {
			ID       uuid.UUID
			Strategy string
		}
		if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &order) != nil || order.Strategy != "prepaid" {
			t.Fatal(w.Code, w.Body)
		}
		return billingorder.Approval{ApplicationID: f.p.ApplicationID, OrderID: order.ID, ID: uuid.New(), Strategy: ledger.Prepaid, ActorType: "client", ActorID: f.client}
	}
	first, second := create("first-order"), create("second-order")
	err := pgx.BeginFunc(f.ctx, f.httpApp.DB, func(tx pgx.Tx) error {
		_, err := billingorder.Post(f.ctx, tx, f.router.Book, ledger.Command{Partition: f.p, Kind: ledger.Charge, From: "customer", To: "revenue",
			Amount: 1, OrderID: first.OrderID, ActorType: "client", ActorID: f.client, IdempotencyKey: "partial", Reason: "partial", ExternalReference: "partial"})
		return err
	})
	if !errors.Is(err, ledger.ErrInvalid) {
		t.Fatal("unapproved split posting", err)
	}
	if bal, err := f.router.Book.PrepaidBalance(f.ctx, f.account); err != nil || bal.Available != 5000 {
		t.Fatal("order creation collected funds", bal, err)
	}
	type outcome struct {
		a      billingorder.Approval
		result billingorder.Attempt
		err    error
	}
	results := make(chan outcome, 2)
	start := make(chan struct{})
	for _, a := range []billingorder.Approval{first, second} {
		go func() {
			<-start
			result, _, err := f.collect(a)
			results <- outcome{a, result, err}
		}()
	}
	close(start)
	one, two := <-results, <-results
	if one.err != nil || two.err != nil {
		t.Fatal(one.err, two.err)
	}
	if one.result.Status == "denied" {
		one, two = two, one
	}
	if one.result.Status != "charged" || !one.result.ChargeID.Valid || two.result.Status != "denied" || two.result.DenialCode != "insufficient_balance" {
		t.Fatal(one, two)
	}
	for _, item := range []outcome{one, two} {
		if got, replayed, err := f.collect(item.a); err != nil || !replayed || got != item.result {
			t.Fatal(got, replayed, err)
		}
	}
	var ok bool
	if err := f.app.DB.QueryRow(f.ctx, `SELECT count(*)=1 AND sum(amount)=5000 FROM billing_ledger_entries WHERE kind='charge'`).Scan(&ok); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if os.Getenv("PLATFORM93_TEST_RUNTIME_URL") != "" {
		var count int
		if err := f.httpApp.DB.QueryRow(database.Application(f.ctx, uuid.NewString()), "SELECT count(*) FROM billing_route_attempts").Scan(&count); err != nil || count != 0 {
			t.Fatal("foreign attempts visible", count, err)
		}
	}
	alternative := two.a
	alternative.ID, alternative.PreviousID, alternative.Strategy = uuid.New(), two.a.ID, billingorder.Direct
	if _, _, err := f.collect(alternative); !errors.Is(err, billingorder.ErrChoice) {
		t.Fatal("direct fallback bypassed allowlist", err)
	}
}

func TestRoutingSwitchRequiresReconciliation(t *testing.T) {
	f := newRouteFixture(t, "direct")
	f.fund("20", "recharge")
	f.customerAdmin("PUT", "payment-choices", map[string]any{"version": 0, "allowlist": []string{"direct", "prepaid"}}, 204)
	choices := f.profileCall("GET", "/workspaces/"+f.workspace+"/billing-profile", f.accessToken(false), nil, 200)["payment_options"].(map[string]any)["choices"].([]any)
	if len(choices) != 2 || choices[1] != "prepaid" {
		t.Fatal(choices)
	}
	w := f.jsonCall("/billing/orders", f.input(), f.machineToken(), "direct-order")
	var body struct{ ID uuid.UUID }
	if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &body) != nil {
		t.Fatal(w.Code, w.Body)
	}
	a := billingorder.Approval{ApplicationID: f.p.ApplicationID, OrderID: body.ID, Strategy: billingorder.Direct, ID: uuid.New(), ActorType: "client", ActorID: f.client}
	if result, replay, err := f.collect(a); err != nil || replay || result.Status != "pending" {
		t.Fatal(result, replay, err)
	}
	if _, replay, err := f.collect(a); err != nil || !replay {
		t.Fatal("provider would be dispatched twice", err)
	}
	next := a
	next.PreviousID, next.ID, next.Strategy = a.ID, uuid.New(), ledger.Prepaid
	blocked := func() {
		t.Helper()
		if _, _, err := f.collect(next); !errors.Is(err, billingorder.ErrConflict) {
			t.Fatal("unsafe switching", err)
		}
	}
	record := func(status string, reconciled bool) error {
		return pgx.BeginFunc(f.ctx, f.httpApp.DB, func(tx pgx.Tx) error {
			return billingorder.RecordDirectTx(f.ctx, tx, a.ApplicationID, a.OrderID, a.ID, status, reconciled)
		})
	}
	blocked()
	if err := record("uncertain", false); err != nil {
		t.Fatal(err)
	}
	if err := record("denied", false); !errors.Is(err, billingorder.ErrConflict) {
		t.Fatal("closed uncertain attempt", err)
	}
	blocked()
	if err := record("denied", true); err != nil {
		t.Fatal(err)
	}
	next.PreviousID = uuid.Nil
	blocked()
	next.PreviousID = a.ID
	result, replay, err := f.collect(next)
	if err != nil || replay || !result.ChargeID.Valid || result.Status != "charged" {
		t.Fatal(result, replay, err)
	}
	if retry, replay, err := f.collect(next); err != nil || !replay || retry != result {
		t.Fatal(retry, replay, err)
	}
	if err = record("charged", true); !errors.Is(err, billingorder.ErrConflict) {
		t.Fatal("late success", err)
	}
	next.PreviousID, next.ID, next.Strategy = next.ID, uuid.New(), billingorder.Direct
	blocked()
	balance, err := f.router.Book.PrepaidBalance(f.ctx, f.account)
	if err != nil || balance.Available != 0 {
		t.Fatal(balance, err)
	}
	order := f.profileCall("GET", "/billing/orders/"+a.OrderID.String(), f.machineToken(), nil, 200)
	if order["strategy"] != "prepaid" || order["settlement_status"] != "settled" || len(order["attempts"].([]any)) != 2 {
		t.Fatal(order)
	}
}

func TestRoutingPostpaidUnlimitedAndRevocation(t *testing.T) {
	f := newRouteFixture(t, "postpaid")
	req := approval(1, 1)
	terms := req["terms"].(map[string]any)
	delete(terms, "credit_limit_minor")
	terms["limit_mode"] = "unlimited"
	f.customerAdmin("PUT", f.path+"/postpaid", req, 204)
	if w := f.jsonCall("/billing/orders", f.input(), f.machineToken(), "no-invoicing"); w.Code != 409 {
		t.Fatal(w.Code, w.Body)
	}
	f.noCollection()
	f.router.Check = invoiceReady
	create := func(key string) billingorder.Approval {
		var result billingorder.Result
		err := pgx.BeginFunc(f.ctx, f.httpApp.DB, func(tx pgx.Tx) error {
			var e error
			result, e = billingorder.Create(f.ctx, tx, billingorder.Command{Router: f.router, MerchantID: f.p.MerchantID.String(), Key: key, Hash: []byte(key), Policy: json.RawMessage(`{}`),
				Terms: billingsnapshot.Obligation{ApplicationID: f.application, SubjectType: "workspace", SubjectID: f.workspace, SourceType: "order", Currency: "EUR", TotalMinor: 5000,
					Lines: []billingsnapshot.Line{{ProductID: f.product, PriceID: f.price, Quantity: 1, Unit: "seat"}}}})
			return e
		})
		if err != nil {
			t.Fatal(err)
		}
		return billingorder.Approval{ApplicationID: f.p.ApplicationID, OrderID: uuid.MustParse(result.ID), ID: uuid.New(), Strategy: ledger.Postpaid, ActorType: "client", ActorID: f.client}
	}
	first := create("first")
	if result, _, err := f.collect(first); err != nil || !result.ChargeID.Valid {
		t.Fatal(result, err)
	}
	second := create("second")
	f.customerAdmin("PUT", f.path+"/postpaid", map[string]any{"version": 2, "approved": false, "reason": "Review ended"}, 204)
	if _, _, err := f.collect(second); !errors.Is(err, postpaid.ErrApproval) {
		t.Fatal("revoked approval accepted", err)
	}
	if _, replay, err := f.collect(first); err != nil || !replay {
		t.Fatal(err)
	}
	var ok bool
	if err := f.app.DB.QueryRow(f.ctx, `SELECT count(*)=1 AND sum(e.amount)=5000 AND bool_and(o.routing_snapshot#>>'{approval,terms,limit_mode}'='unlimited')
 FROM billing_ledger_entries e JOIN billing_orders o ON o.id=e.order_id WHERE e.to_account='postpaid_receivable' AND e.kind='charge'`).Scan(&ok); err != nil || !ok {
		t.Fatal("postpaid charge", ok, err)
	}
}
