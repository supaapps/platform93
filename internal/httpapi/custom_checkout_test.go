package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/supaapps/platform93/internal/billingorder"
	"github.com/supaapps/platform93/internal/database"
	"github.com/supaapps/platform93/internal/ledger"
	"github.com/supaapps/platform93/sdk/go/client"
)

const customPath = "/billing/custom-checkouts"

func customFixture(t *testing.T) (*billingReviewFixture, *client.Client, client.CustomCheckoutCreate) {
	b := newBillingReviewFixture(t)
	seller := orderInput(b).MerchantID
	address := uuid.NewString()
	b.exec(`INSERT INTO addresses(id,application_id,billing_profile_id,line1,city,postal_code,country_code,is_active)
 SELECT $1,$2,id,'Example','Berlin','10115','DE',true FROM billing_profiles WHERE application_id=$2 AND subject_id=$3`, address, b.application, b.user)
	b.exec(`INSERT INTO custom_checkout_policies(application_id,currency,minimum_minor,maximum_minor,provider_connection_id) VALUES($1,'EUR',100,5000,$2)`, b.application, b.provider)
	role := uuid.NewString()
	b.exec(`INSERT INTO roles(id,application_id,key,name,scope,permissions) VALUES($1,$2,'custom','Custom','application',ARRAY['billing:payments:charge_custom_amount'])`, role, b.application)
	b.exec(`INSERT INTO role_assignments(application_id,client_id,role_id) VALUES($1,$2,$3)`, b.application, b.client, role)
	b.exec(`UPDATE clients SET allowed_grants=array_append(allowed_grants,'client_credentials'),allowed_scopes=allowed_scopes || ARRAY[$2,$3] WHERE id=$1`, b.client, b.scope(customCharge), b.scope("roles/custom"))
	server := httptest.NewServer(b.router)
	t.Cleanup(server.Close)
	api := &client.Client{BaseURL: server.URL, ApplicationID: b.application, HTTPClient: server.Client(), ClientID: b.client, ClientSecret: "fixture-secret", Scopes: []string{b.scope(customCharge)}}
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		t.Errorf("unexpected provider call %s", r.URL.Path)
		return billingProviderJSON(nil, 500), nil
	})
	return b, api, client.CustomCheckoutCreate{MerchantID: seller, SubjectType: "user", SubjectID: b.user, AddressID: address, AddressVersion: 1, Currency: "EUR", TotalMinor: 620, ExternalReference: "approved-order", Reason: "Approved quote", PaymentMethod: "card", SuccessURI: "https://client.example.test/callback", CancelURI: "https://client.example.test/callback", Lines: []client.CustomCheckoutLine{
		{Description: "Support", Quantity: 2, UnitAmountMinor: 250, TaxCode: "txcd_10000000", TaxBehavior: "inclusive", TaxMinor: 80, Currency: "EUR", Reference: "line-one"},
		{Description: "Setup", Quantity: 1, UnitAmountMinor: 100, TaxCode: "txcd_10000000", TaxBehavior: "exclusive", TaxMinor: 20, Currency: "EUR"},
	}}
}

type customProvider struct {
	calls, calculations, transactions atomic.Int32
	tax                               int
	method                            string
	wrongTotal                        bool
	manual                            bool
	onCalculate                       func()
}

func (p *customProvider) install(t *testing.T) {
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "api.stripe.com" || r.Method != "POST" || !strings.HasPrefix(r.Header.Get("Idempotency-Key"), "custom:") {
			t.Error("wrong provider request")
		}
		check := func(name, want string) {
			if r.FormValue(name) != want {
				t.Errorf("%s=%q want %q", name, r.FormValue(name), want)
			}
		}
		switch r.URL.Path {
		case "/v1/tax/calculations":
			p.calculations.Add(1)
			if p.onCalculate != nil {
				p.onCalculate()
			}
			check("customer_details[address][postal_code]", "10115")
			check("line_items[0][amount]", "500")
			check("line_items[0][quantity]", "2")
			lines := []any{}
			for i, behavior := range []string{"inclusive", "exclusive"} {
				prefix := fmt.Sprintf("line_items[%d]", i)
				check(prefix+"[tax_code]", "txcd_10000000")
				check(prefix+"[tax_behavior]", behavior)
				lines = append(lines, map[string]any{"reference": r.FormValue(prefix + "[reference]"), "quantity": 2 - i, "amount": []int{500, 100}[i], "amount_tax": []int{p.tax, 20}[i], "tax_code": "txcd_10000000", "tax_behavior": behavior})
			}
			return billingProviderJSON(map[string]any{"id": "taxcalc_test", "amount_total": 620, "expires_at": time.Now().Add(72 * time.Hour).Unix(), "currency": "eur", "line_items": map[string]any{"data": lines}}, 200), nil
		case "/v1/checkout/sessions":
			p.calls.Add(1)
			check("mode", "payment")
			check("payment_method_types[0]", p.method)
			check("line_items[0][price_data][unit_amount]", "250")
			check("line_items[0][quantity]", "2")
			check("line_items[2][price_data][unit_amount]", "20")
			check("automatic_tax[enabled]", "false")
			if p.manual {
				check("customer", "cus_user")
				check("payment_intent_data[capture_method]", "manual")
			} else {
				check("customer", "")
				check("payment_intent_data[capture_method]", "")
			}
			check("payment_intent_data[setup_future_usage]", "")
			check("payment_intent_data[metadata][platform93_custom_attempt]", r.FormValue("client_reference_id"))
			if p.wrongTotal {
				return billingProviderJSON(map[string]any{"id": "cs_wrong", "url": "https://checkout.stripe.test/wrong", "amount_total": 621, "currency": "eur", "mode": "payment", "status": "open"}, 200), nil
			}
			return billingProviderJSON(map[string]any{"id": "cs_custom", "url": "https://checkout.stripe.test/session", "amount_total": 620, "currency": "eur", "mode": "payment", "status": "open"}, 200), nil
		case "/v1/tax/transactions/create_from_calculation":
			p.transactions.Add(1)
			check("calculation", "taxcalc_test")
			return billingProviderJSON(map[string]string{"id": "tax_test"}, 200), nil
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			return billingProviderJSON(nil, 500), nil
		}
	})
}

func TestCustomCheckout(t *testing.T) {
	for _, scenario := range []string{"card", "sepa_debit", "failed_debit"} {
		t.Run(scenario, func(t *testing.T) {
			method := scenario
			if scenario == "failed_debit" {
				method = "sepa_debit"
			}
			b, api, in := customFixture(t)
			in.PaymentMethod = method
			p := customProvider{tax: 80, method: method}
			p.install(t)
			var wg sync.WaitGroup
			results := make(chan client.CustomCheckout, 5)
			for range 5 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					out, err := api.CreateCustomCheckout(t.Context(), in, "custom-request")
					if err != nil {
						t.Error(err)
						return
					}
					results <- out
				}()
			}
			wg.Wait()
			close(results)
			out := <-results
			if out.OrderID == "" || out.URL == "" || p.calls.Load() != 1 || p.calculations.Load() != 1 {
				t.Fatalf("checkout %+v, calls=%d", out, p.calls.Load())
			}
			for other := range results {
				if other != out {
					t.Fatal("different replay")
				}
			}
			token, _ := api.MachineAccessToken(t.Context())
			if w := b.jsonCall(customPath, in, token, "another-key"); w.Code != 409 {
				t.Fatalf("duplicate reference: %d", w.Code)
			}
			in.Reason = "Different"
			if w := b.jsonCall(customPath, in, token, "custom-request"); w.Code != 409 {
				t.Fatalf("key reuse: %d", w.Code)
			}
			hook := &stripeWebhookFixture{workspaceHTTPFixture: b.workspaceHTTPFixture, connection: b.provider, publicID: b.provider, secret: "fixture-webhook"}
			cipher, err := b.app.Vault.Encrypt([]byte(hook.secret), "billing-provider:"+b.provider+":webhook")
			if err != nil {
				t.Fatal(err)
			}
			b.exec("UPDATE provider_connections SET webhook_secret_ciphertext=$1 WHERE id=$2", cipher, b.provider)
			meta := map[string]any{"platform93_application_id": b.application, "platform93_custom_attempt": out.AttemptID, "platform93_external_reference": in.ExternalReference}
			session := map[string]any{"id": "cs_custom", "object": "checkout.session", "mode": "payment", "currency": "eur", "amount_total": 620, "payment_intent": "pi_custom", "metadata": meta, "payment_status": "unpaid"}
			intent := map[string]any{"id": "pi_custom", "object": "payment_intent", "amount": 620, "amount_received": 0, "currency": "eur", "metadata": meta, "status": "processing"}
			deliver := func(event string, obj map[string]any) {
				t.Helper()
				w := hook.deliver("evt_"+uuid.NewString(), event, obj)
				if w.Code != 200 {
					t.Fatalf("%s: %d %s", event, w.Code, w.Body.String())
				}
			}
			status := func(want string) {
				t.Helper()
				var status string
				if err := b.app.DB.QueryRow(t.Context(), "SELECT status FROM billing_route_attempts WHERE id=$1", out.AttemptID).Scan(&status); err != nil || status != want {
					t.Fatalf("status %s want %s: %v", status, want, err)
				}
			}
			status("pending")
			session["amount_total"] = 621
			session["payment_status"] = "paid"
			if w := hook.deliver("evt_mismatch", "checkout.session.completed", session); w.Code < 400 {
				t.Fatal("mismatched payment accepted")
			}
			session["amount_total"], session["payment_status"] = 620, "unpaid"
			if method == "card" {
				intent["status"] = "requires_action"
				deliver("payment_intent.requires_action", intent)
			} else {
				deliver("checkout.session.completed", session)
				deliver("payment_intent.processing", intent)
			}
			status("pending")
			if scenario == "failed_debit" {
				deliver("checkout.session.async_payment_failed", session)
				status("denied")
				if p.transactions.Load() != 0 {
					t.Fatal("failed debit recorded tax")
				}
				var grants int
				if err := b.app.DB.QueryRow(t.Context(), "SELECT count(*) FROM entitlement_grants").Scan(&grants); err != nil || grants != 0 {
					t.Fatalf("grants %d: %v", grants, err)
				}
				return
			}
			session["payment_status"] = "paid"
			intent["status"], intent["amount_received"] = "succeeded", 620
			if method == "card" {
				deliver("payment_intent.succeeded", intent)
				status("pending")
				deliver("checkout.session.completed", session)
			} else {
				deliver("checkout.session.async_payment_succeeded", session)
				status("pending")
				deliver("payment_intent.succeeded", intent)
			}
			status("charged")
			deliver("payment_intent.succeeded", intent)
			if p.transactions.Load() != 1 {
				t.Fatal("duplicate tax")
			}
			var clean bool
			err = b.app.DB.QueryRow(t.Context(), `SELECT NOT EXISTS(SELECT FROM entitlement_grants) AND NOT EXISTS(SELECT FROM invoices)
 AND NOT EXISTS(SELECT FROM billing_ledger_entries) AND (SELECT count(*)=1 FROM audit_records WHERE action='billing.custom_checkout.approved'
 AND actor_id=$1 AND changes->>'credential_id'=$1::uuid::text AND changes->>'total_minor'='620' AND reason='Approved quote')`, b.client).Scan(&clean)
			if err != nil || !clean {
				t.Fatalf("side effects/audit %v %v", clean, err)
			}
			order := b.profileCall("GET", "/billing/orders/"+out.OrderID, b.machineToken(), nil, 200)
			raw, _ := json.Marshal(order)
			ids := order["attempts"].([]any)[0].(map[string]any)["payment_ids"].([]any)
			if order["settlement_status"] != "settled" || order["fulfillment_status"] != "not_required" || order["status"] != "completed" || !strings.Contains(string(raw), "line-one") || len(ids) != 1 {
				t.Fatal(order)
			}
			authorized := paymentTokens(b)("billing/payments/capture", "billing/payments/fulfill")
			if w := b.jsonCall("/billing/payments/"+ids[0].(string)+"/capture", map[string]any{"reason": "Delivered", "fulfillEntitlement": true}, authorized, "custom-grant"); w.Code != 404 {
				t.Fatal(w.Code, w.Body)
			}
			cardState(t, b, "NOT EXISTS(SELECT FROM entitlement_grants) AND NOT EXISTS(SELECT FROM payment_operations)")
		})
	}
}

func TestCustomCheckoutDenied(t *testing.T) {
	b, api, in := customFixture(t)
	token, err := api.MachineAccessToken(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	check := func(value any, auth, key string, want int) {
		t.Helper()
		w := b.jsonCall(customPath, value, auth, key)
		if w.Code != want {
			t.Fatalf("%d want %d %s", w.Code, want, w.Body.String())
		}
	}
	check(in, b.machineToken(), "forbidden", 403)
	profile := b.profileCall("GET", "/subjects/user/"+b.user+"/billing", b.machineToken(), nil, 200)["billing_profile"].(map[string]any)
	if profile["default_address_id"] != in.AddressID || profile["default_address_version"] != float64(in.AddressVersion) {
		t.Fatal("missing address approval fields")
	}
	check(in, b.accessToken(false), "forbidden", 403)
	check(in, token, "", 400)
	for _, change := range []func(*client.CustomCheckoutCreate){
		func(v *client.CustomCheckoutCreate) { v.Reason = " " },
		func(v *client.CustomCheckoutCreate) { v.ExternalReference = "" },
		func(v *client.CustomCheckoutCreate) { v.Lines[0].Quantity = math.MaxInt64 },
		func(v *client.CustomCheckoutCreate) { v.Lines[0].Currency = "USD" },
		func(v *client.CustomCheckoutCreate) { v.Lines[0].TaxMinor = -1 },
		func(v *client.CustomCheckoutCreate) { v.Lines[0].UnitAmountMinor = 0 },
		func(v *client.CustomCheckoutCreate) { v.TotalMinor++ },
		func(v *client.CustomCheckoutCreate) { v.MerchantID = uuid.NewString() },
	} {
		bad := in
		bad.Lines = append([]client.CustomCheckoutLine(nil), in.Lines...)
		change(&bad)
		check(bad, token, "invalid-order", 422)
	}
	raw, _ := json.Marshal(in)
	var mixed map[string]any
	_ = json.Unmarshal(raw, &mixed)
	mixed["lines"].([]any)[0].(map[string]any)["price_id"] = b.price
	check(mixed, token, "mixed-order", 400)
	delete(mixed["lines"].([]any)[0].(map[string]any), "price_id")
	mixed["capture_method"] = "manual"
	check(mixed, token, "manual-custom", 403)
	delete(mixed, "capture_method")
	delete(mixed["lines"].([]any)[0].(map[string]any), "tax_minor")
	check(mixed, token, "missing-tax", 422)
	bad := in
	bad.TotalMinor = 5001
	check(bad, token, "over-limit", 403)
	p := customProvider{tax: 81, method: "card"}
	p.install(t)
	check(in, token, "changed-tax", 409)
	check(in, token, "same-reference-new-key", 409)
	in.AddressVersion++
	in.ExternalReference = "different"
	check(in, token, "changed-address", 409)
	if p.calls.Load() != 0 || p.calculations.Load() != 1 {
		t.Fatal("unapproved checkout")
	}
	if os.Getenv("PLATFORM93_TEST_RUNTIME_URL") == "" {
		return
	}
	var count int
	if err = b.httpApp.DB.QueryRow(database.Application(t.Context(), uuid.NewString()), "SELECT count(*) FROM custom_checkouts").Scan(&count); err != nil || count != 0 {
		t.Fatalf("tenant rows %d %v", count, err)
	}
}

func TestCustomCheckoutRejectsCreditRoutes(t *testing.T) {
	b, api, in := customFixture(t)
	p := customProvider{tax: 80, method: "card"}
	p.install(t)
	ctx := database.Application(t.Context(), b.application)
	out, err := api.CreateCustomCheckout(ctx, in, "payment-only-order")
	if err != nil {
		t.Fatal(err)
	}
	tx, err := b.httpApp.DB.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	router := b.s.orderRouter()
	app, order := uuid.MustParse(b.application), uuid.MustParse(out.OrderID)
	_, err = router.CreditTx(ctx, tx, billingorder.CreditOperation{
		ApplicationID: app, OrderID: order, ClientID: uuid.MustParse(b.client), Action: "consume", Key: "prepaid-retry",
	})
	if !errors.Is(err, billingorder.ErrChoice) {
		t.Fatalf("prepaid: %v", err)
	}
	_, err = router.PostpaidTx(ctx, tx, billingorder.PostpaidCommand{
		Approval: billingorder.Approval{ApplicationID: app, OrderID: order, Strategy: ledger.Postpaid, ID: uuid.New(), ActorType: "client", ActorID: b.client},
		Action:   "purchase",
	})
	if !errors.Is(err, billingorder.ErrChoice) {
		t.Fatalf("postpaid: %v", err)
	}
	var clean bool
	err = tx.QueryRow(ctx, `SELECT NOT EXISTS(SELECT FROM billing_ledger_entries WHERE order_id=$1)
 AND (SELECT count(*)=1 FROM billing_route_attempts WHERE order_id=$1 AND strategy='direct' AND status='pending')`, order).Scan(&clean)
	if err != nil || !clean {
		t.Fatalf("unexpected collection: %v", err)
	}
}

func TestCustomCheckoutExplicitAdmin(t *testing.T) {
	b, _, in := customFixture(t)
	call := func(want int) {
		t.Helper()
		data, _ := json.Marshal(in)
		r := httptest.NewRequest("POST", "/v1/control/applications/"+b.application+customPath, bytes.NewReader(data))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+b.controlToken)
		r.Header.Set("Idempotency-Key", "admin-approved")
		w := httptest.NewRecorder()
		b.router.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("admin: %d %s", w.Code, w.Body)
		}
	}
	if _, ok := b.customerAdmin("GET", "payment-choices", nil, 200)["custom_checkout_limits"]; ok {
		t.Fatal("ordinary admin offered custom checkout")
	}
	call(403)
	b.exec("UPDATE custom_checkout_policies SET control_user_id=$1 WHERE application_id=$2", b.controlUser, b.application)
	b.customerAdmin("PUT", "payment-choices", map[string]any{
		"version": 0, "allowlist": []string{"direct", "prepaid"}, "default_expiry_action": "capture", "allow_capture_on_expiry": true,
	}, 204)
	choices := b.customerAdmin("GET", "payment-choices", nil, 200)
	if choices["custom_checkout_limits"] == nil || choices["default_expiry_action"] != "capture" || choices["allow_capture_on_expiry"] != true || len(choices["allowlist"].([]any)) != 2 {
		t.Fatal("combined checkout policy not preserved", choices)
	}
	p := customProvider{tax: 80, method: "card"}
	p.install(t)
	call(201)
	b.exec("UPDATE custom_checkout_policies SET control_user_id=NULL WHERE application_id=$1", b.application)
	call(403)
}

func TestCustomCheckoutLocationChangedDuringCalculation(t *testing.T) {
	b, api, in := customFixture(t)
	token, err := api.MachineAccessToken(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	p := customProvider{tax: 80, method: "card", onCalculate: func() {
		b.exec("UPDATE addresses SET postal_code='10117',version=version+1 WHERE id=$1", in.AddressID)
	}}
	p.install(t)
	w := b.jsonCall(customPath, in, token, "location-change")
	if w.Code != 409 || p.calls.Load() != 0 || p.calculations.Load() != 1 {
		t.Fatalf("location change: %d %s", w.Code, w.Body)
	}
}

func TestCustomCheckoutProviderMismatch(t *testing.T) {
	b, api, in := customFixture(t)
	token, err := api.MachineAccessToken(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	p := customProvider{tax: 80, method: "card", wrongTotal: true}
	p.install(t)
	w := b.jsonCall(customPath, in, token, "wrong-provider-total")
	if w.Code != 502 || strings.Contains(w.Body.String(), "stripe.test") {
		t.Fatalf("unexpected session: %d %s", w.Code, w.Body)
	}
	b.exec("DELETE FROM custom_checkout_policies WHERE application_id=$1", b.application)
	if w = b.jsonCall(customPath, in, token, "wrong-provider-total"); w.Code != 403 || p.calls.Load() != 1 {
		t.Fatal("disabled policy bypassed")
	}
}
