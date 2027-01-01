package httpapi

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"

	"github.com/google/uuid"
	"github.com/pressly/goose/v3"
	"github.com/supaapps/platform93/internal/database"
)

func (b *billingReviewFixture) capturePrice(body map[string]any, want int) string {
	b.t.Helper()
	raw, _ := json.Marshal(body)
	r := httptest.NewRequest("POST", "/v1/control/applications/"+b.application+"/products/"+b.product+"/prices", bytes.NewReader(raw))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", b.app.PublicURL)
	r.AddCookie(&http.Cookie{Name: "p93_control_access", Value: b.controlToken})
	w := httptest.NewRecorder()
	b.router.ServeHTTP(w, r)
	if w.Code != want {
		b.t.Fatalf("price: %d want %d %s", w.Code, want, w.Body)
	}
	if want != 201 {
		return ""
	}
	var out struct {
		ID     string `json:"id"`
		Method string `json:"capture_method"`
	}
	if json.Unmarshal(w.Body.Bytes(), &out) != nil || out.ID == "" || out.Method == "" {
		b.t.Fatal(w.Body)
	}
	return out.ID
}

func TestManualCaptureMigration(t *testing.T) {
	b := newBillingReviewFixture(t)
	db, err := sql.Open("pgx", b.app.DB.Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = goose.DownTo(db, ".", 30); err != nil {
		t.Fatal(err)
	}
	b.exec(`INSERT INTO prices(application_id,product_id,key,mode,amount_minor,currency,checkout_config) VALUES($1,$2,'old','one_time',800,'EUR','{"capture_method":"manual"}')`, b.application, b.product)
	for i := range 2 {
		if err = goose.Up(db, "."); err != nil {
			t.Fatal(err)
		}
		var count int
		if err = db.QueryRow("SELECT count(*) FROM prices WHERE capture_method='automatic' AND NOT allow_partial_capture AND expiry_action IS NULL").Scan(&count); err != nil || count != 2 {
			t.Fatal(count, err)
		}
		if i == 0 {
			if err = goose.DownTo(db, ".", 30); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err = db.Exec("UPDATE prices SET capture_method='manual' WHERE key='old'"); err == nil {
		t.Fatal("price capture policy changed")
	}
}

func TestManualCapturePricePolicy(t *testing.T) {
	b := newBillingReviewFixture(t)
	input := func() map[string]any {
		return map[string]any{"key": "card", "mode": "one_time", "amount_minor": 1000, "currency": "CHF", "capture_method": "manual"}
	}
	for _, bad := range []map[string]any{
		{"mode": "recurring"}, {"mode": "local"}, {"amount_minor": 0}, {"capture_method": "invalid"},
		{"capture_method": "automatic", "allow_partial_capture": true}, {"expiry_action": "capture"}, {"expiry_action": "invalid"},
		{"checkout_config": map[string]any{"payment_methods": []string{"twint", "card"}}},
		{"checkout_config": map[string]any{"payment_methods": "card"}},
		{"checkout_config": map[string]any{"capture_method": "manual"}},
	} {
		price := input()
		for k, v := range bad {
			price[k] = v
		}
		b.capturePrice(price, 422)
	}
	price := input()
	delete(price, "capture_method")
	price["key"] = "automatic"
	automatic := b.capturePrice(price, 201)
	var legacy bool
	if err := b.app.DB.QueryRow(t.Context(), "SELECT capture_method='automatic' AND NOT allow_partial_capture FROM prices WHERE id=$1", automatic).Scan(&legacy); err != nil || !legacy {
		t.Fatal(legacy, err)
	}
	policy := map[string]any{"version": 0, "allowlist": []string{}, "default_expiry_action": "capture", "allow_capture_on_expiry": false}
	b.customerAdmin("PUT", "payment-choices", map[string]any{"version": 0, "allowlist": []string{}, "default_expiry_action": "release"}, 422)
	b.customerAdmin("PUT", "payment-choices", map[string]any{"version": 0, "allowlist": []string{}, "allow_capture_on_expiry": true}, 422)
	b.customerAdmin("PUT", "payment-choices", policy, 422)
	policy["allow_capture_on_expiry"] = true
	b.customerAdmin("PUT", "payment-choices", policy, 204)
	b.customerAdmin("PUT", "payment-choices", map[string]any{"version": 1, "allowlist": []string{}}, 204)
	if saved := b.customerAdmin("GET", "payment-choices", nil, 200); saved["default_expiry_action"] != "capture" || saved["allow_capture_on_expiry"] != true {
		t.Fatal("legacy update reset expiry policy")
	}
	price = input()
	price["expiry_action"] = "capture"
	id := b.capturePrice(price, 201)
	policy["version"] = 2
	policy["default_expiry_action"] = "release"
	policy["allow_capture_on_expiry"] = false
	b.customerAdmin("PUT", "payment-choices", policy, 204)
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) { t.Fatal("unexpected provider call"); return nil, nil })
	body := b.checkoutBody(false)
	body["price_id"] = id
	for _, methods := range [][]string{{"twint"}, {"card", "twint"}, {"card"}} {
		body["payment_methods"] = methods
		w := b.jsonCall("/billing/checkout-sessions", body, b.accessToken(false), uuid.NewString())
		if w.Code != 422 {
			t.Fatal(w.Code, w.Body)
		}
	}
}

func TestPublishedSDKOneTimeCapture(t *testing.T) {
	dir := os.Getenv("PLATFORM93_PUBLISHED_SDK_DIR")
	if dir == "" {
		t.Skip("requires published SDK")
	}
	b := newBillingReviewFixture(t)
	auto := b.capturePrice(map[string]any{"key": "legacy", "mode": "one_time", "currency": "CHF", "amount_minor": 1000}, 201)
	manual := b.capturePrice(map[string]any{"key": "manual", "mode": "one_time", "currency": "CHF", "amount_minor": 1000, "capture_method": "manual"}, 201)
	b.exec(`INSERT INTO provider_mappings(application_id,provider_connection_id,object_type,internal_id,provider_id) VALUES($1,$2,'price',$3,'price_legacy')`, b.application, b.provider, auto)
	calls := 0
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.Path != "/v1/checkout/sessions" || r.ParseForm() != nil || r.Form.Get("mode") != "payment" || r.Form.Has("payment_intent_data[capture_method]") || r.Form.Has("payment_method_types[0]") {
			t.Error("legacy payment defaults changed")
		}
		return billingProviderJSON(map[string]string{"id": "cs_legacy", "status": "open", "url": "https://checkout.stripe.com/legacy"}, 200), nil
	})
	server := httptest.NewServer(b.router)
	defer server.Close()
	cmd := exec.CommandContext(t.Context(), "node", "--input-type=module", "-e", `
 import assert from "node:assert/strict";
 import {Platform93Client} from "@supaapps/platform93-sdk";
 const app=new Platform93Client({baseUrl:process.env.BASE,applicationId:process.env.APP,accessToken:()=>process.env.TOKEN}).application();
 const uri="https://client.example.test/callback";
 const input={price_id:process.env.PRICE,success_uri:uri,cancel_uri:uri};
 const session=await app.checkout(input,"legacy-card-payment");
 assert.equal(session.provider_session_id,"cs_legacy");
 assert.equal((await app.checkout(input,"legacy-card-payment")).id,session.id);
 assert.equal((await app.checkoutSession(session.id)).status,"open");
 await assert.rejects(app.checkout({...input,price_id:process.env.MANUAL,payment_methods:["twint"]},"manual-method-denied"),
   e=>e.problem?.status===422 && e.problem.code==="invalid_payment_methods");
 `)
	cmd.Dir = dir
	cmd.Env = []string{"BASE=" + server.URL, "APP=" + b.application, "TOKEN=" + b.accessToken(false), "PRICE=" + auto, "MANUAL=" + manual}
	if raw, err := cmd.CombinedOutput(); err != nil || calls != 1 {
		t.Fatalf("published checkout: %v calls=%d %s", err, calls, raw)
	}
}

func TestManualCaptureSignedEvents(t *testing.T) {
	t.Run("capture", func(t *testing.T) { exerciseManualCapture(t, false, nil) })
	t.Run("release", func(t *testing.T) { exerciseManualCapture(t, true, nil) })
}

func TestManualCaptureDefaultAtCheckout(t *testing.T) {
	m := newManualCheckout(t)
	m.b.customerAdmin("PUT", "payment-choices", map[string]any{
		"version": 0, "allowlist": []string{}, "default_expiry_action": "capture", "allow_capture_on_expiry": true,
	}, 204)
	var price string
	if err := m.b.app.DB.QueryRow(t.Context(), "SELECT price_id FROM checkout_sessions WHERE id=$1", m.session).Scan(&price); err != nil {
		t.Fatal(err)
	}
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method != "POST" || r.URL.Path != "/v1/checkout/sessions" {
			t.Fatal("unexpected provider operation", r.URL.Path)
		}
		return billingProviderJSON(map[string]string{"id": "cs_new", "status": "open", "url": "https://checkout.stripe.com/new"}, 200), nil
	})
	body := m.b.checkoutBody(false)
	body["price_id"] = price
	if w := m.b.jsonCall("/billing/checkout-sessions", body, m.b.accessToken(false), "new-policy"); w.Code != 201 {
		t.Fatal(w.Code, w.Body)
	}
	var ok bool
	err := m.b.app.DB.QueryRow(t.Context(), `SELECT count(*)=2 AND bool_and(c.policy_snapshot=o.policy_snapshot
 AND o.policy_snapshot->>'expiry_action'=CASE WHEN c.id=$1 THEN 'release' ELSE 'capture' END)
 FROM checkout_sessions c JOIN billing_orders o ON o.id=c.order_id WHERE c.price_id=$2`, m.session, price).Scan(&ok)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
}

const manualDeadline = 1900000000

type manualCheckout struct {
	b               *billingReviewFixture
	f               *stripeWebhookFixture
	seller, session string
	intent          map[string]any
	calls           int
}

func newManualCheckout(t *testing.T) *manualCheckout {
	return newManualCheckoutWithPolicy(t, "release", manualDeadline)
}

func newManualCheckoutWithPolicy(t *testing.T, policy string, deadline int64) *manualCheckout {
	t.Helper()
	b := newBillingReviewFixture(t)
	seller := orderInput(b).MerchantID
	input := map[string]any{"key": "authorize", "mode": "one_time", "currency": "EUR", "amount_minor": 1000, "capture_method": "manual", "allow_partial_capture": true}
	if policy != "release" {
		b.customerAdmin("PUT", "payment-choices", map[string]any{"version": 0, "allowlist": []string{}, "default_expiry_action": "capture", "allow_capture_on_expiry": true}, 204)
		if policy == "capture" {
			input["expiry_action"] = "capture"
		}
	}
	price := b.capturePrice(input, 201)
	b.exec(`INSERT INTO provider_mappings(application_id,provider_connection_id,object_type,internal_id,provider_id) VALUES($1,$2,'price',$3,'price_authorize')`, b.application, b.provider, price)
	f := &stripeWebhookFixture{workspaceHTTPFixture: b.workspaceHTTPFixture, connection: b.provider, publicID: b.provider, secret: "fixture-webhook"}
	cipher, err := b.app.Vault.Encrypt([]byte(f.secret), "billing-provider:"+b.provider+":webhook")
	if err != nil {
		t.Fatal(err)
	}
	b.exec("UPDATE provider_connections SET webhook_secret_ciphertext=$1 WHERE id=$2", cipher, b.provider)
	m := &manualCheckout{b: b, f: f, seller: seller}
	meta := map[string]any{}
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		m.calls++
		if r.Method == "GET" && r.URL.Path == "/v1/charges/ch_hold" {
			return billingProviderJSON(map[string]any{"id": "ch_hold", "payment_intent": "pi_hold", "payment_method_details": map[string]any{"type": "card", "card": map[string]any{"capture_before": deadline}}}, 200), nil
		}
		if r.Method != "POST" || r.URL.Path != "/v1/checkout/sessions" || r.ParseForm() != nil || r.Form.Get("payment_intent_data[capture_method]") != "manual" || r.Form.Get("payment_method_types[0]") != "card" || r.Form.Get("mode") != "payment" {
			t.Error("unexpected provider operation")
		}
		for _, field := range []string{"checkout_id", "application_id", "product_id", "price_id", "subject_type", "subject_id"} {
			meta["platform93_"+field] = r.Form.Get("payment_intent_data[metadata][platform93_" + field + "]")
		}
		return billingProviderJSON(map[string]string{"id": "cs_hold", "status": "open", "url": "https://checkout.stripe.com/hold"}, 200), nil
	})
	body := b.checkoutBody(false)
	body["price_id"], body["external_reference"] = price, "purchase"
	if policy == "capture" {
		body["agree_to_expiry_capture"] = true
	}
	w := b.jsonCall("/billing/checkout-sessions", body, b.accessToken(false), "manual-checkout")
	var session struct {
		ID string `json:"id"`
	}
	if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &session) != nil || session.ID == "" {
		t.Fatal(w.Code, w.Body)
	}
	m.session = session.ID
	m.intent = map[string]any{"id": "pi_hold", "status": "requires_capture", "capture_method": "manual", "amount": 1000, "amount_received": 0, "amount_capturable": 850, "currency": "eur", "customer": "cus_user", "metadata": meta, "latest_charge": "ch_hold", "payment_method_types": []string{"card"}}
	return m
}

func exerciseManualCapture(t *testing.T, release bool, operate func(*billingReviewFixture, string, map[string]any, *stripeWebhookFixture)) {
	exerciseCard(t, release, "release", manualDeadline, operate)
}

func exerciseCard(t *testing.T, release bool, policy string, deadline int64, operate func(*billingReviewFixture, string, map[string]any, *stripeWebhookFixture)) {
	m := newManualCheckoutWithPolicy(t, policy, deadline)
	b, f, seller, intent := m.b, m.f, m.seller, m.intent
	meta := intent["metadata"]
	send := func(id, kind string, obj map[string]any) {
		t.Helper()
		if w := f.deliver(id, kind, obj); w.Code != 200 {
			t.Fatal(id, w.Code, w.Body)
		}
	}
	wantCalls := 2
	if release {
		send("evt_early", "checkout.session.completed", map[string]any{"id": "cs_hold", "payment_status": "unpaid", "payment_intent": "pi_hold", "metadata": meta})
		delete(intent, "metadata")
		delete(intent, "customer")
		intent["latest_charge"] = map[string]any{"id": "ch_hold"}
		if missing := f.deliver("evt_incomplete", "payment_intent.amount_capturable_updated", intent); missing.Code != 503 {
			t.Fatal(missing.Code, missing.Body)
		}
		intent["latest_charge"] = map[string]any{"id": "ch_hold", "payment_method_details": map[string]any{"type": "card", "card": map[string]any{"capture_before": deadline}}}
		wantCalls = 1
	}
	send("evt_hold", "payment_intent.amount_capturable_updated", intent)
	send("evt_hold", "payment_intent.amount_capturable_updated", intent)
	send("evt_session", "checkout.session.completed", map[string]any{"id": "cs_hold", "payment_status": "paid", "payment_intent": "pi_hold", "metadata": meta})
	var ok bool
	err := b.app.DB.QueryRow(t.Context(), `SELECT p.authorized_minor=1000 AND p.capturable_minor=850 AND p.captured_minor=0 AND p.amount_received_minor=0
 AND p.capture_before=to_timestamp($1) AND p.currency='EUR' AND p.external_reference='purchase' AND p.status='requires_capture'
 AND s.seller->>'merchant_id'=$2 AND o.settled_attempt_id IS NULL AND o.fulfillment_source_id IS NULL
 AND c.policy_snapshot=o.policy_snapshot AND c.policy_snapshot @> '{"capture_method":"manual","allow_partial_capture":true,"payment_methods":["card"]}'
 AND c.policy_snapshot->>'expiry_action'=CASE WHEN $3='release' THEN 'release' ELSE 'capture' END
 AND NOT EXISTS(SELECT FROM entitlement_grants) AND NOT EXISTS(SELECT FROM billing_ledger_entries)
 FROM payments p JOIN checkout_sessions c ON c.id=p.checkout_session_id JOIN billing_orders o ON o.id=c.order_id
 JOIN billing_snapshots s ON s.id=p.authorization_snapshot_id AND o.snapshot_id=s.id WHERE p.provider_payment_id='pi_hold'`, deadline, seller, policy).Scan(&ok)
	if err != nil || !ok || m.calls != wantCalls {
		t.Fatalf("hold %v calls %d: %v", ok, m.calls, err)
	}
	payments := b.customerAdmin("GET", "payments", nil, 200)["items"].([]any)
	hold := payments[0].(map[string]any)
	if hold["capturable_minor"] != float64(850) || hold["capture_before"] == nil || hold["external_reference"] != "purchase" {
		t.Fatal(hold)
	}
	if b.httpApp.DB.Pool != b.app.DB.Pool {
		var n int
		if err = b.httpApp.DB.QueryRow(database.Application(t.Context(), uuid.NewString()), "SELECT count(*) FROM payments WHERE authorization_snapshot_id IS NOT NULL").Scan(&n); err != nil || n != 0 {
			t.Fatal(n, err)
		}
	}
	if operate != nil {
		intent["amount_capturable"] = 1000
		send("evt_ready", "payment_intent.amount_capturable_updated", intent)
		operate(b, hold["id"].(string), intent, f)
		return
	}
	if release {
		intent["status"], intent["amount_capturable"] = "canceled", 0
		send("evt_cancel", "payment_intent.canceled", intent)
		intent["status"], intent["amount_capturable"] = "requires_capture", 850
		send("evt_old", "payment_intent.amount_capturable_updated", intent)
		if err = b.app.DB.QueryRow(t.Context(), `SELECT status='canceled' AND capturable_minor=0 AND captured_minor=0 AND NOT EXISTS(SELECT FROM entitlement_grants) FROM payments`).Scan(&ok); err != nil || !ok {
			t.Fatal(ok, err)
		}
		return
	}
	intent["status"], intent["amount_received"], intent["amount_capturable"] = "succeeded", 600, 0
	send("evt_success", "payment_intent.succeeded", intent)
	intent["status"], intent["amount_received"], intent["amount_capturable"] = "requires_capture", 0, 850
	send("evt_stale", "payment_intent.amount_capturable_updated", intent)
	if err = b.app.DB.QueryRow(t.Context(), `SELECT captured_minor=600 AND capturable_minor=0 AND status='succeeded' AND NOT EXISTS(SELECT FROM entitlement_grants) FROM payments`).Scan(&ok); err != nil || !ok || m.calls != 2 {
		t.Fatal(ok, m.calls, err)
	}
}
