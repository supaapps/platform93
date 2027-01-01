package httpapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/supaapps/platform93/internal/database"
	"github.com/supaapps/platform93/internal/ledger"
)

func fundingAccount(t *testing.T) (*billingReviewFixture, ledger.PrepaidAccount) {
	t.Helper()
	b := newBillingReviewFixture(t)
	input := orderInput(b)
	b.exec(`UPDATE billing_profiles SET default_strategy='prepaid',permitted_strategies='{prepaid}' WHERE subject_id=$1`, b.user)
	account := ledger.PrepaidAccount{Partition: ledger.Partition{ApplicationID: uuid.MustParse(b.application), MerchantID: uuid.MustParse(input.MerchantID), SubjectType: "user", SubjectID: uuid.MustParse(b.user), Unit: "CALLS"}, Denomination: ledger.ServiceUnit, Precision: 2}
	return b, account
}

func fundingAdmin(b *billingReviewFixture, path string, input any, key string) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(input)
	r := httptest.NewRequest("POST", "/v1/control/applications/"+b.application+path, bytes.NewReader(raw))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", b.app.PublicURL)
	r.Header.Set("Idempotency-Key", key)
	r.AddCookie(&http.Cookie{Name: "p93_control_access", Value: b.controlToken})
	w := httptest.NewRecorder()
	b.router.ServeHTTP(w, r)
	return w
}

func TestFundingCatalog(t *testing.T) {
	b, _ := fundingAccount(t)
	q := map[string]any{"denomination": "service", "unit": "CALLS", "precision": 2, "amount": "1.001"}
	product := map[string]any{"name": "Call pack", "key": "call-pack", "status": "active", "credit_balance": q}
	if w := fundingAdmin(b, "/products", product, "bad-credit"); w.Code != 422 {
		t.Fatal(w.Code, w.Body)
	}
	q["amount"] = "12.50"
	w := fundingAdmin(b, "/products", product, "create-pack")
	var out struct {
		ID     string
		Credit creditBalance `json:"credit_balance"`
	}
	if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Credit.Amount != "12.50" || !out.Credit.valid() {
		t.Fatal(w.Code, w.Body)
	}
	path := "/products/" + out.ID + "/prices"
	price := map[string]any{"key": "pack", "mode": "recurring", "currency": "EUR", "amount_minor": 1000, "interval_unit": "month", "interval_count": 1}
	if w = fundingAdmin(b, path, price, "recurring-pack"); w.Code != 422 {
		t.Fatal(w.Code, w.Body)
	}
	delete(price, "interval_unit")
	delete(price, "interval_count")
	price["mode"] = "one_time"
	price["capture_method"] = "manual"
	if w = fundingAdmin(b, path, price, "manual-pack"); w.Code != 422 || !strings.Contains(w.Body.String(), "invalid_funding_price") {
		t.Fatal(w.Code, w.Body)
	}
	delete(price, "capture_method")
	price["amount_minor"] = 0
	if w = fundingAdmin(b, path, price, "free-pack"); w.Code != 422 {
		t.Fatal(w.Code, w.Body)
	}
	price["amount_minor"] = 1000
	if w = fundingAdmin(b, path, price, "paid-pack"); w.Code != 201 {
		t.Fatal(w.Code, w.Body)
	}
}

func TestFundingAdjustment(t *testing.T) {
	b, a := fundingAccount(t)
	path := "/billing/balance-adjustments"
	input := map[string]any{"merchant_id": a.MerchantID, "subject_type": "user", "subject_id": b.user, "reason": "Service recovery", "external_reference": "support-credit", "source": "promotional", "expires_at": time.Now().UTC().Add(time.Hour), "credit_balance": map[string]any{"unit": "CALLS", "precision": 2, "denomination": "service", "amount": "2.75"}}
	for _, token := range []string{b.accessToken(false), b.machineToken()} {
		if w := b.jsonCall(path, input, token, "forbidden"); w.Code != 403 {
			t.Fatalf("self-credit: %d %s", w.Code, w.Body)
		}
	}
	b.exec(`UPDATE clients SET allowed_scopes=array_append(allowed_scopes,$2) WHERE id=$1`, b.client, b.scope("billing/adjust"))
	machine := (&resourceOAuthFixture{oauthSecurityFixture: b.oauthSecurityFixture, machine: b.client}).machineToken(b.scope("billing/adjust"))
	otherApp, otherMerchant := uuid.New(), uuid.New()
	b.exec("INSERT INTO applications(id,organization_id,name,slug) SELECT $1,organization_id,'Other','other' FROM applications WHERE id=$2", otherApp, b.application)
	b.exec("INSERT INTO billing_merchants(id,application_id,legal_name) VALUES($1,$2,'Foreign')", otherMerchant, otherApp)
	input["merchant_id"] = otherMerchant
	if w := b.jsonCall(path, input, machine, "foreign-seller"); w.Code != 422 {
		t.Fatal(w.Code, w.Body)
	}
	input["merchant_id"] = a.MerchantID
	if w := b.jsonCall(path, input, machine, ""); w.Code != 400 {
		t.Fatal(w.Code, w.Body)
	}
	input["reason"] = " "
	if w := b.jsonCall(path, input, machine, "no-reason"); w.Code != 422 {
		t.Fatal(w.Code, w.Body)
	}
	input["reason"] = "Service recovery"
	input["source"] = "purchased"
	if w := b.jsonCall(path, input, machine, "purchase"); w.Code != 422 {
		t.Fatal(w.Code, w.Body)
	}
	input["source"] = "promotional"
	b.exec("ALTER TABLE audit_records ADD CONSTRAINT reject_adjustment CHECK(action <> 'billing.balance.adjusted')")
	if w := b.jsonCall(path, input, machine, "audit-failure"); w.Code < 500 {
		t.Fatal(w.Code, w.Body)
	}
	b.exec("ALTER TABLE audit_records DROP CONSTRAINT reject_adjustment")
	for range 2 {
		if w := b.jsonCall(path, input, machine, "promo-idempotent"); w.Code != 201 {
			t.Fatal(w.Code, w.Body)
		}
	}
	delete(input, "expires_at")
	input["source"] = "adjusted"
	if w := b.jsonCall(path, input, machine, "promo-idempotent"); w.Code != 409 {
		t.Fatal(w.Code, w.Body)
	}
	if w := fundingAdmin(b, path, input, "admin-adjustment"); w.Code != 201 {
		t.Fatal(w.Code, w.Body)
	}
	b.exec(`UPDATE organization_memberships SET role='auditor' WHERE control_user_id=$1`, b.controlUser)
	if w := fundingAdmin(b, path, input, "auditor-adjustment"); w.Code != 403 {
		t.Fatal(w.Code, w.Body)
	}
	balance, err := (ledger.Service{App: b.app}).PrepaidBalance(t.Context(), a)
	if err != nil || balance.Available != 550 || len(balance.Lots) != 2 || balance.Lots[0].Source != ledger.Promotional || balance.Lots[0].ExpiresAt == nil || balance.Lots[1].Source != ledger.Adjusted {
		t.Fatal(balance, err)
	}
	var audits int
	if err = b.app.DB.QueryRow(t.Context(), `SELECT count(*) FROM audit_records r JOIN billing_ledger_entries e ON e.id=r.target_id
 WHERE r.action='billing.balance.adjusted' AND r.reason=e.reason AND r.actor_id::text=e.actor_id AND r.actor_type=e.actor_type`).Scan(&audits); err != nil || audits != 2 {
		t.Fatal(audits, err)
	}
}

func fundingProduct(b *billingReviewFixture, denomination, unit string) {
	b.t.Helper()
	pack := productControl(b, "POST", "", map[string]any{
		"name": "Pack", "key": "pack", "status": "active",
		"credit_balance": map[string]any{"denomination": denomination, "unit": unit, "precision": 2, "amount": "12.50"},
	}, 201)
	b.product = pack["id"].(string)
	b.exec(`UPDATE prices SET product_id=$2,mode='one_time',interval_count=NULL,interval_unit=NULL,checkout_config='{}' WHERE id=$1`, b.price, b.product)
}

func TestFundingRecharge(t *testing.T) {
	t.Run("checkout first", func(t *testing.T) { testFundingRecharge(t, true) })
	t.Run("payment first", func(t *testing.T) { testFundingRecharge(t, false) })
}

func testFundingRecharge(t *testing.T, checkoutFirst bool) {
	b, a := fundingAccount(t)
	ctx := database.Application(t.Context(), b.application)
	book := ledger.Service{App: b.httpApp}
	a.Unit, a.Denomination = "EUR", ledger.Currency
	if err := book.ConfigurePrepaid(ctx, a); err != nil {
		t.Fatal(err)
	}
	// Separate order with no provider attempt. Funding must never retry it.
	purchase := map[string]any{"merchant_id": a.MerchantID, "subject_type": "user", "subject_id": b.user, "currency": "EUR", "total_minor": 100,
		"lines": []any{map[string]any{"description": "Service", "unit": "item", "quantity": 1, "unit_amount_minor": 100, "currency_exponent": 2, "tax_behavior": "inclusive"}}}
	w := b.jsonCall("/billing/orders", purchase, b.machineToken(), "service-order")
	if w.Code != 409 || !strings.Contains(w.Body.String(), "insufficient_balance") {
		t.Fatal(w.Code, w.Body)
	}

	fundingProduct(b, "currency", "EUR")
	f := &stripeWebhookFixture{workspaceHTTPFixture: b.workspaceHTTPFixture, connection: b.provider, publicID: b.provider, secret: "fixture-webhook"}
	cipher, err := b.app.Vault.Encrypt([]byte(f.secret), "billing-provider:"+b.provider+":webhook")
	if err != nil {
		t.Fatal(err)
	}
	b.exec(`UPDATE provider_connections SET webhook_secret_ciphertext=$2 WHERE id=$1`, b.provider, cipher)
	var calls atomic.Int32
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		if r.URL.Path != "/v1/checkout/sessions" || r.FormValue("mode") != "payment" || r.FormValue("payment_intent_data[metadata][platform93_external_reference]") != "fund-1" {
			t.Errorf("unexpected provider request: %s", r.URL.Path)
		}
		return billingProviderJSON(map[string]string{"id": "cs_fund", "url": "https://checkout.stripe.com/test", "status": "open"}, 200), nil
	})
	token := b.accessToken(false)
	body := b.checkoutBody(false)
	path := "/billing/recharges"
	for _, kind := range []string{"user", "workspace"} {
		foreign := b.checkoutBody(false)
		foreign["subject_type"], foreign["subject_id"] = kind, uuid.NewString()
		foreign["external_reference"] = "denied-" + kind
		if denied := b.jsonCall(path, foreign, token, "foreign-"+kind); denied.Code != 403 || calls.Load() != 0 {
			t.Fatalf("unauthorized %s recharge: %d %s", kind, denied.Code, denied.Body)
		}
	}
	if w = b.jsonCall(path, body, token, "missing-ref"); w.Code != 422 {
		t.Fatal(w.Code, w.Body)
	}
	body["external_reference"] = "fund-1"
	if w = b.jsonCall(path, body, token, ""); w.Code != 400 {
		t.Fatal(w.Code, w.Body)
	}
	b.exec(`UPDATE billing_profiles SET default_strategy='direct',permitted_strategies='{direct}' WHERE subject_id=$1`, b.user)
	if w = b.jsonCall(path, body, token, "prepaid-disabled"); w.Code != 409 {
		t.Fatal(w.Code, w.Body)
	}
	if w = b.jsonCall("/billing/checkout-sessions", body, token, "wrong-route"); w.Code != 422 {
		t.Fatal(w.Code, w.Body)
	}
	b.exec(`UPDATE billing_profiles SET default_strategy='prepaid',permitted_strategies='{prepaid}' WHERE subject_id=$1`, b.user)
	if w = b.jsonCall("/billing/checkout-sessions", body, token, "ordinary-attempt"); w.Code != 409 {
		t.Fatal(w.Code, w.Body)
	}
	w = b.jsonCall(path, body, token, "explicit-funding")
	var checkout struct{ ID string }
	if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &checkout) != nil || checkout.ID == "" {
		t.Fatal(w.Code, w.Body)
	}
	if w = b.jsonCall(path, body, token, "explicit-funding"); w.Code != 201 {
		t.Fatal(w.Code, w.Body)
	}
	if w = b.jsonCall(path, body, token, "other-funding"); w.Code != 409 {
		t.Fatal(w.Code, w.Body)
	}
	b.exec(`UPDATE products SET credit_balance=jsonb_set(credit_balance,'{amount}','"999"') WHERE id=$1`, b.product)
	metadata := map[string]any{"platform93_application_id": b.application, "platform93_checkout_id": checkout.ID, "platform93_external_reference": "fund-1"}
	session := map[string]any{"id": "cs_fund", "payment_status": "paid", "payment_intent": "pi_fund", "metadata": metadata}
	if checkoutFirst {
		if w = f.deliver("evt_completed", "checkout.session.completed", session); w.Code != 200 {
			t.Fatal(w.Code, w.Body)
		}
	}
	intent := map[string]any{"id": "pi_fund", "customer": "cus_user", "metadata": metadata, "currency": "eur", "capture_method": "automatic_async", "amount": 1000, "amount_received": 0}
	for kind, status := range map[string]string{"processing": "processing", "payment_failed": "requires_payment_method"} {
		intent["status"] = status
		if w = f.deliver("evt_"+kind, "payment_intent."+kind, intent); w.Code != 200 {
			t.Fatal(w.Code, w.Body)
		}
	}
	intent["status"], intent["amount_received"] = "succeeded", 1000
	if w = f.deliver("evt_inconsistent", "payment_intent.payment_failed", intent); w.Code != 422 {
		t.Fatal(w.Code, w.Body)
	}
	const success = "payment_intent.succeeded"
	metadata["platform93_external_reference"] = "wrong"
	if w = f.deliver("evt_wrong", success, intent); w.Code != 422 {
		t.Fatal(w.Code, w.Body)
	}
	metadata["platform93_external_reference"] = "fund-1"
	invalid := map[string]any{"currency": "usd", "amount": 1000.5, "amount_received": 999, "capture_method": "manual", "customer": "cus_workspace"}
	if checkoutFirst {
		invalid["id"] = "pi_wrong"
	}
	for k, v := range invalid {
		saved := intent[k]
		intent[k] = v
		if w = f.deliver("evt_bad_"+k, success, intent); w.Code != 422 {
			t.Fatal(k, w.Code, w.Body)
		}
		intent[k] = saved
	}
	// The signed session already pinned the intent; a later reconciliation
	// can use that ID and the original reference even without the checkout tag.
	if checkoutFirst {
		delete(metadata, "platform93_checkout_id")
	}
	b.exec(`ALTER TABLE billing_ledger_entries ADD CONSTRAINT fail_post CHECK(kind<>'prepaid_credit')`)
	if w = f.deliver("evt_recover", success, intent); w.Code != 500 {
		t.Fatal(w.Code, w.Body)
	}
	balance, err := book.PrepaidBalance(ctx, a)
	if err != nil || balance.Available != 0 || len(balance.Lots) != 0 {
		t.Fatal(balance, err)
	}
	b.exec("ALTER TABLE billing_ledger_entries DROP CONSTRAINT fail_post")
	results := make(chan *httptest.ResponseRecorder, 12)
	for i := range cap(results) {
		go func() {
			id := "evt_recover"
			if i%2 == 0 {
				id = fmt.Sprintf("evt_repeat_%d", i)
			}
			results <- f.deliver(id, success, intent)
		}()
	}
	for range cap(results) {
		if w := <-results; w.Code != 200 {
			t.Errorf("%d %s", w.Code, w.Body)
		}
	}
	if w = f.deliver("evt_completed_again", "checkout.session.completed", session); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	rawIntent, err := json.Marshal(intent)
	if err != nil {
		t.Fatal(err)
	}
	if err = b.s.normalizeStripePayment(ctx, b.application, b.provider, decodeMap(rawIntent)); err != nil {
		t.Fatal(err)
	}
	balance, err = book.PrepaidBalance(ctx, a)
	if err != nil || balance.Available != 1250 || len(balance.Lots) != 1 || balance.Lots[0].Source != ledger.Purchased {
		t.Fatal(balance, err)
	}
	var valid bool
	err = b.app.DB.QueryRow(ctx, `SELECT o.purpose='recharge' AND o.settled_attempt_id=$1 AND o.provider_intent_id='pi_fund'
 AND e.attempt_id=$1 AND e.order_id=o.id AND e.external_reference='fund-1'
 AND NOT EXISTS(SELECT FROM entitlement_grants) AND (SELECT count(*) FROM billing_ledger_entries)=1
 AND (SELECT count(*) FROM billing_orders)=1 AND (SELECT count(*) FROM checkout_sessions)=1
 FROM billing_orders o JOIN billing_ledger_entries e ON e.id=o.fulfillment_source_id WHERE o.purpose='recharge'`, checkout.ID).Scan(&valid)
	if err != nil || !valid || calls.Load() != 1 {
		t.Fatalf("unexpected fulfillment or retry: %v %v %d", valid, err, calls.Load())
	}
	w = b.jsonCall("/billing/orders", purchase, b.machineToken(), "new-purchase")
	var approved struct{ ID uuid.UUID }
	if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &approved) != nil {
		t.Fatal(w.Code, w.Body)
	}
	spend := ledger.PrepaidCommand{Account: a, Action: ledger.Spend, Amount: "1", OrderID: approved.ID, AttemptID: uuid.New(), ActorType: "user", ActorID: b.user, Reason: "Purchase", ExternalReference: "consumption", IdempotencyKey: "new-purchase"}
	if _, err = book.ApplyPrepaid(ctx, spend); err != nil {
		t.Fatal(err)
	}
	balance, err = book.PrepaidBalance(ctx, a)
	if err != nil || balance.Available != 1150 {
		t.Fatal(balance, err)
	}
}
