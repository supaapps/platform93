package httpapi

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/google/uuid"
)

func TestPaymentOnlyRecurringOrder(t *testing.T) {
	for _, first := range []string{"checkout", "subscription"} {
		t.Run(first+"_first", func(t *testing.T) {
			b := newBillingReviewFixture(t)
			orderInput(b) // Bind the buyer's billing profile to a seller.
			b.product = productControl(b, "POST", "", map[string]any{
				"name": "Support", "key": "support", "status": "active", "fulfillment_mode": "payment_only",
			}, 201)["id"].(string)
			b.price = b.capturePrice(map[string]any{
				"key": "support-monthly", "mode": "recurring", "interval_unit": "month", "interval_count": 1,
				"amount_minor": 1000, "currency": "EUR",
			}, 201)
			b.exec(`INSERT INTO provider_mappings(application_id,provider_connection_id,object_type,internal_id,provider_id)
 VALUES($1,$2,'price',$3,'price_support')`, b.application, b.provider, b.price)
			hook := &stripeWebhookFixture{workspaceHTTPFixture: b.workspaceHTTPFixture, connection: b.provider, publicID: b.provider, secret: "fixture-webhook"}
			cipher, err := b.app.Vault.Encrypt([]byte(hook.secret), "billing-provider:"+b.provider+":webhook")
			if err != nil {
				t.Fatal(err)
			}
			b.exec("UPDATE provider_connections SET webhook_secret_ciphertext=$1 WHERE id=$2", cipher, b.provider)
			checkoutMeta, subscriptionMeta := map[string]string{}, map[string]string{}
			http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path != "/v1/checkout/sessions" || r.FormValue("mode") != "subscription" || r.FormValue("line_items[0][price]") != "price_support" {
					t.Errorf("unexpected provider request: %s %s", r.Method, r.URL.Path)
				}
				for _, key := range []string{"platform93_application_id", "platform93_checkout_id"} {
					checkoutMeta[key] = r.FormValue("metadata[" + key + "]")
					subscriptionMeta[key] = r.FormValue("subscription_data[metadata][" + key + "]")
				}
				return billingProviderJSON(map[string]string{"id": "cs_support", "url": "https://checkout.stripe.test/support", "status": "open"}, 200), nil
			})
			w := b.jsonCall("/billing/checkout-sessions", b.checkoutBody(false), b.accessToken(false), "support-checkout")
			var session struct{ ID string }
			if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &session) != nil || session.ID == "" {
				t.Fatal(w.Code, w.Body)
			}
			var orderID string
			if err := b.app.DB.QueryRow(t.Context(), `SELECT o.id FROM checkout_sessions c
 JOIN billing_orders o ON o.id=c.order_id AND o.application_id=c.application_id
 JOIN billing_snapshots s ON s.id=o.snapshot_id AND s.application_id=o.application_id
 WHERE c.id=$1 AND s.lines#>>'{0,mode}'='recurring' AND s.lines#>>'{0,fulfillment_mode}'='payment_only'`, session.ID).Scan(&orderID); err != nil {
				t.Fatal(err)
			}
			token := b.machineToken()
			check := func(paid, subscribed bool) {
				t.Helper()
				order := b.profileCall("GET", "/billing/orders/"+orderID, token, nil, 200)
				status, settlement := "open", "pending"
				var attempt any
				if paid {
					status, settlement, attempt = "completed", "settled", session.ID
				}
				if order["status"] != status || order["settlement_status"] != settlement || order["settled_attempt_id"] != attempt ||
					order["fulfillment_status"] != "not_required" || order["fulfillment_source_id"] != nil {
					t.Fatalf("paid=%t subscribed=%t: %v", paid, subscribed, order)
				}
				var ok bool
				err := b.app.DB.QueryRow(t.Context(), `SELECT
 (SELECT count(*) FROM subscriptions WHERE application_id=$1) = CASE WHEN $2 THEN 1 ELSE 0 END
 AND (NOT $2 OR EXISTS(SELECT FROM subscriptions WHERE application_id=$1 AND price_id=$3 AND status='active' AND provider_subscription_id='sub_fixture'))
 AND NOT EXISTS(SELECT FROM entitlement_grants WHERE application_id=$1)`, b.application, subscribed, b.price).Scan(&ok)
				if err != nil || !ok {
					t.Fatalf("unexpected subscription or grant: paid=%t subscribed=%t: %v", paid, subscribed, err)
				}
			}
			checkout := map[string]any{"id": "cs_support", "mode": "subscription", "subscription": "sub_fixture", "payment_status": "paid", "metadata": checkoutMeta}
			subscription := b.subscription(session.ID, "active", false)
			subscription["metadata"] = subscriptionMeta
			delete(subscription, "canceled_at")
			delete(subscription, "trial_end")
			firstStripeListObject(subscription["items"])["price"] = "price_support"
			send := func(kind string, obj map[string]any) {
				t.Helper()
				if w := hook.deliver("evt_"+uuid.NewString(), kind, obj); w.Code != 200 {
					t.Fatal(kind, w.Code, w.Body)
				}
			}
			check(false, false)
			if first == "subscription" {
				send("customer.subscription.created", subscription)
				check(false, true)
				send("checkout.session.completed", checkout)
			} else {
				send("checkout.session.completed", checkout)
				check(true, false)
				send("customer.subscription.created", subscription)
			}
			check(true, true)
			// New event IDs exercise normalization, not just receipt deduplication.
			send("checkout.session.completed", checkout)
			send("customer.subscription.updated", subscription)
			check(true, true)
		})
	}
}

func TestPaymentOnlyCustomCheckoutLines(t *testing.T) {
	b, api, in := customFixture(t)
	token, err := api.MachineAccessToken(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if err := json.Unmarshal(data, &body); err != nil {
		t.Fatal(err)
	}
	line := body["lines"].([]any)[1].(map[string]any)
	for key, value := range map[string]any{
		"product_id": b.product, "price_id": b.price, "fulfillment_mode": "entitlement",
		"entitlement_config": map[string]any{"access": true},
	} {
		line[key] = value
		if w := b.jsonCall(customPath, body, token, "reject-"+key); w.Code != 400 {
			t.Fatalf("unexpected result for %s: %d %s", key, w.Code, w.Body)
		}
		delete(line, key)
	}
	cardState(t, b, "NOT EXISTS(SELECT FROM billing_orders) AND NOT EXISTS(SELECT FROM billing_snapshots)")
	p := customProvider{tax: 80, method: "card"}
	p.install(t)
	out, err := api.CreateCustomCheckout(t.Context(), in, "service-checkout")
	if err != nil {
		t.Fatal(err)
	}
	var safe bool
	err = b.app.DB.QueryRow(t.Context(), `SELECT o.policy_snapshot->>'source'='custom_checkout'
 AND s.entitlement_terms IS NULL AND jsonb_array_length(s.lines)=$2
 AND NOT EXISTS(SELECT FROM jsonb_array_elements(s.lines) line
 WHERE line->>'fulfillment_mode' IS DISTINCT FROM 'payment_only' OR line ?| ARRAY['product_id','price_id','entitlement_config'])
 FROM billing_orders o JOIN billing_snapshots s ON s.id=o.snapshot_id AND s.application_id=o.application_id
 WHERE o.id=$1`, out.OrderID, len(in.Lines)).Scan(&safe)
	if err != nil || !safe {
		t.Fatalf("custom checkout did not freeze exclusively payment-only lines: %v", err)
	}
}
