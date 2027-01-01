package httpapi

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/pressly/goose/v3"
)

func productControl(b *billingReviewFixture, method, suffix string, input any, want int) map[string]any {
	b.t.Helper()
	body, _ := json.Marshal(input)
	req := httptest.NewRequest(method, "/v1/control/applications/"+b.application+"/products"+suffix, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", b.app.PublicURL)
	req.AddCookie(&http.Cookie{Name: "p93_control_access", Value: b.controlToken})
	w := httptest.NewRecorder()
	b.router.ServeHTTP(w, req)
	if w.Code != want {
		b.t.Fatal(w.Code, w.Body)
	}
	var out map[string]any
	if want < 300 && w.Body.Len() > 0 {
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			b.t.Fatal(err)
		}
	}
	return out
}

func TestFulfillmentCatalog(t *testing.T) {
	b := newBillingReviewFixture(t)
	if got := productControl(b, "GET", "/"+b.product, nil, 200)["fulfillment_mode"]; got != "entitlement" {
		t.Fatal(got)
	}
	for _, mode := range []string{"unknown", "credit_balance"} {
		productControl(b, "POST", "", map[string]any{"key": "invalid", "name": "Invalid", "fulfillment_mode": mode}, 422)
	}
	out := productControl(b, "POST", "", map[string]any{"key": "service", "name": "Service", "fulfillment_mode": "payment_only", "status": "active"}, 201)
	if out["fulfillment_mode"] != "payment_only" {
		t.Fatal(out)
	}
	b.product = out["id"].(string)
	productControl(b, "PATCH", "/"+b.product, map[string]any{"fulfillment_mode": "entitlement"}, 422)
	productControl(b, "PATCH", "/"+b.product, map[string]any{"entitlement_config": map[string]any{"access": true}}, 422)
	b.capturePrice(map[string]any{"key": "invalid", "mode": "local", "currency": "EUR", "amount_minor": 1000, "validity_seconds": 3600}, 422)
	if _, err := b.app.DB.Exec(t.Context(), "UPDATE products SET fulfillment_mode='entitlement' WHERE id=$1", b.product); err == nil {
		t.Fatal("mutable product mode")
	}
	if _, err := b.app.DB.Exec(t.Context(), "UPDATE products SET credit_balance='{}' WHERE id=$1", b.product); err == nil {
		t.Fatal("service converted to a top-up")
	}
	if _, err := b.app.DB.Exec(t.Context(), "INSERT INTO entitlement_grants(application_id,subject_type,subject_id,product_id,source_type,starts_at) VALUES($1,'user',$2,$3,'manual',now())", b.application, b.user, b.product); err == nil {
		t.Fatal("service granted access")
	}
	pack := map[string]any{"key": "credits", "name": "Credits", "status": "active", "fulfillment_mode": "payment_only",
		"credit_balance": map[string]any{"denomination": "service", "unit": "CALLS", "precision": 2, "amount": "12.50"}}
	productControl(b, "POST", "", pack, 422)
	delete(pack, "fulfillment_mode")
	out = productControl(b, "POST", "", pack, 201)
	if out["fulfillment_mode"] != "credit_balance" {
		t.Fatal(out)
	}
	b.product = out["id"].(string)
	b.capturePrice(map[string]any{"key": "invalid", "mode": "one_time", "currency": "EUR", "amount_minor": 1000, "capture_method": "manual"}, 422)
	if _, err := b.app.DB.Exec(t.Context(), "INSERT INTO prices(application_id,product_id,key,mode,amount_minor,currency,capture_method) VALUES($1,$2,'topup','one_time',1000,'EUR','manual')", b.application, b.product); err == nil {
		t.Fatal("manual credit top-up accepted")
	}
	cardState(t, b, `NOT public.eligible_entitlement_line('[{"description":"service","quantity":1,"fulfillment_mode":"payment_only"}]',gen_random_uuid())`)
}

func TestFulfillmentTrial(t *testing.T) {
	b := newBillingReviewFixture(t)
	checkout := uuid.NewString()
	b.exec(`INSERT INTO checkout_sessions(id,application_id,subject_type,subject_id,price_id,provider_connection_id,status,policy_snapshot,success_uri,cancel_uri)
 VALUES($1,$2,'user',$3,$4,$5,'completed','{"trial_period_days":7}','https://client.example.test/callback','https://client.example.test/callback')`, checkout, b.application, b.user, b.price, b.provider)
	trial := b.subscription(checkout, "trialing", false)
	trial["trial_end"] = time.Now().Add(time.Hour).Unix()
	for range 2 {
		if err := b.s.normalizeStripeSubscription(t.Context(), b.application, b.provider, trial); err != nil {
			t.Fatal(err)
		}
	}
	cardState(t, b, "(SELECT count(*) FROM entitlement_grants WHERE source_type='subscription' AND revoked_at IS NULL)=1")
}

func TestFulfillmentPaymentReadFailure(t *testing.T) {
	b := newBillingReviewFixture(t)
	path := "payments/" + uuid.NewString()
	b.customerAdmin("GET", "payments/not-a-uuid", nil, 404)
	b.customerAdmin("GET", path, nil, 404)
	b.exec("ALTER FUNCTION public.eligible_entitlement_line(jsonb,uuid) RENAME TO unavailable_for_test")
	b.customerAdmin("GET", path, nil, 503)
}

func TestFulfillmentCheckout(t *testing.T) {
	for _, tc := range []struct {
		name                                            string
		service, manual, partial, fulfill, lateCheckout bool
	}{
		{"automatic_access", false, false, false, false, false},
		{"automatic_service", true, false, false, false, false},
		{"manual_service", true, true, false, false, false},
		{"partial_service", true, true, true, false, true},
		{"full_collection", false, true, false, false, false},
		{"partial_collection", false, true, true, false, true},
		{"full_grant", false, true, false, true, true},
		{"partial_grant", false, true, true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBillingReviewFixture(t)
			seller := orderInput(b).MerchantID
			independent := uuid.NewString()
			b.exec("INSERT INTO entitlement_grants(id,application_id,subject_type,subject_id,product_id,source_type,starts_at) VALUES($1,$2,'user',$3,$4,'manual',now())", independent, b.application, b.user, b.product)
			mode := "entitlement"
			if tc.service {
				mode = "payment_only"
				b.product = productControl(b, "POST", "", map[string]any{"name": "Consulting", "key": "consulting", "status": "active", "fulfillment_mode": mode}, 201)["id"].(string)
			}
			price := map[string]any{"key": "card", "mode": "one_time", "amount_minor": 1000, "currency": "EUR"}
			if !tc.service {
				price["entitlement_config"] = map[string]any{"tier": "complete"}
			}
			if tc.manual {
				price["capture_method"] = "manual"
				price["allow_partial_capture"] = true
			}
			id := b.capturePrice(price, 201)
			if !tc.service {
				b.exec(`WITH f AS (INSERT INTO features(application_id,key,name,value_type) VALUES($1,'units','Units','quantity') RETURNING id)
 INSERT INTO price_features(price_id,feature_id,quantity_value) SELECT $2,id,40 FROM f`, b.application, id)
			}
			b.exec(`INSERT INTO provider_mappings(application_id,provider_connection_id,object_type,internal_id,provider_id) VALUES($1,$2,'price',$3,'price_service')`, b.application, b.provider, id)
			f := &stripeWebhookFixture{workspaceHTTPFixture: b.workspaceHTTPFixture, connection: b.provider, publicID: b.provider, secret: "fixture-webhook"}
			cipher, err := b.app.Vault.Encrypt([]byte(f.secret), "billing-provider:"+b.provider+":webhook")
			if err != nil {
				t.Fatal(err)
			}
			b.exec("UPDATE provider_connections SET webhook_secret_ciphertext=$1 WHERE id=$2", cipher, b.provider)
			http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path != "/v1/checkout/sessions" {
					t.Error("unexpected provider call")
				}
				return billingProviderJSON(map[string]string{"id": "cs_paid", "url": "https://checkout.stripe.com/paid", "status": "open"}, 200), nil
			})
			input := b.checkoutBody(false)
			input["price_id"] = id
			w := b.jsonCall("/billing/checkout-sessions", input, b.accessToken(false), "fulfillment-checkout")
			var session struct {
				ID string `json:"id"`
			}
			if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &session) != nil {
				t.Fatal(w.Code, w.Body)
			}
			var frozen string
			if err = b.app.DB.QueryRow(t.Context(), "SELECT lines#>>'{0,fulfillment_mode}' FROM billing_snapshots WHERE source_id=$1", session.ID).Scan(&frozen); err != nil || frozen != mode {
				t.Fatal(frozen, err)
			}
			if !tc.service {
				b.exec("UPDATE price_features SET quantity_value=1 WHERE price_id=$1", id)
				b.exec(`UPDATE prices SET entitlement_config='{"tier":"changed"}' WHERE id=$1`, id)
			}
			meta := map[string]string{"platform93_application_id": b.application, "platform93_checkout_id": session.ID}
			checkout := map[string]any{"id": "cs_paid", "payment_status": "paid", "payment_intent": "pi_hold", "metadata": meta}
			send := func(event string, obj map[string]any) {
				t.Helper()
				if w := f.deliver("evt_"+uuid.NewString(), event, obj); w.Code != 200 {
					t.Fatal(event, w.Code, w.Body)
				}
			}
			amount := 1000
			if tc.partial {
				amount = 750
			}
			intent := map[string]any{"id": "pi_hold", "currency": "eur", "customer": "cus_user", "metadata": meta, "amount": 1000, "amount_capturable": 0, "amount_received": 1000, "status": "succeeded", "payment_method_types": []string{"card"}}
			var reader string
			if !tc.manual {
				reader = b.machineToken()
				send("payment_intent.succeeded", intent)
				send("checkout.session.completed", checkout)
			} else {
				intent["status"], intent["amount_received"], intent["amount_capturable"] = "requires_capture", 0, 1000
				intent["latest_charge"], intent["capture_method"] = expandedCard(time.Now().Add(time.Hour).Unix()), "manual"
				send("payment_intent.amount_capturable_updated", intent)
				if !tc.lateCheckout {
					send("checkout.session.completed", checkout)
				}
				cardState(t, b, "NOT EXISTS(SELECT FROM entitlement_grants WHERE source_type='one_time')")
				var payment string
				if err = b.app.DB.QueryRow(t.Context(), "SELECT id FROM payments WHERE checkout_session_id=$1", session.ID).Scan(&payment); err != nil {
					t.Fatal(err)
				}
				detail := b.customerAdmin("GET", "payments/"+payment, nil, 200)
				if detail["fulfillment_mode"] != mode || detail["fulfillment_eligible"] == tc.service {
					t.Fatal(detail)
				}
				token := paymentTokens(b)("billing/payments/capture", "billing/payments/fulfill", "billing/read")
				reader = token
				request := map[string]any{"reason": "Delivered"}
				if tc.partial {
					request["amount_minor"] = amount
				}
				call := func(want int) {
					t.Helper()
					if w := b.jsonCall("/billing/payments/"+payment+"/capture", request, token, "capture-card"); w.Code != want {
						t.Fatal(w.Code, w.Body)
					}
				}
				if tc.service {
					request["fulfillEntitlement"] = true
					call(409)
					delete(request, "fulfillEntitlement")
				}
				if tc.fulfill {
					request["fulfillEntitlement"] = true
				}
				posts := 0
				http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
					if r.Method == "POST" {
						posts++
						cardState(t, b, "NOT EXISTS(SELECT FROM entitlement_grants WHERE source_type='one_time')")
						intent["status"], intent["amount_capturable"], intent["amount_received"] = "succeeded", 0, amount
					}
					return billingProviderJSON(intent, 200), nil
				})
				call(200)
				call(200)
				if posts != 1 {
					t.Fatal(posts)
				}
				if tc.lateCheckout {
					cardState(t, b, "NOT EXISTS(SELECT FROM entitlement_grants WHERE source_type='one_time')")
				}
				var paid int
				if err = b.app.DB.QueryRow(t.Context(), `SELECT amount FROM billing_ledger_entries WHERE kind='payment' AND from_account='stripe_clearing' AND to_account='revenue'`).Scan(&paid); err != nil || paid != amount {
					t.Fatal(paid, err)
				}
			}
			send("checkout.session.completed", checkout)
			send("payment_intent.succeeded", intent)
			send("checkout.session.completed", checkout)
			cardState(t, b, `NOT EXISTS(SELECT FROM billing_ledger_entries WHERE kind='charge' OR to_account='postpaid_receivable')
 AND EXISTS(SELECT FROM entitlement_grants WHERE source_type='manual' AND revoked_at IS NULL)
 AND NOT EXISTS(SELECT FROM entitlement_grant_actions)`)
			path := "/subjects/user/" + b.user + "/billing/ledger?merchant_id=" + seller + "&unit=EUR&kind="
			if items := b.profileCall("GET", path+"charge", reader, nil, 200)["items"].([]any); len(items) != 0 {
				t.Fatal("paid checkout exported as unpaid charge", items)
			}
			if tc.manual {
				items := b.profileCall("GET", path+"payment", reader, nil, 200)["items"].([]any)
				if len(items) != 1 || items[0].(map[string]any)["amount"] != strconv.Itoa(amount) {
					t.Fatal("wrong payment history", items)
				}
			}
			var result map[string]any
			if err = b.app.DB.QueryRow(t.Context(), orderSelect, b.application).Scan(&result); err != nil {
				t.Fatal(err)
			}
			if result["settlement_status"] != "settled" || result["status"] != "completed" {
				t.Fatal(result)
			}
			if !tc.service && (!tc.manual || tc.fulfill) {
				cardState(t, b, `(SELECT count(*) FROM entitlement_grants WHERE source_type='one_time')=1 AND
 EXISTS(SELECT FROM entitlement_grants WHERE source_type='one_time' AND feature_values='{"units":40}' AND configuration='{"tier":"complete"}')`)
				if result["fulfillment_status"] != "fulfilled" {
					t.Fatal(result)
				}
			} else {
				cardState(t, b, "NOT EXISTS(SELECT FROM entitlement_grants WHERE source_type='one_time')")
				if result["fulfillment_status"] != "not_required" {
					t.Fatal(result)
				}
			}
		})
	}
}

func TestFulfillmentMigration(t *testing.T) {
	b := newBillingReviewFixture(t)
	db, err := sql.Open("pgx", b.app.DB.Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = goose.DownTo(db, ".", 41); err != nil {
		t.Fatal(err)
	}
	b.exec(`INSERT INTO products(application_id,key,name,credit_balance) VALUES($1,'credits','Credits',
 '{"denomination":"service","unit":"CALLS","precision":2,"amount":"12.50"}')`, b.application)
	if err = goose.Up(db, "."); err != nil {
		t.Fatal(err)
	}
	cardState(t, b, `(SELECT fulfillment_mode FROM products WHERE credit_balance IS NULL)='entitlement'
 AND (SELECT fulfillment_mode FROM products WHERE credit_balance IS NOT NULL)='credit_balance'
 AND NOT public.eligible_entitlement_line('[{"quantity":1,"mode":"one_time","product_id":"product","price_id":"00000000-0000-0000-0000-000000000001","credit_balance":{}}]',
 '00000000-0000-0000-0000-000000000001')`)
	productControl(b, "POST", "", map[string]any{"key": "service", "name": "Service", "fulfillment_mode": "payment_only"}, 201)
	if err = goose.DownTo(db, ".", 43); err == nil || !strings.Contains(err.Error(), "cannot discard frozen fulfillment terms") {
		t.Fatal("discarded product mode")
	}
}
