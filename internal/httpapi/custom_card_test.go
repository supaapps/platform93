package httpapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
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
	"github.com/supaapps/platform93/migrations"
	"github.com/supaapps/platform93/sdk/go/client"
)

func enableCustomCards(t *testing.T, b *billingReviewFixture) *stripeWebhookFixture {
	t.Helper()
	f := &stripeWebhookFixture{workspaceHTTPFixture: b.workspaceHTTPFixture, connection: b.provider, publicID: b.provider, secret: "fixture-webhook"}
	cipher, err := b.app.Vault.Encrypt([]byte(f.secret), "billing-provider:"+b.provider+":webhook")
	if err != nil {
		t.Fatal(err)
	}
	b.exec("UPDATE provider_connections SET webhook_secret_ciphertext=$1 WHERE id=$2", cipher, b.provider)
	b.exec("UPDATE custom_checkout_policies SET allow_manual_capture=true WHERE application_id=$1", b.application)
	return f
}

func TestCustomCardPolicy(t *testing.T) {
	b, api, in := customFixture(t)
	token, err := api.MachineAccessToken(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	check := func(want int) {
		t.Helper()
		w := b.jsonCall(customPath, in, token, uuid.NewString())
		if w.Code != want {
			t.Fatal(w.Code, w.Body)
		}
	}
	in.CaptureMethod = "manual"
	check(403)
	enableCustomCards(t, b)
	for _, method := range []string{"manual", "automatic"} {
		request := struct {
			client.CustomCheckoutCreate
			Fulfill bool `json:"fulfillEntitlement"`
		}{in, true}
		request.CaptureMethod = method
		if w := b.jsonCall(customPath, request, token, uuid.NewString()); w.Code != 400 {
			t.Fatalf("%s accepted a fulfillment field: %d %s", method, w.Code, w.Body)
		}
	}
	in.PaymentMethod = "sepa_debit"
	check(422)
	in.PaymentMethod = "card"
	in.AllowPartialCapture = true
	check(403)
	in.AllowPartialCapture = false
	in.AgreeToExpiryCapture = true
	check(403)
	in.CaptureMethod = "automatic"
	check(422)
	in.CaptureMethod = "manual"
	in.AgreeToExpiryCapture = false
	b.exec("UPDATE custom_checkout_policies SET maximum_minor=619")
	check(403)
	b.exec("UPDATE custom_checkout_policies SET maximum_minor=700,minimum_minor=621")
	check(403)
	cardState(t, b, "NOT EXISTS(SELECT FROM billing_orders)")
}

func TestCustomCardSessionExpiry(t *testing.T) {
	b, api, in := customFixture(t)
	f := enableCustomCards(t, b)
	in.CaptureMethod = "manual"
	p := customProvider{tax: 80, method: "card", manual: true}
	p.install(t)
	out, err := api.CreateCustomCheckout(t.Context(), in, "expire-session")
	if err != nil {
		t.Fatal(err)
	}
	meta := map[string]any{"platform93_application_id": b.application, "platform93_custom_attempt": uuid.NewString()}
	session := map[string]any{"id": out.ProviderSessionID, "metadata": meta, "customer": "cus_user", "mode": "payment", "currency": "eur", "amount_total": 620, "status": "open", "expires_at": time.Now().Add(-time.Minute).Unix()}
	expired := 0
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/checkout/sessions/cs_custom":
		case "POST /v1/checkout/sessions/cs_custom/expire":
			expired++
			session["status"] = "expired"
		default:
			t.Fatal("unexpected mutation", r.URL.Path)
		}
		return billingProviderJSON(session, 200), nil
	})
	cardSweep(t, b)
	if expired != 0 {
		t.Fatal("expired a mismatched session")
	}
	meta["platform93_custom_attempt"] = out.AttemptID
	cardSweep(t, b)
	cardSweep(t, b)
	if w := f.deliver("evt_expired", "checkout.session.expired", session); w.Code != 200 || expired != 1 {
		t.Fatal(w.Code, w.Body, expired)
	}
	cardState(t, b, `EXISTS(SELECT FROM checkout_sessions WHERE status='expired') AND EXISTS(SELECT FROM billing_route_attempts WHERE status='denied')
 AND NOT EXISTS(SELECT FROM payments) AND NOT EXISTS(SELECT FROM billing_ledger_entries) AND NOT EXISTS(SELECT FROM payment_operations)`)
}

func TestCustomCard(t *testing.T) {
	for _, scenario := range []string{"full", "partial", "release", "expiry", "scheduled", "elapsed", "timeout", "missing_webhook"} {
		t.Run(scenario, func(t *testing.T) {
			b, api, in := customFixture(t)
			f := enableCustomCards(t, b)
			b.exec("UPDATE custom_checkout_policies SET allow_partial_capture=true")
			b.customerAdmin("PUT", "payment-choices", map[string]any{"version": 0, "allowlist": []string{}, "default_expiry_action": "capture", "allow_capture_on_expiry": true}, 204)
			in.CaptureMethod = "manual"
			in.AllowPartialCapture = scenario == "partial"
			in.AgreeToExpiryCapture = scenario == "scheduled" || scenario == "elapsed"
			provider := customProvider{tax: 80, method: "card", manual: true}
			provider.install(t)
			out, err := api.CreateCustomCheckout(t.Context(), in, "create-card")
			if err != nil {
				t.Fatal(err)
			}
			if again, e := api.CreateCustomCheckout(t.Context(), in, "create-card"); e != nil || again != out || provider.calls.Load() != 1 {
				t.Fatal(again, e)
			}
			b.customerAdmin("PUT", "payment-choices", map[string]any{"version": 1, "allowlist": []string{}, "default_expiry_action": "release", "allow_capture_on_expiry": false}, 204)
			meta := map[string]any{"platform93_application_id": b.application, "platform93_custom_attempt": out.AttemptID}
			session := map[string]any{"id": "cs_custom", "mode": "payment", "currency": "eur", "amount_total": 620, "customer": "cus_user", "payment_intent": "pi_hold", "metadata": meta, "payment_status": "unpaid"}
			deadline := time.Now().Add(6 * time.Minute).Unix()
			if scenario == "elapsed" {
				deadline = time.Now().Add(-time.Minute).Unix()
			}
			intent := map[string]any{"id": "pi_hold", "status": "requires_capture", "capture_method": "manual", "customer": "cus_user", "amount": 620, "amount_capturable": 620, "amount_received": 0, "currency": "eur", "metadata": meta, "payment_method_types": []string{"card"}, "latest_charge": expandedCard(deadline)}
			send := func(id, kind string, obj map[string]any) {
				t.Helper()
				if w := f.deliver(id, kind, obj); w.Code != 200 {
					t.Fatal(kind, w.Code, w.Body)
				}
			}
			if scenario != "missing_webhook" {
				if scenario == "full" {
					if w := f.raw([]byte("{}"), time.Now(), false); w.Code != 400 {
						t.Fatal("unsigned receipt", w.Code)
					}
					for field, value := range map[string]any{"customer": "cus_workspace", "amount": 621, "payment_method_types": []string{"sepa_debit"}, "capture_method": "automatic", "amount_capturable": 620.5} {
						original := intent[field]
						intent[field] = value
						f.deliver("evt_wrong_"+field, capturableEvent, intent)
						intent[field] = original
						cardState(t, b, "NOT EXISTS(SELECT FROM payments) AND NOT EXISTS(SELECT FROM payment_lifecycle)")
					}
					for _, change := range []string{"custom_customer_id='cus_other'", "provider_session_id='cs_other'", "policy_snapshot='{}'", "application_id=gen_random_uuid()"} {
						if _, err = b.app.DB.Exec(t.Context(), "UPDATE checkout_sessions SET "+change); err == nil {
							t.Fatal("mutable custom binding", change)
						}
					}
				}
				send("evt_hold", capturableEvent, intent)
				send("evt_hold", capturableEvent, intent)
			}
			send("evt_session", "checkout.session.completed", session)
			posts, taxes := 0, 0
			amount := 620
			if scenario == "partial" {
				amount = 400
			}
			cancel := scenario == "release" || scenario == "expiry"
			http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
				if r.Method == "GET" && r.URL.Path == "/v1/payment_intents/pi_hold" {
					return billingProviderJSON(intent, 200), nil
				}
				if r.URL.Path == "/v1/tax/transactions/create_from_calculation" {
					taxes++
					if r.FormValue("reference") != out.OrderID || r.FormValue("calculation") != "taxcalc_test" || r.Header.Get("Idempotency-Key") != "custom:"+out.AttemptID+":tax/transactions/create_from_calculation" {
						t.Error("wrong tax transaction")
					}
					return billingProviderJSON(map[string]string{"id": "tax_final"}, 200), nil
				}
				posts++
				if !strings.HasPrefix(r.Header.Get("Idempotency-Key"), "payment-operation:") {
					t.Error("wrong operation key")
				}
				if cancel {
					if r.URL.Path != "/v1/payment_intents/pi_hold/cancel" {
						t.Error("unexpected capture")
					}
					intent["status"] = "canceled"
				} else {
					if r.URL.Path != "/v1/payment_intents/pi_hold/capture" || r.FormValue("amount_to_capture") != strconv.Itoa(amount) || r.FormValue("final_capture") != "true" {
						t.Error("wrong capture")
					}
					intent["status"], intent["amount_received"] = "succeeded", amount
				}
				intent["amount_capturable"] = 0
				if scenario == "timeout" {
					return nil, context.DeadlineExceeded
				}
				return billingProviderJSON(intent, 200), nil
			})
			if scenario == "missing_webhook" {
				cardSweep(t, b)
			}
			var id string
			if err = b.app.DB.QueryRow(t.Context(), "SELECT id FROM payments WHERE status='requires_capture' AND capturable_minor=620").Scan(&id); err != nil {
				t.Fatal(err)
			}
			cardState(t, b, `EXISTS(SELECT FROM checkout_sessions c
 JOIN billing_orders o ON o.application_id=c.application_id AND o.id=c.order_id
 JOIN billing_snapshots s ON s.application_id=o.application_id AND s.id=o.snapshot_id
 WHERE c.custom_attempt_id IS NOT NULL AND c.price_id IS NULL AND s.entitlement_terms IS NULL
 AND NOT public.eligible_entitlement_line(s.lines,c.price_id)
 AND NOT EXISTS(SELECT FROM jsonb_array_elements(s.lines) l WHERE l->>'fulfillment_mode' IS DISTINCT FROM 'payment_only'))`)
			token := paymentTokens(b)("billing/read", "billing/payments/capture", "billing/payments/release", "billing/payments/fulfill")
			b.exec("UPDATE organization_memberships SET role='owner' WHERE control_user_id=$1", b.controlUser)
			detail := b.customerAdmin("GET", "payments/"+id, nil, 200)
			if detail["can_capture"] != (scenario != "elapsed") || detail["can_release"] != (scenario != "elapsed") ||
				detail["can_capture_and_fulfill"] != false || detail["fulfillment_eligible"] != false || detail["fulfillment_mode"] != "payment_only" {
				t.Fatal("unexpected custom card controls", detail)
			}
			reader := client.Client{BaseURL: api.BaseURL, HTTPClient: api.HTTPClient, ApplicationID: b.application,
				AccessToken: func(context.Context) (string, error) { return token, nil }}
			payment, err := reader.GetPayment(t.Context(), id)
			if err != nil || payment.ID != id || payment.PriceID != nil || payment.FulfillmentEligible || payment.FulfillmentMode != "payment_only" {
				t.Fatal(payment, err)
			}
			check := func(action string, body any, key string, want int) {
				t.Helper()
				if w := b.jsonCall("/billing/payments/"+id+"/"+action, body, token, key); w.Code != want {
					t.Fatal(w.Code, w.Body)
				}
			}
			check("capture", map[string]any{"reason": "forbidden", "fulfillEntitlement": true}, "no-grant", 409)
			if scenario == "partial" {
				check("capture", map[string]any{"reason": "forbidden", "amount_minor": amount, "fulfillEntitlement": true}, "no-partial-grant", 409)
			}
			cardState(t, b, "NOT EXISTS(SELECT FROM payment_operations) AND NOT EXISTS(SELECT FROM entitlement_grants)")
			check("capture", map[string]any{"reason": "excess", "amount_minor": 621}, "too-much", 409)
			check("capture", map[string]any{"reason": "minimum", "amount_minor": 99}, "too-small", 409)
			if scenario != "partial" {
				check("capture", map[string]any{"reason": "partial", "amount_minor": 400}, "no-partial", 409)
			}
			if posts != 0 {
				t.Fatal("moved money before approval")
			}
			if scenario == "elapsed" {
				cardSweep(t, b)
				if posts != 0 {
					t.Fatal("expired mutation")
				}
				cardState(t, b, "EXISTS(SELECT FROM payment_lifecycle WHERE event_type='payment.action_required')")
				intent["status"], intent["amount_capturable"], intent["canceled_at"] = "canceled", 0, deadline+1
				send("evt_expired", "payment_intent.canceled", intent)
				cardState(t, b, "EXISTS(SELECT FROM payment_lifecycle WHERE event_type='payment.authorization_expired') AND NOT EXISTS(SELECT FROM billing_ledger_entries)")
				return
			}
			switch scenario {
			case "expiry", "scheduled":
				cardSweep(t, b)
			case "release":
				check("release", map[string]string{"reason": "withdrawn"}, "release-card", 200)
			default:
				body := map[string]any{"reason": "approved", "amount_minor": amount}
				if scenario == "timeout" {
					check("capture", body, "capture-card", 503)
					cardSweep(t, b)
				}
				check("capture", body, "capture-card", 200)
				check("capture", body, "capture-card", 200)
				body["fulfillEntitlement"] = true
				check("capture", body, "capture-card", 409)
			}
			if posts != 1 {
				t.Fatal("dispatch count", posts)
			}
			send("evt_terminal", "payment_intent."+intent["status"].(string), intent)
			send("evt_terminal", "payment_intent."+intent["status"].(string), intent)
			check("capture", map[string]any{"reason": "second"}, "second-card", 409)
			cardSweep(t, b)
			cardSweep(t, b)
			wantTax := 1
			if cancel || amount != 620 {
				wantTax = 0
			}
			if posts != 1 || taxes != wantTax {
				t.Fatal(posts, taxes)
			}
			cardState(t, b, `NOT EXISTS(SELECT FROM entitlement_grants) AND NOT EXISTS(SELECT FROM billing_ledger_entries WHERE kind<>'payment')
 AND NOT EXISTS(SELECT FROM payment_lifecycle GROUP BY event_type HAVING count(*)>1)
 AND (SELECT count(*) FROM payment_operations WHERE completed_at IS NOT NULL AND NOT fulfill_entitlement)=1`)
			if b.httpApp.DB.Pool != b.app.DB.Pool {
				var n int
				if err = b.httpApp.DB.QueryRow(database.Application(t.Context(), uuid.NewString()), "SELECT count(*) FROM checkout_sessions WHERE custom_attempt_id IS NOT NULL").Scan(&n); err != nil || n != 0 {
					t.Fatal(n, err)
				}
			}
			if cancel {
				cardState(t, b, "NOT EXISTS(SELECT FROM billing_ledger_entries) AND EXISTS(SELECT FROM billing_route_attempts WHERE status='denied')")
				return
			}
			cardState(t, b, "(SELECT sum(amount) FROM billing_ledger_entries)="+strconv.Itoa(amount))
			w := b.call("GET", "/v1/applications/"+b.application+"/billing/orders/"+out.OrderID, nil, token, "192.0.2.1")
			var history struct {
				Captured int `json:"captured_minor"`
				Lines    []struct {
					Reference   string
					Description string
				}
				Settlement  string `json:"settlement_status"`
				Fulfillment string `json:"fulfillment_status"`
			}
			taxStatus := "recorded"
			if scenario == "partial" {
				taxStatus = "review_required"
			}
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &history) != nil || history.Captured != amount || len(history.Lines) != 2 || history.Lines[0].Reference != "line-one" || history.Lines[1].Description != "Setup" || history.Settlement != "settled" || history.Fulfillment != "not_required" || !strings.Contains(w.Body.String(), taxStatus) {
				t.Fatal(w.Code, w.Body)
			}
		})
	}
}

func TestPublishedSDKCustomCheckout(t *testing.T) {
	dir := os.Getenv("PLATFORM93_PUBLISHED_SDK_DIR")
	if dir == "" {
		t.Skip("requires published SDK")
	}
	b, api, in := customFixture(t)
	token, err := api.MachineAccessToken(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	p := customProvider{tax: 80, method: "card"}
	p.install(t)
	// Start the listener after installing the transport. An external Node
	// process doesn't synchronize the handler goroutine with this test.
	server := httptest.NewServer(b.router)
	defer server.Close()
	body, _ := json.Marshal(in)
	cmd := exec.CommandContext(t.Context(), "node", "--input-type=module", "-e", `
import assert from "node:assert/strict";
import {Platform93Client} from "@supaapps/platform93-sdk";
const client=new Platform93Client({baseUrl:process.env.BASE,accessToken:()=>process.env.TOKEN});
const body=JSON.parse(process.env.BODY);
assert.equal(body.capture_method,undefined);
const post=()=>client.request("POST","/v1/applications/"+process.env.APP+"/billing/custom-checkouts",body,{idempotencyKey:"immediate-retry"});
const result=await post();
assert.equal(result.provider_session_id,"cs_custom");
assert.deepEqual(await post(),result);
`)
	cmd.Dir = dir
	cmd.Env = []string{"BASE=" + server.URL, "APP=" + api.ApplicationID, "TOKEN=" + token, "BODY=" + string(body)}
	if output, err := cmd.CombinedOutput(); err != nil || p.calls.Load() != 1 {
		t.Fatal(err, string(output), p.calls.Load())
	}
}

func TestCustomCardMigration(t *testing.T) {
	b, api, in := customFixture(t)
	db, err := sql.Open("pgx", b.app.DB.Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	provider, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = provider.ApplyVersion(t.Context(), 48, false); err != nil {
		t.Fatal(err)
	}
	if _, err = provider.ApplyVersion(t.Context(), 48, true); err != nil {
		t.Fatal(err)
	}
	cardState(t, b, "NOT EXISTS(SELECT FROM custom_checkout_policies WHERE allow_manual_capture OR allow_partial_capture)")
	assertFence := func() {
		t.Helper()
		if _, err := provider.ApplyVersion(t.Context(), 48, false); err == nil || !strings.Contains(err.Error(), "cannot discard custom card history or configuration") {
			t.Fatalf("expected custom card history fence, got %v", err)
		}
	}
	enableCustomCards(t, b)
	assertFence()
	p := customProvider{tax: 80, method: "card", manual: true}
	p.install(t)
	in.CaptureMethod = "manual"
	if _, err := api.CreateCustomCheckout(t.Context(), in, "history-fence"); err != nil {
		t.Fatal(err)
	}
	b.exec("UPDATE custom_checkout_policies SET allow_manual_capture=false")
	assertFence()
}
