package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/supaapps/platform93/internal/kernel"
	"github.com/supaapps/platform93/sdk/go/client"
)

func paymentRead(t *testing.T, b *billingReviewFixture, token, suffix string, want int) map[string]any {
	t.Helper()
	w := b.call("GET", "/v1/applications/"+b.application+"/billing/payments"+suffix, nil, token, "192.0.2.1")
	var result map[string]any
	if w.Code != want || json.Unmarshal(w.Body.Bytes(), &result) != nil {
		t.Fatal(w.Code, w.Body)
	}
	return result
}

func TestPaymentHistoryLegacyDetail(t *testing.T) {
	exerciseManualCapture(t, false, func(b *billingReviewFixture, id string, _ map[string]any, _ *stripeWebhookFixture) {
		legacy := kernel.NewID().String()
		b.exec(`INSERT INTO payments(id,application_id,provider_connection_id,provider_payment_id,status,amount_minor,currency)
 SELECT $1,application_id,provider_connection_id,'pi_legacy','processing',100,'EUR' FROM payments WHERE id=$2`, legacy, id)
		for _, payment := range []string{id, legacy} {
			// Freeze the historical row shape without requiring future columns to be public.
			var previous map[string]any
			if err := b.app.DB.QueryRow(t.Context(), `SELECT to_jsonb(p) FROM (
 SELECT id,application_id,provider_connection_id,provider_payment_id,provider_customer_id,provider_invoice_id,
 billing_customer_id,checkout_session_id,invoice_id,status,amount_minor,amount_received_minor,currency,
 payment_method_type,failure_code,failure_message,created_at,updated_at,external_reference,funding_charge_id,
 authorization_snapshot_id,authorized_minor,capturable_minor,captured_minor,capture_before,authorization_observed_at
 FROM payments WHERE id=$1) p`, payment).Scan(&previous); err != nil {
				t.Fatal(err)
			}
			detail := b.customerAdmin("GET", "payments/"+payment, nil, 200)
			for key, value := range previous {
				if got, ok := detail[key]; !ok || got != value {
					t.Errorf("%s: %s present=%v got %v, want %v", payment, key, ok, got, value)
				}
			}
			if payment == legacy && (detail["can_capture"] != false || detail["can_release"] != false || detail["authorization_status"] != nil) {
				t.Fatal(detail)
			}
		}
		rows := b.customerAdmin("GET", "payments", nil, 200)["items"].([]any)
		if len(rows) != 2 || rows[0].(map[string]any)["id"] != legacy {
			t.Fatal(rows)
		}
		for _, key := range []string{"authorization_snapshot_id", "authorized_minor", "capturable_minor", "captured_minor", "capture_before", "authorization_status", "funding_charge_id"} {
			if _, ok := rows[0].(map[string]any)[key]; ok {
				t.Errorf("unexpected list field %s", key)
			}
		}
		token := paymentTokens(b)("billing/read")
		if page := paymentRead(t, b, token, "", 200); len(page["items"].([]any)) != 1 {
			t.Fatal(page)
		}
		paymentRead(t, b, token, "/"+legacy, 404)
	})
}

func TestPaymentHistoryAccess(t *testing.T) {
	exerciseManualCapture(t, false, func(b *billingReviewFixture, id string, _ map[string]any, _ *stripeWebhookFixture) {
		issue := paymentTokens(b)
		read, delegated := issue("billing/read"), b.accessToken(true)
		for _, suffix := range []string{"", "/" + id} {
			row := paymentRead(t, b, read, suffix, 200)
			if suffix == "" {
				row = row["items"].([]any)[0].(map[string]any)
			}
			for _, key := range []string{"provider_customer_id", "provider_invoice_id", "funding_charge_id", "authorization_snapshot_id", "audit_history", "can_capture", "can_release", "can_capture_and_fulfill"} {
				if _, ok := row[key]; ok {
					t.Errorf("unexpected machine field %s", key)
				}
			}
			if p := paymentRead(t, b, delegated, suffix, 403); p["code"] != "machine_client_required" {
				t.Fatal(p)
			}
		}
		http.DefaultTransport = optionalCheckoutTransport(func(*http.Request) (*http.Response, error) {
			t.Error("unexpected provider call")
			return nil, context.Canceled
		})
		for _, action := range []string{"capture", "release"} {
			w := b.jsonCall("/billing/payments/"+id+"/"+action, map[string]string{"reason": "Requested"}, read, "read-only-"+action)
			if w.Code != 403 || !strings.Contains(w.Body.String(), "payment_authority_required") {
				t.Fatal(w.Code, w.Body)
			}
		}
		cardState(t, b, "NOT EXISTS(SELECT FROM payment_operations)")
		// Read is inherited from the machine role, not just requested scopes.
		b.exec("UPDATE roles SET permissions=ARRAY['billing:payments:capture'] WHERE application_id=$1 AND key='ops'", b.application)
		capture := issue("billing/payments/capture")
		for _, suffix := range []string{"", "/" + id} {
			if p := paymentRead(t, b, capture, suffix, 403); p["code"] != "application_permission_required" {
				t.Fatal(p)
			}
		}
		detail := func() map[string]any { return b.customerAdmin("GET", "payments/"+id, nil, 200) }
		if d := detail(); d["can_capture"] != true || len(d["audit_history"].([]any)) == 0 {
			t.Fatal(d)
		}
		b.exec("UPDATE provider_connections SET status='disabled' WHERE id IN (SELECT provider_connection_id FROM payments)")
		if d := detail(); d["can_capture"] != false || d["can_release"] != false {
			t.Fatal(d)
		}
		b.exec("UPDATE provider_connections SET status='active' WHERE id IN (SELECT provider_connection_id FROM payments)")
		b.exec("UPDATE organization_memberships SET role='auditor' WHERE control_user_id=$1", b.controlUser)
		if d := detail(); d["can_capture"] != false || d["can_capture_and_fulfill"] != false || d["can_release"] != false || len(d["audit_history"].([]any)) != 0 {
			t.Fatal(d)
		}
	})
}

func TestPaymentHistoryApplicationIsolation(t *testing.T) {
	exerciseManualCapture(t, false, func(b *billingReviewFixture, id string, _ map[string]any, _ *stripeWebhookFixture) {
		// Use a valid local machine and the same organization admin in a sibling app.
		// An authentication failure would not exercise the payment query.
		other, machine := uuid.NewString(), uuid.NewString()
		b.exec("INSERT INTO applications(id,organization_id,name,slug) SELECT $1,organization_id,'Other','other' FROM applications WHERE id=$2", other, b.application)
		b.exec(`INSERT INTO clients(id,application_id,client_id,name,client_type,allowed_grants,secret_digest)
 SELECT $1,$2,$1::uuid::text,'Reader','machine',ARRAY['client_credentials'],secret_digest FROM clients WHERE id=$3`, machine, other, b.client)
		b.application, b.client = other, machine
		read := paymentTokens(b)("billing/read")
		for _, suffix := range []string{"", "?q=" + id, "?subject_id=" + b.user} {
			for _, page := range []map[string]any{
				paymentRead(t, b, read, suffix, 200),
				b.customerAdmin("GET", "payments"+suffix, nil, 200),
			} {
				if len(page["items"].([]any)) != 0 || page["next_cursor"] != nil {
					t.Fatal(page)
				}
			}
		}
		if p := paymentRead(t, b, read, "/"+id, 404); p["code"] != "payment_not_found" {
			t.Fatal(p)
		}
		if p := b.customerAdmin("GET", "payments/"+id, nil, 404); p["code"] != "billing_resource_not_found" {
			t.Fatal(p)
		}
	})
}

func TestPaymentHistoryPagination(t *testing.T) {
	exerciseManualCapture(t, false, func(b *billingReviewFixture, id string, _ map[string]any, _ *stripeWebhookFixture) {
		second := kernel.NewID().String()
		b.exec(`INSERT INTO payments(id,application_id,provider_connection_id,provider_payment_id,checkout_session_id,status,
 amount_minor,currency,authorization_snapshot_id,authorized_minor,capturable_minor,captured_minor)
 SELECT $1,application_id,provider_connection_id,'pi_canceled',checkout_session_id,'canceled',
 amount_minor,currency,authorization_snapshot_id,authorized_minor,0,0 FROM payments WHERE id=$2`, second, id)
		token := paymentTokens(b)("billing/read")
		for _, list := range []func(string, int) map[string]any{
			func(q string, want int) map[string]any { return paymentRead(t, b, token, q, want) },
			func(q string, want int) map[string]any { return b.customerAdmin("GET", "payments"+q, nil, want) },
		} {
			for _, limit := range []string{"0", "200", "bad"} {
				if problem := list("?limit="+limit, 400); problem["code"] != "invalid_payment_search" {
					t.Fatal(problem)
				}
			}
			first := list("?limit=1", 200)
			if items := first["items"].([]any); len(items) != 1 || items[0].(map[string]any)["id"] != second || first["next_cursor"] != second {
				t.Fatal(first)
			}
			last := list("?limit=1&before="+first["next_cursor"].(string), 200)
			if items := last["items"].([]any); len(items) != 1 || items[0].(map[string]any)["id"] != id || last["next_cursor"] != nil {
				t.Fatal(last)
			}
		}
	})
}

func TestPaymentHistory(t *testing.T) {
	for _, scenario := range []string{"full", "partial", "released", "expired"} {
		t.Run(scenario, func(t *testing.T) {
			exerciseManualCapture(t, false, func(b *billingReviewFixture, id string, intent map[string]any, f *stripeWebhookFixture) {
				server := httptest.NewServer(b.router)
				defer server.Close()
				token := paymentTokens(b)("billing/read", "billing/payments/capture", "billing/payments/fulfill", "billing/payments/release")
				api := client.Client{BaseURL: server.URL, HTTPClient: server.Client(), ApplicationID: b.application, AccessToken: func(context.Context) (string, error) { return token, nil }}
				ctx := t.Context()
				page, err := api.ListPayments(ctx, client.PaymentSearch{Query: "purCH", Status: "authorized", SubjectType: "user", SubjectID: b.user, ExternalReference: "purchase", Limit: 1})
				if err != nil || len(page.Items) != 1 || page.Items[0].ID != id || page.Items[0].CaptureBefore == nil || page.Items[0].ExpiryAction != "release" || !page.Items[0].FulfillmentEligible {
					t.Fatal(page, err)
				}
				for _, filter := range []client.PaymentSearch{{Before: id}, {SubjectID: uuid.NewString()}, {SubjectType: "workspace"}, {ExternalReference: "other"}, {Status: "expired"}, {Query: "%"}} {
					if page, err := api.ListPayments(ctx, filter); err != nil || len(page.Items) != 0 {
						t.Fatal(filter, page, err)
					}
				}
				if _, err := api.ListPayments(ctx, client.PaymentSearch{Limit: 101}); err == nil {
					t.Fatal("unbounded search accepted")
				}
				if _, err := api.GetPayment(ctx, "pi_hold"); err == nil {
					t.Fatal("provider ID accepted")
				}
				detail := func() map[string]any { return b.customerAdmin("GET", "payments/"+id, nil, 200) }
				for _, missing := range []string{"not-a-payment", uuid.NewString()} {
					if problem := b.customerAdmin("GET", "payments/"+missing, nil, 404); problem["code"] != "billing_resource_not_found" {
						t.Fatal(problem)
					}
				}
				d := detail()
				if scenario == "full" {
					func() {
						b.exec("ALTER TABLE payment_lifecycle RENAME TO unavailable_lifecycle")
						defer b.exec("ALTER TABLE unavailable_lifecycle RENAME TO payment_lifecycle")
						if problem := b.customerAdmin("GET", "payments/"+id, nil, 503); problem["code"] != "billing_unavailable" {
							t.Fatal(problem)
						}
					}()
				}
				if d["can_capture"] != true || d["can_release"] != true || d["can_capture_and_fulfill"] != false || d["stripe_url"] != "https://dashboard.stripe.com/payments/pi_hold" {
					t.Fatal(d)
				}
				b.exec("UPDATE organization_memberships SET role='owner' WHERE control_user_id=$1", b.controlUser)
				if d = detail(); d["can_capture_and_fulfill"] != true {
					t.Fatal(d)
				}
				b.exec("UPDATE control_user_sessions SET authenticated_at=now()-interval '30 minutes'")
				if d = detail(); d["can_capture"] != false || d["can_release"] != false || d["can_capture_and_fulfill"] != false {
					t.Fatal(d)
				}
				posts := 0
				amount := int64(1000)
				if scenario == "partial" {
					amount = 750
				}
				if scenario == "released" || scenario == "expired" {
					amount = 0
				}
				http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
					if r.Method == "POST" {
						posts++
						intent["amount_received"], intent["amount_capturable"] = amount, 0
						if scenario == "released" {
							intent["status"] = "canceled"
						} else {
							intent["status"] = "succeeded"
						}
					}
					return billingProviderJSON(intent, 200), nil
				})
				expected := "captured"
				const reason = "Shipment confirmed"
				switch scenario {
				case "expired":
					expected = scenario
					intent["status"], intent["amount_capturable"], intent["canceled_at"] = "canceled", 0, 1900000001
					if w := f.deliver("evt_expired", "payment_intent.canceled", intent); w.Code != 200 {
						t.Fatal(w.Code, w.Body)
					}
				case "released":
					expected = scenario
					if result, err := api.ReleasePayment(ctx, id, client.ReleasePaymentRequest{Reason: reason}, "release-payment"); err != nil || result.ReleasedMinor != 1000 {
						t.Fatal(result, err)
					}
				default:
					in := client.CapturePaymentRequest{Reason: reason, Currency: "EUR"}
					if scenario == "partial" {
						in.AmountMinor = &amount
						in.FulfillEntitlement = true
					}
					for range 2 {
						if result, err := api.CapturePayment(ctx, id, in, "capture-payment"); err != nil || result.CapturedMinor != amount || result.ReleasedMinor != 1000-amount || result.FulfillEntitlement != in.FulfillEntitlement {
							t.Fatal(result, err)
						}
					}
				}
				if scenario != "expired" && posts != 1 {
					t.Fatal(posts)
				}
				cardState(t, b, `(SELECT count(*) FROM domain_events WHERE event_type LIKE 'payment.%') >= 2
 AND NOT EXISTS(SELECT FROM domain_events WHERE event_type LIKE 'payment.%' AND (
   data - ARRAY['payment_id','merchant_id','currency','authorized_minor','captured_minor','capture_before','reason'] <> '{}'::jsonb
   OR data::text ~ 'Shipment confirmed|pi_hold|cus_user|purchase'))`)
				actual, err := api.GetPayment(ctx, id)
				if err != nil || actual.AuthorizationStatus != expected || actual.CapturedMinor != amount || actual.ReleasedMinor != 1000-amount || actual.CapturableMinor != 0 || actual.CaptureBefore == nil || !actual.CaptureBefore.Equal(time.Unix(1900000000, 0)) {
					t.Fatal(actual, err)
				}
				history := b.customerAdmin("GET", "payments?subject_id="+b.user+"&subject_type=user&status="+expected, nil, 200)["items"].([]any)
				if len(history) != 1 || history[0].(map[string]any)["released_minor"] != float64(1000-amount) {
					t.Fatal(history)
				}
				d = detail()
				audit := d["audit_history"].([]any)
				if len(audit) < 2 || d["can_capture"] != false {
					t.Fatal(d)
				}
				if scenario != "expired" {
					count := 0
					for _, row := range audit {
						if row.(map[string]any)["reason"] == reason {
							count++
						}
					}
					if count != 1 {
						t.Fatal(audit)
					}
				}
				w := b.call("GET", "/v1/applications/"+b.application+"/billing/payments/"+id, nil, token, "192.0.2.1")
				for _, s := range []string{reason, "pi_hold", "cus_user", "actor_id", "stripe_url", "customer_name", "request_key", "secret"} {
					if w.Code != 200 || strings.Contains(w.Body.String(), s) {
						t.Fatal(s, w.Code, w.Body)
					}
				}
			})
		})
	}
}
