package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/supaapps/platform93/sdk/go/client"
)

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
