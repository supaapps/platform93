package httpapi

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/supaapps/platform93/internal/database"
)

func TestCustomCardTaxReview(t *testing.T) {
	for _, tc := range []struct {
		name, age, reason string
		amount            int
	}{
		{"inside", "19 hours 59 minutes", "", 620},
		{"cutoff", "20 hours", "window_elapsed", 620},
		{"partial", "1 minute", "partial_capture", 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, api, in := customFixture(t)
			f := enableCustomCards(t, b)
			b.exec("UPDATE organization_memberships SET role='owner' WHERE control_user_id=$1", b.controlUser)
			b.exec("UPDATE custom_checkout_policies SET allow_partial_capture=true")
			in.CaptureMethod, in.AllowPartialCapture = "manual", true
			provider := customProvider{tax: 80, method: "card", manual: true}
			provider.install(t)
			out, err := api.CreateCustomCheckout(t.Context(), in, "tax-window")
			if err != nil {
				t.Fatal(err)
			}
			// Age the event at insertion without bypassing lifecycle immutability.
			b.exec("ALTER TABLE payment_lifecycle ALTER COLUMN created_at SET DEFAULT clock_timestamp()-interval '" + tc.age + "'")
			intent := map[string]any{
				"id": "pi_hold", "status": "succeeded", "capture_method": "manual", "customer": "cus_user",
				"amount": 620, "amount_received": tc.amount, "amount_capturable": 0, "currency": "eur",
				"payment_method_types": []string{"card"}, "latest_charge": expandedCard(time.Now().Add(time.Hour).Unix()),
				"metadata": map[string]any{"platform93_application_id": b.application, "platform93_custom_attempt": out.AttemptID},
			}
			if w := f.deliver("evt_capture", "payment_intent.succeeded", intent); w.Code != 200 {
				t.Fatal(w.Code, w.Body)
			}
			token := paymentTokens(b)("billing/read")
			check := func(want string) {
				t.Helper()
				admin := b.customerAdmin("GET", "orders/"+out.OrderID, nil, 200)
				order := b.profileCall("GET", "/billing/orders/"+out.OrderID, token, nil, 200)
				if admin["tax_recording"] != want || order["tax_recording"] != want {
					t.Fatal(want, admin["tax_recording"], order["tax_recording"])
				}
			}
			want := "review_required"
			if tc.reason == "" {
				want = "pending"
			}
			check(want)
			queue := func(app string) string {
				t.Helper()
				var reason string
				err := b.httpApp.DB.QueryRow(database.Application(t.Context(), app),
					"SELECT coalesce((SELECT reason FROM custom_card_tax_review WHERE order_id=$1),'')", out.OrderID).Scan(&reason)
				if err != nil {
					t.Fatal(err)
				}
				return reason
			}
			if got := queue(b.application); got != tc.reason {
				t.Fatalf("review reason before worker: %q, want %q", got, tc.reason)
			}
			if b.httpApp.DB.Pool != b.app.DB.Pool && queue(uuid.NewString()) != "" {
				t.Fatal("foreign tax review visible")
			}
			calls := 0
			http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.URL.Path != "/v1/tax/transactions/create_from_calculation" || r.FormValue("reference") != out.OrderID {
					t.Error("unexpected provider request", r.URL.Path)
				}
				if calls == 2 {
					return billingProviderJSON(map[string]string{"id": "tax_confirmed"}, 200), nil
				}
				return nil, context.DeadlineExceeded
			})
			before := taxUnconfirmedCount(t)
			cardSweep(t, b)
			check(want)
			wantCalls := 0
			if tc.reason == "" {
				wantCalls = 1
				cardState(t, b, "EXISTS(SELECT FROM checkout_sessions WHERE card_check_result='unconfirmed')")
			}
			if calls != wantCalls || taxUnconfirmedCount(t)-before != float64(wantCalls) {
				t.Fatalf("unexpected recording attempts or metric: %d calls", calls)
			}
			switch tc.name {
			case "inside":
				// Provider accepted the retry but the local write affected no rows.
				b.exec("CREATE RULE skip_tax_update AS ON UPDATE TO custom_checkouts DO INSTEAD NOTHING")
				cardSweep(t, b)
				if calls != 2 || taxUnconfirmedCount(t)-before != 2 {
					t.Fatal("lost persistence was not signaled")
				}
			case "cutoff":
				// A worker may already have claimed the session before the cutoff.
				s := Server{app: b.httpApp}
				if err := s.reconcileCheckout(database.Application(t.Context(), b.application), b.application, out.AttemptID); err != nil {
					t.Fatal(err)
				}
				if calls != 0 {
					t.Fatal("late worker dispatched tax request")
				}
			}
			check(want)
			cardState(t, b, "NOT EXISTS(SELECT FROM checkout_sessions WHERE card_check_result='tax_recorded')")
			cardState(t, b, "EXISTS(SELECT FROM custom_checkouts WHERE paid AND tax_transaction_id IS NULL) AND (SELECT count(*) FROM billing_ledger_entries)=1")
		})
	}
}

func taxUnconfirmedCount(t *testing.T) float64 {
	t.Helper()
	families, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() == "platform93_custom_card_tax_unconfirmed_total" {
			return family.Metric[0].GetCounter().GetValue()
		}
	}
	t.Fatal("missing tax recording counter")
	return 0
}
