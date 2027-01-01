package httpapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/pressly/goose/v3"
	"github.com/supaapps/platform93/internal/database"
)

func cardSweep(t *testing.T, b *billingReviewFixture) {
	t.Helper()
	b.exec("UPDATE checkout_sessions SET card_check_after=now()")
	if err := RunCardReconciliation(database.Installation(t.Context()), b.httpApp); err != nil {
		t.Fatal(err)
	}
}

func expandedCard(deadline int64) map[string]any {
	return map[string]any{"id": "ch_hold", "payment_intent": "pi_hold", "payment_method_details": map[string]any{"type": "card", "card": map[string]any{"capture_before": deadline}}}
}

func cardState(t *testing.T, b *billingReviewFixture, query string) {
	t.Helper()
	var ok bool
	if err := b.app.DB.QueryRow(t.Context(), "SELECT "+query).Scan(&ok); err != nil || !ok {
		t.Fatal(query, err)
	}
}

func TestCardReconciliationSchedule(t *testing.T) {
	for _, scenario := range []string{"release", "capture", "inherited", "stale", "missing", "elapsed", "timeout", "declined", "ambiguous", "interrupted", "changed_before_dispatch", "wrong_subject", "fractional", "retry"} {
		t.Run(scenario, func(t *testing.T) {
			deadline := time.Now().Add(6 * time.Minute).Unix()
			if scenario == "elapsed" {
				deadline = time.Now().Add(-time.Minute).Unix()
			}
			policy := "capture"
			if scenario == "release" || scenario == "inherited" {
				policy = scenario
			}
			exerciseCard(t, false, policy, deadline, func(b *billingReviewFixture, id string, intent map[string]any, f *stripeWebhookFixture) {
				intent["latest_charge"] = expandedCard(deadline)
				switch scenario {
				case "release":
					b.customerAdmin("PUT", "payment-choices", map[string]any{"version": 0, "allowlist": []string{}, "default_expiry_action": "capture", "allow_capture_on_expiry": true}, 204)
				case "capture":
					b.customerAdmin("PUT", "payment-choices", map[string]any{"version": 1, "allowlist": []string{}, "default_expiry_action": "release", "allow_capture_on_expiry": false}, 204)
				case "ambiguous":
					intent["status"] = "processing"
				case "stale":
					intent["latest_charge"] = expandedCard(deadline + 60)
				case "missing":
					intent["latest_charge"] = nil
				case "wrong_subject":
					intent["metadata"].(map[string]any)["platform93_subject_id"] = uuid.NewString()
				case "fractional":
					nestedValue(intent["latest_charge"], "payment_method_details", "card").(map[string]any)["capture_before"] = float64(deadline) + 0.5
				case "interrupted":
					b.exec("ALTER TABLE payment_lifecycle ADD CONSTRAINT interrupt CHECK(event_type<>'payment.captured') NOT VALID")
				}
				reads, posts := 0, 0
				http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
					if r.Method == "GET" {
						reads++
						if r.URL.Query().Get("expand[]") != "latest_charge" {
							t.Error("missing provider cutoff read")
						}
						if scenario == "changed_before_dispatch" && reads > 1 {
							intent["latest_charge"] = nil
						}
						return billingProviderJSON(intent, 200), nil
					}
					posts++
					key := uuid.NewSHA1(uuid.NameSpaceURL, []byte("card-expiry:"+b.application+":"+id))
					if reads < 2*posts || r.Header.Get("Idempotency-Key") != "payment-operation:"+key.String() {
						t.Error("missing preflight or key")
					}
					if scenario == "retry" && posts == 1 {
						return nil, context.DeadlineExceeded
					}
					if scenario == "release" {
						if r.URL.Path != "/v1/payment_intents/pi_hold/cancel" {
							t.Error("unexpected release path")
						}
						intent["status"], intent["amount_capturable"] = "canceled", 0
					} else {
						if scenario == "declined" {
							return billingProviderJSON(map[string]string{}, 402), nil
						}
						if r.URL.Path != "/v1/payment_intents/pi_hold/capture" || r.ParseForm() != nil || r.Form.Get("amount_to_capture") != "1000" {
							t.Error("unexpected scheduled capture")
						}
						intent["status"], intent["amount_received"], intent["amount_capturable"] = "succeeded", 1000, 0
						if scenario == "timeout" {
							return nil, context.DeadlineExceeded
						}
					}
					return billingProviderJSON(intent, 200), nil
				})
				cardSweep(t, b)
				if scenario == "retry" {
					b.exec("UPDATE payment_operations SET lease_until=now()")
				}
				if scenario == "interrupted" || scenario == "timeout" {
					cardState(t, b, `NOT EXISTS(SELECT FROM billing_ledger_entries) AND NOT EXISTS(SELECT FROM domain_events WHERE event_type='payment.captured')
 AND EXISTS(SELECT FROM payment_operations WHERE completed_at IS NULL AND dispatched_at IS NOT NULL)`)
					if scenario == "interrupted" {
						b.exec("ALTER TABLE payment_lifecycle DROP CONSTRAINT interrupt")
					}
				}
				cardSweep(t, b)
				cardState(t, b, `NOT EXISTS(SELECT FROM entitlement_grants) AND
 NOT EXISTS(SELECT FROM domain_events e WHERE e.event_type LIKE 'payment.%' GROUP BY e.event_type HAVING count(*)>1)
 AND NOT EXISTS(SELECT FROM payment_lifecycle l LEFT JOIN outbox o ON o.event_id=l.event_id WHERE o.event_id IS NULL)
 AND (SELECT count(*) FROM payment_lifecycle WHERE event_type='payment.authorized')=1`)
				switch scenario {
				case "capture", "timeout", "interrupted", "retry":
					if scenario == "retry" && posts != 2 || scenario != "retry" && posts != 1 {
						t.Fatal(posts)
					}
					cardState(t, b, `(SELECT count(*) FROM billing_ledger_entries)=1 AND EXISTS(
 SELECT FROM billing_ledger_entries e JOIN payment_lifecycle l ON l.entry_id=e.id AND l.application_id=e.application_id
 JOIN payments p ON p.id=l.payment_id JOIN billing_snapshots s ON s.id=p.authorization_snapshot_id
 WHERE e.kind='payment' AND e.amount=1000 AND e.unit='EUR' AND e.merchant_id::text=s.seller->>'merchant_id'
 AND p.captured_minor=e.amount AND p.capturable_minor=0 AND l.event_type='payment.captured')
 AND EXISTS(SELECT FROM payment_lifecycle WHERE event_type='payment.authorization_expiring')`)
				case "release":
					if posts != 1 {
						t.Fatal(posts)
					}
					cardState(t, b, `NOT EXISTS(SELECT FROM billing_ledger_entries) AND EXISTS(SELECT FROM payment_lifecycle WHERE event_type='payment.authorization_released')`)
				case "declined":
					if posts != 1 {
						t.Fatal(posts)
					}
					cardState(t, b, `EXISTS(SELECT FROM payment_lifecycle WHERE event_type='payment.capture_failed') AND NOT EXISTS(SELECT FROM billing_ledger_entries)`)
				default:
					if posts != 0 {
						t.Fatal("speculative mutation", posts)
					}
					cardState(t, b, `NOT EXISTS(SELECT FROM billing_ledger_entries) AND EXISTS(SELECT FROM payment_lifecycle WHERE event_type='payment.action_required')`)
				}
				if b.httpApp.DB.Pool != b.app.DB.Pool {
					var n int
					if err := b.httpApp.DB.QueryRow(database.Application(t.Context(), uuid.NewString()), "SELECT count(*) FROM payment_lifecycle").Scan(&n); err != nil || n != 0 {
						t.Fatal(n, err)
					}
				}
			})
		})
	}
}

func TestCardReconciliationRequiresSeller(t *testing.T) {
	b := newBillingReviewFixture(t)
	price := b.capturePrice(map[string]any{"key": "manual", "mode": "one_time", "currency": "EUR", "amount_minor": 1000, "capture_method": "manual"}, 201)
	b.exec(`INSERT INTO provider_mappings(application_id,provider_connection_id,object_type,internal_id,provider_id) VALUES($1,$2,'price',$3,'price_manual')`, b.application, b.provider, price)
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		t.Fatal("provider contacted without seller")
		return nil, context.Canceled
	})
	input := b.checkoutBody(false)
	input["price_id"] = price
	w := b.jsonCall("/billing/checkout-sessions", input, b.accessToken(false), "no-seller")
	var problem struct{ Code string }
	if w.Code != 409 || json.Unmarshal(w.Body.Bytes(), &problem) != nil || problem.Code != "seller_required" {
		t.Fatal(w.Code, w.Body)
	}
	cardState(t, b, "NOT EXISTS(SELECT FROM checkout_sessions) AND NOT EXISTS(SELECT FROM billing_orders)")
}

func TestCardReconciliationCanceledPoll(t *testing.T) {
	deadline := time.Now().Add(5 * time.Minute).Unix()
	exerciseCard(t, false, "capture", deadline, func(b *billingReviewFixture, id string, intent map[string]any, f *stripeWebhookFixture) {
		ctx, cancel := context.WithCancel(database.Application(t.Context(), b.application))
		defer cancel()
		http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
			cancel()
			return nil, context.Canceled
		})
		s := &Server{app: b.httpApp}
		if err := s.reconcileCheckout(ctx, b.application, metadataString(intent, "platform93_checkout_id")); err != nil {
			t.Fatal(err)
		}
		cardState(t, b, `(SELECT card_check_result FROM checkout_sessions)='unconfirmed'
 AND EXISTS(SELECT FROM payment_lifecycle WHERE event_type='payment.action_required')
 AND NOT EXISTS(SELECT FROM payment_operations)`)
	})
}

func TestCardReconciliationRace(t *testing.T) {
	deadline := time.Now().Add(5 * time.Minute).Unix()
	exerciseCard(t, false, "capture", deadline, func(b *billingReviewFixture, id string, intent map[string]any, f *stripeWebhookFixture) {
		token := paymentTokens(b)("billing/payments/release")
		intent["latest_charge"] = expandedCard(deadline)
		started, finish := make(chan struct{}), make(chan struct{})
		posts := 0
		http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
			if r.Method == "POST" {
				posts++
				close(started)
				select {
				case <-finish:
				case <-time.After(5 * time.Second):
					return nil, context.DeadlineExceeded
				}
				intent["status"], intent["amount_received"], intent["amount_capturable"] = "succeeded", 1000, 0
			}
			return billingProviderJSON(intent, 200), nil
		})
		done := make(chan error, 1)
		go func() { done <- RunCardReconciliation(database.Installation(t.Context()), b.httpApp) }()
		select {
		case err := <-done:
			t.Fatal("no dispatch", err)
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("timeout")
		}
		w := b.jsonCall("/billing/payments/"+id+"/release", map[string]string{"reason": "cancel"}, token, "cancel-again")
		close(finish)
		if err := <-done; err != nil || w.Code != 409 || posts != 1 {
			t.Fatal(err, w.Code, posts)
		}
		cardState(t, b, "(SELECT count(*) FROM payment_operations)=1 AND (SELECT count(*) FROM billing_ledger_entries)=1")
	})
}

func TestCardReconciliationSignedEvents(t *testing.T) {
	for _, terminal := range []string{"succeeded", "canceled"} {
		t.Run(terminal, func(t *testing.T) {
			deadline := time.Now().Add(3 * time.Minute).Unix()
			exerciseCard(t, false, "release", deadline, func(b *billingReviewFixture, id string, intent map[string]any, f *stripeWebhookFixture) {
				send := func(event, kind string) {
					t.Helper()
					if w := f.deliver(event, "payment_intent."+kind, intent); w.Code != 200 {
						t.Fatal(w.Code, w.Body)
					}
				}
				intent["latest_charge"] = expandedCard(deadline)
				intent["status"] = "requires_action"
				send("evt_action", "requires_action")
				cardState(t, b, `EXISTS(SELECT FROM payment_lifecycle WHERE event_type='payment.action_required') AND NOT EXISTS(SELECT FROM payment_lifecycle WHERE event_type='payment.capture_failed')`)
				intent["status"], intent["amount_capturable"] = "requires_payment_method", 0
				send("evt_fail", "payment_failed")
				intent["status"] = terminal
				if terminal == "succeeded" {
					intent["amount_received"] = 750
				} else {
					intent["canceled_at"] = deadline + 1
				}
				delete(intent, "amount_capturable")
				f.deliver("evt_incomplete_terminal", "payment_intent."+terminal, intent)
				cardState(t, b, `(SELECT status FROM payments)='requires_capture' AND NOT EXISTS(SELECT FROM billing_ledger_entries)`)
				intent["amount_capturable"] = 0
				send("evt_final", terminal)
				send("evt_final", terminal)
				send("evt_reordered", terminal)
				intent["status"], intent["amount_received"], intent["amount_capturable"] = "requires_capture", 0, 1000
				send("evt_old", "amount_capturable_updated")
				cardState(t, b, `(SELECT count(*) FROM payment_lifecycle WHERE event_type='payment.capture_failed')=1 AND
 (SELECT count(*) FROM payment_lifecycle WHERE event_type='payment.action_required')=1 AND (SELECT capturable_minor FROM payments)=0`)
				if terminal == "succeeded" {
					cardState(t, b, `(SELECT count(*) FROM payment_lifecycle WHERE event_type='payment.captured')=1 AND (SELECT sum(amount) FROM billing_ledger_entries)=750`)
				} else {
					cardState(t, b, `(SELECT count(*) FROM payment_lifecycle WHERE event_type='payment.authorization_expired')=1 AND NOT EXISTS(SELECT FROM billing_ledger_entries)`)
				}
			})
		})
	}
}

func TestCardReconciliationMissingReceipt(t *testing.T) {
	deadline := time.Now().Add(time.Hour).Unix()
	m := newManualCheckoutWithPolicy(t, "capture", deadline)
	session := map[string]any{"id": "cs_hold", "payment_status": "unpaid", "payment_intent": "pi_hold", "metadata": m.intent["metadata"]}
	if w := m.f.deliver("evt_session_only", "checkout.session.completed", session); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	m.intent["latest_charge"] = nil
	m.intent["amount_capturable"] = 1000
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || r.URL.Path != "/v1/payment_intents/pi_hold" {
			t.Fatal("unexpected mutation", r.URL.Path)
		}
		return billingProviderJSON(m.intent, 200), nil
	})
	cardSweep(t, m.b)
	cardSweep(t, m.b)
	cardState(t, m.b, `EXISTS(SELECT FROM payments WHERE status='requires_capture' AND authorized_minor=1000 AND capturable_minor=0 AND capture_before IS NULL)
 AND (SELECT count(*) FROM payment_lifecycle WHERE event_type='payment.action_required')=1
 AND NOT EXISTS(SELECT FROM payment_operations)`)
	m.intent["latest_charge"] = expandedCard(deadline)
	cardSweep(t, m.b)
	cardState(t, m.b, `EXISTS(SELECT FROM payments WHERE capturable_minor=1000 AND capture_before IS NOT NULL)
 AND (SELECT count(*) FROM payment_lifecycle WHERE event_type='payment.authorized')=1
 AND NOT EXISTS(SELECT FROM billing_ledger_entries)`)
}

func TestCardReconciliationOpenSession(t *testing.T) {
	b := newBillingReviewFixture(t)
	orderInput(b)
	price := b.capturePrice(map[string]any{"key": "manual", "mode": "one_time", "currency": "EUR", "amount_minor": 1000, "capture_method": "manual"}, 201)
	b.exec(`INSERT INTO provider_mappings(application_id,provider_connection_id,object_type,internal_id,provider_id) VALUES($1,$2,'price',$3,'price_open')`, b.application, b.provider, price)
	expires := time.Now().Add(time.Hour).Unix()
	expired := 0
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/checkout/sessions":
			return billingProviderJSON(map[string]string{"id": "cs_open", "url": "https://checkout.stripe.com/open", "status": "open"}, 200), nil
		case "GET /v1/checkout/sessions/cs_open":
			return billingProviderJSON(map[string]any{"id": "cs_open", "expires_at": expires, "status": "open"}, 200), nil
		case "POST /v1/checkout/sessions/cs_open/expire":
			expired++
			return billingProviderJSON(map[string]string{"id": "cs_open", "status": "expired"}, 200), nil
		default:
			t.Error("unexpected provider request")
			return nil, context.Canceled
		}
	})
	input := b.checkoutBody(false)
	input["price_id"] = price
	if w := b.jsonCall("/billing/checkout-sessions", input, b.accessToken(false), "manual-open"); w.Code != 201 {
		t.Fatal(w.Code, w.Body)
	}
	cardSweep(t, b)
	if expired != 0 {
		t.Fatal("expired before cutoff")
	}
	expires = time.Now().Add(-time.Minute).Unix()
	cardSweep(t, b)
	cardSweep(t, b)
	if expired != 1 {
		t.Fatal(expired)
	}
	cardState(t, b, `(SELECT status FROM checkout_sessions)='expired' AND NOT EXISTS(SELECT FROM billing_ledger_entries) AND NOT EXISTS(SELECT FROM payment_operations)`)
}

func TestCardReconciliationOlderReceipt(t *testing.T) {
	deadline := time.Now().Add(time.Hour).Unix()
	exerciseCard(t, false, "release", deadline, func(b *billingReviewFixture, id string, intent map[string]any, f *stripeWebhookFixture) {
		now := time.Now()
		for i, cutoff := range []int64{deadline, deadline + 600} {
			intent["latest_charge"] = expandedCard(cutoff)
			raw, _ := json.Marshal(map[string]any{"id": "evt_" + uuid.NewString(), "created": now.Unix() - int64(i), "type": "payment_intent.amount_capturable_updated", "api_version": stripeAPIVersion, "data": map[string]any{"object": intent}})
			if w := f.raw(raw, now, true); w.Code != 200 {
				t.Fatal(w.Code, w.Body)
			}
		}
		var actual time.Time
		if err := b.app.DB.QueryRow(t.Context(), "SELECT capture_before FROM payments WHERE id=$1", id).Scan(&actual); err != nil || actual.Unix() != deadline {
			t.Fatal(err, actual)
		}
	})
}

func TestCardReconciliationMigration(t *testing.T) {
	b := newBillingReviewFixture(t)
	db, err := sql.Open("pgx", b.app.DB.Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = goose.DownTo(db, ".", 38); err != nil {
		t.Fatal(err)
	}
	if err = goose.Up(db, "."); err != nil {
		t.Fatal(err)
	}
	cardState(t, b, "(SELECT count(*) FROM event_type_definitions WHERE name LIKE 'payment.%' AND application_id IS NULL)=7")
}
