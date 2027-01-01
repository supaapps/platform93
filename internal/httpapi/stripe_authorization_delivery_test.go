package httpapi

import (
	"context"
	"maps"
	"net/http"
	"testing"

	"github.com/google/uuid"
)

const capturableEvent = "payment_intent.amount_capturable_updated"

func (m *manualCheckout) deliver(t *testing.T, id, kind string, want int) {
	t.Helper()
	if w := m.f.deliver(id, kind, m.intent); w.Code != want {
		t.Fatalf("%s: got %d want %d: %s", id, w.Code, want, w.Body)
	}
}

func TestManualCaptureCompetingAttempts(t *testing.T) {
	m := newManualCheckout(t)
	// A retry can open after expiry, even if an intent event is still in flight.
	m.b.exec("UPDATE checkout_sessions SET status='expired' WHERE id=$1", m.session)
	retry := uuid.NewString()
	m.b.exec(`INSERT INTO checkout_sessions(id,application_id,order_id,subject_type,subject_id,price_id,provider_connection_id,
 status,policy_snapshot,success_uri,cancel_uri,provider_session_id)
 SELECT $1,application_id,order_id,subject_type,subject_id,price_id,provider_connection_id,
 'open',policy_snapshot,success_uri,cancel_uri,'cs_retry' FROM checkout_sessions WHERE id=$2`, retry, m.session)
	m.deliver(t, "evt_original", capturableEvent, 200)
	m.intent["metadata"].(map[string]any)["platform93_checkout_id"] = retry
	m.intent["id"], m.intent["latest_charge"] = "pi_retry", "ch_retry"
	m.deliver(t, "evt_competing", capturableEvent, 422)
	m.intent["status"], m.intent["amount_received"], m.intent["amount_capturable"] = "succeeded", 1000, 0
	m.deliver(t, "evt_competing_paid", "payment_intent.succeeded", 422)
	var ok bool
	err := m.b.app.DB.QueryRow(t.Context(), `SELECT
 (SELECT count(*) FROM payments)=1 AND EXISTS(SELECT FROM payments WHERE provider_payment_id='pi_hold'
 AND status='requires_capture' AND authorization_snapshot_id IS NOT NULL AND capturable_minor=850)
 AND EXISTS(SELECT FROM checkout_sessions WHERE id=$1 AND manual_intent_id IS NULL)
 AND NOT EXISTS(SELECT FROM billing_orders WHERE settled_attempt_id IS NOT NULL)
 AND NOT EXISTS(SELECT FROM entitlement_grants)`, retry).Scan(&ok)
	if err != nil || !ok || m.calls != 2 {
		t.Fatal(ok, m.calls, err)
	}
}

func TestManualCaptureDeadlineRetry(t *testing.T) {
	m := newManualCheckout(t)
	m.intent["status"], m.intent["amount_capturable"] = "requires_payment_method", 0
	m.deliver(t, "evt_created", "payment_intent.created", 200)
	m.intent["status"], m.intent["amount_capturable"] = "requires_capture", 850
	provider := http.DefaultTransport
	fetches := 0
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		fetches++
		if r.Method != "GET" || r.URL.Path != "/v1/charges/ch_hold" {
			t.Fatal("unexpected provider operation", r.URL.Path)
		}
		// A separate connection must be able to lock every row while Stripe is slow.
		var unlocked bool
		err := m.b.app.DB.QueryRow(t.Context(), `SELECT true FROM provider_events e
 JOIN checkout_sessions c ON c.application_id=e.application_id AND c.id=$1
 JOIN billing_orders o ON o.id=c.order_id
 JOIN payments p ON p.checkout_session_id=c.id AND p.provider_payment_id='pi_hold'
 WHERE e.provider_event_id='evt_lookup' FOR UPDATE OF e,c,o,p NOWAIT`, m.session).Scan(&unlocked)
		if err != nil || !unlocked {
			t.Fatalf("locked during charge lookup: %v", err)
		}
		if fetches == 1 {
			return nil, context.DeadlineExceeded
		}
		return provider.RoundTrip(r)
	})
	m.deliver(t, "evt_lookup", capturableEvent, 500)
	var ok bool
	err := m.b.app.DB.QueryRow(t.Context(), `SELECT p.status='requires_payment_method' AND p.authorization_snapshot_id IS NULL
 AND p.capture_before IS NULL AND e.status='failed' AND e.attempts=1 FROM payments p JOIN provider_events e
 ON e.application_id=p.application_id WHERE e.provider_event_id='evt_lookup'`).Scan(&ok)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	m.deliver(t, "evt_lookup", capturableEvent, 200)
	m.intent["amount_capturable"] = 800
	m.deliver(t, "evt_changed", capturableEvent, 200)
	err = m.b.app.DB.QueryRow(t.Context(), `SELECT p.capturable_minor=800 AND p.capture_before=to_timestamp($1)
 AND e.status='processed' AND e.attempts=2 FROM payments p JOIN provider_events e
 ON e.application_id=p.application_id WHERE e.provider_event_id='evt_lookup'`, manualDeadline).Scan(&ok)
	if err != nil || !ok || fetches != 2 {
		t.Fatal(ok, fetches, err)
	}
}

func TestManualCaptureCanceledDuringLookup(t *testing.T) {
	m := newManualCheckout(t)
	provider := http.DefaultTransport
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || r.URL.Path != "/v1/charges/ch_hold" {
			t.Fatal("unexpected provider operation", r.URL.Path)
		}
		cancel := maps.Clone(m.intent)
		cancel["status"], cancel["amount_capturable"] = "canceled", 0
		if w := m.f.deliver("evt_cancel_during", "payment_intent.canceled", cancel); w.Code != 200 {
			t.Fatal(w.Code, w.Body)
		}
		return provider.RoundTrip(r)
	})
	m.deliver(t, "evt_in_flight", capturableEvent, 200)
	var ok bool
	err := m.b.app.DB.QueryRow(t.Context(), `SELECT status='canceled' AND authorization_snapshot_id IS NULL
 AND (SELECT count(*) FROM provider_events WHERE status='processed')=2
 AND NOT EXISTS(SELECT FROM entitlement_grants) FROM payments WHERE provider_payment_id='pi_hold'`).Scan(&ok)
	if err != nil || !ok || m.calls != 2 {
		t.Fatal(ok, m.calls, err)
	}
}

func TestManualCaptureCanceledFirst(t *testing.T) {
	m := newManualCheckout(t)
	m.intent["status"], m.intent["amount_capturable"] = "canceled", 0
	m.deliver(t, "evt_cancel_first", "payment_intent.canceled", 200)
	delete(m.intent, "metadata")
	delete(m.intent, "customer")
	m.intent["status"], m.intent["amount_capturable"] = "requires_capture", 850
	m.deliver(t, "evt_late_hold", capturableEvent, 200)
	cardSweep(t, m.b)
	var ok bool
	err := m.b.app.DB.QueryRow(t.Context(), `SELECT p.status='canceled' AND c.manual_intent_id='pi_hold'
 AND p.authorization_snapshot_id IS NULL AND p.authorized_minor IS NULL AND p.capture_before IS NULL
 AND NOT EXISTS(SELECT FROM entitlement_grants) AND EXISTS(SELECT FROM provider_events WHERE provider_event_id='evt_late_hold' AND status='processed')
 FROM payments p JOIN checkout_sessions c ON c.id=p.checkout_session_id WHERE c.id=$1`, m.session).Scan(&ok)
	if err != nil || !ok || m.calls != 1 {
		t.Fatal(ok, m.calls, err)
	}
}
