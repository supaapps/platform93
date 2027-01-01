package httpapi

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/pressly/goose/v3"
	"github.com/supaapps/platform93/internal/database"
	"github.com/supaapps/platform93/internal/kernel"
	"github.com/supaapps/platform93/migrations"
)

func paymentTokens(b *billingReviewFixture) func(...string) string {
	return issueBillingTokens(b, []string{"billing:read", "billing:write", "billing:payments:capture", "billing:payments:release", "billing:payments:fulfill"})
}

func issueBillingTokens(b *billingReviewFixture, permissions []string) func(...string) string {
	var scopes []string
	for _, p := range permissions {
		scopes = append(scopes, b.scope(strings.ReplaceAll(p, ":", "/")))
	}
	b.exec("UPDATE clients SET client_type='machine',pkce_required=true,allowed_grants=ARRAY['client_credentials'],allowed_scopes=$2 WHERE id=$1", b.client, scopes)
	b.exec(`WITH role AS (INSERT INTO roles(application_id,key,name,scope,permissions) VALUES($1,'ops','Ops','application',$2) RETURNING id)
 INSERT INTO role_assignments(application_id,role_id,client_id) SELECT $1,id,$3 FROM role`, b.application, permissions, b.client)
	return func(request ...string) string {
		for i, s := range request {
			request[i] = b.scope(s)
		}
		w := b.call("POST", "/oidc/token", url.Values{"client_id": {b.client}, "client_secret": {"fixture-secret"}, "grant_type": {"client_credentials"}, "scope": {strings.Join(request, " ")}}, "", "192.0.2.1")
		var result struct {
			Token string `json:"access_token"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Token == "" {
			b.t.Fatal(w.Code, w.Body)
		}
		return result.Token
	}
}

func TestPaymentOperationRace(t *testing.T) {
	exerciseManualCapture(t, false, func(b *billingReviewFixture, id string, intent map[string]any, f *stripeWebhookFixture) {
		issue := paymentTokens(b)
		token := issue("billing/read", "billing/payments/capture", "billing/payments/release", "billing/payments/fulfill")
		path := "/billing/payments/" + id
		for _, p := range []string{"/billing/payments", path} {
			w := b.call("GET", "/v1/applications/"+b.application+p, nil, token, "192.0.2.1")
			if w.Code != 200 || !strings.Contains(w.Body.String(), id) || strings.Contains(w.Body.String(), "pi_hold") {
				t.Fatal(w.Code, w.Body)
			}
		}
		body := map[string]any{"reason": "Delivered", "amount_minor": 750, "fulfillEntitlement": true, "currency": "EUR"}
		key := "capture-once"
		check := func(action string, body any, token, key string, want int) {
			t.Helper()
			if w := b.jsonCall(path+"/"+action, body, token, key); w.Code != want {
				t.Fatal(w.Code, w.Body)
			}
		}
		http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
			t.Error("unexpected provider call")
			return nil, context.Canceled
		})
		check("capture", body, issue("billing/write"), key, 403)
		check("capture", map[string]string{"reason": "Delivered"}, issue("billing/write"), key, 403)
		check("release", map[string]string{"reason": "Cancel"}, issue("billing/payments/capture"), key, 403)
		check("capture", body, issue("billing/payments/capture"), key, 403)
		check("capture", body, b.accessToken(false), key, 403)
		check("capture", body, token, "", 400)
		check("capture", map[string]any{"amount_minor": nil, "reason": "invalid"}, token, key, 400)
		check("capture", map[string]any{"amount_minor": 0, "reason": "invalid"}, token, key, 400)
		check("capture", map[string]any{"amount_minor": 1001, "reason": "invalid"}, token, key, 409)
		check("capture", map[string]any{"currency": "USD", "reason": "invalid"}, token, key, 409)
		check("capture", map[string]any{}, token, key, 400)
		if w := b.jsonCall("/billing/payments/"+uuid.NewString()+"/capture", body, token, key); w.Code != 404 {
			t.Fatal(w.Code, w.Body)
		}
		if w := b.jsonCall("/billing/payments/pi_hold/capture", body, token, key); w.Code != 400 {
			t.Fatal(w.Code, w.Body)
		}
		b.exec("UPDATE payments SET capture_before=now()-interval '1 minute'")
		check("capture", body, token, key, 409)
		b.exec("UPDATE payments SET capture_before=now()+interval '1 hour'")
		b.exec("UPDATE checkout_sessions SET status='expired'")
		check("capture", body, token, key, 409)
		b.exec("UPDATE checkout_sessions SET status='completed'")
		entered, unblock := make(chan bool, 1), make(chan bool)
		posts := 0
		http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
			if r.Method == "GET" {
				return billingProviderJSON(intent, 200), nil
			}
			posts++
			if r.URL.Path != "/v1/payment_intents/pi_hold/capture" || r.ParseForm() != nil || r.Form.Get("amount_to_capture") != "750" || r.Form.Get("final_capture") != "true" || !strings.HasPrefix(r.Header.Get("Idempotency-Key"), "payment-operation:") {
				t.Error("unsafe dispatch")
			}
			entered <- true
			select {
			case <-unblock:
			case <-time.After(5 * time.Second):
				return nil, context.DeadlineExceeded
			}
			intent["status"], intent["amount_received"], intent["amount_capturable"] = "succeeded", 750, 0
			return billingProviderJSON(intent, 200), nil
		})
		result := make(chan *httptest.ResponseRecorder, 1)
		go func() { result <- b.jsonCall(path+"/capture", body, token, key) }()
		select {
		case w := <-result:
			t.Fatal(w.Code, w.Body)
		case <-time.After(5 * time.Second):
			t.Fatal("provider not reached")
		case <-entered:
		}
		competing := b.jsonCall(path+"/release", map[string]string{"reason": "Cancel"}, token, "release-once")
		duplicate := b.jsonCall(path+"/capture", body, token, key)
		var saved bool
		err := b.app.DB.QueryRow(t.Context(), "SELECT fulfill_entitlement AND dispatched_at IS NOT NULL AND completed_at IS NULL FROM payment_operations").Scan(&saved)
		close(unblock)
		w := <-result
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"released_minor":250`) || competing.Code != 409 || duplicate.Code != 409 || !saved || err != nil {
			t.Fatal(w.Code, w.Body, competing.Code, duplicate.Code, saved, err)
		}
		replay := b.jsonCall(path+"/capture", body, token, key)
		if replay.Code != 200 || replay.Header().Get("Idempotent-Replayed") != "true" || replay.Body.String() != w.Body.String() {
			t.Fatal(replay.Code, replay.Body)
		}
		check("capture", body, token, "second-charge", 409)
		body["fulfillEntitlement"] = false
		check("capture", body, token, key, 409)
		if w := f.deliver("evt_confirm", "payment_intent.succeeded", intent); w.Code != 200 {
			t.Fatal(w.Code, w.Body)
		}
		var n int
		if err := b.app.DB.QueryRow(t.Context(), "SELECT count(*) FROM entitlement_grants").Scan(&n); err != nil || n != 1 || posts != 1 {
			t.Fatal(n, posts, err)
		}
		if b.httpApp.DB.Pool != b.app.DB.Pool {
			if err := b.httpApp.DB.QueryRow(database.Application(t.Context(), uuid.NewString()), "SELECT count(*) FROM payment_operations").Scan(&n); err != nil || n != 0 {
				t.Fatal(n, err)
			}
		}
		db, err := sql.Open("pgx", b.app.DB.Config().ConnString())
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		// Test the lifecycle fence independently of later frozen fulfillment terms.
		provider, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = provider.ApplyVersion(t.Context(), 41, false); err == nil || !strings.Contains(err.Error(), "ERROR: cannot discard payment lifecycle history (SQLSTATE P0001)") {
			t.Fatalf("expected payment replay fence on downgrade, got %v", err)
		}
		if _, err = provider.ApplyVersion(t.Context(), 38, false); err == nil || !strings.Contains(err.Error(), "cannot discard payment decisions") {
			t.Fatalf("expected protected payment decisions on downgrade, got %v", err)
		}
	})
}

func TestPaymentOperationRecovery(t *testing.T) {
	exerciseManualCapture(t, false, func(b *billingReviewFixture, id string, intent map[string]any, f *stripeWebhookFixture) {
		token := paymentTokens(b)("billing/payments/capture")
		posts, reads := 0, 0
		http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
			if r.Method == "GET" {
				reads++
				return billingProviderJSON(intent, 200), nil
			}
			posts++
			intent["status"], intent["amount_received"], intent["amount_capturable"] = "succeeded", 1000, 0
			return nil, context.DeadlineExceeded
		})
		for _, want := range []int{503, 200, 200} {
			w := b.jsonCall("/billing/payments/"+id+"/capture", map[string]string{"reason": "Delivered"}, token, "capture-timeout")
			if w.Code != want {
				t.Fatal(w.Code, w.Body)
			}
		}
		var ok bool
		if err := b.app.DB.QueryRow(t.Context(), `SELECT captured_minor=1000 AND capturable_minor=0 AND NOT EXISTS(SELECT FROM entitlement_grants)
 AND (SELECT count(*) FROM billing_ledger_entries WHERE kind='payment' AND amount=1000)=1 FROM payments`).Scan(&ok); err != nil || !ok || reads != 2 || posts != 1 {
			t.Fatal(ok, reads, posts, err)
		}
	})
}

func TestPaymentOperationRelease(t *testing.T) {
	exerciseManualCapture(t, false, func(b *billingReviewFixture, id string, intent map[string]any, f *stripeWebhookFixture) {
		posts := 0
		http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
			if r.Method == "POST" {
				posts++
				if r.URL.Path != "/v1/payment_intents/pi_hold/cancel" {
					t.Error("wrong operation")
				}
				intent["status"], intent["amount_capturable"] = "canceled", 0
			}
			return billingProviderJSON(intent, 200), nil
		})
		call := func(app string, want int) {
			r := httptest.NewRequest("POST", "/v1/control/applications/"+app+"/billing/payments/"+id+"/release", bytes.NewBufferString(`{"reason":"Canceled"}`))
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", b.app.PublicURL)
			r.Header.Set("Idempotency-Key", "cancel-once")
			r.AddCookie(&http.Cookie{Name: "p93_control_access", Value: b.controlToken})
			w := httptest.NewRecorder()
			b.router.ServeHTTP(w, r)
			if w.Code != want || want == 200 && !strings.Contains(w.Body.String(), `"released_minor":1000`) {
				t.Fatal(w.Code, w.Body)
			}
		}
		foreign := uuid.NewString()
		b.exec("INSERT INTO applications(id,organization_id,name,slug) SELECT $1,organization_id,'Other',$1::uuid::text FROM applications WHERE id=$2", foreign, b.application)
		call(foreign, 404)
		b.exec("UPDATE control_user_sessions SET authenticated_at=now()-interval '1 hour'")
		call(b.application, 403)
		b.exec("UPDATE control_user_sessions SET authenticated_at=now()")
		call(b.application, 200)
		call(b.application, 200)
		if posts != 1 {
			t.Fatal(posts)
		}
	})
}

func TestPaymentOperationProviderChecks(t *testing.T) {
	exerciseManualCapture(t, false, func(b *billingReviewFixture, id string, intent map[string]any, f *stripeWebhookFixture) {
		token := paymentTokens(b)("billing/payments/release")
		var providerKeys []string
		http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
			if r.Method == "GET" {
				return billingProviderJSON(intent, 200), nil
			}
			providerKeys = append(providerKeys, r.Header.Get("Idempotency-Key"))
			return nil, context.DeadlineExceeded
		})
		attempt := func(want int) {
			t.Helper()
			w := b.jsonCall("/billing/payments/"+id+"/release", map[string]string{"reason": "Cancel"}, token, "cancel-retry")
			if w.Code != want {
				t.Fatal(w.Code, w.Body)
			}
		}
		for k, bad := range map[string]any{"currency": "usd", "customer": "cus_other", "id": "pi_other", "amount": 999, "amount_capturable": 999, "capture_method": "automatic", "payment_method_types": []string{"link"}} {
			original := intent[k]
			intent[k] = bad
			attempt(503)
			intent[k] = original
		}
		original := intent["metadata"]
		for _, k := range []string{"platform93_application_id", "platform93_checkout_id", "platform93_subject_id", "platform93_subject_type", "platform93_product_id", "platform93_price_id", "platform93_custom_attempt"} {
			intent["metadata"] = map[string]any{k: uuid.NewString()}
			attempt(503)
		}
		intent["metadata"] = original
		if len(providerKeys) != 0 {
			t.Fatal("mismatched provider object dispatched")
		}
		attempt(503)
		attempt(503)
		if len(providerKeys) != 2 || providerKeys[0] == "" || providerKeys[0] != providerKeys[1] {
			t.Fatal("provider key changed")
		}
		intent["status"], intent["amount_capturable"] = "canceled", 0
		if w := f.deliver("evt_cancel_retry", "payment_intent.canceled", intent); w.Code != 200 {
			t.Fatal(w.Code, w.Body)
		}
		attempt(200)
		if len(providerKeys) != 2 {
			t.Fatal("dispatched after terminal webhook")
		}
	})
}

func TestPaymentOperationDeadlineDuringRead(t *testing.T) {
	exerciseManualCapture(t, false, func(b *billingReviewFixture, id string, intent map[string]any, f *stripeWebhookFixture) {
		token := paymentTokens(b)("billing/payments/capture")
		reads := 0
		http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
			if r.Method != "GET" {
				t.Fatal("dispatched after expiry")
			}
			reads++
			b.exec("UPDATE payments SET capture_before=clock_timestamp()-interval '1 second' WHERE id=$1", id)
			return billingProviderJSON(intent, 200), nil
		})
		for range 2 {
			w := b.jsonCall("/billing/payments/"+id+"/capture", map[string]string{"reason": "Delivered"}, token, "deadline-read")
			if w.Code != 503 {
				t.Fatal(w.Code, w.Body)
			}
		}
		var pending bool
		err := b.app.DB.QueryRow(t.Context(), `SELECT dispatched_at IS NULL AND completed_at IS NULL
 AND NOT fulfill_entitlement AND NOT EXISTS(SELECT FROM entitlement_grants)
 FROM payment_operations WHERE payment_id=$1`, id).Scan(&pending)
		if err != nil || !pending || reads != 2 {
			t.Fatal(err, pending, reads)
		}
	})
}

func TestPaymentOperationUserWildcard(t *testing.T) {
	r := httptest.NewRequest("POST", "/", nil)
	r = r.WithContext(kernel.WithActor(r.Context(), kernel.Actor{Type: "user", Permissions: []string{"*", applicationPermission(r, "billing/payments/capture")}}))
	if (&Server{}).paymentAuthority(r, "capture", false) {
		t.Fatal("application user allowed")
	}
	r = r.WithContext(kernel.WithActor(r.Context(), kernel.Actor{Type: "client", Permissions: []string{"*", applicationPermission(r, "billing/*")}}))
	if (&Server{}).paymentAuthority(r, "capture", false) || (&Server{}).paymentAuthority(r, "release", false) {
		t.Fatal("machine wildcard granted a payment action")
	}
}
