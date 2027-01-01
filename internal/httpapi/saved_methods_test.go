package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/supaapps/platform93/internal/database"
	"github.com/supaapps/platform93/internal/kernel"
	"github.com/supaapps/platform93/internal/platform"
)

type savedFixture struct {
	*stripeWebhookFixture
	token, path, id, account, cardCustomer, suffix string
	terms                                          setupTerms
	use                                            platform.OffSessionUse
	calls, detaches                                int
}

func newSaved(t *testing.T, kind string) *savedFixture {
	f := &savedFixture{stripeWebhookFixture: newStripeWebhookFixture(t), cardCustomer: "cus_personal"}
	f.account = f.user
	if kind == "workspace" {
		f.account = kernel.NewID().String()
		f.exec(`INSERT INTO workspaces(id,application_id,owner_user_id,key,name) VALUES($1,$2,$3,'example','Example')`, f.account, f.application, f.user)
	}
	f.path = "/v1/applications/" + f.application + "/subjects/" + kind + "/" + f.account + "/billing/payment-methods"
	f.exec(`UPDATE roles SET permissions=ARRAY['billing:payment_methods:manage'] WHERE application_id=$1`, f.application)
	f.token = permissionCheckToken(t, f.oauthSecurityFixture, f.scope("billing/payment_methods/manage"))
	secret, err := f.app.Vault.Encrypt([]byte("fixture-only"), "billing-provider:"+f.connection+":secret")
	if err != nil {
		t.Fatal(err)
	}
	f.exec(`UPDATE provider_connections SET secret_ciphertext=$1 WHERE id=$2`, secret, f.connection)
	merchant, profile := kernel.NewID(), kernel.NewID()
	f.exec(`INSERT INTO billing_merchants(id,application_id,legal_name) VALUES($1,$2,'Merchant')`, merchant, f.application)
	f.exec(`INSERT INTO billing_profiles(id,application_id,subject_type,subject_id,merchant_id) VALUES($1,$2,$3,$4,$5)`, profile, f.application, kind, f.account, merchant)
	const callback = "https://client.example.test/callback"
	f.terms = setupTerms{Provider: uuid.MustParse(f.connection), Merchant: merchant, Agreed: true, Version: "off_session_v1", Purpose: "invoice", Timing: "on_due_date", Currency: "EUR", Maximum: 5000, Success: callback, Cancel: callback}
	f.use = platform.OffSessionUse{Application: uuid.MustParse(f.application), Provider: f.terms.Provider, Merchant: merchant, Profile: profile, Payer: uuid.MustParse(f.user), Purpose: "invoice", Timing: "on_due_date", Currency: "EUR", AmountMinor: 5000}
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	http.DefaultTransport = optionalCheckoutTransport(f.provider)
	return f
}

func (f *savedFixture) metadata() map[string]string {
	return map[string]string{"platform93_setup_id": f.id, "platform93_application_id": f.application}
}
func (f *savedFixture) provider(r *http.Request) (*http.Response, error) {
	f.calls++
	if r.URL.Host != "api.stripe.com" {
		f.t.Fatal("unexpected provider")
	}
	var body any
	switch r.Method + " " + r.URL.Path {
	case "POST /v1/customers":
		f.id = r.FormValue("metadata[platform93_setup_id]")
		body = map[string]string{"id": "cus_personal" + f.suffix}
	case "POST /v1/checkout/sessions":
		if r.FormValue("mode") != "setup" || r.FormValue("customer") != "cus_personal"+f.suffix || r.FormValue("setup_intent_data[metadata][platform93_setup_id]") != f.id || r.FormValue("payment_method_types[0]") != "card" || !strings.Contains(r.FormValue("custom_text[submit][message]"), "No funds are reserved") || r.Header.Get("Idempotency-Key") != "method-session-"+f.id {
			f.t.Fatal("wrong session configuration")
		}
		body = map[string]string{"id": "cs_setup" + f.suffix, "customer": "cus_personal" + f.suffix, "mode": "setup", "url": "https://checkout.stripe.com/test"}
	case "GET /v1/setup_intents/seti_fixture" + f.suffix:
		if r.FormValue("expand[]") != "payment_method" {
			f.t.Fatal("missing expansion")
		}
		body = map[string]any{"id": "seti_fixture" + f.suffix, "status": "succeeded", "usage": "off_session", "customer": "cus_personal" + f.suffix, "metadata": f.metadata(), "client_secret": "discard_me",
			"payment_method": map[string]any{"id": "pm_card" + f.suffix, "customer": f.cardCustomer, "type": "card", "card": map[string]any{"brand": "visa", "last4": "1234", "exp_month": 10, "exp_year": 2099}}}
	case "GET /v1/payment_methods/pm_card":
		body = map[string]string{"id": "pm_card" + f.suffix, "customer": f.cardCustomer}
	case "POST /v1/payment_methods/pm_card/detach":
		f.detaches++
		body = map[string]any{"id": "pm_card" + f.suffix, "customer": nil}
	default:
		f.t.Fatalf("unexpected call: %s", r.URL.Path)
	}
	return billingProviderJSON(body, 200), nil
}

func (f *savedFixture) request(method, suffix string, status int) string {
	f.t.Helper()
	b, _ := json.Marshal(f.terms)
	r := httptest.NewRequest(method, f.path+suffix, bytes.NewReader(b))
	r.Header.Set("Authorization", "Bearer "+f.token)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Idempotency-Key", "setup-fixture"+f.suffix)
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, r)
	if w.Code != status {
		f.t.Fatalf("want %d got %d: %s", status, w.Code, w.Body)
	}
	return w.Body.String()
}

func (f *savedFixture) complete(customer string, status int) {
	f.t.Helper()
	w := f.deliver("evt_method"+f.suffix, "checkout.session.completed", map[string]any{"id": "cs_setup" + f.suffix, "mode": "setup", "status": "complete", "customer": customer, "setup_intent": "seti_fixture" + f.suffix, "metadata": f.metadata(), "client_secret": "discard_me"})
	if w.Code != status {
		f.t.Fatal(w.Code, w.Body)
	}
}

func (f *savedFixture) check(use platform.OffSessionUse, allowed bool) {
	f.t.Helper()
	ctx := database.Application(f.t.Context(), f.application)
	tx, err := f.httpApp.DB.Begin(ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	method, err := platform.LockOffSessionMethod(ctx, tx, uuid.MustParse(f.id), use)
	if allowed {
		if err != nil || method.Method != "pm_card"+f.suffix || method.Customer != "cus_personal"+f.suffix {
			f.t.Fatal(method, err)
		}
	} else if !errors.Is(err, platform.ErrPayerConsent) || method.Method != "" {
		f.t.Fatal("expected denial", method, err)
	}
}

func TestSavedConsent(t *testing.T) {
	f := newSaved(t, "user")
	f.terms.Agreed = false
	f.request("POST", "/setup", 422)
	f.terms.Agreed = true
	path, token := f.path, f.token
	f.token = f.accessToken(false)
	f.request("GET", "", 403)
	f.token = token
	f.path = strings.Replace(path, f.user, successor(f.workspaceHTTPFixture).String(), 1)
	f.request("POST", "/setup", 403)
	f.path = path
	if f.calls != 0 {
		t.Fatal("denial reached provider")
	}
	body := f.request("POST", "/setup", 201)
	if !strings.Contains(body, `"funds_reserved":false`) || !strings.Contains(body, f.id) || f.request("POST", "/setup", 201) != body {
		t.Fatal(body)
	}
	f.terms.Maximum++
	f.request("POST", "/setup", 409)
	f.check(f.use, false)
	f.complete("cus_unrelated", 422)
	f.cardCustomer = "cus_unrelated"
	f.complete("cus_personal", 422)
	f.cardCustomer = "cus_personal"
	f.complete("cus_personal", 200)
	f.request("PUT", "/"+f.id+"/default", 204)
	body = f.request("GET", "", 200)
	if !strings.Contains(body, `"last_four":"1234"`) || !strings.Contains(body, `"is_default":true`) || strings.Contains(body, "pm_card") || strings.Contains(body, "cus_personal") || strings.Contains(body, "discard_me") {
		t.Fatal(body)
	}
	f.check(f.use, true)
	for _, mutate := range []func(*platform.OffSessionUse){
		func(u *platform.OffSessionUse) { u.AmountMinor++ }, func(u *platform.OffSessionUse) { u.Currency = "USD" }, func(u *platform.OffSessionUse) { u.Provider = kernel.NewID() },
		func(u *platform.OffSessionUse) { u.Merchant = kernel.NewID() }, func(u *platform.OffSessionUse) { u.Payer = kernel.NewID() }, func(u *platform.OffSessionUse) { u.Profile = kernel.NewID() }, func(u *platform.OffSessionUse) { u.Purpose = "subscription" },
	} {
		use := f.use
		mutate(&use)
		f.check(use, false)
	}
	f.cardCustomer = "cus_unrelated"
	f.request("DELETE", "/"+f.id, 202)
	f.check(f.use, false)
	if f.detaches != 0 {
		t.Fatal("detached a different customer's card")
	}
	f.cardCustomer = "cus_personal"
	f.request("DELETE", "/"+f.id, 204)
	f.request("DELETE", "/"+f.id, 204)
	f.complete("cus_personal", 200)
	f.check(f.use, false)
	if f.detaches != 1 || strings.Contains(f.request("GET", "", 200), f.id) {
		t.Fatal("withdrawal failed")
	}
	var posted bool
	if err := f.app.DB.QueryRow(t.Context(), `SELECT EXISTS(SELECT FROM billing_ledger_entries WHERE application_id=$1)
 OR EXISTS(SELECT FROM checkout_sessions WHERE application_id=$1) OR EXISTS(SELECT FROM provider_events WHERE application_id=$1)`, f.application).Scan(&posted); err != nil || posted {
		t.Fatal("unexpected financial or raw event record", err)
	}
}

func TestSavedSharedConnectionAndWithdrawal(t *testing.T) {
	f := newSaved(t, "workspace")
	f.request("POST", "/setup", 201)
	foreign := kernel.NewID().String()
	f.exec(`INSERT INTO applications(id,organization_id,name,slug) SELECT $1,organization_id,'Other',$1::uuid::text FROM applications WHERE id=$2`, foreign, f.application)
	metadata := f.metadata()
	metadata["platform93_application_id"] = foreign
	object := map[string]any{"id": "cs_setup", "mode": "setup", "status": "complete", "customer": "cus_personal", "setup_intent": "seti_fixture", "metadata": metadata}
	calls := f.calls
	if w := f.deliver("evt_foreign", "checkout.session.completed", object); w.Code != 422 {
		t.Fatal(w.Code, w.Body)
	}
	var visible bool
	if err := f.httpApp.DB.QueryRow(database.Application(t.Context(), foreign), `SELECT EXISTS(SELECT FROM payment_method_consents WHERE id=$1)`, f.id).Scan(&visible); err != nil || visible {
		t.Fatal("tenant isolation", visible, err)
	}
	path := f.path
	f.path = strings.Replace(path, "workspace/"+f.account, "user/"+f.user, 1)
	f.request("DELETE", "/"+f.id, 403)
	f.path = path
	f.request("DELETE", "/"+f.id, 204)
	if f.calls != calls {
		t.Fatal("unexpected provider access")
	}
	f.complete("cus_personal", 200)
	if f.detaches != 1 {
		t.Fatal("withdrawn workspace consent retained a card")
	}
	f.check(f.use, false)
}

func TestSavedWithdrawalRacesActivation(t *testing.T) {
	f := newSaved(t, "user")
	f.request("POST", "/setup", 201)
	withdraw, fail := true, true
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		if withdraw && strings.HasPrefix(r.URL.Path, "/v1/setup_intents/") {
			withdraw = false
			f.request("DELETE", "/"+f.id, 204)
		}
		if fail && strings.HasSuffix(r.URL.Path, "/detach") {
			fail = false
			return billingProviderJSON(map[string]string{"error": "temporarily unavailable"}, 503), nil
		}
		return f.provider(r)
	})
	f.complete("cus_personal", 503)
	f.complete("cus_personal", 503)
	var pending bool
	err := f.app.DB.QueryRow(t.Context(), `SELECT revoked_at IS NOT NULL AND activated_at IS NULL AND detached_at IS NULL
 FROM payment_method_consents WHERE id=$1`, f.id).Scan(&pending)
	if err != nil || !pending || withdraw || fail {
		t.Fatal("expected withdrawn method awaiting cleanup", err, pending, withdraw, fail)
	}
	f.complete("cus_personal", 200)
	if f.detaches != 1 {
		t.Fatal("retry did not complete cleanup")
	}
	f.check(f.use, false)
}

func TestSavedWithdrawalBeforeCompletion(t *testing.T) {
	f := newSaved(t, "user")
	f.request("POST", "/setup", 201)
	f.request("DELETE", "/"+f.id, 204)
	f.request("POST", "/setup", 409)
	f.cardCustomer = "cus_unrelated"
	f.complete("cus_personal", 422)
	if f.detaches != 0 {
		t.Fatal("detached a foreign card")
	}
	f.cardCustomer = "cus_personal"
	f.complete("cus_personal", 200)
	f.complete("cus_personal", 200)
	f.check(f.use, false)
	var cleaned bool
	err := f.app.DB.QueryRow(t.Context(), `SELECT activated_at IS NULL AND detached_at IS NOT NULL AND payment_method_id IS NULL
 FROM payment_method_consents WHERE id=$1`, f.id).Scan(&cleaned)
	if err != nil || !cleaned || f.detaches != 1 {
		t.Fatal("late setup cleanup", err, cleaned, f.detaches)
	}
}

func TestSavedSignedDetachment(t *testing.T) {
	f := newSaved(t, "user")
	f.exec(`INSERT INTO security_contacts(id,application_id,user_id,channel,destination_ciphertext,destination_digest,session_id,verified_at,active_at) VALUES($1,$2,$3,'email','fixture','fixture',$4,now(),now())`, kernel.NewID(), f.application, f.user, f.session)
	f.request("POST", "/setup", 201)
	f.complete("cus_personal", 200)
	f.request("PUT", "/"+f.id+"/default", 204)
	object := map[string]any{"id": "pm_card", "customer": nil}
	payload, _ := json.Marshal(map[string]any{"id": "evt_detach", "type": "payment_method.detached", "data": map[string]any{"object": object}})
	if w := f.raw(payload, f.app.Now(), false); w.Code != 400 {
		t.Fatal(w.Code, w.Body)
	}
	f.check(f.use, true)
	for range 2 {
		if w := f.deliver("evt_detach", "payment_method.detached", object); w.Code != 200 {
			t.Fatal(w.Code, w.Body)
		}
		f.check(f.use, false)
	}
	if _, err := f.app.DB.Exec(t.Context(), "UPDATE payment_method_consents SET detached_at=NULL WHERE id=$1", f.id); err == nil || !strings.Contains(err.Error(), "23514") {
		t.Fatalf("clearing a confirmed detachment: %v", err)
	}
	var alerts int
	if err := f.app.DB.QueryRow(t.Context(), "SELECT count(*) FROM security_deliveries WHERE kind='payment_method'").Scan(&alerts); err != nil || alerts != 1 {
		t.Fatal(alerts, err)
	}
	f.exec(`UPDATE roles SET permissions=ARRAY['billing:read'] WHERE application_id=$1`, f.application)
	f.request("GET", "", 403)
}

func TestSavedOwnerAndProviderChange(t *testing.T) {
	for _, kind := range []string{"user", "workspace"} {
		t.Run(kind, func(t *testing.T) {
			f := newSaved(t, kind)
			f.request("POST", "/setup", 201)
			f.complete("cus_personal", 200)
			f.check(f.use, true)
			if kind == "workspace" {
				for _, to := range []string{successor(f.workspaceHTTPFixture).String(), f.user} {
					if w := f.controlJSON("POST", "/workspaces/"+f.account+"/owner-transfer", map[string]any{"new_owner_user_id": to}); w.Code != 200 {
						t.Fatal(w.Code, w.Body)
					}
					f.check(f.use, false)
					if to != f.user {
						f.request("GET", "", 403)
					}
				}
			} else {
				f.exec(`UPDATE provider_connections SET status='disabled' WHERE id=$1`, f.connection)
				f.exec(`UPDATE provider_connections SET status='active' WHERE id=$1`, f.connection)
			}
			old := f.id
			f.suffix = "_fresh"
			f.cardCustomer = "cus_personal_fresh"
			f.request("POST", "/setup", 201)
			if f.id == old {
				t.Fatal("reused old agreement")
			}
			f.complete(f.cardCustomer, 200)
			f.check(f.use, true)
			f.id = old
			f.check(f.use, false)
			f.check(f.use, false)
			f.request("PUT", "/"+f.id+"/default", 403)
			f.request("POST", "/setup", 409)
			if strings.Contains(f.request("GET", "", 200), f.id) {
				t.Fatal("authorization revived")
			}
		})
	}
}
