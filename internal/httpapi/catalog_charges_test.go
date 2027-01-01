package httpapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/pressly/goose/v3"
	"github.com/supaapps/platform93/internal/database"
	"github.com/supaapps/platform93/internal/kernel"
	"github.com/supaapps/platform93/migrations"
	"github.com/supaapps/platform93/sdk/go/client"
)

const catalogPath = "/billing/catalog-charges"

type chargeFixture struct {
	*savedFixture
	b             *billingReviewFixture
	machine, weak string
	input         map[string]any
	intent        map[string]any
	posts         int
	lost          bool
}

func newCatalog(t *testing.T, state string) *chargeFixture {
	return catalogProduct(t, state, "entitlement")
}

func catalogProduct(t *testing.T, state, mode string) *chargeFixture {
	f := newSaved(t, "user")
	price, product := uuid.New(), uuid.New()
	f.exec("INSERT INTO products(id,application_id,key,name,fulfillment_mode) VALUES($1,$2,'test','Test',$3)", product, f.application, mode)
	f.exec("INSERT INTO prices(id,application_id,product_id,key,mode,amount_minor,currency) VALUES($1,$2,$3,'once','one_time',5000,'EUR')", price, f.application, product)
	f.terms.Price = &price
	f.terms.Purpose, f.terms.Timing = "catalog", "once"
	f.request("POST", "/setup", 201)
	f.complete(f.cardCustomer, 200)
	b := &billingReviewFixture{workspaceHTTPFixture: f.workspaceHTTPFixture}
	token := issueBillingTokens(b, []string{"billing:read", "billing:write", "billing:payments:charge"})
	c := &chargeFixture{savedFixture: f, b: b, machine: token("billing/payments/charge"), weak: token("billing/write"),
		input: map[string]any{"subject_type": "user", "subject_id": f.user, "merchant_id": f.terms.Merchant, "price_id": price, "payment_method_id": f.id, "external_reference": "order-one", "reason": "Customer purchase"}}
	c.intent = map[string]any{"id": "pi_example", "currency": "eur", "amount": 5000, "amount_received": 0, "capture_method": "automatic", "status": state, "customer": f.cardCustomer, "payment_method": "pm_card", "payment_method_types": []string{"card"}, "client_secret": "pi_example_secret_private"}
	if state == "succeeded" {
		c.intent["amount_received"] = 5000
	}
	http.DefaultTransport = optionalCheckoutTransport(c.stripe)
	return c
}

func (c *chargeFixture) stripe(r *http.Request) (*http.Response, error) {
	if r.URL.Host != "api.stripe.com" {
		c.t.Fatal("unexpected host")
	}
	switch r.Method + " " + r.URL.Path {
	case "GET /v1/payment_methods/pm_card":
		return billingProviderJSON(map[string]any{"id": "pm_card", "customer": c.cardCustomer, "type": "card"}, 200), nil
	case "POST /v1/payment_intents":
		c.posts++
		id := r.FormValue("metadata[platform93_saved_attempt]")
		if id == "" || r.Header.Get("Idempotency-Key") != "catalog-"+id || r.FormValue("off_session") != "true" || r.FormValue("confirm") != "true" || r.FormValue("amount") != "5000" || r.FormValue("customer") != c.cardCustomer || r.FormValue("payment_method") != "pm_card" {
			c.t.Fatal("invalid intent request")
		}
		c.intent["metadata"] = map[string]any{"platform93_application_id": c.application, "platform93_checkout_id": id, "platform93_saved_attempt": id}
		if c.lost {
			return nil, context.DeadlineExceeded
		}
		if c.intent["status"] != "succeeded" {
			return billingProviderJSON(map[string]any{"error": map[string]any{"payment_intent": c.intent}}, 402), nil
		}
	case "GET /v1/payment_intents":
		if r.FormValue("customer") != c.cardCustomer {
			c.t.Fatal("wrong customer")
		}
		return billingProviderJSON(map[string]any{"data": []any{c.intent}}, 200), nil
	case "GET /v1/payment_intents/pi_example":
	default:
		c.t.Fatal("unexpected request", r.URL.Path)
	}
	return billingProviderJSON(c.intent, 200), nil
}

func (c *chargeFixture) charge(token, key string, want int) map[string]any {
	c.t.Helper()
	w := c.b.jsonCall(catalogPath, c.input, token, key)
	var result map[string]any
	if w.Code != want || json.Unmarshal(w.Body.Bytes(), &result) != nil || strings.Contains(w.Body.String(), "pi_example") {
		c.t.Fatal(w.Code, w.Body)
	}
	return result
}
func (c *chargeFixture) check(n int) {
	c.t.Helper()
	var ok bool
	if err := c.app.DB.QueryRow(c.t.Context(), `SELECT (SELECT count(*) FROM entitlement_grants)=$1 AND
 (SELECT count(*) FROM billing_orders WHERE strategy='direct')=1 AND
 (SELECT count(*) FROM billing_orders WHERE settled_attempt_id IS NOT NULL)=$1 AND
 (SELECT count(*) FROM checkout_sessions WHERE saved_method_id IS NOT NULL)=1 AND
 NOT EXISTS(SELECT FROM billing_ledger_entries)`, n).Scan(&ok); err != nil || !ok || c.posts != 1 {
		c.t.Fatal("collection mismatch", c.posts, ok, err)
	}
}

func TestCatalogPaymentOnly(t *testing.T) {
	c := catalogProduct(t, "succeeded", "payment_only")
	if got := c.charge(c.machine, "payment-only", 200); got["status"] != "succeeded" {
		t.Fatal(got)
	}
	var ok bool
	err := c.app.DB.QueryRow(t.Context(), `SELECT NOT EXISTS(SELECT FROM entitlement_grants)
 AND NOT EXISTS(SELECT FROM billing_ledger_entries)
 AND EXISTS(SELECT FROM billing_orders WHERE settled_attempt_id IS NOT NULL AND fulfillment_source_id IS NULL)`).Scan(&ok)
	if err != nil || !ok {
		t.Fatal(err, ok)
	}
}

func TestCatalogGrantRecovery(t *testing.T) {
	c := newCatalog(t, "succeeded")
	c.exec("ALTER TABLE entitlement_grants ADD CONSTRAINT unavailable CHECK (false) NOT VALID")
	if got := c.charge(c.machine, "grant-retry", 200); got["status"] != "pending" || got["payment_id"] != nil {
		t.Fatal(got)
	}
	c.check(0)
	c.exec("ALTER TABLE entitlement_grants DROP CONSTRAINT unavailable")
	if got := c.charge(c.machine, "grant-retry", 200); got["status"] != "succeeded" {
		t.Fatal(got)
	}
	c.check(1)
}

func TestCatalogChallengeWithdrawal(t *testing.T) {
	c := newCatalog(t, "requires_action")
	first := c.charge(c.machine, "challenge-revoked", 200)
	if first["status"] != "action_required" {
		t.Fatal(first)
	}
	c.exec("UPDATE payment_method_consents SET revoked_at=now()")
	path := "/subjects/user/" + c.user + "/billing/payment-methods/" + c.id + "/authenticate"
	w := c.b.jsonCall(path, map[string]any{"attempt_id": first["attempt_id"]}, c.token, "")
	if w.Code != 403 || strings.Contains(w.Body.String(), "pi_example") {
		t.Fatal(w.Code)
	}
	c.check(0)
}

func TestCatalogChallenge(t *testing.T) {
	c := newCatalog(t, "requires_payment_method")
	c.intent["payment_method"] = nil
	c.intent["last_payment_error"] = map[string]any{"code": "authentication_required", "payment_method": map[string]string{"id": "pm_card"}}
	first := c.charge(c.machine, "challenged", 200)
	if first["status"] != "action_required" {
		t.Fatal(first)
	}
	c.check(0)
	path := "/subjects/user/" + c.user + "/billing/payment-methods/" + c.id + "/authenticate"
	body := map[string]any{"attempt_id": first["attempt_id"]}
	if w := c.b.jsonCall(path, body, c.machine, ""); w.Code != 401 {
		t.Fatal(w.Code)
	}
	if w := c.b.jsonCall(path, body, c.token, ""); w.Code != 200 || !strings.Contains(w.Body.String(), "pi_example_secret_private") || strings.Contains(w.Body.String(), "pm_card") || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
		t.Fatal(w.Code, w.Body)
	}
	c.intent["payment_method"] = "pm_card"
	delete(c.intent, "last_payment_error")
	c.intent["status"] = "requires_action"
	if w := c.deliver("evt_sca", "payment_intent.requires_action", c.intent); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	if got := c.charge(c.machine, "challenged", 200); got["status"] != "action_required" || got["attempt_id"] != first["attempt_id"] {
		t.Fatal(got)
	}
	c.intent["status"], c.intent["amount_received"] = "succeeded", 5000
	if w := c.deliver("evt_auth", "payment_intent.succeeded", c.intent); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	c.intent["status"] = "requires_action"
	if w := c.deliver("evt_late", "payment_intent.requires_action", c.intent); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	got := c.charge(c.machine, "challenged", 200)
	if got["status"] != "succeeded" || got["order_id"] != first["order_id"] || got["attempt_id"] != first["attempt_id"] {
		t.Fatal(got)
	}
	c.check(1)
}

func TestCatalogCrossApplication(t *testing.T) {
	c := newCatalog(t, "requires_action")
	first := c.charge(c.machine, "challenged", 200)
	if first["status"] != "action_required" {
		t.Fatal("expected a live challenge")
	}
	http.DefaultTransport = optionalCheckoutTransport(func(*http.Request) (*http.Response, error) {
		t.Error("cross-application access reached Stripe")
		return nil, context.Canceled
	})

	// Give the sibling application its own valid payer and scoped machine.
	f := *c.oauthSecurityFixture
	f.application, f.user, f.session, f.client = uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	f.exec(`INSERT INTO applications(id,organization_id,name,slug)
 SELECT $1,organization_id,'Sibling','sibling' FROM applications WHERE id=$2`, f.application, c.application)
	f.exec(`INSERT INTO users(id,application_id,email,normalized_email,email_verified_at)
 VALUES($1,$2,'user@example.test','user@example.test',now())`, f.user, f.application)
	f.exec(`INSERT INTO user_sessions(id,application_id,user_id,refresh_digest,expires_at)
 VALUES($1,$2,$3,$4,now()+interval '1 day')`, f.session, f.application, f.user, f.app.Vault.Digest("sibling-session"))
	f.exec(`WITH role AS (INSERT INTO roles(application_id,key,name,scope,permissions)
 VALUES($1,'payer','Payer','application',ARRAY['billing:payment_methods:manage']) RETURNING id)
 INSERT INTO role_assignments(application_id,role_id,user_id) SELECT $1,id,$2 FROM role`, f.application, f.user)
	f.exec(`INSERT INTO clients(id,application_id,client_id,name,client_type,allowed_grants,secret_digest,pkce_required)
 VALUES($1,$2,$1::uuid::text,'Sibling','machine',ARRAY['client_credentials'],$3,true)`, f.client, f.application, f.app.Vault.Digest("fixture-secret"))
	b := &billingReviewFixture{workspaceHTTPFixture: &workspaceHTTPFixture{oauthSecurityFixture: &f}}
	machine := issueBillingTokens(b, []string{"billing:payments:charge"})("billing/payments/charge")
	payer := permissionCheckToken(t, &f, f.scope("billing/payment_methods/manage"))
	base := "/v1/applications/" + f.application
	methods := "/subjects/user/" + f.user + "/billing/payment-methods"
	if w := f.call("GET", base+methods, nil, payer, "192.0.2.1"); w.Code != 200 {
		t.Fatal("sibling payer has no method access", w.Code)
	}
	auth := "/billing/payment-methods/" + c.id + "/authenticate"
	body := map[string]any{"attempt_id": first["attempt_id"]}
	for _, tc := range []struct {
		subject, token string
		want           int
	}{
		{c.user, c.token, 401},
		{c.user, payer, 403},
		{f.user, payer, 403},
	} {
		w := b.jsonCall("/subjects/user/"+tc.subject+auth, body, tc.token, "")
		if w.Code != tc.want || strings.Contains(w.Body.String(), "client_secret") {
			t.Fatalf("foreign challenge: got %d, want %d", w.Code, tc.want)
		}
	}
	history := base + catalogPath
	if w := f.call("GET", history, nil, c.machine, "192.0.2.1"); w.Code != 401 || strings.Contains(w.Body.String(), first["attempt_id"].(string)) {
		t.Fatal("accepted foreign machine", w.Code)
	}
	for _, path := range []string{history, history + "?subject_type=user&subject_id=" + c.user} {
		w := f.call("GET", path, nil, machine, "192.0.2.1")
		var page struct{ Items []json.RawMessage }
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil || page.Items == nil || len(page.Items) != 0 {
			t.Fatal("expected empty sibling history", w.Code)
		}
	}
	c.check(0)
}

func TestCatalogCrashBeforeDispatch(t *testing.T) {
	c := newCatalog(t, "succeeded")
	reads := 0
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || r.URL.Host != "api.stripe.com" || r.URL.Path != "/v1/payment_intents" || r.URL.Query().Get("customer") != c.cardCustomer {
			t.Error("only customer intent observations are allowed")
			return nil, context.Canceled
		}
		reads++
		return billingProviderJSON(map[string]any{"data": []any{}}, 200), nil
	})

	// Stop at the durable boundary before syncCatalog can dispatch the first POST.
	const key = "before-dispatch"
	ctx := database.Application(t.Context(), c.application)
	ctx = kernel.WithActor(ctx, kernel.Actor{Type: "client", ID: c.client, ApplicationID: c.application})
	r := httptest.NewRequestWithContext(ctx, "POST", "/v1/applications/"+c.application+catalogPath, nil)
	r.Header.Set("Idempotency-Key", key)
	var in catalogRequest
	raw, err := json.Marshal(c.input)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	raw, err = json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	attempt := kernel.NewID()
	s := &Server{app: c.httpApp}
	if err := pgx.BeginFunc(ctx, s.app.DB, func(tx pgx.Tx) error {
		return s.reserveCatalog(r, tx, uuid.MustParse(c.application), attempt, in, "catalog:"+checkoutRequestKey(r), kernel.RequestHash(r, raw))
	}); err != nil {
		t.Fatal(err)
	}

	var order string
	if err := c.app.DB.QueryRow(ctx, "SELECT order_id FROM checkout_sessions WHERE id=$1", attempt).Scan(&order); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 2; i++ {
		w := c.b.jsonCall(catalogPath, c.input, c.machine, key)
		var got map[string]any
		if w.Code != 200 || w.Header().Get("Idempotent-Replayed") != "true" || json.Unmarshal(w.Body.Bytes(), &got) != nil ||
			got["attempt_id"] != attempt.String() || got["order_id"] != order || got["status"] != "pending" || got["payment_id"] != nil || reads != i {
			t.Fatalf("replay %d: expected unchanged pending attempt, HTTP %d, observations %d", i, w.Code, reads)
		}
	}
	var pending bool
	if err := c.app.DB.QueryRow(ctx, `SELECT (SELECT count(*) FROM checkout_sessions WHERE saved_method_id IS NOT NULL)=1
 AND EXISTS(SELECT FROM checkout_sessions WHERE id=$1 AND saved_intent_id IS NULL AND saved_status='pending')
 AND (SELECT count(*) FROM billing_orders)=1 AND EXISTS(SELECT FROM billing_orders WHERE id=$2 AND settled_attempt_id IS NULL)
 AND NOT EXISTS(SELECT FROM payments) AND NOT EXISTS(SELECT FROM entitlement_grants)`, attempt, order).Scan(&pending); err != nil || !pending {
		t.Fatal("unexpected collection or fulfillment", err)
	}
}

func TestCatalogLostResponse(t *testing.T) {
	c := newCatalog(t, "succeeded")
	c.lost = true
	first := c.charge(c.machine, "lost-response", 200)
	if first["status"] != "pending" {
		t.Fatal(first)
	}
	c.check(0)
	for _, field := range []string{"customer", "payment_method", "amount_received", "currency"} {
		old := c.intent[field]
		c.intent[field] = "unrelated"
		if got := c.charge(c.machine, "lost-response", 200); got["status"] != "pending" {
			t.Fatal(got)
		}
		c.intent[field] = old
	}
	got := c.charge(c.machine, "lost-response", 200)
	if got["status"] != "succeeded" || got["attempt_id"] != first["attempt_id"] {
		t.Fatal(got)
	}
	c.check(1)
}

func TestCatalogDecline(t *testing.T) {
	c := newCatalog(t, "requires_payment_method")
	for range 2 {
		if got := c.charge(c.machine, "declined", 200); got["status"] != "declined" {
			t.Fatal(got)
		}
	}
	c.check(0)
}

func TestCatalogPermissionWithdrawal(t *testing.T) {
	c := newCatalog(t, "succeeded")
	c.exec("DELETE FROM role_assignments WHERE client_id=$1", c.client)
	if got := c.charge(c.machine, "withdrawn-role", 401); got["code"] != "authorization_stale" {
		t.Fatal(got)
	}
	if c.posts != 0 {
		t.Fatal("charged despite role removal")
	}
}

func TestCatalogRevocation(t *testing.T) {
	c := newCatalog(t, "succeeded")
	c.cardCustomer = "cus_another"
	c.charge(c.machine, "wrong-card", 409)
	c.cardCustomer = "cus_personal"
	original := c.b.application
	c.b.application = uuid.NewString()
	c.charge(c.machine, "cross-app", 401)
	c.b.application = original
	c.exec("UPDATE payment_method_consents SET revoked_at=now()")
	c.charge(c.machine, "withdrawn", 409)
	if c.posts != 0 {
		t.Fatal("charged despite revocation")
	}
}

func TestCatalogAdmin(t *testing.T) {
	c := newCatalog(t, "succeeded")
	w := c.controlJSON("POST", catalogPath, c.input)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	c.check(1)
}

func TestCatalogConcurrentReplay(t *testing.T) {
	c := newCatalog(t, "succeeded")
	entered, release := make(chan struct{}), make(chan struct{})
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method == "POST" {
			select {
			case <-entered:
				t.Error("second charge")
				return nil, context.Canceled
			default:
				close(entered)
			}
			<-release
		}
		if r.URL.Path == "/v1/payment_intents" && r.Method == "GET" {
			return billingProviderJSON(map[string]any{"data": []any{}}, 200), nil
		}
		return c.stripe(r)
	})
	server := httptest.NewServer(c.b.router)
	defer server.Close()
	sdk := client.Client{BaseURL: server.URL, ApplicationID: c.application, HTTPClient: server.Client(), AccessToken: func(context.Context) (string, error) { return c.machine, nil }}
	var input client.CatalogChargeRequest
	raw, _ := json.Marshal(c.input)
	if err := json.Unmarshal(raw, &input); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := sdk.ChargeCatalog(t.Context(), input, "concurrent"); done <- err }()
	select {
	case <-entered:
	case err := <-done:
		t.Fatal("charge did not reach provider", err)
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("provider timeout")
	}
	replay, err := sdk.ChargeCatalog(t.Context(), input, "concurrent")
	close(release)
	if firstErr := <-done; firstErr != nil || err != nil || replay.Status != "pending" {
		t.Fatal(firstErr, err, replay)
	}
	history, err := sdk.ListCatalogCharges(t.Context(), "")
	if err != nil || len(history.Items) != 1 || history.Items[0].AttemptID != replay.AttemptID || history.Items[0].Status != "succeeded" {
		t.Fatal(history, err)
	}
	c.check(1)
}

func TestCatalogOptInDenial(t *testing.T) {
	c := newCatalog(t, "succeeded")
	c.exec("UPDATE billing_profiles SET default_strategy='prepaid',permitted_strategies=ARRAY['prepaid','direct']")
	c.charge(c.machine, "not-fallback", 409)
	if c.posts != 0 {
		t.Fatal("attempted card fallback")
	}
}

func TestCatalogMigration(t *testing.T) {
	c := newCatalog(t, "succeeded")
	c.charge(c.machine, "catalog-upgrade", 200)
	db, err := sql.Open("pgx", c.app.DB.Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	provider, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = provider.ApplyVersion(t.Context(), 47, false); err == nil || !strings.Contains(err.Error(), "cannot discard catalog consent or charge history") {
		t.Fatalf("expected catalog rollback guard, got %v", err)
	}
	c.check(1)
}

func TestCatalogAdminGating(t *testing.T) {
	c := newCatalog(t, "succeeded")
	path := "customers/user/" + c.user
	if c.b.customerAdmin("GET", path, nil, 200)["can_charge_catalog"] != true {
		t.Fatal("missing catalog authority")
	}
	c.exec("UPDATE control_user_sessions SET authenticated_at=now()-interval '30 minutes'")
	if c.b.customerAdmin("GET", path, nil, 200)["can_charge_catalog"] != false {
		t.Fatal("stale admin authority")
	}
	if w := c.controlJSON("POST", catalogPath, c.input); w.Code != 403 || c.posts != 0 {
		t.Fatal(w.Code)
	}
}

func TestCatalogCharge(t *testing.T) {
	c := newCatalog(t, "succeeded")
	use := c.use
	use.Purpose, use.Timing = "catalog", "once"
	c.savedFixture.check(use, false)
	use.CatalogPrice = *c.terms.Price
	c.savedFixture.check(use, true)
	use.AmountMinor--
	c.savedFixture.check(use, false)
	use.AmountMinor++
	const key = "purchase-one"
	c.charge(c.weak, key, 403)
	c.charge(c.token, key, 403)
	c.charge(c.machine, "", 400)
	c.input["amount_minor"] = 1
	c.charge(c.machine, key, 400)
	delete(c.input, "amount_minor")
	for _, field := range []string{"merchant_id", "subject_id", "payment_method_id", "price_id"} {
		old := c.input[field]
		c.input[field] = uuid.New()
		c.charge(c.machine, key, 409)
		c.input[field] = old
	}
	result := c.charge(c.machine, key, 200)
	c.savedFixture.check(use, false)
	if _, err := c.app.DB.Exec(t.Context(), "UPDATE checkout_sessions SET application_id=$1 WHERE id=$2", uuid.New(), result["attempt_id"]); err == nil {
		t.Fatal("tenant reassignment allowed")
	}
	if result["status"] != "succeeded" || result["payment_id"] == nil {
		t.Fatal(result)
	}
	hosted := "/v1/applications/" + c.application + "/billing/checkout-sessions/" + result["attempt_id"].(string)
	if w := c.call("GET", hosted, nil, c.token, "192.0.2.1"); w.Code != 404 {
		t.Fatal("saved attempt treated as hosted checkout", w.Code)
	}
	detail := c.b.customerAdmin("GET", "payments/"+result["payment_id"].(string), nil, 200)
	if detail["can_capture"] != false || detail["can_release"] != false || detail["can_capture_and_fulfill"] != false {
		t.Fatal("automatic charge offered manual actions")
	}
	for _, projection := range []any{result, detail, c.b.customerAdmin("GET", "payments", nil, 200), c.b.customerAdmin("GET", "catalog-charges", nil, 200)} {
		raw, _ := json.Marshal(projection)
		for _, private := range []string{"pi_example", "pm_card", c.cardCustomer, "client_secret", "provider_payment_id", "stripe_url"} {
			if strings.Contains(string(raw), private) {
				t.Fatal("private payment data in history", private)
			}
		}
	}
	if c.charge(c.machine, key, 200)["attempt_id"] != result["attempt_id"] {
		t.Fatal("not replayed")
	}
	c.charge(c.machine, "duplicate-reference", 409)
	c.input["external_reference"] = "second"
	c.charge(c.machine, key, 409)
	c.charge(c.machine, "different-key", 409)
	if w := c.deliver("evt_success", "payment_intent.succeeded", c.intent); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	w := c.call("GET", "/v1/applications/"+c.application+catalogPath, nil, c.machine, "192.0.2.1")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "order-one") || strings.Contains(w.Body.String(), "secret") {
		t.Fatal(w.Code, w.Body)
	}
	c.check(1)
}
