package httpapi

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/pressly/goose/v3"
	"github.com/supaapps/platform93/internal/database"
	"github.com/supaapps/platform93/internal/generated"
)

const customSavedPath = "/billing/custom-charges"

// Persisted approvals must survive contract regeneration. Version the digest
// before changing the encoding rather than replacing this fixture.
func TestCustomApprovalDigest(t *testing.T) {
	const terms = `{"address_id":"01900000-0000-7000-8000-000000000001","address_version":3,"cancel_uri":"https://example.test/cancel","currency":"EUR","external_reference":"service-1","lines":[{"currency":"EUR","description":"Consulting","quantity":1,"reference":"line-1","tax_behavior":"inclusive","tax_code":"txcd_10000000","tax_minor":19,"unit_amount_minor":119}],"merchant_id":"01900000-0000-7000-8000-000000000002","payment_method":"card","reason":"Approved purchase","subject_id":"01900000-0000-7000-8000-000000000003","subject_type":"user","success_uri":"https://example.test/success","total_minor":119}`
	var order generated.CustomCheckoutCreate
	if err := json.Unmarshal([]byte(terms), &order); err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(customDigest(order)); got != "04c174eef0540f3eb7538c9d5799a1afbb4d90a0c75092c2f7682e136c59dc10" {
		t.Fatalf("stored consent digest changed: %s", got)
	}
}

type customSavedFixture struct {
	*savedFixture
	b              *billingReviewFixture
	in             generated.CustomChargeRequest
	machine, weak  string
	intent         map[string]any
	posts          atomic.Int32
	tax            customProvider
	lost, inactive bool
}

func customSaved(t *testing.T, subject, method, state string) *customSavedFixture {
	t.Helper()
	f := newSaved(t, subject)
	f.exec("UPDATE provider_connections SET application_id=$1,inheritable=false WHERE id=$2", f.application, f.connection)
	c := &customSavedFixture{savedFixture: f, b: &billingReviewFixture{workspaceHTTPFixture: f.workspaceHTTPFixture}}
	address := uuid.New()
	f.exec(`INSERT INTO addresses(id,application_id,billing_profile_id,line1,city,postal_code,country_code,is_active)
 VALUES($1,$2,$3,'Example','Berlin','10115','DE',true)`, address, f.application, f.use.Profile)
	f.exec(`INSERT INTO custom_checkout_policies(application_id,currency,minimum_minor,maximum_minor,provider_connection_id) VALUES($1,'EUR',100,5000,$2)`, f.application, f.connection)
	o := &c.in.Order
	if err := json.Unmarshal([]byte(`{"currency":"EUR","total_minor":620,"address_version":1,"external_reference":"approved-order","reason":"Approved quote",
 "lines":[{"description":"Support","quantity":2,"unit_amount_minor":250,"tax_code":"txcd_10000000","tax_behavior":"inclusive","tax_minor":80,"currency":"EUR"},{"description":"Setup","quantity":1,"unit_amount_minor":100,"tax_code":"txcd_10000000","tax_behavior":"exclusive","tax_minor":20,"currency":"EUR"}]}`), o); err != nil {
		t.Fatal(err)
	}
	o.SubjectId, o.MerchantId, o.AddressId = uuid.MustParse(f.account), f.terms.Merchant, address
	o.SuccessUri, o.CancelUri = f.terms.Success, f.terms.Cancel
	o.SubjectType = "user"
	if subject == "workspace" {
		o.SubjectType = "workspace"
	}
	o.PaymentMethod = "card"
	if method == "sepa_debit" {
		o.PaymentMethod = "sepa_debit"
	}
	f.terms.Order, f.terms.Maximum, f.terms.Purpose, f.terms.Timing = o, 620, "custom", "once"
	f.request("POST", "/setup", 403)
	f.exec("UPDATE custom_checkout_policies SET saved_charges_enabled=true")
	c.tax.tax = 80
	c.tax.install(t)
	tax := http.DefaultTransport
	pm := "pm_card"
	if method == "sepa_debit" {
		pm = "pm_bank"
	}
	c.intent = map[string]any{"id": "pi_custom", "status": state, "amount": 620, "amount_received": 0, "currency": "eur", "customer": f.cardCustomer, "payment_method": pm, "payment_method_types": []string{method}, "capture_method": "automatic", "client_secret": "pi_custom_secret_fixture"}
	if state == "succeeded" {
		c.intent["amount_received"] = 620
	}
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		if strings.HasPrefix(r.URL.Path, "/v1/tax/") {
			return tax.RoundTrip(r)
		}
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/customers":
			return f.provider(r)
		case "POST /v1/checkout/sessions":
			if r.FormValue("payment_method_types[0]") != method || !strings.Contains(r.FormValue("custom_text[submit][message]"), "620") {
				t.Error("wrong setup")
			}
			return billingProviderJSON(map[string]string{"id": "cs_setup", "mode": "setup", "url": "https://checkout.stripe.com/test", "customer": f.cardCustomer}, 200), nil
		case "GET /v1/setup_intents/seti_fixture":
			if method == "card" {
				return f.provider(r)
			}
			return billingProviderJSON(map[string]any{"id": "seti_fixture", "status": "succeeded", "usage": "off_session", "customer": f.cardCustomer, "metadata": f.metadata(), "mandate": "mandate_test",
				"payment_method": map[string]any{"id": pm, "type": method, "customer": f.cardCustomer, "sepa_debit": map[string]any{"last4": "1234"}}}, 200), nil
		case "GET /v1/mandates/mandate_test":
			status := "active"
			if c.inactive {
				status = "inactive"
			}
			return billingProviderJSON(map[string]any{"id": "mandate_test", "payment_method": pm, "status": status, "type": "multi_use", "payment_method_details": map[string]string{"type": method}}, 200), nil
		case "GET /v1/payment_methods/" + pm:
			return billingProviderJSON(map[string]string{"id": pm, "customer": f.cardCustomer, "type": method}, 200), nil
		case "POST /v1/payment_methods/" + pm + "/detach":
			return f.provider(r)
		case "POST /v1/payment_intents":
			c.posts.Add(1)
			id := r.FormValue("metadata[platform93_custom_attempt]")
			if r.Header.Get("Idempotency-Key") != "custom-saved-"+id || r.FormValue("amount") != "620" || r.FormValue("customer") != f.cardCustomer || r.FormValue("payment_method") != pm || r.FormValue("confirm") != "true" || r.FormValue("off_session") != "true" || method == "sepa_debit" && r.FormValue("mandate") != "mandate_test" {
				t.Error("wrong charge")
			}
			c.intent["metadata"] = map[string]string{"platform93_application_id": f.application, "platform93_custom_attempt": id, "platform93_external_reference": "approved-order"}
			if c.lost {
				return nil, context.DeadlineExceeded
			}
			if state == "requires_payment_method" {
				return billingProviderJSON(map[string]any{"error": map[string]any{"payment_intent": c.intent}}, 402), nil
			}
			return billingProviderJSON(c.intent, 200), nil
		case "GET /v1/payment_intents/pi_custom":
			return billingProviderJSON(c.intent, 200), nil
		case "GET /v1/payment_intents":
			if !c.lost {
				return billingProviderJSON(map[string]any{"data": []any{}, "has_more": false}, 200), nil
			}
			return billingProviderJSON(map[string]any{"data": []any{c.intent}, "has_more": false}, 200), nil
		default:
			t.Error("unexpected provider path", r.URL.Path)
			return billingProviderJSON(nil, 500), nil
		}
	})
	f.request("POST", "/setup", 201)
	f.complete(f.cardCustomer, 200)
	c.in.PaymentMethodId = uuid.MustParse(f.id)
	token := issueBillingTokens(c.b, []string{"billing:payments:charge", "billing:payments:charge_custom_amount"})
	c.machine = token("billing/payments/charge", customCharge)
	c.weak = token("billing/payments/charge")
	return c
}

func (c *customSavedFixture) charge(want int) generated.CustomCharge {
	c.t.Helper()
	w := c.b.jsonCall(customSavedPath, c.in, c.machine, "custom-saved")
	var result generated.CustomCharge
	if w.Code != want || strings.Contains(w.Body.String(), "secret") || want == 200 && json.Unmarshal(w.Body.Bytes(), &result) != nil {
		c.t.Fatalf("charge %d expected %d: %s", w.Code, want, w.Body)
	}
	return result
}

func TestCustomSavedOutcomes(t *testing.T) {
	for _, state := range []string{"requires_action", "processing", "requires_payment_method", "succeeded"} {
		t.Run(state, func(t *testing.T) {
			method := "card"
			if state == "processing" {
				method = "sepa_debit"
			}
			c := customSaved(t, "user", method, state)
			c.lost = state == "succeeded"
			got := c.charge(200)
			if state == "requires_payment_method" {
				if got.Status != "declined" || c.charge(200).Status != "declined" || c.posts.Load() != 1 {
					t.Fatal(got)
				}
				return
			}
			if state == "requires_action" {
				if got.Status != "action_required" {
					t.Fatal(got)
				}
				path := "/subjects/user/" + c.user + "/billing/payment-methods/" + c.id + "/authenticate"
				if w := c.b.jsonCall(path, map[string]any{"attempt_id": got.AttemptId}, c.token, ""); w.Code != 200 || !strings.Contains(w.Body.String(), "pi_custom_secret_fixture") {
					t.Fatal(w.Code)
				}
			} else if got.Status != "pending" {
				t.Fatal(got)
			}
			cardState(t, c.b, "NOT EXISTS(SELECT FROM billing_route_attempts WHERE status='charged') AND NOT EXISTS(SELECT FROM entitlement_grants)")
			if !c.lost {
				c.intent["status"], c.intent["amount_received"] = "succeeded", 620
				for range 2 {
					if w := c.deliver("evt_"+uuid.NewString(), "payment_intent.succeeded", c.intent); w.Code != 200 {
						t.Fatal(w.Code, w.Body)
					}
				}
			}
			if after := c.charge(200); after.Status != "succeeded" || after.AttemptId != got.AttemptId || c.posts.Load() != 1 || c.tax.transactions.Load() != 1 {
				t.Fatal(after, c.posts.Load(), c.tax.transactions.Load())
			}
			c.intent["id"] = "pi_other"
			if w := c.deliver("evt_other", "payment_intent.succeeded", c.intent); w.Code != 422 {
				t.Fatal("wrong payment association", w.Code)
			}
			cardState(t, c.b, "(SELECT count(*) FROM payments)=1 AND (SELECT count(*) FROM billing_route_attempts WHERE status='charged')=1 AND NOT EXISTS(SELECT FROM entitlement_grants) AND NOT EXISTS(SELECT FROM billing_ledger_entries) AND NOT EXISTS(SELECT FROM invoices)")
			var count int
			if err := c.httpApp.DB.QueryRow(database.Application(t.Context(), uuid.NewString()), "SELECT count(*) FROM custom_checkouts").Scan(&count); err != nil || count != 0 {
				t.Fatal(count, err)
			}
		})
	}
}

func TestCustomSavedDenied(t *testing.T) {
	c := customSaved(t, "user", "card", "succeeded")
	if w := c.b.jsonCall(customSavedPath, c.in, c.weak, "custom-saved"); w.Code != 403 {
		t.Fatal(w.Code)
	}
	c.exec("UPDATE custom_checkout_policies SET saved_charges_enabled=false")
	c.charge(403)
	c.exec("UPDATE custom_checkout_policies SET saved_charges_enabled=true")
	o := &c.in.Order
	o.TotalMinor = 621
	c.charge(422)
	o.TotalMinor = 620
	o.MerchantId = uuid.New()
	c.charge(422)
	o.MerchantId = c.terms.Merchant
	// A matching gross amount alone is not consent to repricing or different tax inputs.
	o.Lines[0].UnitAmountMinor, o.Lines[1].UnitAmountMinor = 240, 120
	c.charge(409)
	o.Lines[0].UnitAmountMinor, o.Lines[1].UnitAmountMinor = 250, 100
	*o.Lines[0].TaxMinor = 79
	c.charge(409)
	*o.Lines[0].TaxMinor = 80
	o.Lines[0].Quantity, o.Lines[0].UnitAmountMinor = 1, 500
	c.charge(409)
	o.Lines[0].Quantity, o.Lines[0].UnitAmountMinor = 2, 250
	o.Lines[0].Description = "Other"
	c.charge(409)
	o.Lines[0].Description = "Support"
	c.tax.tax = 81
	c.charge(409)
	c.tax.tax = 80
	c.exec("UPDATE payment_method_consents SET revoked_at=now()")
	c.charge(409)
	if c.posts.Load() != 0 {
		t.Fatal("charged")
	}
}

func TestCustomSavedOwner(t *testing.T) {
	c := customSaved(t, "workspace", "sepa_debit", "processing")
	c.inactive = true
	c.charge(409)
	c.inactive = false
	for _, to := range []string{successor(c.workspaceHTTPFixture).String(), c.user} {
		if w := c.controlJSON("POST", "/workspaces/"+c.account+"/owner-transfer", map[string]any{"new_owner_user_id": to}); w.Code != 200 {
			t.Fatal(w.Code, w.Body)
		}
		c.charge(409)
	}
	if c.posts.Load() != 0 {
		t.Fatal("charged")
	}
}

func TestCustomSavedRouteIsolation(t *testing.T) {
	c := customSaved(t, "user", "card", "processing")
	c.exec("UPDATE custom_checkout_policies SET allow_manual_capture=true,allow_partial_capture=true")
	manual := generated.CustomCheckoutCreateCaptureMethod("manual")
	c.in.Order.CaptureMethod = &manual
	c.request("POST", "/setup", 403)
	c.charge(422)
	c.in.Order.CaptureMethod = nil
	cardState(t, c.b, "NOT EXISTS(SELECT FROM billing_orders) AND NOT EXISTS(SELECT FROM payments)")
	if got := c.charge(200); got.Status != "pending" {
		t.Fatal(got)
	}
	// A different route and key cannot collect the same pending order.
	for _, mode := range []*generated.CustomCheckoutCreateCaptureMethod{nil, &manual} {
		c.in.Order.CaptureMethod = mode
		if w := c.b.jsonCall("/billing/custom-checkouts", c.in.Order, c.machine, "hosted-retry"); w.Code != 409 {
			t.Fatal(w.Code, w.Body)
		}
	}
	if c.posts.Load() != 1 {
		t.Fatal("unexpected charge count")
	}
	cardState(t, c.b, "(SELECT count(*) FROM custom_checkouts)=1 AND NOT EXISTS(SELECT FROM checkout_sessions) AND NOT EXISTS(SELECT FROM entitlement_grants)")
}

func TestCustomSavedDowngradeGuard(t *testing.T) {
	c := customSaved(t, "user", "card", "succeeded")
	c.charge(200)
	c.exec("UPDATE custom_checkout_policies SET saved_charges_enabled=false")
	db, err := sql.Open("pgx", c.app.DB.Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = goose.DownTo(db, ".", 48); err == nil || !strings.Contains(err.Error(), "cannot discard custom payment agreements or policy") {
		t.Fatal("expected saved agreement downgrade guard", err)
	}
	cardState(t, c.b, "(SELECT count(*) FROM custom_checkouts WHERE saved_status='succeeded')=1")
}

func TestCustomSavedMigration(t *testing.T) {
	f := newSaved(t, "user")
	db, err := sql.Open("pgx", f.app.DB.Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = goose.DownTo(db, ".", 47); err != nil {
		t.Fatal(err)
	}
	f.exec(`INSERT INTO custom_checkout_policies(application_id,currency,minimum_minor,maximum_minor,provider_connection_id)
 VALUES($1,'EUR',1,1000,$2)`, f.application, f.connection)
	if err = goose.Up(db, "."); err != nil {
		t.Fatal(err)
	}
	var enabled bool
	if err = db.QueryRow("SELECT saved_charges_enabled FROM custom_checkout_policies").Scan(&enabled); err != nil || enabled {
		t.Fatal(err, enabled)
	}
	f.request("POST", "/setup", 201)
	f.complete(f.cardCustomer, 200)
	f.check(f.use, true)
}

func TestCustomSavedChallengeGuard(t *testing.T) {
	c := customSaved(t, "user", "card", "requires_action")
	got := c.charge(200)
	path := "/subjects/user/" + c.user + "/billing/payment-methods/" + c.id + "/authenticate"
	denied := func() {
		t.Helper()
		w := c.b.jsonCall(path, map[string]any{"attempt_id": got.AttemptId}, c.token, "")
		if w.Code != 403 || strings.Contains(w.Body.String(), "pi_custom_secret") {
			t.Fatal(w.Code)
		}
	}
	c.intent["status"] = "requires_payment_method"
	c.intent["payment_method"] = nil
	c.intent["last_payment_error"] = map[string]any{"code": "authentication_required", "payment_method": map[string]any{"id": "pm_card"}}
	w := c.b.jsonCall(path, map[string]any{"attempt_id": got.AttemptId}, c.token, "")
	var challenge generated.CatalogChallenge
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &challenge) != nil || challenge.Status != "requires_payment_method" || challenge.ClientSecret != "pi_custom_secret_fixture" || strings.Contains(w.Body.String(), "pm_card") {
		t.Fatal("invalid challenge response", w.Code)
	}
	c.intent["status"] = "requires_action"
	c.intent["payment_method"] = "pm_card"
	delete(c.intent, "last_payment_error")
	c.intent["amount"] = 621
	denied()
	c.intent["amount"] = 620
	c.intent["payment_method"] = "pm_other"
	denied()
	c.intent["payment_method"] = "pm_card"
	c.exec("UPDATE payment_method_consents SET revoked_at=now()")
	denied()
	if c.posts.Load() != 1 {
		t.Fatal("resubmitted charge")
	}
}

func TestCustomSavedAdmin(t *testing.T) {
	c := customSaved(t, "user", "card", "succeeded")
	input := map[string]any{"order": c.in.Order, "payment_method_id": c.in.PaymentMethodId}
	if w := c.controlJSON("POST", customSavedPath, input); w.Code != 403 {
		t.Fatal(w.Code)
	}
	c.exec("UPDATE custom_checkout_policies SET control_user_id=$1", c.controlUser)
	if w := c.controlJSON("POST", customSavedPath, input); w.Code != 200 || !strings.Contains(w.Body.String(), "succeeded") {
		t.Fatal(w.Code, w.Body)
	}
	if c.posts.Load() != 1 {
		t.Fatal("unexpected number of charges")
	}
}

func TestCustomSavedConcurrent(t *testing.T) {
	c := customSaved(t, "user", "card", "succeeded")
	results := make(chan int, 6)
	for range cap(results) {
		go func() { results <- c.b.jsonCall(customSavedPath, c.in, c.machine, "custom-saved").Code }()
	}
	for range cap(results) {
		if code := <-results; code != 200 {
			t.Error(code)
		}
	}
	if c.charge(200).Status != "succeeded" || c.posts.Load() != 1 || c.tax.transactions.Load() != 1 {
		t.Fatal("duplicate or missing collection", c.posts.Load())
	}
	if w := c.b.jsonCall(customSavedPath, c.in, c.machine, "another-key"); w.Code != 409 {
		t.Fatal(w.Code, w.Body)
	}
	c.in.Order.Reason = "Different"
	c.charge(409)
	if c.posts.Load() != 1 {
		t.Fatal("resubmitted charge")
	}
}
