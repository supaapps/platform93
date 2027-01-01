package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/supaapps/platform93/internal/database"
	"github.com/supaapps/platform93/internal/kernel"
)

func (b *billingReviewFixture) customerAdmin(method, path string, body any, status int) map[string]any {
	b.t.Helper()
	raw, _ := json.Marshal(body)
	r := httptest.NewRequest(method, "/v1/control/applications/"+b.application+"/billing/"+path, bytes.NewReader(raw))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", b.app.PublicURL)
	r.AddCookie(&http.Cookie{Name: "p93_control_access", Value: b.controlToken})
	w := httptest.NewRecorder()
	b.router.ServeHTTP(w, r)
	if w.Code != status {
		b.t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
	}
	var result map[string]any
	if status != 204 {
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			b.t.Fatal(err)
		}
	}
	return result
}

func TestBillingCustomerAdmin(t *testing.T) {
	b := newBillingReviewFixture(t)
	user := "customers/user/" + b.user
	workspace := "customers/workspace/" + b.workspace
	for _, path := range []string{user, workspace} {
		c := b.customerAdmin("GET", path, nil, 200)
		if c["version"] != float64(0) || c["default_strategy"] != "direct" {
			t.Fatal(c)
		}
		b.customerAdmin("PATCH", path, map[string]any{"version": 0, "customer_type": "business", "billing_email": "billing@example.test"}, 422)
		b.customerAdmin("PATCH", path, map[string]any{"version": 0, "customer_type": "individual", "billing_email": "billing@example.test"}, 422)
		b.customerAdmin("PATCH", path, map[string]any{"version": 0, "customer_type": "business", "legal_name": "Example", "billing_email": "billing@example.test"}, 204)
		b.customerAdmin("PATCH", path, map[string]any{"version": 0, "accounting_reference": "stale"}, 409)
	}
	b.exec(`UPDATE billing_profiles SET tax_id='legacy-secret',tax_ids='[{"type":"vat","value":"typed-secret"}]' WHERE subject_id=$1`, b.user)
	c := b.customerAdmin("GET", user, nil, 200)
	raw, _ := json.Marshal(c)
	if c["masked_tax_id"] != "****" || bytes.Contains(raw, []byte("secret")) {
		t.Fatal("unmasked tax identifier")
	}
	address := map[string]any{"line1": "Main", "city": "Denver", "postal_code": "80202", "country_code": "US"}
	edit := map[string]any{"version": c["version"], "address": address}
	b.customerAdmin("PATCH", user, edit, 422)
	address["region"] = "CO"
	address["country_code"] = "ZZ"
	b.customerAdmin("PATCH", user, edit, 422)
	address["country_code"] = "US"
	edit["accounting_reference"] = "customer-42"
	b.customerAdmin("PATCH", user, edit, 409)
	seller := kernel.NewID()
	b.exec(`INSERT INTO billing_merchants(id,application_id,legal_name) VALUES($1,$2,'Seller')`, seller, b.application)
	edit["merchant_id"] = seller
	b.customerAdmin("PATCH", user, edit, 204)
	b.customerAdmin("PATCH", user, edit, 409)
	page := b.customerAdmin("GET", "customers?q=CUSTOMER-42", nil, 200)
	items := page["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["subject_id"] != b.user {
		t.Fatal(page)
	}
	c = b.customerAdmin("GET", user, nil, 200)
	edit["version"] = c["version"]
	address = c["address"].(map[string]any)
	edit["address"] = address
	address["city"] = "Boulder"
	b.customerAdmin("PATCH", user, edit, 204)
	c = b.customerAdmin("GET", user, nil, 200)
	if c["address"].(map[string]any)["city"] != "Boulder" {
		t.Fatal(c)
	}
	edit["version"] = c["version"]
	edit["accounting_reference"] = "must-roll-back"
	b.customerAdmin("PATCH", user, edit, 409)
	if b.customerAdmin("GET", user, nil, 200)["accounting_reference"] != "customer-42" {
		t.Fatal("partial update")
	}
}

func TestBillingCustomerIsolation(t *testing.T) {
	b := newBillingReviewFixture(t)
	other, user := kernel.NewID(), kernel.NewID()
	b.exec(`INSERT INTO applications(id,organization_id,name,slug) SELECT $1,organization_id,'Other','other' FROM applications WHERE id=$2`, other, b.application)
	b.exec(`INSERT INTO users(id,application_id,email,normalized_email) VALUES($1,$2,'other@example.test','other@example.test')`, user, other)
	b.customerAdmin("GET", "customers/user/"+user.String(), nil, 404)
	b.customerAdmin("PATCH", "customers/user/"+user.String(), map[string]any{"version": 0, "default_strategy": "prepaid", "permitted_strategies": []string{"prepaid"}}, 404)
	if len(b.customerAdmin("GET", "customers?q=other", nil, 200)["items"].([]any)) != 0 {
		t.Fatal("foreign customer")
	}
	b.exec(`INSERT INTO billing_choice_policies(application_id,allowlist) VALUES($1,'{}')`, other)
	if os.Getenv("PLATFORM93_TEST_RUNTIME_URL") != "" {
		ctx := database.Application(t.Context(), b.application)
		var count int
		if err := b.httpApp.DB.QueryRow(ctx, `SELECT count(*) FROM billing_choice_policies`).Scan(&count); err != nil || count != 0 {
			t.Fatal(count, err)
		}
		if _, err := b.httpApp.DB.Exec(ctx, `INSERT INTO billing_choice_policies(application_id,allowlist) VALUES($1,'{}')`, other); err == nil {
			t.Fatal("foreign policy created")
		}
		if _, err := b.httpApp.DB.Exec(database.Installation(t.Context()), `UPDATE billing_choice_policies SET application_id=$1 WHERE application_id=$2`, b.application, other); err == nil {
			t.Fatal("tenant changed")
		}
	}
	for _, token := range []string{b.accessToken(false), b.machineToken()} {
		r := httptest.NewRequest("GET", "/v1/control/applications/"+b.application+"/billing/customers", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		b.router.ServeHTTP(w, r)
		if w.Code != 401 && w.Code != 403 {
			t.Fatal(w.Code)
		}
	}
	b.exec(`UPDATE organization_memberships SET role='auditor' WHERE control_user_id=$1`, b.controlUser)
	b.customerAdmin("GET", "customers", nil, 403)
	b.customerAdmin("GET", "payment-choices", nil, 403)
	b.customerAdmin("PUT", "payment-choices", map[string]any{"version": 0, "allowlist": []string{"direct"}}, 403)
	b.customerAdmin("PATCH", "customers/user/"+b.user, map[string]any{"version": 0, "default_strategy": "prepaid", "permitted_strategies": []string{"prepaid"}}, 403)
}

func TestBillingCustomerLockKey(t *testing.T) {
	app, id := kernel.NewID().String(), kernel.NewID().String()
	key := billingLockKey(app, "workspace", id)
	if key != app+":workspace:"+id || key != billingLockKey(strings.ToUpper(app), "workspace", strings.ToUpper(id)) || key == billingLockKey(app, "user", id) {
		t.Fatal("inconsistent billing subject lock")
	}
}

func TestBillingCustomerOutstandingCheckout(t *testing.T) {
	b := newBillingReviewFixture(t)
	token := b.accessToken(false)
	b.profileCall("GET", "/me/billing-profile", token, nil, 200)
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		return billingProviderJSON(map[string]string{"id": "cs_pending", "url": "https://checkout.stripe.com/fixture", "status": "open"}, 200), nil
	})
	if w := b.jsonCall("/billing/checkout-sessions", b.checkoutBody(false), token, "attempt-open"); w.Code != 201 {
		t.Fatal(w.Code, w.Body)
	}
	path := "customers/user/" + b.user
	edit := map[string]any{"version": 1, "default_strategy": "prepaid", "permitted_strategies": []string{"prepaid"}}
	for _, status := range []string{"open", "pending", "completed"} {
		b.exec(`UPDATE checkout_sessions SET status=$1`, status)
		if b.customerAdmin("PATCH", path, edit, 409)["code"] != "checkout_reconciliation_pending" {
			t.Fatal("attempt not protected")
		}
	}
	b.exec(`UPDATE checkout_sessions SET status='expired'`)
	b.customerAdmin("PATCH", path, edit, 204)
}

func TestBillingCustomerPolicy(t *testing.T) {
	b := newBillingReviewFixture(t)
	token := b.accessToken(false)
	options := func() map[string]any {
		return b.profileCall("GET", "/me/billing-profile", token, nil, 200)["payment_options"].(map[string]any)
	}
	if v := options(); v["default_strategy"] != "direct" || v["checkout_available"] != true || len(v["choices"].([]any)) != 0 {
		t.Fatal(v)
	}
	path := "customers/user/" + b.user
	policy := "payment-choices"
	if len(b.customerAdmin("GET", policy, nil, 200)["allowlist"].([]any)) != 0 {
		t.Fatal("choice enabled")
	}
	b.customerAdmin("PUT", policy, map[string]any{"version": 0, "allowlist": []string{"postpaid"}}, 403)
	b.customerAdmin("PUT", policy, map[string]any{"version": 0, "allowlist": []string{"direct", "prepaid"}}, 204)
	b.customerAdmin("PUT", policy, map[string]any{"version": 0, "allowlist": []string{}}, 409)
	if v := options()["choices"].([]any); len(v) != 1 || v[0] != "direct" {
		t.Fatal(v)
	}
	b.customerAdmin("PUT", policy, map[string]any{"version": 1, "allowlist": []string{}}, 204)
	b.profileCall("PATCH", "/me/billing-profile", token, map[string]any{"version": 1, "default_strategy": "direct"}, 400)
	for _, bad := range []string{"complimentary", "mixed", "credit", ""} {
		b.customerAdmin("PATCH", path, map[string]any{"version": 1, "default_strategy": bad, "permitted_strategies": []string{bad}}, 422)
	}
	b.customerAdmin("PATCH", path, map[string]any{"version": 1, "default_strategy": "prepaid", "permitted_strategies": []string{"direct"}}, 422)
	b.customerAdmin("PATCH", path, map[string]any{"version": 1, "default_strategy": "postpaid", "permitted_strategies": []string{"postpaid"}}, 403)
	b.customerAdmin("PATCH", path, map[string]any{"version": 1, "default_strategy": "direct", "permitted_strategies": []string{"direct", "postpaid"}, "approved": true}, 400)
	edit := map[string]any{"version": 1, "default_strategy": "prepaid", "permitted_strategies": []string{"direct", "prepaid"}}
	b.customerAdmin("PATCH", path, edit, 204)
	if v := options(); v["default_strategy"] != "prepaid" || v["checkout_available"] != false || len(v["choices"].([]any)) != 0 {
		t.Fatal(v)
	}
	edit["version"] = 0
	b.customerAdmin("PATCH", "customers/workspace/"+b.workspace, edit, 204)
	b.assertNonDirectDenied(token)
}

func (b *billingReviewFixture) assertNonDirectDenied(token string) {
	b.t.Helper()
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		b.t.Error("provider contacted")
		return billingProviderJSON(nil, 500), nil
	})
	for _, workspace := range []bool{false, true} {
		body := b.checkoutBody(workspace)
		key := "customer-" + body["price_id"].(string)
		if workspace {
			key += "-workspace"
		}
		for range 2 {
			w := b.jsonCall("/billing/checkout-sessions", body, token, key)
			if w.Code != 409 || !strings.Contains(w.Body.String(), "order_routing_required") {
				b.t.Fatal(w.Code, w.Body)
			}
		}
		body["strategy"] = "direct"
		if w := b.jsonCall("/billing/checkout-sessions", body, token, key+"-forged"); w.Code != 400 {
			b.t.Fatal(w.Code, w.Body)
		}
	}
}

func TestBillingCustomerPublishedSDKDenial(t *testing.T) {
	if os.Getenv("PLATFORM93_RELEASED_SDK") == "" {
		t.Skip("set PLATFORM93_RELEASED_SDK to the installed release directory")
	}
	b, _ := upgradedBillingFixture(t)
	b.customerAdmin("PATCH", "customers/user/"+b.user, map[string]any{"version": 7, "default_strategy": "prepaid", "permitted_strategies": []string{"prepaid", "direct"}}, 204)
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		t.Error("provider contacted")
		return billingProviderJSON(nil, 500), nil
	})
	server := httptest.NewServer(b.router)
	defer server.Close()
	cmd := exec.Command("node", "--input-type=module", "-e", `
 import assert from "node:assert/strict";
 const {Platform93Client} = await import(process.env.PLATFORM93_RELEASED_SDK + "/dist/index.js");
 const app = new Platform93Client({baseUrl:process.env.API,applicationId:process.env.APP_ID,accessToken:()=>process.env.SESSION}).application();
 await assert.rejects(app.checkout(JSON.parse(process.env.CHECKOUT),"legacy-checkout"), e=>e.problem.status===409 && e.problem.code==="order_routing_required");
 `)
	body, _ := json.Marshal(b.checkoutBody(false))
	cmd.Env = append(os.Environ(), "API="+server.URL, "APP_ID="+b.application, "SESSION="+b.accessToken(false), "CHECKOUT="+string(body))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	var count int
	if err := b.app.DB.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM checkout_sessions)+(SELECT count(*) FROM payments)+(SELECT count(*) FROM entitlement_grants)`).Scan(&count); err != nil || count != 0 {
		t.Fatal(count, err)
	}
}
