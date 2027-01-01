package httpapi

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"

	"github.com/pressly/goose/v3"
	"github.com/supaapps/platform93/internal/database"
	"github.com/supaapps/platform93/internal/kernel"
)

func (b *billingReviewFixture) profileCall(method, path, token string, body any, want int) map[string]any {
	b.t.Helper()
	raw, _ := json.Marshal(body)
	r := httptest.NewRequest(method, "/v1/applications/"+b.application+path, bytes.NewReader(raw))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	b.router.ServeHTTP(w, r)
	if w.Code != want {
		b.t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body.String())
	}
	var result map[string]any
	if want == 200 {
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			b.t.Fatal(err)
		}
	}
	return result
}

func TestBillingIdentity(t *testing.T) {
	b := newBillingReviewFixture(t)
	token := b.accessToken(false)
	path := "/workspaces/" + b.workspace + "/billing-profile"
	old := b.profileCall("GET", path, token, nil, 200)
	if old["customer_type"] != nil || old["merchant_id"] != nil {
		t.Fatal(old)
	}
	address := kernel.NewID().String()
	b.exec(`INSERT INTO addresses(id,application_id,billing_profile_id,line1,city,region,postal_code,country_code,is_active) VALUES($1,$2,$3,'Example','Denver','CO','80202','US',true)`, address, b.application, old["id"])
	for _, bad := range []map[string]any{{"customer_type": "workspace"}, {"billing_email": "bad"}, {"locale": "!"}, {"tax_ids": []any{map[string]string{"value": "missing type"}}}} {
		bad["version"] = 1
		b.profileCall("PATCH", path, token, bad, 422)
	}
	b.profileCall("PATCH", path, token, map[string]any{"version": 1, "merchant_id": kernel.NewID()}, 400)
	identity := map[string]any{"version": 1, "customer_type": "individual", "legal_name": "Example", "contact_name": "Contact", "billing_email": "billing@example.test", "locale": "en-US", "tax_ids": []any{map[string]string{"type": "vat", "value": "123"}}}
	b.profileCall("PATCH", path, token, identity, 204)
	b.profileCall("PATCH", path, token, identity, 409)
	b.profileCall("PATCH", path, token, map[string]any{"version": 2, "name": "Display"}, 204)
	profile := b.profileCall("GET", path, token, nil, 200)
	if profile["id"] != old["id"] || profile["default_address_id"] != address || profile["name"] != "Display" || profile["tax_id"] != nil {
		t.Fatal(profile)
	}
	delete(identity, "version")
	for k, v := range identity {
		got, _ := json.Marshal(profile[k])
		want, _ := json.Marshal(v)
		if !bytes.Equal(got, want) {
			t.Fatalf("%s: %s != %s", k, got, want)
		}
	}
	user := b.profileCall("GET", "/me/billing-profile", token, nil, 200)
	if user["customer_type"] != nil || user["email"] != "user@example.test" {
		t.Fatal(user)
	}
	b.exec(`DELETE FROM billing_customers WHERE subject_id=$1`, b.workspace)
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		for key, want := range map[string]string{"email": "billing@example.test", "name": "Example", "address[country]": "US", "address[state]": "CO", "metadata[platform93_tax_id]": ""} {
			if got := r.FormValue(key); got != want {
				t.Errorf("%s=%q, want %q", key, got, want)
			}
		}
		return billingProviderJSON(map[string]string{"id": "cus_new"}, 200), nil
	})
	if id, err := b.s.ensureStripeCustomer(context.Background(), b.application, b.provider, "workspace", b.workspace, "fixture", stripeAPIVersion); err != nil || id != "cus_new" {
		t.Fatalf("customer: %s %v", id, err)
	}
}

func TestBillingIdentityOptInDenial(t *testing.T) {
	b := newBillingReviewFixture(t)
	token := b.accessToken(false)
	b.profileCall("GET", "/me/billing-profile", token, nil, 200)
	b.profileCall("PATCH", "/me/billing-profile", token, map[string]any{"version": 1, "customer_type": "business"}, 204)
	b.exec(`INSERT INTO subscriptions(id,application_id,subject_type,subject_id,price_id,provider_connection_id,provider_subscription_id,status) VALUES($1,$2,'user',$3,$4,$5,'sub_existing','active')`, kernel.NewID(), b.application, b.user, b.price, b.provider)
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		t.Error("single_subscription should deny before provider call")
		return billingProviderJSON(nil, 500), nil
	})
	w := b.jsonCall("/billing/checkout-sessions", b.checkoutBody(false), token, "duplicate-subscription")
	if w.Code != 409 || !bytes.Contains(w.Body.Bytes(), []byte("subscription_exists")) {
		t.Fatalf("%d: %s", w.Code, w.Body.String())
	}
}

func TestBillingMerchantIsolation(t *testing.T) {
	b := newBillingReviewFixture(t)
	token := b.machineToken()
	post := func(path string, data any, key, auth string, want int) string {
		t.Helper()
		w := b.jsonCall(path, data, auth, key)
		if w.Code != want {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
		var result struct{ ID string }
		if want == 201 {
			if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || result.ID == "" {
				t.Fatal(w.Body.String())
			}
		}
		return result.ID
	}
	path := "/billing/merchants"
	seller := map[string]string{"legal_name": "Example seller"}
	post(path, seller, "user-denied", b.accessToken(false), 403)
	id := post(path, seller, "seller-one", token, 201)
	if id != post(path, seller, "seller-one", token, 201) {
		t.Fatal("duplicate seller")
	}
	other := post(path, seller, "seller-two", token, 201)
	foreignApp, foreignSeller, foreignUser := kernel.NewID(), kernel.NewID(), kernel.NewID()
	b.exec(`INSERT INTO applications(id,organization_id,name,slug) SELECT $1,organization_id,'Other','other' FROM applications WHERE id=$2`, foreignApp, b.application)
	b.exec(`INSERT INTO users(id,application_id,email,normalized_email) VALUES($1,$2,'other@example.test','other@example.test')`, foreignUser, foreignApp)
	b.exec(`INSERT INTO billing_merchants(id,application_id,legal_name) VALUES($1,$2,'Other')`, foreignSeller, foreignApp)
	t.Run("runtime row policies", func(t *testing.T) {
		if os.Getenv("PLATFORM93_TEST_RUNTIME_URL") == "" {
			t.Skip("requires a non-owner runtime role")
		}
		ctx := database.Application(t.Context(), b.application)
		var count int
		if err := b.httpApp.DB.QueryRow(ctx, `SELECT count(*) FROM billing_merchants`).Scan(&count); err != nil || count != 2 {
			t.Fatalf("visible sellers: %d %v", count, err)
		}
		if _, err := b.httpApp.DB.Exec(ctx, `INSERT INTO billing_merchants(id,application_id,legal_name) VALUES($1,$2,'Forbidden')`, kernel.NewID(), foreignApp); err == nil {
			t.Fatal("cross-application seller created")
		}
	})
	if _, err := b.app.DB.Exec(t.Context(), `INSERT INTO billing_profiles(id,application_id,subject_type,subject_id,merchant_id) VALUES($1,$2,'workspace',$3,$4)`, kernel.NewID(), b.application, b.workspace, foreignSeller); err == nil {
		t.Fatal("foreign seller reference accepted")
	}
	binding := map[string]any{"version": 1, "merchant_id": id, "accounting_reference": "A-1"}
	post("/subjects/user/"+foreignUser.String()+"/billing/merchant", binding, "foreign-user", token, 404)
	subject := "/subjects/user/" + b.user + "/billing"
	path = subject + "/merchant"
	post(path, map[string]any{"version": 1, "merchant_id": foreignSeller}, "foreign-seller", token, 409)
	post(path, binding, "bind-seller", token, 204)
	post(path, binding, "bind-seller", token, 204)
	post(path, map[string]any{"version": 2, "merchant_id": other}, "rebind-seller", token, 409)
	profile := b.profileCall("GET", subject, token, nil, 200)["billing_profile"].(map[string]any)
	if profile["merchant_id"] != id || profile["accounting_reference"] != "A-1" || profile["version"] != float64(2) {
		t.Fatal(profile)
	}
	if _, err := b.app.DB.Exec(context.Background(), `UPDATE billing_profiles SET merchant_id=$1 WHERE id=$2`, other, profile["id"]); err == nil {
		t.Fatal("reassigned merchant")
	}
}

func upgradedBillingFixture(t *testing.T) (*billingReviewFixture, string) {
	b := newBillingReviewFixture(t)
	db, err := sql.Open("pgx", b.app.DB.Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = goose.DownTo(db, ".", 15); err != nil {
		t.Fatal(err)
	}
	id := kernel.NewID().String()
	b.exec(`INSERT INTO billing_profiles(id,application_id,subject_type,subject_id,name,email,tax_id,version) VALUES($1,$2,'user',$3,'Original','original@example.test','legacy',7)`, id, b.application, b.user)
	if err = goose.Up(db, "."); err != nil {
		t.Fatal(err)
	}
	return b, id
}

func TestBillingIdentityUpgrade(t *testing.T) {
	b, id := upgradedBillingFixture(t)
	p := b.profileCall("GET", "/me/billing-profile", b.accessToken(false), nil, 200)
	if p["id"] != id || p["version"] != float64(7) || p["name"] != "Original" || p["email"] != "original@example.test" || p["tax_id"] != "legacy" || p["customer_type"] != nil || p["merchant_id"] != nil || len(p["tax_ids"].([]any)) != 0 {
		t.Fatal(p)
	}
}

func TestBillingIdentityPublishedSDK(t *testing.T) {
	if os.Getenv("PLATFORM93_RELEASED_SDK") == "" {
		t.Skip("set PLATFORM93_RELEASED_SDK to the installed release directory")
	}
	b, id := upgradedBillingFixture(t)
	b.exec(`UPDATE prices SET checkout_config='{}' WHERE id=$1`, b.price)
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/v1/checkout/sessions" || r.FormValue("customer") != "cus_user" {
			t.Errorf("unexpected provider request: %s", r.URL.Path)
		}
		return billingProviderJSON(map[string]any{"id": "cs_legacy", "url": "https://checkout.stripe.com/fixture", "status": "open"}, 200), nil
	})
	server := httptest.NewServer(b.router)
	defer server.Close()
	cmd := exec.Command("node", "--input-type=module", "-e", `
 import assert from "node:assert/strict";
 const {Platform93Client} = await import(process.env.PLATFORM93_RELEASED_SDK + "/dist/index.js");
 const app = new Platform93Client({baseUrl:process.env.API,applicationId:process.env.APP_ID,accessToken:()=>process.env.SESSION}).application();
 const profile=await app.getBillingProfile();
 assert.equal(profile.id,process.env.PROFILE);
 await app.updateBillingProfile({version:profile.version,name:"Updated"});
 assert.equal((await app.getBillingProfile()).tax_id,"legacy");
 const checkout=await app.checkout(JSON.parse(process.env.CHECKOUT),"legacy-checkout");
 assert.equal(checkout.provider_session_id,"cs_legacy");
 `)
	body, _ := json.Marshal(b.checkoutBody(false))
	cmd.Env = append(os.Environ(), "API="+server.URL, "APP_ID="+b.application, "SESSION="+b.accessToken(false), "PROFILE="+id, "CHECKOUT="+string(body))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}
