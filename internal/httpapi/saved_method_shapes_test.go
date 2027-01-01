package httpapi

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

// Use a plain list request and inspect the wire keys: decoding into optional
// SDK fields would not distinguish absent expiry from explicit nulls.
func listedMethods(t *testing.T, f *savedFixture) []map[string]any {
	t.Helper()
	w := f.call("GET", f.path, nil, f.token, "192.0.2.1")
	var page struct {
		Items []map[string]any `json:"items"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil || page.Items == nil {
		t.Fatal("invalid payment method list", w.Code)
	}
	return page.Items
}

func checkListedMethod(t *testing.T, f *savedFixture, brand string) {
	t.Helper()
	items := listedMethods(t, f)
	if len(items) != 1 {
		t.Fatalf("expected one approved method, got %d", len(items))
	}
	item := items[0]
	agreed, _ := item["agreed_at"].(string)
	if _, err := time.Parse(time.RFC3339, agreed); err != nil {
		t.Fatal("missing or invalid agreement timestamp")
	}
	want := map[string]any{
		"id": f.id, "merchant_id": f.terms.Merchant.String(), "provider_id": f.connection,
		"agreed_at": agreed, "agreement_version": "off_session_v1", "purpose": f.terms.Purpose,
		"timing": f.terms.Timing, "currency": "EUR", "max_amount_minor": float64(f.terms.Maximum),
		"brand": brand, "last_four": "1234", "is_default": false,
	}
	if brand == "visa" {
		want["exp_month"], want["exp_year"] = float64(10), float64(2099)
	}
	if f.terms.Price != nil {
		want["catalog_price_id"] = f.terms.Price.String()
	}
	for key, value := range want {
		if item[key] != value {
			t.Errorf("missing or incorrect %s for %s", key, brand)
		}
	}
	for key := range item {
		if _, ok := want[key]; !ok {
			t.Errorf("unexpected field %s for %s", key, brand)
		}
	}
}

func TestSavedMethodListShape(t *testing.T) {
	for purpose, timing := range map[string]string{"invoice": "on_due_date", "subscription": "on_renewal"} {
		t.Run(purpose+" card without custom policy", func(t *testing.T) {
			f := newSaved(t, "user")
			f.terms.Purpose, f.terms.Timing = purpose, timing
			f.request("POST", "/setup", 201)
			f.complete(f.cardCustomer, 200)
			checkListedMethod(t, f, "visa")
		})
	}
	t.Run("catalog card without custom policy", func(t *testing.T) {
		c := newCatalog(t, "succeeded")
		checkListedMethod(t, c.savedFixture, "visa")
	})
	t.Run("approved custom card", func(t *testing.T) {
		c := customSaved(t, "user", "card", "succeeded")
		checkListedMethod(t, c.savedFixture, "visa")
	})
	t.Run("approved custom SEPA without card expiry", func(t *testing.T) {
		c := customSaved(t, "user", "sepa_debit", "processing")
		checkListedMethod(t, c.savedFixture, "sepa_debit")
		// Disabling new charges must not prevent the payer managing prior consent.
		c.exec("UPDATE custom_checkout_policies SET saved_charges_enabled=false")
		checkListedMethod(t, c.savedFixture, "sepa_debit")
		c.charge(403)
		if c.posts.Load() != 0 {
			t.Fatal("disabled policy allowed collection")
		}
	})
}

func TestSavedSEPAWithdrawalAfterApproval(t *testing.T) {
	for _, withdrawal := range []string{"inactive mandate", "payer revocation"} {
		t.Run(withdrawal, func(t *testing.T) {
			c := customSaved(t, "user", "sepa_debit", "processing")
			checkListedMethod(t, c.savedFixture, "sepa_debit")
			provider := http.DefaultTransport
			mandateChecks := 0
			http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
				switch r.Method + " " + r.URL.Path {
				case "GET /v1/mandates/mandate_test":
					mandateChecks++
				case "POST /v1/payment_methods/pm_bank/detach":
					// Revocation must take effect even while provider removal is pending.
					return billingProviderJSON(nil, 503), nil
				}
				return provider.RoundTrip(r)
			})
			if withdrawal == "inactive mandate" {
				c.inactive = true
			} else {
				c.request("DELETE", "/"+c.id, 202)
				if len(listedMethods(t, c.savedFixture)) != 0 {
					t.Fatal("revoked consent still listed")
				}
			}
			c.charge(409)
			if (mandateChecks > 0) != c.inactive || c.posts.Load() != 0 {
				t.Fatalf("mandate checks %d, payment submissions %d", mandateChecks, c.posts.Load())
			}
			cardState(t, c.b, "NOT EXISTS(SELECT FROM custom_checkouts) AND NOT EXISTS(SELECT FROM payments) AND NOT EXISTS(SELECT FROM entitlement_grants)")
		})
	}
}
