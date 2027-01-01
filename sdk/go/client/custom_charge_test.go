package client

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestChargeCustom(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in CustomChargeRequest
		if r.Method != "POST" || r.URL.Path != "/v1/applications/app/billing/custom-charges" || r.Header.Get("Authorization") != "Bearer machine" ||
			r.Header.Get("Idempotency-Key") != "custom-key" || json.NewDecoder(r.Body).Decode(&in) != nil || in.PaymentMethodID != "agreement" || in.Order.TotalMinor != 620 {
			t.Error("wrong custom charge request")
		}
		w.Write([]byte(`{"attempt_id":"attempt","status":"pending","amount_minor":620,"currency":"EUR"}`))
	}))
	defer server.Close()
	c := Client{BaseURL: server.URL, ApplicationID: "app", token: "machine", expiresAt: time.Now().Add(time.Hour)}
	got, err := c.ChargeCustom(t.Context(), CustomChargeRequest{PaymentMethodID: "agreement", Order: CustomCheckoutCreate{TotalMinor: 620}}, "custom-key")
	if err != nil || got.Status != "pending" || got.AttemptID != "attempt" || got.AmountMinor != 620 {
		t.Fatal(got, err)
	}
}
