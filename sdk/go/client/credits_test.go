package client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestCreditClient(t *testing.T) {
	var action string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer machine" {
			t.Error("machine authentication")
		}
		if r.Method == "GET" {
			if r.URL.RequestURI() != "/v1/applications/app/subjects/user/subject/billing/credits?cursor=page" {
				t.Error(r.URL)
			}
			w.Write([]byte(`{"items":[],"totals":[{"available":"9007199254740993"}]}`))
			return
		}
		var in CreditOperation
		if r.Method != "POST" || r.URL.Path != "/v1/applications/app/billing/credits/"+action || r.Header.Get("Idempotency-Key") != "credit-key" ||
			json.NewDecoder(r.Body).Decode(&in) != nil || in.OrderID != "order" || in.Reason != "reason" || in.ExternalReference != "reference" {
			t.Error("invalid credit request", r.URL, in)
		}
		w.Write([]byte(`{"consumed":"9007199254740993"}`))
	}))
	defer server.Close()
	c := Client{BaseURL: server.URL, ApplicationID: "app", token: "machine", expiresAt: time.Now().Add(time.Hour)}
	ctx := context.Background()
	for name, call := range map[string]func(context.Context, CreditOperation, string) (CreditReceipt, error){
		"consume": c.ConsumeCredits, "reserve": c.ReserveCredits, "capture": c.CaptureCredits, "release": c.ReleaseCredits} {
		action = name
		in := CreditOperation{OrderID: "order", Reason: "reason", ExternalReference: "reference"}
		if name == "reserve" {
			in.TTLSeconds = 30
		}
		if name == "release" || name == "capture" {
			in.HoldID = "held"
		}
		receipt, err := call(ctx, in, "credit-key")
		if err != nil || receipt.Consumed != "9007199254740993" {
			t.Fatal(receipt, err)
		}
	}
	page, err := c.GetCreditHistory(ctx, "user", "subject", "page")
	if err != nil || len(page.Totals) != 1 || page.Totals[0].Available != "9007199254740993" {
		t.Fatal(page, err)
	}
}
