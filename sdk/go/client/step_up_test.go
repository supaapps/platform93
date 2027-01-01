package client

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestStepUpClient(t *testing.T) {
	action := StepAction{OperationID: "operation", Action: "approve", Target: "object", Requirement: StepRule{"passkey", 60}}
	payload := []byte("immutable")
	expected := fmt.Sprintf("%x", sha256.Sum256(payload))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer machine" || r.Header.Get("Step-Up-User") != "user" {
			t.Error("wrong credentials")
		}
		if r.URL.Path == "/v1/applications/app/service/step-up/challenges" {
			var op StepOperation
			if json.NewDecoder(r.Body).Decode(&op) != nil || op.PayloadSHA256 != expected {
				t.Error("not bound")
			}
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(StepChallenge{"challenge", "nonce", time.Now().Add(time.Minute), []string{"passkey_uv"}, action.Requirement})
			return
		}
		var in struct {
			Operation StepOperation
			Assertion string
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil || in.Operation.PayloadSHA256 != expected {
			t.Error("payload changed")
		}
		receipt := StepReceipt{"app", "user", "session", in.Operation, "passkey_uv", time.Now().Unix()}
		switch in.Assertion {
		case "p93_step_redirect":
			http.Redirect(w, r, "/other", 307)
			return
		case "p93_step_wrong":
			receipt.Operation.Target = "other"
		case "p93_step_old":
			receipt.AuthTime -= 100
		case "p93_step_method":
			receipt.Factor = "totp"
		case "p93_step_denied":
			w.WriteHeader(403)
			return
		}
		_ = json.NewEncoder(w).Encode(receipt)
	}))
	defer server.Close()
	c := Client{BaseURL: server.URL, ApplicationID: "app", token: "machine", expiresAt: time.Now().Add(time.Hour)}
	ctx := context.Background()
	if _, err := c.StartStepUp(ctx, "user", action, payload); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ConsumeStepUp(ctx, "user", "p93_step_valid", action, payload); err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"redirect", "old", "wrong", "method", "denied"} {
		if _, err := c.ConsumeStepUp(ctx, "user", "p93_step_"+scenario, action, payload); err == nil {
			t.Fatal("accepted", scenario)
		}
	}
}
