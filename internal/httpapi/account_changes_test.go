package httpapi

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/supaapps/platform93/internal/database"
	"github.com/supaapps/platform93/internal/kernel"
)

func TestAccountChangeDelays(t *testing.T) {
	if _, ok := parseChangeTiers([]byte(`{"admin":{"password":1}}`)); ok {
		t.Fatal("unrecognized tier")
	}
	for _, raw := range []string{`null`, `{"password":null}`, `{"email":-1}`, `{"recovery":1.1}`, `{"other":2}`} {
		if _, ok := parseChangeDelays([]byte(raw)); ok {
			t.Fatal(raw)
		}
	}
	delays, ok := parseChangeDelays([]byte(`{"password":60,"email":0}`))
	if !ok || delays["password"] != 60 || len(delays) != 1 {
		t.Fatal(delays)
	}
}

func TestAccountChangeTierFloor(t *testing.T) {
	f := newOAuthSecurityFixture(t)
	f.exec(`UPDATE users SET assurance_tier='mfa' WHERE id=$1`, f.user)
	f.exec(`UPDATE applications SET internal_config=internal_config||'{"account_change_delays":{"email":300,"password":60},"account_change_tiers":{"mfa":{"email":1,"password":200}}}' WHERE id=$1`, f.application)
	tx, err := f.app.DB.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer rollback(tx, t.Context())
	for action, want := range map[string]int{"email": 300, "password": 200, "recovery": 200, "unlink": 0} {
		if got, err := changeDelay(t.Context(), tx, f.application, f.user, action); err != nil || got != want {
			t.Fatal(action, got, err)
		}
	}
}

func TestAccountChangePostgres(t *testing.T) {
	for _, outcome := range []string{"apply", "cancel", "session", "stale", "undelivered", "suspended", "race", "zero", "minimum"} {
		t.Run(outcome, func(t *testing.T) {
			f := newOAuthSecurityFixture(t)
			ctx := context.Background()
			s := &Server{app: f.httpApp}
			if outcome != "zero" {
				f.exec(`UPDATE applications SET internal_config=internal_config||'{"account_change_delays":{"mfa_removal":60}}' WHERE id=$1`, f.application)
			}
			f.exec(`INSERT INTO notification_providers(application_id,name,config_ciphertext,sender_email,verified_at) VALUES($1,'test','test','notify@example.test',now())`, f.application)
			method := kernel.NewID().String()
			f.exec(`INSERT INTO user_authentication_methods(id,application_id,user_id,method_type,status) VALUES($1,$2,$3,'totp','active')`, method, f.application, f.user)
			token := f.accessToken(false)
			root := "/v1/applications/" + f.application
			call := func(verb, path string, body url.Values, bearer string) *httptest.ResponseRecorder {
				return f.call(verb, root+path, body, bearer, "192.0.2.1")
			}
			submit := func() *httptest.ResponseRecorder { return call("DELETE", "/me/mfa/methods/"+method, nil, token) }
			check := func(expected string) {
				t.Helper()
				var status string
				if err := f.app.DB.QueryRow(ctx, `SELECT status FROM user_authentication_methods WHERE id=$1`, method).Scan(&status); err != nil || status != expected {
					t.Fatalf("status %q: %v", status, err)
				}
			}
			if denied := submit(); denied.Code != 403 {
				t.Fatalf("missing MFA proof: %d", denied.Code)
			}
			f.exec(`UPDATE user_sessions SET amr=ARRAY['password','totp'] WHERE id=$1`, f.session)
			w := submit()
			if outcome == "zero" {
				if w.Code != 204 {
					t.Fatal(w.Code, w.Body.String())
				}
				check("disabled")
				return
			}
			var c changeStatus
			if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &c) != nil || c.ID == "" || c.ApplyAfter.IsZero() {
				t.Fatal(w.Code, w.Body.String())
			}
			if retry := submit(); retry.Code != 202 || !strings.Contains(retry.Body.String(), c.ID) {
				t.Fatal(retry.Code, retry.Body.String())
			}
			if list := call("GET", "/me/account-changes", nil, token); list.Code != 200 || !strings.Contains(list.Body.String(), c.ID) {
				t.Fatal(list.Code, list.Body.String())
			}
			check("active")
			var alert, cipher string
			if err := f.app.DB.QueryRow(ctx, `SELECT n.id,n.payload_ciphertext FROM notifications n JOIN account_changes c ON n.id=c.alert_id WHERE c.id=$1 AND n.recipient='user@example.test'`, c.ID).Scan(&alert, &cipher); err != nil {
				t.Fatal(err)
			}
			raw, err := f.app.Vault.Decrypt(cipher, "notification:"+alert)
			if err != nil {
				t.Fatal(err)
			}
			code := regexp.MustCompile(`p93_cancel_[a-zA-Z0-9_-]+`).FindString(string(raw))
			if code == "" {
				t.Fatal("missing cancellation code")
			}
			cancel := "/account-changes/" + c.ID + "/cancel"
			if preview := call("GET", cancel, nil, ""); preview.Code != 200 || preview.Header().Get("X-Frame-Options") != "DENY" {
				t.Fatal("preview")
			}
			if call("POST", cancel, url.Values{"code": {"wrong"}}, "").Code != 404 {
				t.Fatal("invalid code")
			}
			confirm := func() int { return call("POST", cancel, url.Values{"code": {code}}, "").Code }
			switch outcome {
			case "minimum":
				f.exec(`UPDATE users SET assurance_tier='mfa' WHERE id=$1`, f.user)
			case "cancel":
				foreign := kernel.NewID().String()
				f.exec(`INSERT INTO applications(id,organization_id,name,slug) SELECT $1,organization_id,'Other',$1::uuid::text FROM applications WHERE id=$2`, foreign, f.application)
				if got := f.call("POST", "/v1/applications/"+foreign+cancel, url.Values{"code": {code}}, "", "192.0.2.3"); got.Code != 404 {
					t.Fatalf("cross-application code: %d", got.Code)
				}
				other := *f
				other.user, other.session = kernel.NewID().String(), kernel.NewID().String()
				f.exec(`INSERT INTO users(id,application_id,email,normalized_email) VALUES($1,$2,'another@example.test','another@example.test')`, other.user, f.application)
				f.exec(`INSERT INTO user_sessions(id,application_id,user_id,refresh_digest,expires_at) VALUES($1,$2,$3,$4,now()+interval '1 hour')`, other.session, f.application, other.user, f.app.Vault.Digest(other.session))
				otherToken := other.accessToken(false)
				if got := call("GET", "/me/account-changes", nil, otherToken); got.Code != 200 || strings.Contains(got.Body.String(), c.ID) {
					t.Fatalf("another user's change list: %d", got.Code)
				}
				if got := call("POST", "/me"+cancel, nil, otherToken); got.Code != 404 {
					t.Fatalf("another user's cancellation: %d", got.Code)
				}
				for i := 0; i < 21; i++ {
					got := f.call("POST", root+cancel, url.Values{"code": {"wrong"}}, "", "192.0.2.2")
					if i < 20 && got.Code != 404 || i == 20 && got.Code != 429 {
						t.Fatalf("cancellation attempt %d: %d", i+1, got.Code)
					}
				}
				if confirm() != 200 || confirm() != 404 {
					t.Fatal("single-use cancellation")
				}
			case "session":
				if call("POST", "/me/account-changes/"+c.ID+"/cancel", nil, token).Code != 204 {
					t.Fatal("session cancellation")
				}
			case "stale":
				f.exec(`UPDATE users SET version=version+1 WHERE id=$1`, f.user)
			case "suspended":
				f.exec(`UPDATE users SET status='suspended' WHERE id=$1`, f.user)
			}
			if outcome != "undelivered" {
				f.exec(`UPDATE notifications SET status='delivered',delivered_at=now()-interval '2 minutes' WHERE id=$1`, alert)
			}
			f.exec(`UPDATE account_changes SET created_at=now()-interval '3 minutes',apply_after=now()-interval '1 minute' WHERE id=$1`, c.ID)
			done := make(chan int, 1)
			if outcome == "race" {
				go func() { done <- confirm() }()
			}
			for range 2 {
				if err := s.sweepChanges(database.Installation(ctx)); err != nil {
					t.Fatal(err)
				}
			}
			if outcome == "apply" || outcome == "race" && <-done == 404 {
				check("disabled")
			} else {
				check("active")
			}
			var count int
			if err := f.app.DB.QueryRow(ctx, `SELECT count(*) FROM audit_records WHERE application_id=$1 AND action LIKE 'account.change.%'`, f.application).Scan(&count); err != nil || count != 2 {
				t.Fatal(count, err)
			}
		})
	}
}
