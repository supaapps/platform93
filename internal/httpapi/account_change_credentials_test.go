package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/supaapps/platform93/internal/database"
	"github.com/supaapps/platform93/internal/identity"
	"github.com/supaapps/platform93/internal/kernel"
)

func TestAccountChangeCredentials(t *testing.T) {
	for _, action := range []string{"password", "recovery", "email", "unlink"} {
		t.Run(action, func(t *testing.T) {
			f := newOAuthSecurityFixture(t)
			s := &Server{app: f.httpApp}
			ctx := context.Background()
			old, err := identity.HashPassword("old-test-password-2027")
			if err != nil {
				t.Fatal(err)
			}
			f.exec(`UPDATE users SET password_hash=$1 WHERE id=$2`, old, f.user)
			f.exec(`UPDATE applications SET internal_config=internal_config||'{"account_change_delays":{"password":60,"email":60,"unlink":60}}' WHERE id=$1`, f.application)
			f.exec(`INSERT INTO notification_providers(application_id,name,config_ciphertext,sender_email,verified_at) VALUES($1,'test','test','notify@example.test',now())`, f.application)
			token := f.accessToken(false)
			target := kernel.NewID().String()
			body := map[string]string{}
			const password = "new-test-password-2027"
			verb, path := "POST", ""
			switch action {
			case "email", "recovery":
				email, intent := "new@example.test", "change_email"
				path = "/me/email-change/verify"
				if action == "recovery" {
					email, intent = "user@example.test", "password_reset"
					path = "/auth/password/reset/verify"
					token = ""
					body["password"] = password
				}
				body["challenge_id"], body["code"] = target, "TESTCODE"
				f.exec(`INSERT INTO login_challenges(id,application_id,normalized_email,requested_by_user_id,intent,code_digest,link_digest,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,now()+interval '10 minutes')`, target, f.application, email, f.user, intent, f.app.Vault.Digest("TESTCODE"), f.app.Vault.Digest("test-link"))
			case "password":
				path = "/me/password/change"
				body["current_password"], body["new_password"] = "old-test-password-2027", password
			case "unlink":
				f.exec(`INSERT INTO user_identities(id,application_id,user_id,provider,provider_subject) VALUES($1,$2,$3,'google','stub')`, target, f.application, f.user)
				verb, path = "DELETE", "/me/auth/identities/"+target
			}
			raw, _ := json.Marshal(body)
			req := httptest.NewRequest(verb, "/v1/applications/"+f.application+path, bytes.NewReader(raw))
			req.Header.Set("Content-Type", "application/json")
			if token != "" {
				req.Header.Set("Authorization", "Bearer "+token)
			}
			w := httptest.NewRecorder()
			f.router.ServeHTTP(w, req)
			var c changeStatus
			if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &c) != nil || c.Action != action || c.ID == "" {
				t.Fatal(w.Code, w.Body.String())
			}
			check := func(applied bool) {
				t.Helper()
				var email, hash string
				var revoked, linked bool
				err := f.app.DB.QueryRow(ctx, `SELECT u.normalized_email,u.password_hash,s.revoked_at IS NOT NULL,EXISTS(SELECT 1 FROM user_identities WHERE user_id=u.id) FROM users u JOIN user_sessions s ON s.user_id=u.id WHERE u.id=$1 AND s.id=$2`, f.user, f.session).Scan(&email, &hash, &revoked, &linked)
				if err != nil {
					t.Fatal(err)
				}
				if linked != (action == "unlink" && !applied) || revoked != (action == "recovery" && applied) || (email == "new@example.test") != (action == "email" && applied) {
					t.Fatal("unexpected state", applied, linked, revoked)
				}
				if applied && (action == "password" || action == "recovery") {
					if !identity.VerifyPassword(hash, password) {
						t.Fatal("password not updated")
					}
				} else if hash != old {
					t.Fatal("unexpected password change")
				}
			}
			check(false)
			retry := func(payload map[string]string) *httptest.ResponseRecorder {
				b, _ := json.Marshal(payload)
				repeated := httptest.NewRequest(verb, req.URL.String(), bytes.NewReader(b))
				repeated.Header = req.Header.Clone()
				out := httptest.NewRecorder()
				f.router.ServeHTTP(out, repeated)
				return out
			}
			var again changeStatus
			if got := retry(body); got.Code != 202 || json.Unmarshal(got.Body.Bytes(), &again) != nil || again.ID != c.ID || !again.ApplyAfter.Equal(c.ApplyAfter) {
				t.Fatal(got.Code, got.Body.String())
			}
			if action == "recovery" {
				body["password"] = "different-password-2027"
				if got := retry(body); got.Code != 401 {
					t.Fatal(got.Code)
				}
			}
			f.exec(`UPDATE notifications SET status='delivered',delivered_at=now()-interval '2 minutes' WHERE id=(SELECT alert_id FROM account_changes WHERE id=$1)`, c.ID)
			f.exec(`UPDATE account_changes SET created_at=now()-interval '3 minutes',apply_after=now()-interval '1 minute' WHERE id=$1`, c.ID)
			if err := s.sweepChanges(database.Installation(ctx)); err != nil {
				t.Fatal(err)
			}
			check(true)
		})
	}
}
