package httpapi

import (
	"database/sql"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/pressly/goose/v3"
	"github.com/supaapps/platform93/internal/database"
	"github.com/supaapps/platform93/internal/kernel"
)

func (f *oauthSecurityFixture) contactCall(method, path, token, body string, want int) string {
	f.t.Helper()
	r := httptest.NewRequest(method, "/v1/applications/"+f.application+path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, r)
	if w.Code != want {
		f.t.Fatalf("%s %s: %d want %d %s", method, path, w.Code, want, w.Body)
	}
	return w.Body.String()
}

func TestSecurityContactsPostgres(t *testing.T) {
	f := newOAuthSecurityFixture(t)
	ctx := t.Context()
	s := &Server{app: f.httpApp}
	f.exec(`INSERT INTO notification_providers(application_id,name,config_ciphertext,sender_email,verified_at) VALUES($1,'test','test','notify@example.test',now())`, f.application)
	token := f.accessToken(false)
	const root = "/me/security-contacts"
	call := func(method, path, body string, want int) string {
		t.Helper()
		return f.contactCall(method, root+path, token, body, want)
	}
	check := func(query string, args ...any) {
		t.Helper()
		var ok bool
		if err := f.app.DB.QueryRow(ctx, query, args...).Scan(&ok); err != nil || !ok {
			t.Fatalf("%s: %v", query, err)
		}
	}
	apply := func() {
		t.Helper()
		f.exec(`UPDATE notifications SET status='delivered',delivered_at=now()-interval '2 hours' WHERE id IN (SELECT alert_id FROM account_changes WHERE status='pending')`)
		f.exec(`UPDATE account_changes SET created_at=now()-interval '2 hours',apply_after=now()-interval '1 minute' WHERE status='pending'`)
		if err := s.sweepChanges(database.Installation(ctx)); err != nil {
			t.Fatal(err)
		}
		check(`SELECT NOT EXISTS(SELECT FROM account_changes WHERE status<>'applied')`)
	}
	call("POST", "", `{"channel":"email","destination":"user@example.test"}`, 422)
	call("POST", "", `{"channel":"sms","destination":"+12025550123"}`, 422)
	start := func(email, old string) string {
		data, _ := json.Marshal(contactRequest{Channel: "email", Destination: email, Replaces: old})
		raw := call("POST", "", string(data), 202)
		var result struct {
			ID string `json:"contact_id"`
		}
		if json.Unmarshal([]byte(raw), &result) != nil || result.ID == "" || strings.Contains(raw, email) {
			t.Fatal("unexpected proof response")
		}
		var cipher string
		if err := f.app.DB.QueryRow(ctx, `SELECT proof_ciphertext FROM security_deliveries WHERE contact_id=$1`, result.ID).Scan(&cipher); err != nil {
			t.Fatal(err)
		}
		code, err := f.app.Vault.Decrypt(cipher, "contact-proof:"+result.ID)
		if err != nil {
			t.Fatal(err)
		}
		path := "/" + result.ID + "/verify"
		call("POST", path, `{"code":"wrong"}`, 404)
		body := `{"code":"` + string(code) + `"}`
		call("POST", path, body, 202)
		call("POST", path, body, 404)
		check(`SELECT count(*)=1 FROM account_changes c JOIN notifications n ON n.id=c.alert_id WHERE c.status='pending' AND delay_seconds>=3600 AND n.recipient='user@example.test'`)
		check(`SELECT NOT EXISTS(SELECT FROM security_deliveries WHERE contact_id=$1 AND kind='pending_change')`, result.ID)
		return result.ID
	}
	id := start("second@example.test", "")
	if strings.Contains(call("GET", "", "", 200), id) {
		t.Fatal("pending contact active")
	}
	apply()
	list := call("GET", "", "", 200)
	if !strings.Contains(list, id) || strings.Contains(list, "@") {
		t.Fatal(list)
	}
	other := *f
	other.user, other.session = kernel.NewID().String(), kernel.NewID().String()
	f.exec(`INSERT INTO users(id,application_id,email,normalized_email) VALUES($1,$2,'another@example.test','another@example.test')`, other.user, f.application)
	f.exec(`INSERT INTO user_sessions(id,application_id,user_id,refresh_digest,expires_at) VALUES($1,$2,$3,$4,now()+interval '1 day')`, other.session, f.application, other.user, f.app.Vault.Digest("another"))
	f.contactCall("DELETE", root+"/"+id, other.accessToken(false), "", 404)
	f.contactCall("GET", root, other.accessToken(true), "", 403)
	newID := start("third@example.test", id)
	check(`SELECT count(*)=1 FROM security_deliveries WHERE contact_id=$1 AND kind='pending_change'`, id)
	if !strings.Contains(call("GET", "", "", 200), id) {
		t.Fatal("early replacement")
	}
	apply()
	call("DELETE", "/"+newID, "", 202)
	if !strings.Contains(call("GET", "", "", 200), newID) {
		t.Fatal("early removal")
	}
	f.exec(`INSERT INTO user_sessions(application_id,user_id,refresh_digest,expires_at) VALUES($1,$2,$3,now()+interval '1 hour')`, f.application, f.user, f.app.Vault.Digest("new-session"))
	f.exec(`INSERT INTO user_authentication_methods(application_id,user_id,method_type,status) VALUES($1,$2,'webauthn','active')`, f.application, f.user)
	check(`SELECT count(DISTINCT kind)=3 FROM security_deliveries WHERE contact_id=$1 AND kind IN ('sign_in','passkey','pending_change')`, newID)
	apply()
	check(`SELECT count(*)=0 FROM security_contacts WHERE removed_at IS NULL`)
	check(`SELECT count(*)=6 FROM audit_records WHERE changes->>'action'='security_contact' AND changes::text NOT LIKE '%@%'`)
}

func TestSecurityProofLimitsPostgres(t *testing.T) {
	f := newOAuthSecurityFixture(t)
	f.exec(`INSERT INTO notification_providers(application_id,name,config_ciphertext,sender_email,verified_at) VALUES($1,'test','test','notify@example.test',now())`, f.application)
	const root = "/me/security-contacts"
	token := f.accessToken(false)
	for _, scenario := range []string{"expired", "exhausted", "cancel"} {
		var proof struct {
			ID string `json:"contact_id"`
		}
		body := f.contactCall("POST", root, token, `{"channel":"email","destination":"other@example.test"}`, 202)
		if err := json.Unmarshal([]byte(body), &proof); err != nil {
			t.Fatal(err)
		}
		path := root + "/" + proof.ID + "/verify"
		f.exec("UPDATE security_contacts SET proof_digest=$2 WHERE id=$1", proof.ID, f.app.Vault.Digest("ABCD2345"))
		const valid = `{"code":"ABCD2345"}`
		switch scenario {
		case "expired":
			f.exec("UPDATE security_contacts SET expires_at=now()-interval '1 minute' WHERE id=$1", proof.ID)
		case "exhausted":
			for range 8 {
				f.contactCall("POST", path, token, `{"code":"wrong"}`, 404)
			}
		case "cancel":
			var pending changeStatus
			if err := json.Unmarshal([]byte(f.contactCall("POST", path, token, valid, 202)), &pending); err != nil {
				t.Fatal(err)
			}
			f.contactCall("POST", "/me/account-changes/"+pending.ID+"/cancel", token, "", 204)
		}
		f.contactCall("POST", path, token, valid, 404)
	}
	var clear bool
	if err := f.app.DB.QueryRow(t.Context(), `SELECT NOT EXISTS(SELECT FROM security_contacts WHERE active_at IS NOT NULL) AND NOT EXISTS(SELECT FROM account_changes WHERE status='pending')`).Scan(&clear); err != nil || !clear {
		t.Fatal(clear, err)
	}
}

func TestSecurityAlertScopePostgres(t *testing.T) {
	f := newOAuthSecurityFixture(t)
	const path = "/security-alerts"
	scope := f.scope("security-alerts/send")
	f.exec(`UPDATE clients SET allowed_grants=ARRAY['client_credentials'],allowed_scopes=ARRAY[$2::text,$3::text] WHERE id=$1`, f.client, scope, f.scope("billing/read"))
	f.exec(`WITH role AS (INSERT INTO roles(application_id,key,name,scope,permissions) VALUES($1,'alerts','Alerts','application',ARRAY['security-alerts:send','billing:read']) RETURNING id)
 INSERT INTO role_assignments(application_id,role_id,client_id) SELECT $1,id,$2 FROM role`, f.application, f.client)
	machine := func(scope string) string {
		w := f.call("POST", "/oidc/token", url.Values{"client_id": {f.client}, "client_secret": {"fixture-secret"}, "grant_type": {"client_credentials"}, "scope": {scope}}, "", "192.0.2.1")
		var result struct {
			Token string `json:"access_token"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Token == "" {
			t.Fatalf("machine token %d", w.Code)
		}
		return result.Token
	}
	body := `{"template":"suspicious_activity","event_id":"` + kernel.NewID().String() + `","user_id":"` + f.user + `"}`
	f.contactCall("POST", path, f.accessToken(false), body, 403)
	f.contactCall("POST", path, machine(f.scope("billing/read")), body, 403)
	token := machine(scope)
	send := func(data string, status int) { t.Helper(); f.contactCall("POST", path, token, data, status) }
	send(strings.Replace(body, "suspicious_activity", "marketing", 1), 422)
	send(strings.Replace(body, "{", `{"recipient":"any@example.test",`, 1), 400)
	foreign := kernel.NewID().String()
	f.exec(`INSERT INTO applications(id,organization_id,name,slug) SELECT $1,organization_id,'Other',$1::uuid::text FROM applications WHERE id=$2`, foreign, f.application)
	user := kernel.NewID().String()
	f.exec(`INSERT INTO users(id,application_id,email,normalized_email) VALUES($1,$2,'another@example.test','another@example.test')`, user, foreign)
	send(strings.Replace(body, f.user, user, 1), 404)
	send(body, 204)
	f.exec(`INSERT INTO security_contacts(id,application_id,user_id,channel,destination_ciphertext,destination_digest,session_id,verified_at,active_at) VALUES($1,$2,$3,'email','fixture','fixture',$4,now(),now())`, kernel.NewID(), f.application, f.user, f.session)
	send(body, 204)
	body = `{"template":"suspicious_activity","event_id":"` + kernel.NewID().String() + `","user_id":"` + f.user + `"}`
	send(body, 204)
	send(body, 429)
	var count int
	if err := f.app.DB.QueryRow(t.Context(), "SELECT count(*) FROM security_deliveries").Scan(&count); err != nil || count != 1 {
		t.Fatal(count, err)
	}
}

func TestSecurityPaymentMethodPostgres(t *testing.T) {
	f := newStripeWebhookFixture(t)
	f.exec(`INSERT INTO billing_customers(application_id,subject_type,subject_id,provider_connection_id,provider_customer_id) VALUES($1,'user',$2,$3,'cus_security')`, f.application, f.user, f.connection)
	f.exec(`INSERT INTO security_contacts(id,application_id,user_id,channel,destination_ciphertext,destination_digest,session_id,verified_at,active_at) VALUES($1,$2,$3,'email','fixture','fixture',$4,now(),now())`, kernel.NewID(), f.application, f.user, f.session)
	for range 2 {
		w := f.deliver("evt_method", "payment_method.attached", map[string]any{"id": "pm_fixture", "customer": "cus_security"})
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body)
		}
	}
	w := f.raw([]byte(`{"id":"evt_detach","type":"payment_method.detached","data":{"object":{"id":"pm_fixture","customer":null},"previous_attributes":{"customer":"cus_security"}}}`), f.app.Now(), true)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	var count int
	if err := f.app.DB.QueryRow(t.Context(), "SELECT count(*) FROM security_deliveries WHERE kind='payment_method'").Scan(&count); err != nil || count != 2 {
		t.Fatal(count, err)
	}
}

func TestSecurityContactMigrationPostgres(t *testing.T) {
	f := newOAuthSecurityFixture(t)
	db, err := sql.Open("pgx", f.app.DB.Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for range 2 {
		if err = goose.DownTo(db, ".", 18); err != nil {
			t.Fatal(err)
		}
		if err = goose.Up(db, "."); err != nil {
			t.Fatal(err)
		}
	}
	if f.httpApp.DB.Pool == f.app.DB.Pool {
		t.Skip("restricted runtime not configured")
	}
	if err = database.GrantRuntime(t.Context(), f.app.DB.Config().ConnString(), f.httpApp.DB.Config().ConnConfig.User); err != nil {
		t.Fatal(err)
	}
	ctx := database.Application(t.Context(), f.application)
	if _, err = f.httpApp.DB.Exec(ctx, `INSERT INTO security_sms_limits(application_id) VALUES($1)`, f.application); err != nil {
		t.Fatal(err)
	}
	var count int
	if err = f.httpApp.DB.QueryRow(database.Application(ctx, kernel.NewID().String()), "SELECT count(*) FROM security_sms_limits").Scan(&count); err != nil || count != 0 {
		t.Fatal(count, err)
	}
	if err = f.app.DB.QueryRow(ctx, `SELECT count(*) FROM pg_trigger WHERE tgname='immutable_tenant' AND tgrelid IN ('security_contacts'::regclass,'security_deliveries'::regclass,'security_sms_limits'::regclass)`).Scan(&count); err != nil || count != 3 {
		t.Fatal(count, err)
	}
}
