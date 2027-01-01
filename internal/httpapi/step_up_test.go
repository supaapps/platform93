package httpapi

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/supaapps/platform93/internal/database"
	"github.com/supaapps/platform93/internal/identity"
	"github.com/supaapps/platform93/internal/kernel"
)

type stepFixture struct {
	*resourceOAuthFixture
	userToken, backend, base, code string
}

func newStepFixture(t *testing.T) *stepFixture {
	f := newResourceOAuthFixture(t)
	secret, err := identity.GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	id := kernel.NewID().String()
	sealed, err := f.app.Vault.Encrypt([]byte(secret), "totp:"+f.application+":"+f.user+":"+id)
	if err != nil {
		t.Fatal(err)
	}
	f.exec(`INSERT INTO user_authentication_methods(id,application_id,user_id,method_type,status,secret_ciphertext) VALUES($1,$2,$3,'totp','active',$4)`, id, f.application, f.user, sealed)
	f.exec(`UPDATE user_sessions SET amr=ARRAY['pwd','totp'] WHERE id=$1`, f.session)
	key, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	mac := hmac.New(sha1.New, key)
	mac.Write(binary.BigEndian.AppendUint64(nil, uint64(time.Now().Unix()/30)))
	digest := mac.Sum(nil)
	code := fmt.Sprintf("%06d", (binary.BigEndian.Uint32(digest[digest[19]&15:])&0x7fffffff)%1000000)
	return &stepFixture{f, f.accessToken(false), f.machineToken(f.scope("step_up/manage")), "/v1/applications/" + f.application, code}
}

func (f *stepFixture) request(method, path string, body any, token string, headers ...string) *httptest.ResponseRecorder {
	data, _ := json.Marshal(body)
	req := httptest.NewRequest(method, f.base+path, bytes.NewReader(data))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	for i := 0; i < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	return w
}

func (f *stepFixture) expect(w *httptest.ResponseRecorder, status int) map[string]any {
	f.t.Helper()
	if w.Code != status {
		f.t.Fatalf("expected %d, got %d: %s", status, w.Code, w.Body)
	}
	if status == 204 {
		return nil
	}
	return decodeTestResponse(f.t, w)
}
func stepInput() stepOperation {
	return stepOperation{ID: kernel.NewID().String(), Action: "document.publish", Target: "draft-1", Digest: fmt.Sprintf("%x", sha256.Sum256([]byte("content"))), Requirement: stepRule{"mfa", 90}}
}
func (f *stepFixture) start(op stepOperation) map[string]any {
	f.t.Helper()
	if strings.HasPrefix(op.Action, "me.") {
		return f.expect(f.request("POST", "/me/step-up/challenges", op, f.userToken), 201)
	}
	return f.expect(f.request("POST", "/service/step-up/challenges", op, f.backend, "Step-Up-User", f.userToken), 201)
}
func (f *stepFixture) totp(ch map[string]any, status int) string {
	f.t.Helper()
	result := f.expect(f.request("POST", "/me/step-up/challenges/"+ch["challenge_id"].(string)+"/prove", map[string]any{"nonce": ch["nonce"], "code": f.code}, f.userToken), status)
	assertion, _ := result["assertion"].(string)
	return assertion
}
func (f *stepFixture) consume(op stepOperation, proof string) *httptest.ResponseRecorder {
	return f.request("POST", "/service/step-up/consume", map[string]any{"operation": op, "assertion": proof}, f.backend, "Step-Up-User", f.userToken)
}
func TestStepUpOAuthRefresh(t *testing.T) {
	f := newStepFixture(t)
	scope := f.scope("step_up/manage")
	role := kernel.NewID().String()
	f.exec(`INSERT INTO roles(id,application_id,key,name,scope,permissions) VALUES($1,$2,'approval','Approval','application',ARRAY['step_up:manage'])`, role, f.application)
	f.exec(`INSERT INTO role_assignments(application_id,client_id,role_id) VALUES($1,$2,$3)`, f.application, f.machine, role)
	f.exec(`UPDATE clients SET allowed_scopes=ARRAY[$1,$2] WHERE id=$3`, scope, f.scope("roles/approval"), f.machine)
	machine := f.call("POST", "/oidc/token", url.Values{"client_id": {f.machine}, "client_secret": {"checker-secret"}, "grant_type": {"client_credentials"}, "scope": {scope}}, "", "192.0.2.1")
	f.backend = f.expect(machine, 200)["access_token"].(string)
	f.exec(`UPDATE user_sessions SET authenticated_at=date_trunc('second',now()-interval '2 minutes') WHERE id=$1`, f.session)
	tokens := f.tokens()
	f.userToken = tokens["access_token"].(string)
	op := stepInput()
	challenge := f.start(op)
	proof := f.totp(challenge, 200)
	var before, after, proofTime time.Time
	if err := f.app.DB.QueryRow(t.Context(), `SELECT ss.authenticated_at,c.authenticated_at FROM user_sessions ss JOIN step_up_challenges c ON c.session_id=ss.id WHERE ss.id=$1`, f.session).Scan(&before, &proofTime); err != nil {
		t.Fatal(err)
	}
	refreshed := f.call("POST", "/oidc/token", f.refreshBody(tokens["refresh_token"].(string)), "", "192.0.2.1")
	f.userToken = f.expect(refreshed, 200)["access_token"].(string)
	receipt := f.expect(f.consume(op, proof), 200)
	if err := f.app.DB.QueryRow(t.Context(), `SELECT authenticated_at FROM user_sessions WHERE id=$1`, f.session).Scan(&after); err != nil || !before.Equal(after) || receipt["auth_time"] != float64(proofTime.Unix()) || !proofTime.After(before) {
		t.Fatal("authentication times changed or conflated", err)
	}
}

func TestStepUpPolicy(t *testing.T) {
	f := newResourceLoginBoundaryFixture(t)
	client := stepFixture{resourceOAuthFixture: f.resourceOAuthFixture, base: "/v1/control/applications/" + f.application}
	admin := f.controlBearer()
	valid := map[string]any{"rules": map[string]stepRule{"me.password.change": {"passkey", 60}}}
	client.expect(client.request("PUT", "/step-up", valid, ""), 401)
	client.expect(client.request("PUT", "/step-up", map[string]any{"rules": map[string]stepRule{"me.unknown": {"mfa", 10}}}, admin), 422)
	client.expect(client.request("PUT", "/step-up", map[string]any{"rules": map[string]stepRule{"publish": {"mfa", 0}}}, admin), 422)
	for range 2 {
		client.expect(client.request("PUT", "/step-up", valid, admin), 200)
	}
	got := client.expect(client.request("GET", "/step-up", nil, admin), 200)
	if got["rules"].(map[string]any)["me.password.change"] == nil {
		t.Fatal("missing rule")
	}
}

func TestStepUpTenantBoundary(t *testing.T) {
	if os.Getenv("PLATFORM93_TEST_RUNTIME_URL") == "" {
		t.Skip("requires a restricted runtime login")
	}
	f := newStepFixture(t)
	op := stepInput()
	proof := f.totp(f.start(op), 200)
	f.expect(f.consume(op, proof), 200)
	other := kernel.NewID().String()
	f.exec(`INSERT INTO applications(id,organization_id,name,slug) SELECT $1,organization_id,'Other',$1::uuid::text FROM applications WHERE id=$2`, other, f.application)
	db := f.httpApp.DB
	for _, table := range []string{"step_up_challenges", "step_up_operations"} {
		var count int
		if err := db.QueryRow(database.Application(t.Context(), other), "SELECT count(*) FROM "+table).Scan(&count); err != nil || count != 0 {
			t.Fatal("cross-tenant read", table, err)
		}
		if _, err := db.Exec(database.Application(t.Context(), f.application), "UPDATE "+table+" SET application_id=$1", other); err == nil {
			t.Fatal("tenant reassignment", table)
		}
	}
	f.exec("DELETE FROM step_up_challenges")
	f.expect(f.request("POST", "/service/step-up/challenges", op, f.backend, "Step-Up-User", f.userToken), 403)
}

func TestStepUpCredentialKinds(t *testing.T) {
	f := newStepFixture(t)
	resource := f.resourceTokens(f.authorizationForm("billing:read"))["access_token"].(string)
	control := (&resourceLoginBoundaryFixture{resourceOAuthFixture: f.resourceOAuthFixture}).controlBearer()
	pat := "p93_pat_" + kernel.NewID().String()
	f.exec(`UPDATE applications SET internal_config=jsonb_set(internal_config,'{personal_api_keys_enabled}','true')`)
	f.exec(`INSERT INTO personal_api_keys(application_id,user_id,token_prefix,token_digest,scopes,expires_at) VALUES($1,$2,'test',$3,ARRAY[$4],now()+interval '1 hour')`, f.application, f.user, f.app.Vault.Digest(pat), f.scope("billing/read"))
	f.expect(f.request("GET", "/me", nil, pat), 200)
	for _, token := range []string{pat, resource, control, f.backend, f.accessToken(true)} {
		if f.request("POST", "/service/step-up/challenges", stepInput(), f.backend, "Step-Up-User", token).Code < 400 {
			t.Fatal("non-direct proof accepted")
		}
	}
}

func TestStepUpBackendBoundary(t *testing.T) {
	f := newStepFixture(t)
	op := stepInput()
	start := "/service/step-up/challenges"
	for _, tokens := range [][2]string{{f.userToken, f.userToken}, {f.machineToken(f.scope("billing/read")), f.userToken}, {f.backend, f.backend}, {f.backend, "p93_pat_unknown"}, {f.backend, ""}} {
		if f.request("POST", start, op, tokens[0], "Step-Up-User", tokens[1]).Code < 400 {
			t.Fatal("invalid backend or user accepted")
		}
	}
	challenge := f.start(op)
	proof := f.totp(challenge, 200)
	original := f.backend
	copy := *f.resourceOAuthFixture
	copy.machine = f.client
	f.backend = copy.machineToken(f.scope("step_up/manage"))
	f.expect(f.consume(op, proof), 403)
	f.backend = original
	f.expect(f.consume(op, proof), 200)
}

func TestStepUpBinding(t *testing.T) {
	f := newStepFixture(t)
	op := stepInput()
	workspace := kernel.NewID().String()
	f.exec(`INSERT INTO workspaces(id,application_id,owner_user_id,key,name) VALUES($1,$2,$3,'demo','Demo')`, workspace, f.application, f.user)
	op.Workspace = workspace
	ch := f.start(op)
	proof := f.totp(ch, 200)
	f.totp(ch, 403)
	f.totp(f.start(op), 403)
	if f.request("GET", "/me", nil, proof).Code < 400 {
		t.Fatal("assertion authenticated as bearer")
	}
	for _, change := range []func(*stepOperation){
		func(o *stepOperation) { o.Action = "document.delete" },
		func(o *stepOperation) { o.Target = "draft-2" },
		func(o *stepOperation) { o.Workspace = "" },
		func(o *stepOperation) { o.Digest = strings.Repeat("a", 64) },
		func(o *stepOperation) { o.ID = kernel.NewID().String() },
		func(o *stepOperation) { o.Requirement.Strength = "passkey" },
	} {
		wrong := op
		change(&wrong)
		f.expect(f.consume(wrong, proof), 403)
	}
	original := f.userToken
	for _, other := range []bool{false, true} {
		copy := *f.oauthSecurityFixture
		if other {
			copy.user = kernel.NewID().String()
			f.exec(`INSERT INTO users(id,application_id,email,normalized_email) VALUES($1,$2,'another@example.test','another@example.test')`, copy.user, f.application)
		}
		copy.session = kernel.NewID().String()
		f.exec(`INSERT INTO user_sessions(id,application_id,user_id,refresh_digest,expires_at) VALUES($1,$2,$3,$4,now()+interval '1 hour')`, copy.session, f.application, copy.user, []byte(copy.session))
		f.userToken = copy.accessToken(false)
		f.expect(f.consume(op, proof), 403)
	}
	f.userToken = original
	f.exec(`UPDATE applications SET step_up_rules='{"document.publish":{"strength":"passkey","max_age_seconds":30}}' WHERE id=$1`, f.application)
	f.expect(f.consume(op, proof), 403)
	f.exec(`UPDATE applications SET step_up_rules='{}' WHERE id=$1`, f.application)
	results := make(chan int, 2)
	for range 2 {
		go func() { results <- f.consume(op, proof).Code }()
	}
	a, b := <-results, <-results
	if !(a == 200 && b == 403 || b == 200 && a == 403) {
		t.Fatalf("concurrent statuses %d %d", a, b)
	}
	f.expect(f.consume(op, proof), 403)
	f.expect(f.request("POST", "/service/step-up/challenges", op, f.backend, "Step-Up-User", original), 403)
}
func TestStepUpRejection(t *testing.T) {
	for _, scenario := range []string{"cancel", "age", "expired", "revoked", "removed", "delegation", "outage"} {
		t.Run(scenario, func(t *testing.T) {
			f := newStepFixture(t)
			op := stepInput()
			ch := f.start(op)
			proof := f.totp(ch, 200)
			switch scenario {
			case "cancel":
				f.expect(f.request("DELETE", "/me/step-up/challenges/"+ch["challenge_id"].(string), nil, f.userToken), 204)
			case "age":
				f.exec(`UPDATE step_up_challenges SET authenticated_at=now()-interval '10 seconds'`)
				f.exec(`UPDATE applications SET step_up_rules='{"document.publish":{"strength":"mfa","max_age_seconds":5}}'`)
			case "expired":
				f.exec(`UPDATE step_up_challenges SET expires_at=now()-interval '1 second'`)
			case "revoked":
				f.exec(`UPDATE user_sessions SET revoked_at=now()`)
			case "removed":
				f.exec(`UPDATE user_authentication_methods SET status='disabled'`)
			case "delegation":
				f.userToken = f.accessToken(true)
			case "outage":
				f.exec(`DROP TABLE step_up_operations`)
			}
			if f.consume(op, proof).Code < 400 {
				t.Fatal("invalid assertion accepted")
			}
		})
	}
}

func TestStepUpPasskey(t *testing.T) {
	f := newStepFixture(t)
	c := assuranceClient{oauthSecurityFixture: f.oauthSecurityFixture}
	path := f.base + "/me/mfa/webauthn/"
	var key residentKey
	options := c.callJSON(path+"options", f.userToken, map[string]any{}, 201)
	c.callJSON(path+"verify", f.userToken, map[string]any{"ceremony_id": options["ceremony_id"], "credential": key.reply(t, options, true)}, 200)
	op := stepInput()
	op.Requirement.Strength = "passkey"
	ch := f.start(op)
	f.totp(ch, 403)
	base := "/me/step-up/challenges/" + ch["challenge_id"].(string)
	for _, uv := range []bool{false, true} {
		opts := f.expect(f.request("POST", base+"/options", map[string]any{}, f.userToken), 200)
		response := f.request("POST", base+"/prove", map[string]any{"nonce": ch["nonce"], "credential": key.reply(t, opts, uv)}, f.userToken)
		if !uv {
			f.expect(response, 403)
			continue
		}
		proof := f.expect(response, 200)
		result := f.expect(f.consume(op, proof["assertion"].(string)), 200)
		if result["factor"] != "passkey_uv" || result["auth_time"] != proof["auth_time"] {
			t.Fatal("incorrect evidence")
		}
	}
}

func TestStepUpRollback(t *testing.T) {
	f := newStepFixture(t)
	f.exec(`UPDATE applications SET assurance_policy='{"require_mfa":true,"methods":["totp"]}',step_up_rules='{"me.mfa.remove":{"strength":"mfa","max_age_seconds":60}}'`)
	op := stepInput()
	op.Action = "me.mfa.remove"
	if err := f.app.DB.QueryRow(t.Context(), `SELECT id FROM user_authentication_methods WHERE user_id=$1`, f.user).Scan(&op.Target); err != nil {
		t.Fatal(err)
	}
	op.Digest = fmt.Sprintf("%x", sha256.Sum256([]byte("null")))
	proof := f.totp(f.start(op), 200)
	remove := func() int {
		return f.request("DELETE", "/me/mfa/methods/"+op.Target, nil, f.userToken, "Step-Up-Assertion", proof, "Idempotency-Key", op.ID).Code
	}
	if got := remove(); got != 409 {
		t.Fatalf("expected last factor protection, got %d", got)
	}
	f.exec(`INSERT INTO user_authentication_methods(application_id,user_id,method_type,status,secret_ciphertext) VALUES($1,$2,'totp','active','fixture')`, f.application, f.user)
	if got := remove(); got != 204 {
		t.Fatalf("transaction consumed proof on rollback: %d", got)
	}
	if got := remove(); got != 403 {
		t.Fatalf("replayed successful request: %d", got)
	}
}

func TestStepUpHeldRemoval(t *testing.T) {
	f := newStepFixture(t)
	f.exec(`UPDATE applications SET step_up_rules='{"me.mfa.remove":{"strength":"mfa","max_age_seconds":30}}',internal_config=internal_config||'{"account_change_delays":{"mfa_removal":60}}' WHERE id=$1`, f.application)
	f.exec(`INSERT INTO notification_providers(application_id,name,config_ciphertext,sender_email,verified_at) VALUES($1,'test','test','notify@example.test',now())`, f.application)
	op := stepInput()
	op.Action = "me.mfa.remove"
	op.Digest = fmt.Sprintf("%x", sha256.Sum256([]byte("{}")))
	if err := f.app.DB.QueryRow(t.Context(), `SELECT id FROM user_authentication_methods WHERE application_id=$1 AND user_id=$2 AND method_type='totp'`, f.application, f.user).Scan(&op.Target); err != nil {
		t.Fatal(err)
	}
	path := "/me/mfa/methods/" + op.Target
	f.expect(f.request("DELETE", path, map[string]any{}, f.userToken), 403)
	proof := f.totp(f.start(op), 200)
	headers := []string{"Step-Up-Assertion", proof, "Idempotency-Key", op.ID}
	f.expect(f.request("DELETE", path, map[string]any{}, f.userToken, headers...), 202)
	f.expect(f.request("DELETE", path, map[string]any{}, f.userToken, headers...), 403)
	var active bool
	if err := f.app.DB.QueryRow(t.Context(), `SELECT status='active' FROM user_authentication_methods WHERE id=$1`, op.Target).Scan(&active); err != nil || !active {
		t.Fatal("factor was not held", err)
	}
}

func TestStepUpBeforeEmailAvailability(t *testing.T) {
	f := newStepFixture(t)
	f.exec(`UPDATE applications SET step_up_rules='{"me.email.start":{"strength":"mfa","max_age_seconds":30}}' WHERE id=$1`, f.application)
	var email string
	if err := f.app.DB.QueryRow(t.Context(), "SELECT email FROM users WHERE id=$1", f.user).Scan(&email); err != nil {
		t.Fatal(err)
	}
	const path = "/me/email-change/start"
	for _, address := range []string{email, "unused@example.test"} {
		f.expect(f.request("POST", path, map[string]any{"email": address}, f.userToken), 403)
	}
	body := map[string]any{"email": email}
	raw, _ := json.Marshal(body)
	op := stepInput()
	op.Action, op.Target = "me.email.start", f.user
	op.Digest = fmt.Sprintf("%x", sha256.Sum256(raw))
	proof := f.totp(f.start(op), 200)
	for range 2 {
		f.expect(f.request("POST", path, body, f.userToken, "Step-Up-Assertion", proof, "Idempotency-Key", op.ID), 409)
	}
}

func TestStepUpSelf(t *testing.T) {
	f := newStepFixture(t)
	path := "/me/mfa/recovery-codes/regenerate"
	body := map[string]any{}
	f.expect(f.request("POST", path, body, f.userToken), 200)
	f.exec(`UPDATE applications SET step_up_rules='{"me.recovery.regenerate":{"strength":"mfa","max_age_seconds":30}}'`)
	f.expect(f.request("POST", path, body, f.userToken), 403)
	op := stepInput()
	op.Action = "me.recovery.regenerate"
	op.Target = f.user
	op.Digest = fmt.Sprintf("%x", sha256.Sum256([]byte("{}")))
	proof := f.totp(f.start(op), 200)
	headers := []string{"Step-Up-Assertion", proof, "Idempotency-Key", op.ID}
	f.expect(f.request("POST", path, map[string]any{"changed": true}, f.userToken, headers...), 403)
	f.exec(`UPDATE user_sessions SET authenticated_at=now()-interval '1 hour'`)
	f.expect(f.request("POST", path, body, f.userToken, headers...), 403)
	f.exec(`UPDATE user_sessions SET authenticated_at=now()`)
	f.expect(f.request("POST", path, body, f.userToken, headers...), 200)
	f.expect(f.request("POST", path, body, f.userToken, headers...), 403)
}
