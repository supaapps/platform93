package httpapi

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/supaapps/platform93/internal/identity"
	"github.com/supaapps/platform93/internal/kernel"
)

// A virtual resident authenticator with a single ES256 credential.
type residentKey struct {
	key      *ecdsa.PrivateKey
	id       []byte
	handle   string
	mismatch string
}

func (k *residentKey) reply(t *testing.T, options map[string]any, uv bool) map[string]any {
	t.Helper()
	pk := options["options"].(map[string]any)["publicKey"].(map[string]any)
	kind := "webauthn.get"
	flags := byte(1)
	if uv {
		flags |= 4
	}
	enc := base64.RawURLEncoding.EncodeToString
	rp, origin := "platform93.test", "https://platform93.test"
	switch k.mismatch {
	case "origin":
		origin = "https://other.example.test"
	case "rp":
		rp = "other.example.test"
	case "challenge":
		pk["challenge"] = enc([]byte("different-challenge"))
	case "user":
		k.handle = enc(make([]byte, 16))
	}
	hash := sha256.Sum256([]byte(rp))
	if u, ok := pk["user"].(map[string]any); ok {
		kind = "webauthn.create"
		flags |= 64
		k.handle = u["id"].(string)
		k.id = []byte(kernel.NewID().String())
		var err error
		k.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
	} else if pk["userVerification"] != "required" {
		t.Fatal("UV not required")
	}
	auth := append(hash[:], flags, 0, 0, 0, 0)
	client, _ := json.Marshal(map[string]any{"type": kind, "challenge": pk["challenge"], "origin": origin})
	response := map[string]any{"clientDataJSON": enc(client)}
	if kind == "webauthn.create" {
		pub, _ := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: k.key.X.FillBytes(make([]byte, 32)), -3: k.key.Y.FillBytes(make([]byte, 32))})
		auth = append(auth, make([]byte, 17)...)
		auth = append(auth, byte(len(k.id)))
		auth = append(auth, k.id...)
		auth = append(auth, pub...)
		att, _ := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": auth})
		response["attestationObject"] = enc(att)
	} else {
		digest := sha256.Sum256(client)
		signed := sha256.Sum256(append(auth, digest[:]...))
		sig, err := ecdsa.SignASN1(rand.Reader, k.key, signed[:])
		if err != nil {
			t.Fatal(err)
		}
		response["authenticatorData"] = enc(auth)
		response["signature"] = enc(sig)
		response["userHandle"] = k.handle
	}
	return map[string]any{"id": enc(k.id), "rawId": enc(k.id), "type": "public-key", "response": response}
}

type assuranceClient struct {
	*oauthSecurityFixture
	browser *http.Cookie
	csrf    string
}

func (c *assuranceClient) callJSON(path, token string, body any, status int) map[string]any {
	t := c.t
	t.Helper()
	b, _ := json.Marshal(body)
	method := "POST"
	if strings.HasSuffix(path, "/assurance") {
		method = "PUT"
	}
	if body == nil {
		method = "GET"
	}
	r := httptest.NewRequest(method, path, bytes.NewReader(b))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", c.app.PublicURL)
	if c.browser != nil {
		r.AddCookie(c.browser)
	}
	if c.csrf != "" {
		r.Header.Set("X-CSRF-Token", c.csrf)
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	c.router.ServeHTTP(w, r)
	if w.Code != status {
		t.Fatalf("%s: expected %d got %d: %s", path, status, w.Code, w.Body)
	}
	return decodeTestResponse(t, w)
}

func TestAssuranceRateLimitIsolation(t *testing.T) {
	f := newOAuthSecurityFixture(t)
	c := assuranceClient{oauthSecurityFixture: f}
	other := kernel.NewID().String()
	f.exec(`INSERT INTO applications(id,organization_id,name,slug) SELECT $1,organization_id,'Other',$1::uuid::text FROM applications WHERE id=$2`, other, f.application)
	for endpoint, status := range map[string]int{"options": 403, "verify": 401} {
		path := "/v1/applications/" + f.application + "/auth/passkey/" + endpoint
		body := func() map[string]any {
			if endpoint == "verify" {
				return map[string]any{"ceremony_id": kernel.NewID().String(), "credential": map[string]any{}}
			}
			return map[string]any{}
		}
		for range 60 {
			c.callJSON(path, "", body(), status)
		}
		c.callJSON(path, "", body(), 429)
		c.callJSON(strings.Replace(path, f.application, other, 1), "", body(), status)
	}
}

func TestAssuranceRequiresDirectFactorEvidence(t *testing.T) {
	f := newOAuthSecurityFixture(t)
	c := assuranceClient{oauthSecurityFixture: f}
	c.callJSON("/v1/applications/"+f.application+"/workspaces/"+kernel.NewID().String(), f.accessToken(false), nil, 404)
	ctx := t.Context()
	if !assured(ctx, f.app.DB, f.application, f.user, "", "") {
		t.Fatal("optional policy rejected a key")
	}
	f.exec(`UPDATE applications SET assurance_policy='{"require_mfa":true,"methods":["totp"]}' WHERE id=$1`, f.application)
	f.exec(`INSERT INTO user_authentication_methods(application_id,user_id,method_type,status) VALUES($1,$2,'totp','active')`, f.application, f.user)
	f.exec(`UPDATE user_sessions SET amr=ARRAY['password','totp'] WHERE id=$1`, f.session)
	if !assured(ctx, f.app.DB, f.application, f.user, "", f.session) || assured(ctx, f.app.DB, f.application, f.user, "", "") {
		t.Fatal("mandatory policy must require direct proof")
	}
	f.accessToken(true)
	if assured(ctx, f.app.DB, f.application, f.user, "", f.session) {
		t.Fatal("delegation satisfied MFA")
	}
}

func TestAssuranceDiscoverable(t *testing.T) {
	f := newOAuthSecurityFixture(t)
	c := assuranceClient{oauthSecurityFixture: f}
	base := "/v1/applications/" + f.application
	auth := base + "/auth/"
	empty := map[string]any{}
	c.callJSON(auth+"passkey/options", "", empty, 403)
	f.exec(`UPDATE applications SET assurance_policy='{"require_mfa":true,"methods":["webauthn"],"passkey_login":true,"minimum_passkeys":2}' WHERE id=$1`, f.application)
	c.callJSON(base+"/me", f.accessToken(false), nil, 403)
	c.callJSON(auth+"token/refresh", "", map[string]string{"refresh_token": "test-session"}, 403)
	s := Server{app: f.app}
	r := requestWithRoute(t, "POST", "/", empty, map[string]string{"application_id": f.application}, kernel.Actor{})
	w := httptest.NewRecorder()
	s.completePrimaryAuthentication(w, withAuthenticationEpoch(r, 0), f.user, []string{"pwd"})
	if w.Code != 202 {
		t.Fatal(w.Code, w.Body)
	}
	token := decodeTestResponse(t, w)["enrollment_token"].(string)
	c.callJSON(base+"/me", token, nil, 401)
	c.callJSON(auth+"mfa/verify", "", map[string]string{"challenge_id": token, "code": "123456"}, 401)
	other := kernel.NewID().String()
	f.exec(`INSERT INTO applications(id,organization_id,name,slug,assurance_policy) SELECT $1,organization_id,'Other',$1::uuid::text,assurance_policy FROM applications WHERE id=$2`, other, f.application)
	otherAuth := "/v1/applications/" + other + "/auth/"
	c.callJSON(otherAuth+"enroll/webauthn/options", token, empty, 403)
	var keys [2]residentKey
	for i := range keys {
		key := &keys[i]
		options := c.callJSON(auth+"enroll/webauthn/options", token, empty, 201)
		registration := map[string]any{"ceremony_id": options["ceremony_id"], "credential": key.reply(t, options, true)}
		c.callJSON(auth+"enroll/webauthn/verify", token, registration, 200)
		c.callJSON(auth+"enroll/webauthn/verify", token, registration, 403)
		if i == 0 {
			for _, mismatch := range []string{"origin", "rp", "challenge", "user"} {
				wrong := *key
				wrong.mismatch = mismatch
				options = c.callJSON(auth+"passkey/options", "", empty, 201)
				c.callJSON(auth+"passkey/verify", "", map[string]any{"ceremony_id": options["ceremony_id"], "credential": wrong.reply(t, options, true)}, 401)
			}
		}
		for _, uv := range []bool{false, true} {
			options = c.callJSON(auth+"passkey/options", "", empty, 201)
			if options["options"].(map[string]any)["publicKey"].(map[string]any)["allowCredentials"] != nil {
				t.Fatal("not discoverable")
			}
			assertion := map[string]any{"ceremony_id": options["ceremony_id"], "credential": key.reply(t, options, uv)}
			if uv {
				c.callJSON(otherAuth+"passkey/verify", "", assertion, 401)
				otherOptions := c.callJSON(otherAuth+"passkey/options", "", empty, 201)
				c.callJSON(otherAuth+"passkey/verify", "", map[string]any{"ceremony_id": otherOptions["ceremony_id"], "credential": key.reply(t, otherOptions, true)}, 401)
			}
			status := 401
			if uv {
				status = []int{202, 200}[i]
			}
			result := c.callJSON(auth+"passkey/verify", "", assertion, status)
			c.callJSON(auth+"passkey/verify", "", assertion, 401)
			if !uv {
				continue
			}
			if i == 0 {
				token = result["enrollment_token"].(string)
				continue
			}
			refreshed := c.callJSON(auth+"token/refresh", "", map[string]any{"refresh_token": result["refresh_token"]}, 200)
			var original any
			for _, tokens := range []map[string]any{result, refreshed} {
				access := tokens["access_token"].(string)
				c.callJSON(base+"/me", access, nil, 200)
				payload, _ := base64.RawURLEncoding.DecodeString(strings.Split(access, ".")[1])
				var claims map[string]any
				if json.Unmarshal(payload, &claims) != nil || claims["acr"] != "urn:platform93:passkey-uv" || claims["auth_time"] == nil || original != nil && original != claims["auth_time"] {
					t.Fatal("assurance evidence not preserved")
				}
				original = claims["auth_time"]
			}
		}
	}
	f.exec(`UPDATE clients SET authorization_ui='hosted',pkce_required=true WHERE id=$1`, f.client)
	params := url.Values{"client_id": {f.client}, "redirect_uri": {"https://client.example.test/callback"}, "response_type": {"code"}, "scope": {"openid"}, "state": {"state-with-enough-entropy"}, "code_challenge": {strings.Repeat("A", 43)}, "code_challenge_method": {"S256"}}
	request := httptest.NewRequest("GET", "/oidc/authorize?"+params.Encode(), nil)
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	f.router.ServeHTTP(response, request)
	for _, cookie := range response.Result().Cookies() {
		if strings.Contains(cookie.Name, "hosted_browser") {
			c.browser = cookie
		}
	}
	loc, err := response.Result().Location()
	if err != nil || c.browser == nil {
		t.Fatal(response.Code, response.Body)
	}
	path := "/v1/auth/hosted/interactions/" + loc.Query().Get("interaction")
	view := c.callJSON(path, "", nil, 200)
	c.csrf = view["csrf_token"].(string)
	if view["passkey_login"] != true {
		t.Fatal("passkey login hidden")
	}
	f.exec(`UPDATE applications SET assurance_policy=jsonb_set(assurance_policy,'{minimum_passkeys}','3') WHERE id=$1`, f.application)
	opts := c.callJSON(path+"/actions", "", map[string]any{"action": "passkey_options"}, 200)
	state := c.callJSON(path+"/actions", "", map[string]any{"action": "passkey_verify", "credential": keys[0].reply(t, opts, true)}, 200)
	if state["stage"] != "enroll" || state["enrollment_token"] != nil {
		t.Fatal("hosted enrollment missing or leaked")
	}
	c.callJSON(path+"/actions", "", map[string]any{"action": "approve"}, 401)
	var additional residentKey
	registration := c.callJSON(path+"/actions", "", map[string]any{"action": "register_options"}, 200)
	c.callJSON(path+"/actions", "", map[string]any{"action": "register_verify", "credential": additional.reply(t, registration, true)}, 200)
	opts = c.callJSON(path+"/actions", "", map[string]any{"action": "passkey_options"}, 200)
	state = c.callJSON(path+"/actions", "", map[string]any{"action": "passkey_verify", "credential": additional.reply(t, opts, true)}, 200)
	if state["stage"] != "consent" || state["access_token"] != nil {
		t.Fatal("hosted session missing or leaked")
	}
	f.exec(`UPDATE applications SET assurance_policy='{}' WHERE id=$1`, f.application)
	w = httptest.NewRecorder()
	s.completePrimaryAuthentication(w, withAuthenticationEpoch(r, 0), f.user, []string{"pwd"})
	challenge := decodeTestResponse(t, w)["challenge_id"]
	opts = c.callJSON(auth+"mfa/webauthn/options", "", map[string]any{"challenge_id": challenge}, 201)
	c.callJSON(auth+"mfa/webauthn/verify", "", map[string]any{"ceremony_id": opts["ceremony_id"], "credential": keys[0].reply(t, opts, true)}, 200)
}

func TestAssuranceTOTP(t *testing.T) {
	f := newOAuthSecurityFixture(t)
	c := assuranceClient{oauthSecurityFixture: f}
	auth := "/v1/applications/" + f.application + "/auth/"
	pwd := "Disposable sign-in password!"
	hash, err := identity.HashPassword(pwd)
	if err != nil {
		t.Fatal(err)
	}
	f.exec(`UPDATE users SET password_hash=$2,assurance_tier='mfa' WHERE id=$1`, f.user, hash)
	login := map[string]any{"email": "user@example.test", "password": pwd}
	setup := c.callJSON(auth+"password/sign-in", "", login, 202)
	token := setup["enrollment_token"].(string)
	start := c.callJSON(auth+"enroll/totp", token, map[string]any{"label": "Test"}, 201)
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(start["secret"].(string))
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha1.New, secret)
	mac.Write(binary.BigEndian.AppendUint64(nil, uint64(time.Now().Unix()/30)))
	digest := mac.Sum(nil)
	code := fmt.Sprintf("%06d", (binary.BigEndian.Uint32(digest[digest[19]&15:])&0x7fffffff)%1000000)
	activation := c.callJSON(auth+"enroll/totp/"+start["method_id"].(string)+"/activate", token, map[string]string{"code": code}, 200)
	challenge := c.callJSON(auth+"password/sign-in", "", login, 202)
	if challenge["enrollment_token"] != nil {
		t.Fatal("factor replacement without proof")
	}
	recovered := c.callJSON(auth+"mfa/verify", "", map[string]any{"challenge_id": challenge["challenge_id"], "recovery_code": activation["recovery_codes"].([]any)[0]}, 202)
	if recovered["access_token"] != nil || recovered["enrollment_token"] == nil {
		t.Fatal("recovery bypass")
	}
	f.exec(`UPDATE users SET assurance_tier='inherit' WHERE id=$1`, f.user)
	challenge = c.callJSON(auth+"password/sign-in", "", login, 202)
	proof := map[string]any{"challenge_id": challenge["challenge_id"], "code": code}
	c.callJSON(auth+"mfa/verify", "", proof, 200)
	c.callJSON(auth+"mfa/verify", "", proof, 401)
}

func TestAssuranceOAuthPolicyChange(t *testing.T) {
	f := newOAuthSecurityFixture(t)
	tokens := f.tokens()
	code := f.code()
	f.exec(`UPDATE users SET assurance_tier='mfa' WHERE id=$1`, f.user)
	for _, body := range []url.Values{f.refreshBody(tokens["refresh_token"].(string)), f.tokenBody(code)} {
		if f.call("POST", "/oidc/token", body, "", "192.0.2.1").Code < 400 {
			t.Fatal("stale authorization accepted")
		}
	}
	if f.authorize(f.accessToken(false)).Code == 200 {
		t.Fatal("OAuth code issued without MFA")
	}
}

func TestAssuranceAdministration(t *testing.T) {
	f := newResourceLoginBoundaryFixture(t)
	c := assuranceClient{oauthSecurityFixture: f.oauthSecurityFixture}
	admin := f.controlBearer()
	path := "/v1/control/applications/" + f.application + "/assurance"
	floor := assurancePolicy{Mandatory: true, Methods: []string{"totp"}}
	change := map[string]any{"policy": floor, "preview": true}
	c.callJSON(path, "", change, 401)
	preview := c.callJSON(path, admin, change, 200)
	if preview["needs_enrollment"] != float64(1) || preview["without_recovery_codes"] != float64(1) || preview["applied"] != false {
		t.Fatalf("bad preview: %v", preview)
	}
	if c.callJSON(path, admin, nil, 200)["require_mfa"] != false {
		t.Fatal("preview enforced")
	}
	change["preview"] = false
	for range 2 {
		c.callJSON(path, admin, change, 200)
	}
	tier := map[string]any{"user_id": f.user, "tier": "two_passkeys", "preview": false}
	c.callJSON(path, admin, tier, 422)
	floor.Discover = true
	change["policy"] = floor
	c.callJSON(path, admin, change, 422)
	floor.Methods = []string{"webauthn"}
	change["policy"] = floor
	c.callJSON(path, admin, change, 200)
	c.callJSON(path, admin, tier, 200)
	tier["user_id"] = kernel.NewID()
	c.callJSON(path, admin, tier, 422)
	floor.Discover = false
	change["policy"] = floor
	c.callJSON(path, admin, change, 422)
	a, ok := assurance(t.Context(), f.app.DB, f.application, f.user, "", f.session)
	if !ok || a.Minimum != 2 || a.allows([]string{"webauthn", "passkey_uv"}) {
		t.Fatal("required tier treated as evidence")
	}
}

func TestAssuranceConcurrentRemoval(t *testing.T) {
	f := newOAuthSecurityFixture(t)
	ctx := context.Background()
	ids := []string{kernel.NewID().String(), kernel.NewID().String()}
	workspace := kernel.NewID().String()
	f.exec(`INSERT INTO workspaces(id,application_id,owner_user_id,key,name,assurance_tier) VALUES($1,$2,$3,'strong','Strong','mfa')`, workspace, f.application, f.user)
	if !assured(ctx, f.app.DB, f.application, f.user, "", f.session) || assured(ctx, f.app.DB, f.application, f.user, workspace, f.session) {
		t.Fatal("incorrect workspace scope")
	}
	for _, id := range ids {
		f.exec(`INSERT INTO user_authentication_methods(id,application_id,user_id,method_type,status,secret_ciphertext) VALUES($1,$2,$3,'totp','active','fixture')`, id, f.application, f.user)
	}
	results := make(chan bool, 2)
	for _, id := range ids {
		go func() {
			tx, err := f.app.DB.Begin(ctx)
			if err != nil {
				t.Error(err)
				results <- false
				return
			}
			defer rollback(tx, ctx)
			ok := CheckMFARemoval(ctx, tx, f.application, f.user, id)
			if ok {
				_, err = tx.Exec(ctx, `UPDATE user_authentication_methods SET status='disabled' WHERE id=$1`, id)
				if err != nil || tx.Commit(ctx) != nil {
					t.Error("could not disable")
				}
			}
			results <- ok
		}()
	}
	if <-results == <-results {
		t.Fatal("expected exactly one removal")
	}
}
