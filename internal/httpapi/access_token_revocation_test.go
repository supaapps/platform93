package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/supaapps/platform93/internal/kernel"
)

func accessTokenClaims(t *testing.T, token any) jwt.MapClaims {
	t.Helper()
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(token.(string), claims); err != nil {
		t.Fatal(err)
	}
	id, err := uuid.Parse(claims["jti"].(string))
	if err != nil || id.Version() != 4 {
		t.Fatalf("access token does not have a random UUID: %v", err)
	}
	return claims
}

func TestAccessTokenRevocationsPostgres(t *testing.T) {
	f := newApplicationAdministrationFixture(t, []string{"users:read", "users:update"})
	db := f.server.app.DB
	query := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	feed := func(etag string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/v1/applications/"+f.app+"/authorization/revocations", nil)
		r.Header.Set("If-None-Match", etag)
		out := httptest.NewRecorder()
		New(f.server.app, "").ServeHTTP(out, r)
		return out
	}
	original := accessTokenClaims(t, f.access)
	insensitive := httptest.NewRecorder()
	f.server.issueSession(insensitive, requestWithRoute(t, "POST", "/", nil, map[string]string{"application_id": f.app}, kernel.Actor{}), f.target, []string{"pwd"})
	unaffected := accessTokenClaims(t, decodeTestResponse(t, insensitive)["access_token"])
	before := feed("")
	expectAdministrationStatus(t, before, 200)
	if strings.TrimSpace(before.Body.String()) != "[]" || before.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("expected a noncacheable and complete empty snapshot")
	}
	query("UPDATE roles SET permissions=ARRAY['users:update','users:read'],name='Renamed' WHERE id=$1", f.role)
	expectAdministrationStatus(t, feed(before.Header().Get("ETag")), 304)
	query(`UPDATE applications SET internal_config=internal_config||'{"access_token_ttl_seconds":60}' WHERE id=$1`, f.app)
	query("UPDATE roles SET permissions=ARRAY['users:update'] WHERE id=$1", f.role)
	after := feed(before.Header().Get("ETag"))
	expectAdministrationStatus(t, after, 200)
	var revoked []string
	if err := json.Unmarshal(after.Body.Bytes(), &revoked); err != nil || len(revoked) != 1 || revoked[0] != original["jti"] || revoked[0] == unaffected["jti"] {
		t.Fatalf("unexpected revocation snapshot: %s (%v)", after.Body, err)
	}
	expectAdministrationStatus(t, feed(after.Header().Get("ETag")), 304)
	stale := f.request(t, "GET", "/users", nil, f.access, "", "")
	if stale.Code != 401 || decodeTestResponse(t, stale)["code"] != "authorization_stale" {
		t.Fatalf("expected stale authorization: %d %s", stale.Code, stale.Body)
	}
	attempt := map[string]string{"refresh_token": f.refresh, "attempt_id": uuid.NewString()}
	first := f.request(t, "POST", "/auth/token/refresh", attempt, "", "", "")
	expectAdministrationStatus(t, first, 200)
	next := decodeTestResponse(t, first)
	updated := accessTokenClaims(t, next["access_token"])
	if next["expires_in"] != float64(60) || updated["exp"].(float64)-updated["iat"].(float64) != 60 ||
		updated["sid"] != original["sid"] || updated["jti"] == original["jti"] {
		t.Fatal("expected a new, shorter-lived access token in the same session")
	}
	replayed := f.request(t, "POST", "/auth/token/refresh", attempt, "", "", "")
	expectAdministrationStatus(t, replayed, 200)
	if strings.TrimSpace(first.Body.String()) != strings.TrimSpace(replayed.Body.String()) {
		t.Fatal("same attempt did not return the same committed result")
	}
	access := next["access_token"].(string)
	expectAdministrationStatus(t, f.request(t, "GET", "/users", nil, access, "", ""), 403)
	expectAdministrationStatus(t, f.request(t, "PATCH", "/users/"+f.target, map[string]any{"first_name": "Allowed", "reason": "Correct profile"}, access, "", `"v1"`), 204)
	attempt["attempt_id"] = uuid.NewString()
	reuse := f.request(t, "POST", "/auth/token/refresh", attempt, "", "", "")
	expectAdministrationStatus(t, reuse, 401)
	if decodeTestResponse(t, reuse)["code"] != "refresh_token_reuse_detected" {
		t.Fatal("different attempt did not trigger replay detection")
	}
}

func TestOAuthAccessTokenRefreshRecoveryPostgres(t *testing.T) {
	f := newOAuthSecurityFixture(t)
	f.exec(`UPDATE applications SET internal_config=internal_config||'{"access_token_ttl_seconds":60}' WHERE id=$1`, f.application)
	first := f.tokens()
	original := accessTokenClaims(t, first["access_token"])
	if first["expires_in"] != float64(60) || original["exp"].(float64)-original["iat"].(float64) != 60 {
		t.Fatal("authorization code exchange used the wrong TTL")
	}
	f.exec("UPDATE roles SET permissions=ARRAY['billing:read'] WHERE application_id=$1", f.application)
	userinfo := f.call("GET", "/oidc/userinfo", nil, first["access_token"].(string), "192.0.2.1")
	if userinfo.Code != 401 || decodeTestResponse(t, userinfo)["code"] != "authorization_stale" {
		t.Fatalf("stale UserInfo: %d %s", userinfo.Code, userinfo.Body)
	}
	form := f.refreshBody(first["refresh_token"].(string))
	form.Set("attempt_id", uuid.NewString())
	refresh := func() *httptest.ResponseRecorder {
		return f.call("POST", "/oidc/token", form, "", "192.0.2.1")
	}
	updated := refresh()
	expectAdministrationStatus(t, updated, 200)
	f.exec("UPDATE roles SET permissions=ARRAY['billing:write'] WHERE application_id=$1", f.application)
	recovered := refresh()
	expectAdministrationStatus(t, recovered, 200)
	if strings.TrimSpace(updated.Body.String()) != strings.TrimSpace(recovered.Body.String()) {
		t.Fatal("OAuth recovery did not return the committed result")
	}
	data := decodeTestResponse(t, recovered)
	claims := accessTokenClaims(t, data["access_token"])
	if claims["sid"] != original["sid"] || claims["jti"] == original["jti"] ||
		strings.Contains(claims["scope"].(string), "billing/write") || data["expires_in"] != float64(60) {
		t.Fatal("OAuth renewal did not preserve the session and reduce authorization")
	}
	stale := f.call("GET", "/oidc/userinfo", nil, data["access_token"].(string), "192.0.2.1")
	if stale.Code != 401 || decodeTestResponse(t, stale)["code"] != "authorization_stale" {
		t.Fatal("refresh recovery changed the committed result or accepted a revoked credential")
	}
	next := f.call("POST", "/oidc/token", f.refreshBody(data["refresh_token"].(string)), "", "192.0.2.1")
	expectAdministrationStatus(t, next, http.StatusOK)
	expectAdministrationStatus(t, refresh(), http.StatusBadRequest)
	latest := decodeTestResponse(t, next)["refresh_token"].(string)
	stillLive := f.call("POST", "/oidc/token", f.refreshBody(latest), "", "192.0.2.1")
	expectAdministrationStatus(t, stillLive, http.StatusOK)
	form.Set("attempt_id", uuid.NewString())
	expectAdministrationStatus(t, refresh(), http.StatusBadRequest)
	expectAdministrationStatus(t, f.call("POST", "/oidc/token", f.refreshBody(decodeTestResponse(t, stillLive)["refresh_token"].(string)), "", "192.0.2.1"), http.StatusBadRequest)
}

func TestMachineAccessTokenVerificationPostgres(t *testing.T) {
	f := newOAuthSecurityFixture(t)
	machine := func() (id, token string) {
		id = kernel.NewID().String()
		f.exec(`INSERT INTO clients(id,application_id,client_id,name,client_type,allowed_grants,secret_digest)
VALUES($1,$2,$1::uuid::text,'Service','machine',ARRAY['client_credentials'],$3)`, id, f.application, f.app.Vault.Digest("fixture-secret"))
		token = issueMachineToken(t, f, id)
		return
	}
	verifier, _ := machine()
	target, old := machine()
	roleID := kernel.NewID().String()
	f.exec("INSERT INTO roles(id,application_id,key,name,scope,permissions) VALUES($1,$2,'revocations','Revocations','application',ARRAY['authorization:tokens:verify'])", roleID, f.application)
	f.exec("INSERT INTO role_assignments(id,application_id,role_id,client_id) VALUES($1,$2,$3,$4)", kernel.NewID(), f.application, roleID, verifier)
	verifierToken := issueMachineToken(t, f, verifier)
	f.exec("INSERT INTO role_assignments(id,application_id,role_id,client_id) VALUES($1,$2,$3,$4)", kernel.NewID(), f.application, roleID, target)
	first, next := accessTokenClaims(t, old), accessTokenClaims(t, issueMachineToken(t, f, target))
	if first["jti"] == next["jti"] {
		t.Fatal("machine token ID was reused")
	}
	verify := func(targetToken, callerToken string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"access_token": targetToken})
		r := httptest.NewRequest("POST", "/v1/applications/"+f.application+"/authorization/verify-token", strings.NewReader(string(body)))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+callerToken)
		w := httptest.NewRecorder()
		f.router.ServeHTTP(w, r)
		return w
	}
	expectAdministrationStatus(t, verify(old, f.accessToken(false)), 403)
	stale := verify(old, verifierToken)
	if stale.Code != 401 || decodeTestResponse(t, stale)["code"] != "authorization_stale" {
		t.Fatalf("unexpected verification of revoked machine credential: %d %s", stale.Code, stale.Body)
	}
	fresh := issueMachineToken(t, f, target)
	expectAdministrationStatus(t, verify(fresh, verifierToken), 204)
	f.exec("UPDATE clients SET disabled_at=now() WHERE id=$1", target)
	inactive := verify(fresh, verifierToken)
	if inactive.Code != 401 || decodeTestResponse(t, inactive)["code"] != "inactive_machine_client" {
		t.Fatalf("unexpected verification of disabled machine credential: %d %s", inactive.Code, inactive.Body)
	}
}

func issueMachineToken(t *testing.T, f *oauthSecurityFixture, id string) string {
	t.Helper()
	form := url.Values{"client_id": {id}, "client_secret": {"fixture-secret"}, "grant_type": {"client_credentials"}}
	out := f.call("POST", "/oidc/token", form, "", "192.0.2.1")
	expectAdministrationStatus(t, out, 200)
	return decodeTestResponse(t, out)["access_token"].(string)
}

func TestConcurrentRefreshAndPermissionChangePostgres(t *testing.T) {
	f := newApplicationAdministrationFixture(t, []string{"users:read"})
	db := f.server.app.DB
	tx, err := db.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(t.Context())
	if _, err := tx.Exec(t.Context(), "UPDATE roles SET permissions=ARRAY['users:update'] WHERE id=$1", f.role); err != nil {
		t.Fatal(err)
	}
	output := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		output <- f.request(t, "POST", "/auth/token/refresh", map[string]string{"refresh_token": f.refresh}, "", "", "")
	}()
	deadline := time.After(5 * time.Second)
	for {
		var blocked bool
		err := db.QueryRow(t.Context(), `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database()
AND wait_event_type='Lock' AND query LIKE 'SELECT p93_access_token_lock%')`).Scan(&blocked)
		if err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		select {
		case <-deadline:
			t.Fatal("refresh did not wait for the in-flight authorization change")
		case <-time.After(5 * time.Millisecond):
		}
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	refreshed := <-output
	expectAdministrationStatus(t, refreshed, 200)
	newAccess := decodeTestResponse(t, refreshed)["access_token"].(string)
	expectAdministrationStatus(t, f.request(t, "GET", "/users", nil, f.access, "", ""), 401)
	expectAdministrationStatus(t, f.request(t, "GET", "/users", nil, newAccess, "", ""), 403)
}
