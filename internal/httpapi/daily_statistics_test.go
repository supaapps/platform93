package httpapi

import (
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
)

func TestDailyStatisticsPostgres(t *testing.T) {
	f := newApplicationAdministrationFixture(t, []string{"users:read"})
	h := New(f.server.app, "")
	get := func(q string, status int) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/v1/control/daily-statistics?"+q, nil)
		r.Header.Set("Authorization", "Bearer "+f.token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s: %d %s", q, w.Code, w.Body.String())
		}
		return w
	}
	get("", 403)
	other := newApplicationAdministrationFixture(t, []string{"users:read"})
	get("organization_id="+other.org, 403)
	get("application_id="+other.app, 403)
	get("application_id="+uuid.NewString(), 403)
	get("days=0", 400)
	get("organization_id="+f.org+"&application_id="+f.app, 400)
	check := func() {
		rows := decodeTestResponse(t, get("organization_id="+f.org+"&days=7", 200))["items"].([]any)
		last := rows[len(rows)-1].(map[string]any)
		if len(rows) != 7 || last["application_id"] != f.app || last["active"] != float64(1) || last["signups"] != float64(2) {
			t.Fatalf("unexpected counts %v", rows)
		}
	}
	check()
	if w := f.request(t, "POST", "/auth/token/refresh", map[string]string{"refresh_token": f.refresh}, "", "", ""); w.Code != 200 {
		t.Fatal(w.Code)
	}
	check()
	if len(decodeTestResponse(t, get("application_id="+f.app, 200))["items"].([]any)) != 28 {
		t.Fatal("default window")
	}
	if _, err := f.server.app.DB.Exec(t.Context(), "INSERT INTO installation_control_user_roles(control_user_id,role) VALUES($1,'auditor')", f.control); err != nil {
		t.Fatal(err)
	}
	get("", 200)
	get("organization_id="+other.org, 200)
	get("application_id="+other.app, 200)
}
