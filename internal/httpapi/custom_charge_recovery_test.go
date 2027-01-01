package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/supaapps/platform93/internal/billingorder"
	"github.com/supaapps/platform93/internal/billingsnapshot"
	"github.com/supaapps/platform93/internal/kernel"
)

func (c *customSavedFixture) scopedRequest(path string, body any) *http.Request {
	r := requestWithRoute(c.t, "POST", "/v1/applications/"+c.application+path, body, map[string]string{"application_id": c.application}, kernel.Actor{
		Type: "client", ID: c.client, ApplicationID: c.application, CustomSavedRequested: true, Permissions: []string{c.b.scope(customCharge), c.b.scope("billing/payments/charge")},
	})
	r.Header.Set("Idempotency-Key", "custom-saved")
	r.Header.Set("Content-Type", "application/json")
	return r
}

func (c *customSavedFixture) reserveOnly(t *testing.T) (billingsnapshot.Obligation, billingorder.Result) {
	t.Helper()
	s := Server{app: c.httpApp}
	r := c.scopedRequest(customSavedPath, c.in)
	terms, err := customTerms(c.application, c.in.Order)
	if err != nil {
		t.Fatal(err)
	}
	// Stop at the durable boundary, before syncCustomCharge can run.
	order, err := s.reserveCustomOrder(r, terms, c.in, true)
	if err != nil || order.Replay {
		t.Fatal(order.ID, err)
	}
	return terms, order
}

func TestCustomSavedRevokedBeforeDispatch(t *testing.T) {
	c := customSaved(t, "user", "card", "succeeded")
	terms, order := c.reserveOnly(t)
	c.exec("UPDATE payment_method_consents SET revoked_at=now() WHERE application_id=$1 AND id=$2", c.application, c.id)
	s := Server{app: c.httpApp}
	w := httptest.NewRecorder()
	s.syncCustomCharge(w, c.scopedRequest(customSavedPath, c.in), terms, c.in, order)
	if w.Code != 200 || c.charge(200).Status != "pending" || c.posts.Load() != 0 {
		t.Fatal(w.Code, w.Body, c.posts.Load())
	}
}

func TestCustomSavedCommittedBeforeDispatch(t *testing.T) {
	c := customSaved(t, "user", "card", "succeeded")
	_, order := c.reserveOnly(t)
	first := c.charge(200)
	if first.OrderId.String() != order.ID || first.Status != "pending" || c.charge(200) != first || c.posts.Load() != 0 {
		t.Fatal(first, c.posts.Load())
	}
}

func TestCustomCheckoutWorkspaceAssignmentDenied(t *testing.T) {
	c := customSaved(t, "workspace", "card", "succeeded")
	// Keep ordinary charge authority at application scope. Only the custom
	// permission moves to a workspace after the machine token was issued.
	c.exec(`UPDATE roles SET permissions=ARRAY['billing:payments:charge'] WHERE application_id=$1 AND key='ops'`, c.application)
	c.exec(`WITH role AS (INSERT INTO roles(application_id,key,name,scope,permissions)
 VALUES($1,'quote','Quote','application',ARRAY['billing:payments:charge_custom_amount']) RETURNING id)
 INSERT INTO role_assignments(application_id,role_id,client_id,workspace_id) SELECT $1,id,$2,$3 FROM role`, c.application, c.client, c.account)
	s := Server{app: c.httpApp}
	for path, in := range map[string]any{customPath: c.in.Order, customSavedPath: c.in} {
		if w := c.b.jsonCall(path, in, c.machine, "workspace-only"); w.Code != 401 || !strings.Contains(w.Body.String(), "authorization_stale") {
			t.Fatal(path, w.Code, w.Body)
		}
		// Exercise the live policy independently of stale-token middleware.
		w := httptest.NewRecorder()
		r := c.scopedRequest(path, in)
		if path == customPath {
			s.createCustomCheckout(w, r)
		} else {
			s.chargeCustom(w, r)
		}
		if w.Code != 403 || !strings.Contains(w.Body.String(), "custom_checkout_forbidden") {
			t.Fatal(path, w.Code, w.Body)
		}
	}
	if c.posts.Load() != 0 {
		t.Fatal("unexpected dispatch")
	}
}

func TestCustomSavedSlowDispatchRevocation(t *testing.T) {
	c := customSaved(t, "user", "card", "succeeded")
	ctx, cancel := context.WithTimeout(t.Context(), 9*time.Second)
	defer cancel()
	writer, err := c.app.DB.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Release()
	revoked := make(chan error, 1)
	base := http.DefaultTransport
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		resp, err := base.RoundTrip(r)
		if r.Method != "POST" || r.URL.Path != "/v1/payment_intents" {
			return resp, err
		}
		if deadline, ok := r.Context().Deadline(); !ok || time.Until(deadline) > 5*time.Second {
			t.Error("dispatch deadline missing or too long")
		}
		pid := writer.Conn().PgConn().PID()
		go func() {
			tag, e := writer.Exec(ctx, "UPDATE payment_method_consents SET revoked_at=now() WHERE application_id=$1 AND id=$2", c.application, c.id)
			if e == nil && tag.RowsAffected() != 1 {
				t.Error("missing consent")
			}
			revoked <- e
		}()
		for {
			var waiting bool
			if e := c.app.DB.QueryRow(ctx, "SELECT cardinality(pg_blocking_pids($1))>0", int32(pid)).Scan(&waiting); e != nil {
				t.Error(e)
				break
			}
			if waiting {
				break
			}
			select {
			case e := <-revoked:
				t.Error("revocation bypassed dispatch fence", e)
				revoked <- e
				return resp, err
			case <-time.After(10 * time.Millisecond):
			}
		}
		// The provider accepted the payment, but the transaction can no longer commit.
		select {
		case <-r.Context().Done():
		case <-ctx.Done():
			t.Error("dispatch exceeded lock budget")
		}
		return resp, err
	})
	result := c.charge(200)
	select {
	case err := <-revoked:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("revocation did not complete")
	}
	if result.Status != "pending" || ctx.Err() != nil {
		t.Fatal(result, ctx.Err())
	}
	c.lost = true
	got := c.charge(200)
	if got.Status != "succeeded" || got.AttemptId != result.AttemptId || c.posts.Load() != 1 {
		t.Fatal(got, c.posts.Load())
	}
}
