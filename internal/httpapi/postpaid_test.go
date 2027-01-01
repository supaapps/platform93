package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/database"
	"github.com/supaapps/platform93/internal/kernel"
	"github.com/supaapps/platform93/internal/ledger"
	"github.com/supaapps/platform93/internal/postpaid"
)

func approval(version, limit int) map[string]any {
	return map[string]any{"version": version, "approved": true, "reason": "Account review", "terms": map[string]any{
		"currency": "EUR", "limit_mode": "limited", "credit_limit_minor": limit, "invoice_cycle": "monthly", "payment_terms_days": 30,
	}}
}

func postpaidAccount(t *testing.T) (*billingReviewFixture, string, ledger.Partition) {
	t.Helper()
	b := newBillingReviewFixture(t)
	path := "customers/workspace/" + b.workspace
	p := ledger.Partition{ApplicationID: uuid.MustParse(b.application), MerchantID: kernel.NewID(), SubjectID: uuid.MustParse(b.workspace), SubjectType: "workspace", Unit: "EUR"}
	b.exec(`INSERT INTO billing_merchants(id,application_id,legal_name) VALUES($1,$2,'Seller')`, p.MerchantID, b.application)
	b.customerAdmin("PATCH", path, map[string]any{"version": 0, "customer_type": "business", "legal_name": "Example", "billing_email": "business@example.test", "merchant_id": p.MerchantID}, 204)
	return b, path, p
}

func (b *billingReviewFixture) spend(p ledger.Partition, amount int64, check postpaid.BillingCheck, want error) {
	b.t.Helper()
	ctx := database.Application(b.t.Context(), b.application)
	tx, err := b.httpApp.DB.Begin(ctx)
	if err != nil {
		b.t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	policy, err := postpaid.CheckSpendTx(ctx, tx, p, amount, check)
	if !errors.Is(err, want) || err == nil && (!policy.Approved || policy.Version == 0) {
		b.t.Fatalf("spend %d: %+v %v, want %v", amount, policy, err, want)
	}
}

func invoiceReady(context.Context, pgx.Tx, ledger.Partition, postpaid.Terms) error { return nil }

func TestPostpaidApproval(t *testing.T) {
	b, path, p := postpaidAccount(t)
	endpoint := path + "/postpaid"
	off := b.customerAdmin("GET", endpoint, nil, 200)
	if off["approved"] != false || off["version"] != float64(0) || off["terms"] != nil {
		t.Fatal(off)
	}
	options := map[string]any{"version": b.customerAdmin("GET", path, nil, 200)["version"], "default_strategy": "postpaid", "permitted_strategies": []string{"direct", "postpaid"}}
	b.customerAdmin("PATCH", path, options, 403)
	b.customerAdmin("PUT", endpoint, approval(0, 100), 204)
	b.customerAdmin("PUT", endpoint, approval(0, 200), 409)
	if b.customerAdmin("GET", path, nil, 200)["default_strategy"] != "direct" {
		t.Fatal("approval changed default")
	}
	policy := b.customerAdmin("GET", endpoint, nil, 200)
	terms := policy["terms"].(map[string]any)
	if policy["version"] != float64(1) || policy["approved"] != true || terms["suspension_enabled"] != false || terms["grace_period_days"] != nil {
		t.Fatal(policy)
	}
	b.spend(p, 1, invoiceReady, postpaid.ErrApproval)
	b.customerAdmin("PATCH", path, options, 204)
	b.spend(p, 100, invoiceReady, nil)
	b.spend(p, 101, invoiceReady, postpaid.ErrLimit)
	mismatch := p
	mismatch.Unit = "USD"
	b.spend(mismatch, 1, invoiceReady, postpaid.ErrCurrency)
	v := b.customerAdmin("GET", path, nil, 200)["version"]
	individual := map[string]any{"version": v, "customer_type": "individual", "contact_name": "Customer", "billing_email": "contact@example.test"}
	b.customerAdmin("PATCH", path, individual, 409)
	b.profileCall("PATCH", "/workspaces/"+b.workspace+"/billing-profile", b.accessToken(false), map[string]any{"version": v, "customer_type": "individual"}, 409)
	for i, account := range []string{"postpaid_reserved", "postpaid_receivable"} {
		c := ledger.Command{Partition: p, Kind: []ledger.Kind{ledger.Reservation, ledger.Charge}[i], Amount: 40, From: "clearing", To: account, IdempotencyKey: account, ActorType: "client", ActorID: "fixture", Reason: "Existing exposure", ExternalReference: account}
		if _, err := (ledger.Service{App: b.httpApp}).Post(database.Application(t.Context(), b.application), c); err != nil {
			t.Fatal(err)
		}
	}
	b.spend(p, 20, invoiceReady, nil)
	b.spend(p, 21, invoiceReady, postpaid.ErrLimit)
	b.spend(p, math.MaxInt64, invoiceReady, postpaid.ErrLimit)
	change := approval(1, 10)
	change["terms"].(map[string]any)["currency"] = "USD"
	b.customerAdmin("PUT", endpoint, change, 409)
	b.customerAdmin("PUT", endpoint, approval(1, 10), 204)
	b.spend(p, 1, invoiceReady, postpaid.ErrLimit)
	b.customerAdmin("PUT", endpoint, map[string]any{"version": 2, "approved": false, "reason": "Review ended"}, 204)
	b.spend(p, 1, invoiceReady, postpaid.ErrApproval)
	options["version"] = v
	b.customerAdmin("PATCH", path, options, 403)
	if b.customerAdmin("GET", path, nil, 200)["default_strategy"] != "postpaid" {
		t.Fatal("silent payment fallback")
	}
	var exposure, history int
	if err := b.app.DB.QueryRow(t.Context(), `SELECT
 (SELECT sum(balance) FROM billing_ledger_balances WHERE account IN ('postpaid_reserved','postpaid_receivable')),
 (SELECT count(*) FROM audit_records WHERE action='billing.postpaid.updated' AND application_id=$1
 AND actor_type='control_user' AND actor_id=$2 AND reason<>'' AND (changes->'after'->>'version')::int=(changes->'before'->>'version')::int+1)`, b.application, b.controlUser).Scan(&exposure, &history); err != nil || exposure != 80 || history != 3 {
		t.Fatal(exposure, history, err)
	}
}

func TestPostpaidExplicitTermsAndUnlimited(t *testing.T) {
	b, path, p := postpaidAccount(t)
	endpoint := path + "/postpaid"
	for _, key := range []string{"credit_limit_minor", "currency", "invoice_cycle", "payment_terms_days", "limit_mode"} {
		req := approval(0, 1)
		delete(req["terms"].(map[string]any), key)
		b.customerAdmin("PUT", endpoint, req, 422)
	}
	for _, key := range []string{"version", "reason", "approved", "terms"} {
		req := approval(0, 1)
		delete(req, key)
		b.customerAdmin("PUT", endpoint, req, 422)
	}
	for k, v := range map[string]any{"credit_limit_minor": -1, "currency": "ZZZ", "invoice_cycle": "never", "payment_terms_days": -1, "suspension_enabled": true, "grace_period_days": 1, "limit_mode": "unlimited"} {
		req := approval(0, 1)
		req["terms"].(map[string]any)[k] = v
		b.customerAdmin("PUT", endpoint, req, 422)
	}
	invalid := approval(0, 10)
	invalid["terms"].(map[string]any)["interest"] = 1
	b.customerAdmin("PUT", endpoint, invalid, 400)
	b.customerAdmin("PUT", endpoint, approval(0, 0), 204)
	b.customerAdmin("PATCH", path, map[string]any{"version": b.customerAdmin("GET", path, nil, 200)["version"], "default_strategy": "postpaid", "permitted_strategies": []string{"postpaid"}}, 204)
	b.spend(p, 1, invoiceReady, postpaid.ErrLimit)
	req := approval(1, 1)
	terms := req["terms"].(map[string]any)
	delete(terms, "credit_limit_minor")
	terms["limit_mode"] = "unlimited"
	terms["suspension_enabled"] = true
	terms["grace_period_days"] = 0
	b.customerAdmin("PUT", endpoint, req, 204)
	b.spend(p, math.MaxInt64, invoiceReady, nil)
	b.spend(p, 1, nil, postpaid.ErrEligibility)
	suspended := errors.New("suspended")
	b.spend(p, 1, func(_ context.Context, _ pgx.Tx, _ ledger.Partition, terms postpaid.Terms) error {
		if !terms.SuspensionEnabled || terms.GracePeriodDays == nil || *terms.GracePeriodDays != 0 || terms.CreditLimitMinor != nil || *terms.PaymentTermsDays != 30 {
			t.Fatal(terms)
		}
		return suspended
	}, suspended)
	p.Unit = "USD"
	b.spend(p, 1, invoiceReady, postpaid.ErrCurrency)
	var audited bool
	if err := b.app.DB.QueryRow(t.Context(), `SELECT EXISTS(SELECT FROM audit_records WHERE action='billing.postpaid.updated'
 AND changes#>>'{after,terms,limit_mode}'='unlimited' AND changes#>>'{before,terms,credit_limit_minor}'='0')`).Scan(&audited); err != nil || !audited {
		t.Fatal(err)
	}
}

func TestPostpaidAuthorization(t *testing.T) {
	b, path, p := postpaidAccount(t)
	endpoint := path + "/postpaid"
	req := approval(0, 100)
	user := "customers/user/" + b.user
	b.customerAdmin("PATCH", user, map[string]any{"version": 0, "merchant_id": p.MerchantID, "customer_type": "individual", "contact_name": "Person", "billing_email": "person@example.test"}, 204)
	b.customerAdmin("PUT", user+"/postpaid", req, 422)
	other := kernel.NewID()
	b.exec(`INSERT INTO applications(id,organization_id,name,slug) SELECT $1,organization_id,'Other','other' FROM applications WHERE id=$2`, other, b.application)
	foreign := kernel.NewID()
	b.exec(`INSERT INTO users(id,application_id,email,normalized_email) VALUES($1,$2,'foreign@example.test','foreign@example.test')`, foreign, other)
	b.exec(`INSERT INTO billing_profiles(application_id,subject_type,subject_id) VALUES($1,'user',$2)`, other, foreign)
	b.customerAdmin("PUT", "customers/user/"+foreign.String()+"/postpaid", req, 404)
	for _, token := range []string{b.accessToken(false), b.machineToken()} {
		raw, _ := json.Marshal(req)
		r := httptest.NewRequest("PUT", "/v1/control/applications/"+b.application+"/billing/"+endpoint, bytes.NewReader(raw))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		b.router.ServeHTTP(w, r)
		if w.Code != 401 && w.Code != 403 {
			t.Fatal(w.Code)
		}
	}
	b.exec(`CREATE FUNCTION fail_policy_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF NEW.action='billing.postpaid.updated' THEN RETURN NULL; END IF; RETURN NEW; END $$;
 CREATE TRIGGER skip_policy BEFORE INSERT ON audit_records FOR EACH ROW EXECUTE FUNCTION fail_policy_audit()`)
	b.customerAdmin("PUT", endpoint, req, 503)
	if b.customerAdmin("GET", endpoint, nil, 200)["approved"] != false {
		t.Fatal("unaudited approval")
	}
	b.exec("DROP TRIGGER skip_policy ON audit_records")
	b.customerAdmin("PUT", endpoint, req, 204)
	if os.Getenv("PLATFORM93_TEST_RUNTIME_URL") != "" {
		ctx := database.Application(t.Context(), other.String())
		var count int
		if err := b.httpApp.DB.QueryRow(ctx, "SELECT count(*) FROM billing_postpaid_policies").Scan(&count); err != nil || count != 0 {
			t.Fatal(count, err)
		}
		if _, err := b.httpApp.DB.Exec(database.Installation(ctx), "UPDATE billing_postpaid_policies SET application_id=$1", other); err == nil {
			t.Fatal("moved tenant")
		}
	}
	b.exec("UPDATE organization_memberships SET role='auditor' WHERE control_user_id=$1", b.controlUser)
	b.customerAdmin("GET", endpoint, nil, 403)
	b.customerAdmin("PUT", endpoint, approval(1, 10), 403)
}
