package httpapi

import (
	"database/sql"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/pressly/goose/v3"

	"github.com/supaapps/platform93/internal/billingrun"
	"github.com/supaapps/platform93/internal/database"
	"github.com/supaapps/platform93/internal/kernel"
	"github.com/supaapps/platform93/internal/ledger"
	"github.com/supaapps/platform93/migrations"
)

// Keep both applications in one database, with the same authorized control
// user. Each customer has a real order, finalized run and encrypted invoice.
func siblingInvoice(t *testing.T, first *settlementFixture) *settlementFixture {
	t.Helper()
	auth := &oauthSecurityFixture{
		t: t, app: first.app, httpApp: first.httpApp, router: first.billingReviewFixture.router,
		application: kernel.NewID().String(), user: kernel.NewID().String(), session: kernel.NewID().String(),
		client: kernel.NewID().String(), controlUser: first.controlUser,
	}
	auth.exec(`INSERT INTO applications(id,organization_id,name,slug)
 SELECT $1,organization_id,'Sibling','sibling' FROM applications WHERE id=$2`, auth.application, first.application)
	auth.exec(`INSERT INTO users(id,application_id,email,normalized_email,email_verified_at)
 VALUES($1,$2,'user@example.test','user@example.test',now())`, auth.user, auth.application)
	auth.exec(`INSERT INTO user_sessions(id,application_id,user_id,refresh_digest,expires_at)
 VALUES($1,$2,$3,$4,now()+interval '1 day')`, auth.session, auth.application, auth.user, auth.app.Vault.Digest("sibling-session"))
	auth.exec(`INSERT INTO clients(id,application_id,client_id,name,client_type)
 VALUES($1,$2,$1::uuid::text,'Billing','machine')`, auth.client, auth.application)
	workspace := kernel.NewID()
	auth.exec(`INSERT INTO workspaces(id,application_id,owner_user_id,key,name) VALUES($1,$2,$3,'billing','Billing')`,
		workspace, auth.application, auth.user)
	b := &billingReviewFixture{workspaceHTTPFixture: &workspaceHTTPFixture{oauthSecurityFixture: auth, controlToken: first.controlToken}, workspace: workspace.String()}
	f := &routeFixture{billingReviewFixture: b, path: "customers/workspace/" + b.workspace, ctx: database.Application(t.Context(), b.application),
		p: ledger.Partition{ApplicationID: uuid.MustParse(b.application), MerchantID: kernel.NewID(), SubjectID: workspace, SubjectType: "workspace", Unit: "EUR"}}
	f.exec("INSERT INTO billing_merchants(id,application_id,legal_name) VALUES($1,$2,'Seller')", f.p.MerchantID, f.application)
	f.customerAdmin("PATCH", f.path, map[string]any{"version": 0, "customer_type": "business", "legal_name": "Example", "billing_email": "business@example.test", "merchant_id": f.p.MerchantID}, 204)
	f.customerAdmin("PUT", f.path+"/postpaid", approval(0, 5000), 204)
	customer := f.customerAdmin("GET", f.path, nil, 200)
	f.customerAdmin("PATCH", f.path, map[string]any{"version": customer["version"], "default_strategy": "postpaid", "permitted_strategies": []string{"postpaid"}}, 204)
	f.readiness(true, nil)
	token := f.machineToken()
	order := f.input()
	order["lines"] = []any{map[string]any{"description": "Service", "unit_amount_minor": 5000, "quantity": 1, "unit": "job", "tax_behavior": "exclusive", "currency_exponent": 2}}
	f.operation(token, f.servicePath(token, order), "purchase", uuid.NewString(), 200)
	filter := billingrun.Filter{Merchant: f.p.MerchantID, Profile: uuid.MustParse(customer["profile_id"].(string)), Currency: "EUR", Start: "2000-01-01", End: "2100-01-01"}
	run := f.runs(filter)[0]
	f.customerAdmin("POST", "runs/"+run.ID.String()+"/finalize", filter, 204)
	doc := invoiceBody(run, 0, "original")
	doc.Due = "2099-12-31"
	return &settlementFixture{routeFixture: f, report: run, id: f.ingest(doc, 200).ID}
}

func TestInvoiceHistoryApplicationBoundary(t *testing.T) {
	a := newSettlement(t)
	b := siblingInvoice(t, a)
	grant := func(f *settlementFixture, token string) string {
		t.Helper()
		return f.profileCall("POST", invoicePath+"/access", token, map[string]any{"workspace_id": f.workspace, "invoice_id": f.id}, 200)["grant"].(string)
	}
	local, foreign := a.accessToken(false), b.accessToken(false)
	for _, page := range []map[string]any{
		a.profileCall("GET", invoicePath+"?workspace_id="+a.workspace, local, nil, 200),
		a.customerAdmin("GET", a.path+"/invoices", nil, 200),
	} {
		if items := page["items"].([]any); len(items) != 1 || items[0].(map[string]any)["id"] != a.id.String() {
			t.Fatal(page)
		}
	}
	a.profileCall("GET", invoicePath+"?workspace_id="+b.workspace, local, nil, 403)
	if page := a.customerAdmin("GET", b.path+"/invoices", nil, 200); len(page["items"].([]any)) != 0 {
		t.Fatal(page)
	}
	body := map[string]any{"workspace_id": a.workspace, "invoice_id": b.id}
	a.profileCall("POST", invoicePath+"/access", local, body, 404)
	body["grant"] = grant(b, foreign)
	a.profileCall("POST", invoicePath+"/download", local, body, 404)
	b.profileCall("POST", invoicePath+"/download", foreign, map[string]any{"workspace_id": b.workspace, "invoice_id": b.id, "grant": body["grant"]}, 200)
	body["invoice_id"] = a.id
	a.profileCall("POST", invoicePath+"/download", local, body, 403)
	body["grant"] = grant(a, local)
	a.profileCall("POST", invoicePath+"/download", local, body, 200)
}

func TestInvoiceSettlementReversalApplicationBoundary(t *testing.T) {
	a := newSettlement(t)
	b := siblingInvoice(t, a)
	local := a.settle(payment("bank", 1100), 200)
	foreign := b.settle(payment("bank", 1100), 200)
	wrongInvoice := *a
	wrongInvoice.id = b.id
	wrongInvoice.settle(undo("correction", 1100, foreign.Entry), 404)
	a.settle(undo("correction", 1100, foreign.Entry), 409)
	a.expect("partially_paid", 1100, 1100, 0, 0)
	b.expect("partially_paid", 4400, 1100, 0, 0)
	a.invoiceBalance(3000, 1000, 1)
	b.invoiceBalance(0, 4000, 1)

	// A rejected request must not consume the reference or mark either
	// original reversed. The same administrator can correct each in scope.
	a.settle(undo("correction", 1100, local.Entry), 200)
	a.expect("open", 2200, 0, 0, 0)
	b.expect("partially_paid", 4400, 1100, 0, 0)
	b.settle(undo("correction", 1100, foreign.Entry), 200)
	b.expect("open", 5500, 0, 0, 0)
	a.invoiceBalance(3000, 2000, 1)
	b.invoiceBalance(0, 5000, 1)
}

func TestInvoiceSettlementDowngrade(t *testing.T) {
	t.Run("empty", func(t *testing.T) {
		f := newOAuthSecurityFixture(t)
		db, err := sql.Open("pgx", f.app.DB.Config().ConnString())
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if err := goose.DownTo(db, ".", 41); err != nil {
			t.Fatal(err)
		}
		if version, err := goose.GetDBVersion(db); err != nil || version != 41 {
			t.Fatal(version, err)
		}
	})
	t.Run("posted", func(t *testing.T) {
		f := newSettlement(t)
		original := *f.settle(payment("bank", 1100), 200).Entry
		db, err := sql.Open("pgx", f.app.DB.Config().ConnString())
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		// A full downgrade stops at the newer frozen fulfillment terms guard.
		provider, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS)
		if err != nil {
			t.Fatal(err)
		}
		_, err = provider.ApplyVersion(t.Context(), 42, false)
		if err == nil || !strings.Contains(err.Error(), "cannot discard settlement journal") {
			t.Fatal("expected settlement journal guard", err)
		}
		if replay := f.settle(payment("bank", 1100), 200); replay.Entry == nil || *replay.Entry != original {
			t.Fatal("settlement changed after failed downgrade")
		}
		f.expect("partially_paid", 1100, 1100, 0, 0)
		f.invoiceBalance(3000, 1000, 1)
	})
}
