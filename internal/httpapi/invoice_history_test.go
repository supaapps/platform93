package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/supaapps/platform93/sdk/go/client"
)

const invoicePath = "/billing/invoice-history"

func TestInvoiceHistory(t *testing.T) {
	f, r := invoiceFixture(t)
	mismatch := invoiceBody(r, 0, "unmatched")
	mismatch.Currency = "USD"
	review := f.ingest(mismatch, 200)
	pdf := invoiceBody(r, 0, "original")
	pdf.Due = "2099-12-31"
	pdf.Corrects = &review.ID
	rec := f.ingest(pdf, 200)
	s := &settlementFixture{routeFixture: f, report: r, id: rec.ID}
	s.settle(payment("bank", 1000), 200)
	ref := invoiceBody(r, 1, "reference")
	ref.Format, ref.Bytes, ref.Reference = "reference", nil, "https://archive.example.test/private"
	other := f.ingest(ref, 200)
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	eventCount := func() int {
		var count int
		if err := f.app.DB.QueryRow(t.Context(), "SELECT count(*) FROM domain_events").Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	before := eventCount()
	token := f.accessToken(false)
	base := invoicePath + "?workspace_id=" + f.workspace
	list := f.profileCall("GET", base, token, nil, 200)
	raw, _ := json.Marshal(list)
	for _, secret := range []string{"archive.example", "content_base64", "snapshot_id", "charge_id", "profile_id", "discrepancies", "sha256", "grant"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatal("sensitive invoice history field", secret)
		}
	}
	items := list["items"].([]any)
	if len(items) != 2 || items[0].(map[string]any)["downloadable"] != false {
		t.Fatal(list)
	}
	admin := f.customerAdmin("GET", f.path+"/invoices", nil, 200)
	if records := admin["items"].([]any); len(records) != 3 || records[2].(map[string]any)["status"] != "review" {
		t.Fatal(admin)
	}
	f.profileCall("POST", invoicePath+"/access", token, map[string]any{"workspace_id": f.workspace, "invoice_id": review.ID}, 404)
	original := admin["items"].([]any)[1].(map[string]any)
	if original["external_id"] != "original" || original["gross_minor"] != "2200" || original["due_on"] != pdf.Due || original["status"] != "partially_paid" || original["open_minor"] != "1200" || original["paid_minor"] != "1000" {
		t.Fatal(original)
	}
	f.profileCall("POST", invoicePath+"/access", token, map[string]any{"workspace_id": f.workspace, "invoice_id": other.ID}, 404)
	f.profileCall("POST", invoicePath+"/access", token, map[string]any{"invoice_id": rec.ID}, 404)
	if got := f.profileCall("GET", invoicePath, token, nil, 200); len(got["items"].([]any)) != 0 {
		t.Fatal(got)
	}
	body := map[string]any{"invoice_id": rec.ID, "workspace_id": f.workspace}
	body["grant"] = f.profileCall("POST", invoicePath+"/access", token, body, 200)["grant"]
	w := f.jsonCall(invoicePath+"/download", body, token, "")
	if w.Code != 200 || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
		t.Fatal(w.Code)
	}
	old := f.httpApp.Now
	f.httpApp.Now = func() time.Time { return old().Add(61 * time.Second) }
	f.profileCall("POST", invoicePath+"/download", token, body, 403)
	f.httpApp.Now = old
	app := f.application
	f.application = uuid.NewString()
	f.exec("INSERT INTO applications(id,organization_id,name,slug) SELECT $1,organization_id,'Other','other' FROM applications WHERE id=$2", f.application, app)
	f.profileCall("GET", base, token, nil, 401)
	f.profileCall("POST", invoicePath+"/download", token, body, 401)
	f.application = app
	server := httptest.NewServer(f.billingReviewFixture.router)
	defer server.Close()
	sdk := client.Client{BaseURL: server.URL, ApplicationID: f.application, HTTPClient: server.Client(), AccessToken: func(context.Context) (string, error) { return token, nil }}
	page, err := sdk.ListInvoices(t.Context(), f.workspace, other.ID.String())
	if err != nil || len(page.Items) != 1 || page.Items[0].ID != rec.ID.String() {
		t.Fatal(page, err)
	}
	result, err := sdk.DownloadInvoice(t.Context(), rec.ID.String(), f.workspace)
	if err != nil || !bytes.Equal(result.Content, pdf.Bytes) {
		t.Fatal("download", err)
	}
	if eventCount() != before {
		t.Fatal("unexpected event from invoice read")
	}
	for _, secret := range []string{token, ref.Reference, body["grant"].(string), pdf.Number, "JVBERi0", "%PDF"} {
		if strings.Contains(logs.String(), secret) {
			t.Fatal("private data in access logs")
		}
	}
	f.exec("UPDATE organization_memberships SET role='auditor' WHERE control_user_id=$1", f.controlUser)
	f.customerAdmin("GET", f.path+"/invoices", nil, 403)
}

func TestInvoiceHistoryPersonal(t *testing.T) {
	f, token, filter := runAccount(t)
	f.path = "customers/user/" + f.user
	f.p.SubjectType, f.p.SubjectID = "user", uuid.MustParse(f.user)
	f.customerAdmin("PATCH", f.path, map[string]any{"version": 0, "customer_type": "business", "legal_name": "Example", "billing_email": "business@example.test", "merchant_id": filter.Merchant}, 204)
	f.customerAdmin("PUT", f.path+"/postpaid", approval(0, 5000), 204)
	customer := f.customerAdmin("GET", f.path, nil, 200)
	filter.Profile = uuid.MustParse(customer["profile_id"].(string))
	f.customerAdmin("PATCH", f.path, map[string]any{"version": customer["version"], "default_strategy": "postpaid", "permitted_strategies": []string{"postpaid"}}, 204)
	f.readiness(true, nil)
	order := f.input()
	order["subject_type"], order["subject_id"] = "user", f.user
	order["lines"] = []any{map[string]any{"description": "Service", "unit_amount_minor": 5000, "quantity": 1, "unit": "job", "tax_behavior": "exclusive", "currency_exponent": 2}}
	f.operation(token, f.servicePath(token, order), "purchase", uuid.NewString(), 200)
	run := f.runs(filter)[0]
	f.customerAdmin("POST", "runs/"+run.ID.String()+"/finalize", filter, 204)
	doc := f.ingest(invoiceBody(run, 0, "personal"), 200)
	bearer := f.accessToken(false)
	if got := f.profileCall("GET", invoicePath, bearer, nil, 200); len(got["items"].([]any)) != 1 {
		t.Fatal(got)
	}
	input := map[string]any{"invoice_id": doc.ID}
	input["grant"] = f.profileCall("POST", invoicePath+"/access", bearer, input, 200)["grant"]
	f.profileCall("POST", invoicePath+"/download", bearer, input, 200)
	input["grant"] = "invalid"
	f.profileCall("POST", invoicePath+"/download", bearer, input, 403)
	f.profileCall("GET", invoicePath, f.accessToken(true), nil, 403)
}

func TestInvoiceHistoryWaiverEvidence(t *testing.T) {
	f := newSettlement(t)
	applied := f.settle(waiver("partial", 1100), 200)
	note := f.note("evidence", 1000)
	note.Waiver = applied.Entry
	saved := f.ingest(note, 200)
	token := f.accessToken(false)
	path := invoicePath + "?workspace_id=" + f.workspace
	for _, page := range []map[string]any{
		f.profileCall("GET", path, token, nil, 200),
		f.customerAdmin("GET", f.path+"/invoices", nil, 200),
	} {
		items := page["items"].([]any)
		if len(items) != 2 {
			t.Fatal(page)
		}
		credit := items[0].(map[string]any)
		if credit["id"] != saved.ID.String() || credit["status"] != "credited" || credit["gross_minor"] != "-1100" || credit["open_minor"] != nil || credit["credited_minor"] != nil {
			t.Fatal(credit)
		}
		invoice := items[1].(map[string]any)
		if invoice["status"] != "open" || invoice["open_minor"] != "1100" || invoice["waived_minor"] != "1100" || invoice["credited_minor"] != "0" {
			t.Fatal(invoice)
		}
	}
	body := map[string]any{"workspace_id": f.workspace, "invoice_id": saved.ID}
	body["grant"] = f.profileCall("POST", invoicePath+"/access", token, body, 200)["grant"]
	f.profileCall("POST", invoicePath+"/download", token, body, 200)
}

func TestInvoiceHistoryFullWaiverEvidence(t *testing.T) {
	f := newSettlement(t)
	note := f.note("evidence", 2000)
	note.Waiver = f.settle(waiver("full", 2200), 200).Entry
	saved := f.ingest(note, 200)
	f.expect("waived", 0, 0, 0, 2200)
	f.invoiceBalance(3000, 0, 1)
	page := f.customerAdmin("GET", f.path+"/invoices", nil, 200)
	items := page["items"].([]any)
	credit, original := items[0].(map[string]any), items[1].(map[string]any)
	if credit["id"] != saved.ID.String() || credit["status"] != "credited" || original["status"] != "waived" ||
		original["credited_minor"] != "0" || original["waived_minor"] != "2200" {
		t.Fatal(items)
	}
}

func TestInvoiceHistoryAuthority(t *testing.T) {
	f, r := invoiceFixture(t)
	rec := f.ingest(invoiceBody(r, 0, "personal"), 200)
	id := f.workspace
	owner := f.accessToken(false)
	request := func(token string) map[string]any {
		body := map[string]any{"workspace_id": id, "invoice_id": rec.ID}
		body["grant"] = f.profileCall("POST", invoicePath+"/access", token, body, 200)["grant"]
		return body
	}
	grant := request(owner)
	review := func(version int, decision string) {
		w := f.controlJSON("PUT", "/workspaces/"+id+"/billing-review", map[string]any{"decision": decision, "version": version, "reason": "Check customer"})
		if w.Code != 204 {
			t.Fatal(w.Code, w.Body)
		}
	}
	review(1, "different_customer")
	path := invoicePath + "?workspace_id=" + id
	f.profileCall("GET", path, owner, nil, 403)
	f.profileCall("POST", invoicePath+"/download", owner, grant, 403)
	review(2, "same_customer")
	f.profileCall("POST", invoicePath+"/download", owner, grant, 403)
	grant = request(owner)
	next := successor(f.workspaceHTTPFixture)
	transfer := func(to string) {
		w := f.controlJSON("POST", "/workspaces/"+id+"/owner-transfer", map[string]any{"new_owner_user_id": to})
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body)
		}
	}
	transfer(next.String())
	f.profileCall("POST", invoicePath+"/download", owner, grant, 403)
	newer := *f.oauthSecurityFixture
	newer.user, newer.session = next.String(), uuid.NewString()
	f.exec("INSERT INTO user_sessions(id,application_id,user_id,refresh_digest,expires_at) VALUES($1,$2,$3,$4,now()+interval '1 day')", newer.session, f.application, next, f.app.Vault.Digest("next-session"))
	newToken := newer.accessToken(false)
	f.profileCall("POST", invoicePath+"/download", newToken, grant, 403)
	f.profileCall("POST", invoicePath+"/download", newToken, request(newToken), 200)
	role := uuid.New()
	f.exec("INSERT INTO roles(id,application_id,key,name,scope,permissions) VALUES($1,$2,'finance','Finance','workspace',ARRAY['billing:manage'])", role, f.application)
	f.exec("INSERT INTO role_assignments(id,application_id,role_id,user_id,workspace_id) VALUES($1,$2,$3,$4,$5)", uuid.New(), f.application, role, f.user, id)
	member := permissionCheckToken(t, f.oauthSecurityFixture, f.scope("workspaces/"+id+"/billing/manage"))
	access := request(member)
	f.profileCall("POST", invoicePath+"/download", member, access, 200)
	f.exec("DELETE FROM workspace_memberships WHERE workspace_id=$1 AND user_id=$2", id, f.user)
	f.profileCall("POST", invoicePath+"/download", member, access, 403)
	f.profileCall("GET", path, member, nil, 403)
	alternate := uuid.New()
	f.exec("INSERT INTO workspaces(id,application_id,owner_user_id,key,name) VALUES($1,$2,$3,'another','Another')", alternate, f.application, next)
	f.profileCall("POST", invoicePath+"/access", newToken, map[string]any{"workspace_id": alternate, "invoice_id": rec.ID}, 404)
}

func TestInvoiceHistoryPublishedSDK(t *testing.T) {
	if os.Getenv("PLATFORM93_RELEASED_SDK") == "" {
		t.Skip("requires published SDK")
	}
	b := newBillingReviewFixture(t)
	b.exec(`INSERT INTO invoices(application_id,provider_connection_id,provider_invoice_id,billing_customer_id,status,amount_due_minor,amount_paid_minor,currency)
 SELECT application_id,provider_connection_id,'in_existing',id,'open',5000,3000,'EUR' FROM billing_customers WHERE subject_id=$1`, b.user)
	srv := httptest.NewServer(b.router)
	defer srv.Close()
	cmd := exec.CommandContext(t.Context(), "node", "--input-type=module", "-e", `
 const {Platform93Client}=await import(process.env.PLATFORM93_RELEASED_SDK+"/dist/index.js");
 const app=new Platform93Client({baseUrl:process.env.BASE,applicationId:process.env.APP,accessToken:()=>process.env.TOKEN}).application();
 const page=await app.listInvoices();
 if(page.items.length!==1 || page.items[0].amount_due_minor!==5000)throw Error("legacy invoices");
 `)
	cmd.Env = append(os.Environ(), "BASE="+srv.URL, "APP="+b.application, "TOKEN="+b.accessToken(false))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatal(string(out), err)
	}
}
