package httpapi

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/supaapps/platform93/internal/billingsnapshot"
	"github.com/supaapps/platform93/internal/database"
	"github.com/supaapps/platform93/internal/kernel"
)

func TestCheckoutSnapshot(t *testing.T) {
	b := newBillingReviewFixture(t)
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	profile, merchant := kernel.NewID(), kernel.NewID()
	b.exec(`INSERT INTO billing_merchants(id,application_id,legal_name) VALUES($1,$2,'Seller')`, merchant, b.application)
	b.exec(`INSERT INTO billing_profiles(id,application_id,subject_type,subject_id,merchant_id,legal_name,tax_id,tax_ids)
 VALUES($1,$2,'user',$3,$4,'Original','private-legacy','[{"value":"private-id"}]')`, profile, b.application, b.user, merchant)
	b.exec(`INSERT INTO addresses(application_id,billing_profile_id,line1,city,postal_code,country_code,is_active)
 VALUES($1,$2,'Original Street','Berlin','10115','DE',true)`, b.application, profile)
	b.exec(`DELETE FROM provider_mappings WHERE application_id=$1`, b.application)
	b.exec(`DELETE FROM billing_customers WHERE application_id=$1`, b.application)
	var customerCreated bool
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		if err := r.ParseForm(); err != nil || strings.Contains(r.Form.Encode(), "private-") {
			t.Fatal("unsafe provider form")
		}
		switch r.URL.Path {
		case "/v1/products":
			b.exec(`UPDATE billing_profiles SET legal_name='Later',tax_id=NULL,tax_ids='[]' WHERE id=$1`, profile)
			b.exec(`UPDATE addresses SET line1='Later Street' WHERE billing_profile_id=$1`, profile)
			b.exec(`UPDATE products SET name='Later' WHERE id=$1`, b.product)
			b.exec(`UPDATE billing_merchants SET legal_name='Later' WHERE id=$1`, merchant)
			return billingProviderJSON(map[string]string{"id": "prod_test"}, 200), nil
		case "/v1/prices":
			return billingProviderJSON(map[string]string{"id": "price_test"}, 200), nil
		case "/v1/customers":
			customerCreated = true
			if r.Form.Get("name") != "Original" || r.Form.Get("address[line1]") != "Original Street" {
				t.Fatal("customer changed during checkout")
			}
			return billingProviderJSON(map[string]string{"id": "cus_test"}, 200), nil
		}
		return billingProviderJSON(map[string]string{"id": "cs_test", "status": "open", "url": "https://checkout.stripe.com/test"}, 200), nil
	})
	body := b.checkoutBody(false)
	body["external_reference"] = "ref"
	response := b.jsonCall("/billing/checkout-sessions", body, b.accessToken(false), "snapshot")
	if response.Code != 201 || !customerCreated || strings.Contains(response.Body.String(), "private-") {
		t.Fatalf("checkout status %d", response.Code)
	}
	var id string
	if err := b.app.DB.QueryRow(t.Context(), `SELECT s.id FROM billing_snapshots s JOIN checkout_sessions c ON c.application_id=s.application_id AND c.id=s.source_id
 WHERE s.application_id=$1 AND s.source_type='checkout' AND s.external_reference='ref' AND s.total_minor=1000
 AND s.customer->>'legal_name'='Original' AND s.customer->>'tax_id'='private-legacy' AND s.customer#>>'{tax_ids,0,value}'='private-id'
 AND s.customer#>>'{address,line1}'='Original Street' AND s.seller->>'legal_name'='Seller'
 AND s.lines#>>'{0,product_name}'='Billing' AND s.lines#>>'{0,interval_unit}'='month'
 AND s.lines#>>'{0,price_id}'=c.price_id::text AND c.provider_request::text NOT LIKE '%private-%'`, b.application).Scan(&id); err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{"UPDATE billing_snapshots SET customer=NULL WHERE id=$1", "UPDATE billing_snapshots SET total_minor=0 WHERE id=$1", "DELETE FROM billing_snapshots WHERE id=$1"} {
		if _, err := b.app.DB.Exec(t.Context(), sql, id); err == nil {
			t.Fatal("mutable snapshot")
		}
	}
	if os.Getenv("PLATFORM93_TEST_RUNTIME_URL") != "" {
		var n int
		if err := b.httpApp.DB.QueryRow(database.Application(t.Context(), kernel.NewID().String()), "SELECT count(*) FROM billing_snapshots").Scan(&n); err != nil || n != 0 {
			t.Fatalf("tenant isolation: %d %v", n, err)
		}
	}
	b.exec("UPDATE workspaces SET deleted_at=now() WHERE id=$1", b.workspace)
	req := requestWithRoute(t, http.MethodDelete, "/", nil, map[string]string{"application_id": b.application}, kernel.Actor{Type: "user", ID: b.user})
	w := httptest.NewRecorder()
	b.s.deleteMyAccount(w, req)
	if w.Code != 204 {
		t.Fatalf("delete: %d %s", w.Code, w.Body)
	}
	var retained bool
	if err := b.app.DB.QueryRow(t.Context(), `SELECT customer IS NULL AND total_minor=1000 AND seller->>'legal_name'='Seller'
 AND lines#>>'{0,product_name}'='Billing' AND NOT EXISTS(SELECT FROM domain_events WHERE application_id=$2 AND data::text LIKE '%private-%')
 FROM billing_snapshots WHERE id=$1`, id, b.application).Scan(&retained); err != nil || !retained {
		t.Fatalf("redaction failed: %v", err)
	}
	if strings.Contains(logs.String(), "private-") {
		t.Fatal("tax details leaked to application logs")
	}
}

func TestCheckoutSnapshotRollback(t *testing.T) {
	b := newBillingReviewFixture(t)
	b.exec("ALTER TABLE billing_snapshots ADD CONSTRAINT reject_snapshot CHECK (false)")
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		t.Fatal("provider contacted without a committed snapshot")
		return nil, nil
	})
	response := b.jsonCall("/billing/checkout-sessions", b.checkoutBody(false), b.accessToken(false), "failed-snapshot")
	if response.Code < 400 {
		t.Fatal("checkout succeeded despite failed snapshot")
	}
	var count int
	if err := b.app.DB.QueryRow(t.Context(), "SELECT count(*) FROM checkout_sessions WHERE application_id=$1", b.application).Scan(&count); err != nil || count != 0 {
		t.Fatalf("checkout not rolled back: %d %v", count, err)
	}
}

func TestMixedBillingSnapshot(t *testing.T) {
	b := newBillingReviewFixture(t)
	ctx := t.Context()
	if _, err := b.s.ensureBillingProfile(ctx, b.app.DB, b.application, "workspace", b.workspace); err != nil {
		t.Fatal(err)
	}
	start := time.Now().UTC()
	end := start.Add(time.Hour)
	ref := "service"
	input := billingsnapshot.Obligation{
		ApplicationID: b.application, SubjectType: "workspace", SubjectID: b.workspace,
		SourceType: "purchase", SourceID: kernel.NewID().String(), Currency: "EUR", TotalMinor: 1500,
		Lines: []billingsnapshot.Line{
			{ProductID: b.product, PriceID: b.price, Unit: "seat", Quantity: 1},
			{Description: "Support", Quantity: 2, Unit: "hour", Currency: "EUR", CurrencyExponent: 2, UnitAmountMinor: 250, TaxBehavior: "exclusive", ServiceStart: &start, ServiceEnd: &end, Reference: &ref},
		},
	}
	capture := func() (billingsnapshot.Snapshot, error) {
		tx, err := b.app.DB.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		s, err := billingsnapshot.Capture(ctx, tx, input)
		if err != nil {
			return s, err
		}
		return s, tx.Commit(ctx)
	}
	original, err := capture()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = capture(); err == nil {
		t.Fatal("duplicate obligation")
	}
	owner := kernel.NewID().String()
	b.exec("INSERT INTO users(id,application_id,email,normalized_email) VALUES($1,$2,'next@example.test','next@example.test')", owner, b.application)
	b.exec("UPDATE workspaces SET owner_user_id=$1 WHERE id=$2", owner, b.workspace)
	b.exec("UPDATE products SET name='New product name' WHERE id=$1", b.product)
	b.exec("UPDATE billing_profiles SET name='New customer' WHERE subject_id=$1", b.workspace)
	input.SourceID = kernel.NewID().String()
	input.CorrectsID = &original.ID
	input.TotalMinor = 1250
	input.Lines[1].Quantity = 1
	corrected, err := capture()
	if err != nil {
		t.Fatal(err)
	}
	var ok bool
	if err = b.app.DB.QueryRow(ctx, `SELECT a.total_minor=1500 AND c.total_minor=1250 AND jsonb_array_length(a.lines)=2
 AND a.customer->>'workspace_owner_id'=$2 AND c.customer->>'workspace_owner_id'=$3
 AND a.customer->>'name'='Billing' AND c.customer->>'name'='New customer'
 AND a.lines#>>'{0,product_name}'='Billing' AND c.lines#>>'{0,product_name}'='New product name'
 AND NOT (a.lines->1 ?| ARRAY['product_id','price_id']) AND a.lines->1 @> '{"reference":"service","description":"Support","unit":"hour","quantity":2,"unit_amount_minor":250,"currency":"EUR","tax_behavior":"exclusive"}'
 AND a.lines->1 ?& ARRAY['service_start','service_end']
 FROM billing_snapshots a JOIN billing_snapshots c ON c.corrects_id=a.id WHERE c.id=$1`, corrected.ID, b.user, owner).Scan(&ok); err != nil || !ok {
		t.Fatalf("mixed lines: %v", err)
	}
	input.SourceID = kernel.NewID().String()
	input.Lines = input.Lines[1:]
	input.TotalMinor = 250
	input.CorrectsID = nil
	if _, err = capture(); err != nil {
		t.Fatal(err)
	}
	input.SourceID = kernel.NewID().String()
	input.Lines[0].PriceID = b.price
	input.Lines[0].ProductID = kernel.NewID().String()
	input.TotalMinor = 1000
	if _, err = capture(); err == nil {
		t.Fatal("unrelated product accepted")
	}
}

// Point PLATFORM93_PUBLISHED_SDK_DIR at a clean npm installation of
// @supaapps/platform93-sdk@0.9.1, not the workspace SDK.
func TestPublishedSDKCheckoutSnapshot(t *testing.T) {
	dir := os.Getenv("PLATFORM93_PUBLISHED_SDK_DIR")
	if dir == "" {
		t.Skip("requires published SDK")
	}
	b := newBillingReviewFixture(t)
	b.exec("UPDATE prices SET checkout_config='{}' WHERE id=$1", b.price)
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		return billingProviderJSON(map[string]string{"id": "cs_sdk", "status": "open", "url": "https://checkout.stripe.com/sdk"}, 200), nil
	})
	server := httptest.NewServer(b.router)
	defer server.Close()
	cmd := exec.CommandContext(t.Context(), "node", "--input-type=module", "-e", `
 import {Platform93Client} from '@supaapps/platform93-sdk';
 const app = new Platform93Client({baseUrl:process.env.BASE,applicationId:process.env.APP,accessToken:()=>process.env.TOKEN}).application();
 const uri='https://client.example.test/callback';
 const input={price_id:process.env.PRICE,success_uri:uri,cancel_uri:uri};
 const result=await app.checkout(input,'legacy-checkout');
 const replay=await app.checkout(input,'legacy-checkout');
 if(!result.id || replay.id!==result.id || result.provider_session_id!=='cs_sdk' || (await app.checkoutSession(result.id)).status!=='open') throw Error('legacy checkout');
 `)
	cmd.Dir = dir
	cmd.Env = []string{"BASE=" + server.URL, "APP=" + b.application, "PRICE=" + b.price, "TOKEN=" + b.accessToken(false)}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("SDK: %v %s", err, out)
	}
	var n int
	if err := b.app.DB.QueryRow(t.Context(), "SELECT count(*) FROM billing_snapshots WHERE application_id=$1", b.application).Scan(&n); err != nil || n != 1 {
		t.Fatalf("snapshot count: %d %v", n, err)
	}
}
