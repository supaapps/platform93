package httpapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/pressly/goose/v3"
	"github.com/supaapps/platform93/internal/database"
	"github.com/supaapps/platform93/internal/kernel"
	"github.com/supaapps/platform93/internal/platform"
)

func successor(f *workspaceHTTPFixture) uuid.UUID {
	id := kernel.NewID()
	f.exec(`INSERT INTO users(id,application_id,email,normalized_email) VALUES($1,$2,'next@example.test','next@example.test')`, id, f.application)
	return id
}

func paymentFixture(t *testing.T) (*billingReviewFixture, platform.WorkspaceAccount, uuid.UUID) {
	b := newBillingReviewFixture(t)
	profile := kernel.NewID()
	b.exec(`INSERT INTO billing_profiles(id,application_id,subject_type,subject_id,customer_type,legal_name)
 VALUES($1,$2,'workspace',$3,'business','Company')`, profile, b.application, b.workspace)
	return b, platform.WorkspaceAccount{Application: uuid.MustParse(b.application), Workspace: uuid.MustParse(b.workspace), Profile: profile}, successor(b.workspaceHTTPFixture)
}

func paymentTx(t *testing.T, b *billingReviewFixture) pgx.Tx {
	tx, err := b.httpApp.DB.Begin(database.Application(t.Context(), b.application))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	return tx
}

func TestWorkspacePaymentIsolation(t *testing.T) {
	b, account, _ := paymentFixture(t)
	app, workspace, profile, user := kernel.NewID(), kernel.NewID(), kernel.NewID(), kernel.NewID()
	b.exec(`INSERT INTO applications(id,organization_id,name,slug) SELECT $1,organization_id,'Other','other' FROM applications WHERE id=$2`, app, b.application)
	b.exec(`INSERT INTO users(id,application_id,email,normalized_email) VALUES($1,$2,'another@example.test','another@example.test')`, user, app)
	b.exec(`INSERT INTO workspaces(id,application_id,owner_user_id,key,name) VALUES($1,$2,$3,'another','Another')`, workspace, app, user)
	b.exec(`INSERT INTO billing_profiles(id,application_id,subject_type,subject_id) VALUES($1,$2,'workspace',$3)`, profile, app, workspace)
	path := "/workspaces/" + workspace.String() + "/billing-review"
	if w := b.controlJSON("PUT", path, map[string]any{"version": 1, "decision": "different_customer", "reason": "Wrong application"}); w.Code != 404 {
		t.Fatal(w.Code, w.Body)
	}
	tx := paymentTx(t, b)
	foreign := platform.WorkspaceAccount{Application: app, Workspace: workspace, Profile: profile}
	if os.Getenv("PLATFORM93_TEST_RUNTIME_URL") != "" {
		if _, err := platform.LockWorkspaceAccount(t.Context(), tx, foreign); !errors.Is(err, platform.ErrCustomerReview) {
			t.Fatal(err)
		}
	}
	account.Profile = profile
	if _, err := platform.LockWorkspaceAccount(t.Context(), tx, account); !errors.Is(err, platform.ErrCustomerReview) {
		t.Fatal(err)
	}
}

func TestWorkspacePaymentAuthority(t *testing.T) {
	b, account, next := paymentFixture(t)
	ctx := t.Context()
	owner := uuid.MustParse(b.user)
	b.exec(`INSERT INTO invoices(application_id,provider_connection_id,provider_invoice_id,billing_customer_id,status,amount_due_minor,amount_paid_minor,currency)
 SELECT application_id,provider_connection_id,'in_existing',id,'open',5000,3000,'EUR' FROM billing_customers WHERE subject_id=$1`, b.workspace)
	b.exec(`INSERT INTO subscriptions(application_id,subject_type,subject_id,price_id,provider_connection_id,provider_subscription_id,status,trial_end)
 VALUES($1,'workspace',$2,$3,$4,'sub_existing','trialing',now()+interval '7 days')`, b.application, b.workspace, b.price, b.provider)
	snapshot := func() string {
		var data string
		err := b.app.DB.QueryRow(ctx, `SELECT jsonb_build_array(p,c,i,s)::text FROM billing_profiles p
 JOIN billing_customers c USING(application_id,subject_type,subject_id)
 JOIN invoices i ON i.billing_customer_id=c.id JOIN subscriptions s ON s.subject_id=p.subject_id WHERE p.id=$1`, account.Profile).Scan(&data)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	before := snapshot()
	generation := func() int64 {
		tx := paymentTx(t, b)
		defer tx.Rollback(ctx)
		v, err := platform.LockWorkspaceAccount(ctx, tx, account)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	personal := platform.WorkspaceConsent{Account: account, Kind: "personal", Payer: owner, Generation: generation(), Automatic: true, EvidenceID: kernel.NewID()}
	company := platform.WorkspaceConsent{Account: account, Kind: "company", Automatic: true, EvidenceID: kernel.NewID()}
	check := func(evidence platform.WorkspaceConsent, initiator *uuid.UUID, want error) {
		t.Helper()
		tx := paymentTx(t, b)
		defer tx.Rollback(ctx)
		if err := platform.RecheckWorkspacePayment(ctx, tx, account, evidence, initiator); !errors.Is(err, want) {
			t.Fatalf("authority: %v, want %v", err, want)
		}
	}
	check(personal, &owner, nil)
	check(personal, nil, nil)
	check(personal, &next, platform.ErrPayerConsent)
	check(company, nil, nil)
	bad := personal
	bad.Automatic = false
	check(bad, nil, platform.ErrPayerConsent)
	bad.Kind = "company"
	check(bad, &owner, platform.ErrPayerConsent)
	bad = personal
	bad.Account.Profile = kernel.NewID()
	check(bad, nil, platform.ErrCustomerReview)
	bad = personal
	bad.EvidenceID = uuid.Nil
	check(bad, nil, platform.ErrPayerConsent)
	transfer := func(to uuid.UUID) {
		t.Helper()
		w := b.controlJSON("POST", "/workspaces/"+b.workspace+"/owner-transfer", map[string]any{"new_owner_user_id": to})
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body)
		}
	}
	transfer(next)
	if snapshot() != before {
		t.Fatal("transfer changed existing financial records")
	}
	if w := b.jsonCall("/billing/checkout-sessions", b.checkoutBody(true), b.accessToken(false), "former-owner"); w.Code != 403 {
		t.Fatal(w.Code, w.Body)
	}
	check(personal, &owner, platform.ErrPayerConsent)
	check(personal, &next, platform.ErrPayerConsent)
	check(personal, nil, platform.ErrPayerConsent)
	check(company, nil, nil)
	// An old bearer can still contain the former owner's wildcard after demotion to member.
	r := requestWithRoute(t, "GET", "/", nil, map[string]string{"application_id": b.application}, kernel.Actor{Type: "user", ID: b.user, Permissions: []string{b.scope("workspaces/" + b.workspace + "/*")}})
	if b.s.canManageWorkspaceBillingFor(r, b.workspace) {
		t.Fatal("former owner retained wildcard authority")
	}
	r = requestWithRoute(t, "GET", "/", nil, map[string]string{"application_id": b.application}, kernel.Actor{Type: "user", ID: next.String()})
	if !b.s.canManageWorkspaceBillingFor(r, b.workspace) {
		t.Fatal("successor lacks administrative access")
	}
	renewed := personal
	renewed.Generation = generation()
	renewed.EvidenceID = kernel.NewID()
	check(renewed, nil, nil)
	check(renewed, &next, platform.ErrPayerConsent)
	transfer(owner)
	check(personal, nil, platform.ErrPayerConsent)
	check(renewed, nil, platform.ErrPayerConsent)
	check(company, nil, nil)
	if generation() != personal.Generation+2 {
		t.Fatal("generation did not advance on each transfer")
	}
	for _, table := range []string{"billing_profiles", "billing_customers"} {
		if _, err := b.app.DB.Exec(ctx, "UPDATE "+table+" SET subject_type='user',subject_id=$1 WHERE subject_id=$2", next, b.workspace); err == nil {
			t.Fatalf("reassigned %s", table)
		}
	}
}

// Wait for PostgreSQL, not a scheduler-dependent sleep, to prove contention.
func waitForPaymentLock(t *testing.T, b *billingReviewFixture, tx pgx.Tx) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for {
		var blocked bool
		err := b.app.DB.QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity WHERE datname=current_database() AND $1=ANY(pg_blocking_pids(pid)))`, int32(tx.Conn().PgConn().PID())).Scan(&blocked)
		if err != nil {
			t.Fatal(err)
		}
		if blocked {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestWorkspacePaymentConcurrentTransfer(t *testing.T) {
	for _, chargeFirst := range []bool{false, true} {
		name := "transfer first"
		if chargeFirst {
			name = "charge first"
		}
		t.Run(name, func(t *testing.T) {
			b, account, next := paymentFixture(t)
			ctx := t.Context()
			consent := platform.WorkspaceConsent{Account: account, Kind: "personal", Payer: uuid.MustParse(b.user), Generation: 1, Automatic: true, EvidenceID: kernel.NewID()}
			charge := paymentTx(t, b)
			// A test-only reservation marker exercises the transaction boundary
			// without creating a payment method or contacting a provider.
			reserve := func() error {
				if err := platform.RecheckWorkspacePayment(ctx, charge, account, consent, nil); err != nil {
					return err
				}
				_, err := charge.Exec(ctx, `INSERT INTO audit_records(application_id,actor_type,actor_id,action,target_type,target_id)
 VALUES($1,'user',$2,'fixture.reserved','workspace',$3)`, account.Application, consent.Payer, account.Workspace)
				return err
			}
			if chargeFirst {
				if err := reserve(); err != nil {
					t.Fatal(err)
				}
				result := make(chan *httptest.ResponseRecorder, 1)
				go func() {
					result <- b.controlJSON("POST", "/workspaces/"+b.workspace+"/owner-transfer", map[string]any{"new_owner_user_id": next})
				}()
				waitForPaymentLock(t, b, charge)
				if err := charge.Commit(ctx); err != nil {
					t.Fatal(err)
				}
				if w := <-result; w.Code != 200 {
					t.Fatal(w.Code, w.Body)
				}
				retry := paymentTx(t, b)
				if err := platform.RecheckWorkspacePayment(ctx, retry, account, consent, nil); !errors.Is(err, platform.ErrPayerConsent) {
					t.Fatal(err)
				}
			} else {
				transfer := paymentTx(t, b)
				if _, err := transfer.Exec(ctx, `UPDATE workspaces SET owner_user_id=$1 WHERE id=$2`, next, b.workspace); err != nil {
					t.Fatal(err)
				}
				result := make(chan error, 1)
				go func() { result <- reserve() }()
				waitForPaymentLock(t, b, transfer)
				if err := transfer.Commit(ctx); err != nil {
					t.Fatal(err)
				}
				if err := <-result; !errors.Is(err, platform.ErrPayerConsent) {
					t.Fatal(err)
				}
				_ = charge.Rollback(ctx)
			}
			var count int
			var original bool
			err := b.app.DB.QueryRow(ctx, `SELECT count(*),coalesce(bool_and(actor_id=$1),false)
 FROM audit_records WHERE action='fixture.reserved' AND target_id=$2`, consent.Payer, account.Workspace).Scan(&count, &original)
			if err != nil || count != map[bool]int{true: 1, false: 0}[chargeFirst] || original != chargeFirst {
				t.Fatalf("reservation count=%d original payer=%t: %v", count, original, err)
			}
		})
	}
}

func TestWorkspacePaymentReview(t *testing.T) {
	b, account, next := paymentFixture(t)
	path := "/workspaces/" + b.workspace
	review := func(method string, body map[string]any, status int) {
		t.Helper()
		w := b.controlJSON(method, path+"/billing-review", body)
		if w.Code != status {
			t.Fatal(w.Code, w.Body)
		}
	}
	decision := map[string]any{"version": 1, "decision": "different_customer", "reason": "Legal customer disputed"}
	review("GET", nil, 200)
	review("PUT", map[string]any{"version": 1, "decision": "different_customer"}, 422)
	b.exec(`UPDATE organization_memberships SET role='auditor' WHERE control_user_id=$1`, b.controlUser)
	review("GET", nil, 403)
	review("PUT", decision, 403)
	b.exec(`UPDATE organization_memberships SET role='admin' WHERE control_user_id=$1`, b.controlUser)
	b.exec(`ALTER TABLE audit_records ADD CONSTRAINT reject_review CHECK (action<>'workspace.billing_customer_review')`)
	review("PUT", decision, 503)
	b.exec(`ALTER TABLE audit_records DROP CONSTRAINT reject_review`)
	review("PUT", decision, 204)
	review("PUT", decision, 409)
	w := b.controlJSON("POST", path+"/owner-transfer", map[string]any{"new_owner_user_id": next})
	if w.Code != 409 || !strings.Contains(w.Body.String(), "billing_customer_review_required") {
		t.Fatal(w.Code, w.Body)
	}
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		t.Error("unexpected provider request")
		return billingProviderJSON(nil, 500), nil
	})
	w = b.jsonCall("/billing/checkout-sessions", b.checkoutBody(true), b.accessToken(false), "review-denied")
	if w.Code != 409 || !strings.Contains(w.Body.String(), "billing_customer_review_required") {
		t.Fatal(w.Code, w.Body)
	}
	tx := paymentTx(t, b)
	if err := platform.RecheckWorkspacePayment(t.Context(), tx, account, platform.WorkspaceConsent{Account: account, Kind: "company", EvidenceID: kernel.NewID(), Automatic: true}, nil); !errors.Is(err, platform.ErrCustomerReview) {
		t.Fatal(err)
	}
	_ = tx.Rollback(t.Context())
	w = b.jsonCall("/billing/portal-sessions", map[string]any{"subject_type": "workspace", "subject_id": b.workspace, "provider_id": b.provider, "return_uri": "https://client.example.test/callback"}, b.accessToken(false), "portal-review")
	if w.Code != 409 || !strings.Contains(w.Body.String(), "billing_customer_review_required") {
		t.Fatal(w.Code, w.Body)
	}
	review("PUT", map[string]any{"version": 2, "decision": "same_customer", "reason": "Verified existing customer"}, 204)
	tx = paymentTx(t, b)
	old := platform.WorkspaceConsent{Account: account, Kind: "personal", Payer: uuid.MustParse(b.user), Generation: 1, Automatic: true, EvidenceID: kernel.NewID()}
	if err := platform.RecheckWorkspacePayment(t.Context(), tx, account, old, nil); !errors.Is(err, platform.ErrPayerConsent) {
		t.Fatal(err)
	}
	_ = tx.Rollback(t.Context())
	var count int
	if err := b.app.DB.QueryRow(t.Context(), `SELECT count(*) FROM audit_records WHERE application_id=$1 AND actor_id=$2 AND target_id=$3 AND action='workspace.billing_customer_review' AND changes->>'billing_profile_id'=$4 AND reason<>''`, b.application, b.controlUser, b.workspace, account.Profile.String()).Scan(&count); err != nil || count != 2 {
		t.Fatal(count, err)
	}
	if w = b.controlJSON("POST", path+"/owner-transfer", map[string]any{"new_owner_user_id": next}); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
}

func TestWorkspacePaymentPublishedSDK(t *testing.T) {
	if os.Getenv("PLATFORM93_RELEASED_SDK") == "" {
		t.Skip("set PLATFORM93_RELEASED_SDK to an installed release")
	}
	f := newWorkspaceHTTPFixture(t)
	next := successor(f)
	db, err := sql.Open("pgx", f.app.DB.Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = goose.DownTo(db, ".", 16); err != nil {
		t.Fatal(err)
	}
	ordinary, held := kernel.NewID(), kernel.NewID()
	f.exec(`INSERT INTO workspaces(id,application_id,owner_user_id,key,name) VALUES($1,$3,$4,'ordinary','Ordinary'),($2,$3,$4,'review','Review')`, ordinary, held, f.application, f.user)
	if err = goose.Up(db, "."); err != nil {
		t.Fatal(err)
	}
	if w := f.controlJSON("PUT", "/workspaces/"+held.String()+"/billing-review", map[string]any{"version": 1, "decision": "different_customer", "reason": "Review customer"}); w.Code != 204 {
		t.Fatal(w.Code, w.Body)
	}
	server := httptest.NewServer(f.router)
	defer server.Close()
	cmd := exec.Command("node", "--input-type=module", "-e", `
 import assert from "node:assert/strict";
 const {Platform93Client}=await import(process.env.PLATFORM93_RELEASED_SDK+"/dist/index.js");
 const app=new Platform93Client({baseUrl:process.env.API,applicationId:process.env.APP_ID,accessToken:()=>process.env.SESSION}).application();
 const transfer=id=>app.transferWorkspaceOwnership(id,{new_owner_user_id:process.env.NEXT});
 await assert.rejects(transfer(process.env.HELD),e=>e.problem.status===409 && e.problem.code==="billing_customer_review_required");
 assert.deepEqual(await transfer(process.env.ORDINARY),{workspace_id:process.env.ORDINARY,owner_user_id:process.env.NEXT,previous_owner_user_id:process.env.OWNER,previous_owner_disposition:"member"});
 `)
	cmd.Env = append(os.Environ(), "API="+server.URL, "APP_ID="+f.application, "SESSION="+f.accessToken(false), "NEXT="+next.String(), "OWNER="+f.user, "ORDINARY="+ordinary.String(), "HELD="+held.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	var event json.RawMessage
	if err := f.app.DB.QueryRow(t.Context(), `SELECT data FROM domain_events WHERE event_type='workspace.owner_transferred' AND application_id=$1`, f.application).Scan(&event); err != nil || !strings.Contains(string(event), ordinary.String()) {
		t.Fatal(err, string(event))
	}
}
