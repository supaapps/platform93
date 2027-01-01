package httpapi

import (
	"context"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/supaapps/platform93/internal/database"
	"github.com/supaapps/platform93/internal/kernel"
)

func TestTenantIsolationPostgres(t *testing.T) {
	if os.Getenv("PLATFORM93_TEST_RUNTIME_URL") == "" {
		t.Skip("requires separate runtime login")
	}
	f := newOAuthSecurityFixture(t)
	ctx := t.Context()
	if owner, err := database.OpenRuntime(ctx, os.Getenv("PLATFORM93_DATABASE_URL")); err == nil {
		owner.Close()
		t.Fatal("owner accepted as runtime")
	}
	cfg := f.httpApp.DB.Config()
	cfg.MaxConns = 1
	cfg.MinConns = 0
	raw, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	db := &database.Pool{Pool: raw}
	var org string
	if err = f.app.DB.QueryRow(ctx, "SELECT organization_id FROM applications WHERE id=$1", f.application).Scan(&org); err != nil {
		t.Fatal(err)
	}
	id := func() string { return kernel.NewID().String() }
	otherOrg, sibling, foreign := id(), id(), id()
	f.exec("INSERT INTO organizations(id,name,slug) VALUES($1,'Other',$1::uuid::text)", otherOrg)
	f.exec("INSERT INTO organization_memberships(organization_id,control_user_id,role) VALUES($1,$2,'admin')", org, f.controlUser)
	for a, o := range map[string]string{sibling: org, foreign: otherOrg} {
		f.exec("INSERT INTO applications(id,organization_id,name,slug) VALUES($1,$2,'Test',$1::uuid::text)", a, o)
		f.exec("INSERT INTO users(id,application_id,email,normalized_email) VALUES($1,$2,'other@example.test','other@example.test')", id(), a)
	}
	for _, a := range []string{f.application, sibling, foreign} {
		p, feature := id(), id()
		f.exec("INSERT INTO products(id,application_id,key,name) VALUES($1,$2,'basic','Basic')", p, a)
		f.exec("INSERT INTO features(id,application_id,key,name,value_type) VALUES($1,$2,'test','Test','quantity')", feature, a)
		f.exec("INSERT INTO product_features(product_id,feature_id,quantity_value) VALUES($1,$2,5)", p, feature)
	}
	app := database.Application(ctx, f.application)
	organization := database.Organization(ctx, org)
	all := database.Installation(ctx)
	check := func(c context.Context, want int) {
		t.Helper()
		for _, table := range []string{"applications", "users", "product_features"} {
			var got int
			if err := db.QueryRow(c, "SELECT count(*) FROM "+table).Scan(&got); err != nil || got != want {
				t.Fatalf("%s count=%d want %d: %v", table, got, want, err)
			}
		}
	}
	check(all, 3)
	check(ctx, 0)
	check(app, 1)
	check(organization, 2)
	check(database.Member(ctx, f.controlUser), 2)
	check(database.Application(all, "not-an-id"), 0)
	check(database.Member(ctx, id()), 0)
	check(database.Organization(ctx, otherOrg), 1)
	var allowed bool
	if err = db.QueryRow(app, "SELECT public.p93_org_inviter($1,$2)", f.application, f.controlUser).Scan(&allowed); err != nil || !allowed {
		t.Fatalf("authorized parent inviter: %v %v", allowed, err)
	}
	if err = db.QueryRow(app, "SELECT public.p93_org_inviter($1,$2)", sibling, f.controlUser).Scan(&allowed); err != nil || allowed {
		t.Fatalf("foreign inviter lookup: %v %v", allowed, err)
	}
	if err = db.QueryRow(app, "SELECT EXISTS(SELECT FROM organization_memberships)").Scan(&allowed); err != nil || allowed {
		t.Fatalf("exposed parent directory: %v %v", allowed, err)
	}
	if _, err = db.Exec(organization, `INSERT INTO idempotency_records(id,actor_key,idempotency_key,request_hash,locked_until,expires_at) VALUES($1,'test','test','hash',now(),now()+interval '1 minute')`, id()); err != nil {
		t.Fatal(err)
	}
	if err = db.QueryRow(database.Organization(ctx, otherOrg), "SELECT EXISTS(SELECT FROM idempotency_records)").Scan(&allowed); err != nil || allowed {
		t.Fatalf("exposed foreign idempotency records: %v %v", allowed, err)
	}
	var unsafe string
	if err := raw.QueryRow(ctx, `SELECT coalesce(string_agg(DISTINCT c.relname,','),'') FROM pg_class c JOIN pg_attribute a ON c.oid=a.attrelid WHERE c.relnamespace='public'::regnamespace AND c.relkind='r' AND a.attname IN ('application_id','organization_id','scope_id') AND NOT row_security_active(c.oid)`).Scan(&unsafe); err != nil || unsafe != "" {
		t.Fatalf("missing RLS: %s %v", unsafe, err)
	}
	for _, test := range []struct {
		c      context.Context
		target string
	}{{app, sibling}, {app, foreign}, {organization, foreign}, {ctx, f.application}} {
		tag, err := db.Exec(test.c, "DELETE FROM users WHERE application_id=$1", test.target)
		if err != nil || tag.RowsAffected() != 0 {
			t.Fatalf("cross-scope delete: %v %v", tag, err)
		}
		if _, err = db.Exec(test.c, "INSERT INTO users(id,application_id,email,normalized_email) VALUES($1,$2,'bad@example.test','bad@example.test')", id(), test.target); err == nil {
			t.Fatal("cross-scope insert")
		}
	}
	if _, err = db.Exec(app, "UPDATE users SET application_id=$1", foreign); err == nil {
		t.Fatal("cross-scope move")
	}
	if _, err = db.Exec(app, "UPDATE applications SET organization_id=$1", otherOrg); err == nil {
		t.Fatal("changed parent")
	}
	f.exec("UPDATE organization_policies SET max_users=2 WHERE organization_id=$1", org)
	tx, err := db.Begin(app)
	if err != nil {
		t.Fatal(err)
	}
	var max, used int
	if err = tx.QueryRow(app, "SELECT * FROM p93_user_quota($1)", f.application).Scan(&max, &used); err != nil || max != 2 || used != 2 {
		_ = tx.Rollback(ctx)
		t.Fatalf("quota %d/%d: %v", used, max, err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	var n int
	if err = raw.QueryRow(ctx, "SELECT count(*) FROM users").Scan(&n); err != nil || n != 0 {
		t.Fatalf("leaked scope after rollback: %d %v", n, err)
	}
	rows, err := db.Query(all, "SELECT id FROM users")
	if err != nil {
		t.Fatal(err)
	}
	rows.Close()
	if err = raw.QueryRow(ctx, "SELECT count(*) FROM users").Scan(&n); err != nil || n != 0 {
		t.Fatalf("leaked scope after commit: %d %v", n, err)
	}
}
