package database

import (
	"context"
	"database/sql"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/pressly/goose/v3"
	"github.com/supaapps/platform93/migrations"
)

func TestProvisioningUpgrade(t *testing.T) {
	dsn := os.Getenv("PLATFORM93_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	ctx := t.Context()
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(ctx)
	for _, mode := range []string{"automatic", "external"} {
		t.Run(mode, func(t *testing.T) {
			name := "rls_" + strings.ReplaceAll(uuid.NewString(), "-", "")
			ownerRole := name + "_owner"
			privilege := "NOCREATEROLE"
			if mode == "automatic" {
				privilege = "CREATEROLE"
			}
			hash, err := verifier(name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := admin.Exec(ctx, "CREATE ROLE "+ownerRole+" LOGIN "+privilege+" PASSWORD '"+hash+"'"); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := admin.Exec(context.Background(), "DROP ROLE "+ownerRole); err != nil {
					t.Error(err)
				}
			})
			if _, err := admin.Exec(ctx, "CREATE DATABASE "+name+" OWNER "+ownerRole); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if _, e := admin.Exec(ctx, "DROP DATABASE "+name+" WITH (FORCE)"); e != nil {
					t.Error(e)
				}
			}()
			u, err := url.Parse(dsn)
			if err != nil {
				t.Fatal(err)
			}
			u.Path = "/" + name
			u.User = url.UserPassword(ownerRole, name)
			owner := u.String()
			db, e := sql.Open("pgx", owner)
			if e != nil {
				t.Fatal(e)
			}
			defer db.Close()
			goose.SetBaseFS(migrations.FS)
			if e = goose.SetDialect("postgres"); e != nil {
				t.Fatal(e)
			}
			if e = goose.UpTo(db, ".", 14); e != nil {
				t.Fatal(e)
			}
			org, app := uuid.New(), uuid.New()
			if _, e = db.Exec("INSERT INTO organizations(id,slug,name) VALUES($1,'existing','Existing')", org); e != nil {
				t.Fatal(e)
			}
			if _, e = db.Exec("INSERT INTO applications(id,organization_id,slug,name) VALUES($1,$2,'test','Original')", app, org); e != nil {
				t.Fatal(e)
			}
			if e = Migrate(owner); e != nil {
				t.Fatal(e)
			}
			runtimeURL, e := NewRuntimeURL(owner)
			if e != nil {
				t.Fatal(e)
			}
			cfg, e := pgx.ParseConfig(runtimeURL)
			if e != nil {
				t.Fatal(e)
			}
			role := cfg.User
			// Cleanup roles only after dropping the entire disposable database.
			t.Cleanup(func() {
				for _, login := range []string{role, name + "_group"} {
					if _, e := admin.Exec(context.Background(), "DROP ROLE IF EXISTS "+login); e != nil {
						t.Error(e)
					}
				}
			})
			if e = Provision(ctx, owner, runtimeURL, "external"); e == nil {
				t.Fatal("missing external role accepted")
			}
			if mode == "external" {
				hash, e := verifier(cfg.Password)
				if e != nil {
					t.Fatal(e)
				}
				if _, e = admin.Exec(ctx, "CREATE ROLE "+role+" LOGIN PASSWORD '"+hash+"'"); e != nil {
					t.Fatal(e)
				}
				if e = Provision(ctx, owner, runtimeURL, "automatic"); e == nil {
					t.Fatal("adopted existing role")
				}
			}
			if e = Provision(ctx, owner, runtimeURL, mode); e != nil {
				t.Fatal(e)
			}
			if _, e = db.Exec("REVOKE SELECT ON users FROM " + role); e != nil {
				t.Fatal(e)
			}
			if e = Provision(ctx, owner, runtimeURL, mode); e != nil {
				t.Fatal(e)
			}
			if mode == "automatic" {
				if os.Getenv("PLATFORM93_TEST_PASSWORD_AUTH") == "1" {
					wrong, _ := url.Parse(runtimeURL)
					wrong.User = url.UserPassword(role, strings.Repeat("x", 43))
					if e = Provision(ctx, owner, wrong.String(), mode); e == nil {
						t.Fatal("incorrect runtime password accepted")
					}
				}
				replacement, e := NewRuntimeURL(owner)
				if e != nil {
					t.Fatal(e)
				}
				if e = Provision(ctx, owner, replacement, mode); e == nil {
					t.Fatal("replaced lost secret")
				}
			}
			if _, e = admin.Exec(ctx, "CREATE ROLE "+name+"_group"); e != nil {
				t.Fatal(e)
			}
			if _, e = admin.Exec(ctx, "GRANT "+name+"_group TO "+role); e != nil {
				t.Fatal(e)
			}
			pool, e := OpenRuntime(ctx, runtimeURL)
			if e != nil {
				t.Fatal(e)
			}
			defer pool.Close()
			scoped := &Pool{Pool: pool}
			var original string
			if e = scoped.QueryRow(Application(ctx, app.String()), "SELECT name FROM applications").Scan(&original); e != nil || original != "Original" {
				t.Fatalf("upgrade lost data: %v", e)
			}
			if e = scoped.QueryRow(ctx, "SELECT name FROM applications").Scan(&original); e != pgx.ErrNoRows {
				t.Fatalf("unscoped read: %v", e)
			}
			if _, e = db.Exec("GRANT TRUNCATE ON users TO " + name + "_group"); e != nil {
				t.Fatal(e)
			}
			if e = GrantRuntime(ctx, owner, role); e == nil {
				t.Fatal("accepted inherited truncate")
			}
			if unsafe, e := OpenRuntime(ctx, runtimeURL); e == nil {
				unsafe.Close()
				t.Fatal("startup allowed privileged group")
			}
		})
	}
}
