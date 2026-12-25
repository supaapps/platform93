// Package testdb separates fixture owners from restricted integration-test servers.
package testdb

import (
	"net/url"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/supaapps/platform93/internal/database"
)

// Runtime connects to the fixture database with the CI runtime login. Local
// developers may omit that login when running tests unrelated to isolation.
func Runtime(t *testing.T, owner *pgxpool.Pool) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("PLATFORM93_TEST_RUNTIME_URL")
	if dsn == "" {
		return owner
	}
	cfg, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Path = "/" + owner.Config().ConnConfig.Database
	if err = database.GrantRuntime(t.Context(), owner.Config().ConnString(), cfg.User.Username()); err != nil {
		t.Fatal(err)
	}
	pool, err := database.OpenRuntime(t.Context(), cfg.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}
