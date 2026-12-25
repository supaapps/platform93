package database

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"
)

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// Never copy owner credentials, connection options or client keys to runtime.
func NewRuntimeURL(owner string) (string, error) {
	u, err := url.Parse(owner)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || len(u.Path) < 2 || u.Fragment != "" {
		return "", errors.New("automatic provisioning requires a PostgreSQL URL with an explicit database")
	}
	params, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "", errors.New("invalid database URL parameters")
	}
	for k := range params {
		switch k {
		case "sslmode", "sslrootcert", "connect_timeout", "channel_binding":
		case "host":
			if u.Host != "" || !strings.HasPrefix(params.Get(k), "/") {
				return "", errors.New("use external provisioning for custom hosts")
			}
		default:
			return "", errors.New("unsupported connection options; use external provisioning")
		}
	}
	u.User = url.UserPassword("p93_"+hex.EncodeToString(randomBytes(16)), base64.RawURLEncoding.EncodeToString(randomBytes(32)))
	return u.String(), nil
}

// Send a SCRAM verifier rather than a plaintext password in CREATE ROLE.
// Only generated base64url passwords are used (ASCII, no SASLprep conversion).
func verifier(password string) (string, error) {
	salt := randomBytes(16)
	const rounds = 32768
	key, err := pbkdf2.Key(sha256.New, password, salt, rounds, 32)
	if err != nil {
		return "", err
	}
	mac := func(label string) []byte {
		h := hmac.New(sha256.New, key)
		h.Write([]byte(label))
		return h.Sum(nil)
	}
	stored := sha256.Sum256(mac("Client Key"))
	encode := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("SCRAM-SHA-256$%d:%s$%s:%s", rounds, encode(salt), encode(stored[:]), encode(mac("Server Key"))), nil
}

var generatedLogin = regexp.MustCompile("^p93_[0-9a-f]{32}$")
var generatedPassword = regexp.MustCompile("^[A-Za-z0-9_-]{43}$")

func createLogin(ctx context.Context, conn *pgx.Conn, cfg *pgx.ConnConfig) error {
	return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "LOCK TABLE public.platform93_runtime_binding IN EXCLUSIVE MODE"); err != nil {
			return err
		}
		var bound string
		err := tx.QueryRow(ctx, "SELECT login FROM public.platform93_runtime_binding").Scan(&bound)
		if err == nil {
			if bound != cfg.User {
				return errors.New("runtime login mismatch; restore the original runtime secret or use external provisioning")
			}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		hash, err := verifier(cfg.Password)
		if err != nil {
			return err
		}
		name := pgx.Identifier{cfg.User}.Sanitize()
		if _, err = tx.Exec(ctx, "CREATE ROLE "+name+" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '"+hash+"'"); err != nil {
			return errors.New("cannot create runtime login; check CREATEROLE and name conflicts or use external provisioning")
		}
		if _, err = tx.Exec(ctx, "GRANT CONNECT ON DATABASE "+pgx.Identifier{conn.Config().Database}.Sanitize()+" TO "+name); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "INSERT INTO public.platform93_runtime_binding(login) VALUES($1)", cfg.User)
		return err
	})
}

// Provision never resets an existing login. Persist generated credentials before
// calling this function so an interrupted migration can retry with the same pair.
func Provision(ctx context.Context, owner, runtime, mode string) error {
	if mode != "automatic" && mode != "external" {
		return errors.New("provisioning must be automatic or external")
	}
	cfg, err := pgx.ParseConfig(runtime)
	if err != nil || runtime == "" || cfg.User == "" {
		return errors.New("a valid runtime database URL is required")
	}
	if mode == "automatic" && (!generatedLogin.MatchString(cfg.User) || !generatedPassword.MatchString(cfg.Password)) {
		return errors.New("automatic provisioning requires generated runtime credentials")
	}
	conn, err := pgx.Connect(ctx, owner)
	if err != nil {
		return errors.New("maintenance database connection failed")
	}
	defer conn.Close(ctx)
	if cfg.Database != conn.Config().Database || cfg.User == conn.Config().User {
		return errors.New("runtime login must be distinct and target the installation database")
	}
	if mode == "automatic" {
		if err = createLogin(ctx, conn, cfg); err != nil {
			return err
		}
	}
	// Ensure the supplied login really connects to this database before granting
	// rights to a cluster-wide role. Never interpolate passwords in diagnostics.
	marker := hex.EncodeToString(randomBytes(16))
	cfg.RuntimeParams["application_name"] = marker
	probe, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return errors.New("runtime login failed; verify the runtime secret and database CONNECT access")
	}
	defer probe.Close(ctx)
	var same bool
	if err = conn.QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity WHERE datname=current_database() AND usename=$1 AND pid=$2 AND application_name=$3)`, cfg.User, probe.PgConn().PID(), marker).Scan(&same); err != nil || !same {
		return errors.New("cannot confirm runtime login on the maintenance database; use direct PostgreSQL connections")
	}
	if err = GrantRuntime(ctx, owner, cfg.User); err != nil {
		return err
	}
	pool, err := OpenRuntime(ctx, runtime)
	if err != nil {
		return errors.New("runtime role verification failed; check effective privileges and tenant policies")
	}
	pool.Close()
	return nil
}

func IsMaintenance(ctx context.Context, dsn string) (bool, error) {
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return false, errors.New("database connection failed")
	}
	defer conn.Close(ctx)
	var owner bool
	err = conn.QueryRow(ctx, "SELECT relowner=current_user::regrole FROM pg_class WHERE oid='public.users'::regclass").Scan(&owner)
	return owner, err
}
