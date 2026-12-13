package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/supaapps/platform93/internal/identity"
	"github.com/supaapps/platform93/internal/kernel"
)

type tokenTransactionKey struct{}

var (
	staleAccessTokens      = promauto.NewCounter(prometheus.CounterOpts{Name: "platform93_stale_access_token_rejects_total", Help: "Access credentials rejected after a permission change."})
	revocationFeedFailures = promauto.NewCounter(prometheus.CounterOpts{Name: "platform93_revocation_feed_failures_total", Help: "Revocation feed requests for which a complete snapshot was unavailable."})
	refreshRecoveries      = promauto.NewCounterVec(prometheus.CounterOpts{Name: "platform93_refresh_recoveries_total", Help: "Refresh results recovered after a lost response."}, []string{"flow"})
)

type tokenQueryer interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}

func (s *Server) tokenQueryer(ctx context.Context) tokenQueryer {
	if tx, ok := ctx.Value(tokenTransactionKey{}).(pgx.Tx); ok {
		return tx
	}
	return s.app.DB
}

func lockTokenIssuance(ctx context.Context, tx pgx.Tx, app uuid.UUID) error {
	_, err := tx.Exec(ctx, "SELECT p93_access_token_lock($1,true)", app)
	return err
}

func registerAccessToken(ctx context.Context, tx pgx.Tx, app uuid.UUID, kind, subject, jti string, expiry time.Time) error {
	_, err := tx.Exec(ctx, `WITH issued AS (
INSERT INTO application_access_tokens(application_id,jti,subject_type,subject_id,authorization_state,expires_at)
VALUES($1,$2,$3,$4,p93_access_token_state($1,$3,$4),$5)
RETURNING application_id,subject_type,subject_id)
INSERT INTO daily_user_activity(application_id,day,user_id)
SELECT application_id,(now() AT TIME ZONE 'UTC')::date,subject_id FROM issued WHERE subject_type='user'
ON CONFLICT DO NOTHING`, app, jti, kind, subject, expiry)
	return err
}

func (s *Server) tokenLifetime(ctx context.Context, app uuid.UUID) (time.Duration, error) {
	var seconds int
	err := s.tokenQueryer(ctx).QueryRow(ctx, `SELECT COALESCE((internal_config->>'access_token_ttl_seconds')::int,300)
FROM applications WHERE id=$1 AND deleted_at IS NULL`, app).Scan(&seconds)
	if err != nil {
		return 0, err
	}
	if seconds < 60 || seconds > 300 {
		return 0, fmt.Errorf("invalid access token lifetime")
	}
	return time.Duration(seconds) * time.Second, nil
}

func (s *Server) checkTrackedAccessToken(w http.ResponseWriter, r *http.Request, app uuid.UUID, kind, subject string, claims identity.Claims) bool {
	if claims.Actor != nil {
		return true
	}
	status, code := s.trackedAccessTokenStatus(r.Context(), app, kind, subject, claims.JWTID)
	switch code {
	case "authorization_unavailable":
		kernel.WriteProblem(w, r, status, code, "Token authorization could not be checked.")
	case "authorization_stale":
		kernel.WriteProblem(w, r, status, code, "Permissions changed. Renew the access token.")
	case "invalid_access_token":
		kernel.WriteProblem(w, r, status, code, "The access token is not registered.")
	}
	return status == 0
}

func (s *Server) trackedAccessTokenStatus(ctx context.Context, app uuid.UUID, kind, subject, tokenID string) (int, string) {
	jti, parseErr := uuid.Parse(tokenID)
	var registered, revoked bool
	if parseErr == nil {
		err := s.tokenQueryer(ctx).QueryRow(ctx, `SELECT count(*)>0,coalesce(bool_or(revoked_at IS NOT NULL),false)
FROM application_access_tokens WHERE application_id=$1 AND jti=$2 AND subject_type=$3 AND
subject_id=$4`,
			app, jti, kind, subject).Scan(&registered, &revoked)
		if err != nil {
			return 503, "authorization_unavailable"
		}
	}
	if revoked {
		staleAccessTokens.Inc()
		return 401, "authorization_stale"
	}
	if !registered && os.Getenv("PLATFORM93_REQUIRE_TRACKED_ACCESS_TOKENS") == "true" {
		return 401, "invalid_access_token"
	}
	return 0, ""
}

func (s *Server) accessTokenRevocations(w http.ResponseWriter, r *http.Request) {
	app, err := applicationID(r)
	if err != nil {
		kernel.WriteProblem(w, r, 400, "invalid_application_id", "The application identifier is invalid.")
		return
	}
	var ids []string
	err = s.app.DB.QueryRow(r.Context(), `SELECT ARRAY(SELECT jti::text FROM application_access_tokens
WHERE application_id=a.id AND revoked_at IS NOT NULL AND expires_at>now()-interval '30 seconds' ORDER BY jti)
FROM applications a WHERE a.id=$1 AND a.deleted_at IS NULL`, app).Scan(&ids)
	if err == pgx.ErrNoRows {
		kernel.WriteProblem(w, r, 404, "application_not_found", "The application was not found.")
		return
	}
	if err != nil {
		revocationFeedFailures.Inc()
		kernel.WriteProblem(w, r, 503, "authorization_unavailable", "Token revocations are unavailable.")
		return
	}
	body, err := json.Marshal(ids)
	if err != nil {
		kernel.WriteProblem(w, r, 503, "authorization_unavailable", "Token revocations are unavailable.")
		return
	}
	tag := fmt.Sprintf("\"%x\"", sha256.Sum256(body))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("ETag", tag)
	for _, value := range strings.Split(r.Header.Get("If-None-Match"), ",") {
		if v := strings.TrimSpace(value); v == "*" || strings.TrimPrefix(v, "W/") == tag {
			w.WriteHeader(304)
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

func (s *Server) verifyApplicationAccessToken(w http.ResponseWriter, r *http.Request) {
	if !requireApplicationPermission(w, r, "authorization/tokens/verify") {
		return
	}
	w.Header().Set("X-Platform93-Verification-Target", "true")
	w.Header().Set("Cache-Control", "no-store")
	var body struct {
		AccessToken string `json:"access_token"`
	}
	if !kernel.DecodeJSON(w, r, &body) {
		return
	}
	if body.AccessToken == "" || strings.HasPrefix(body.AccessToken, "p93_pat_") {
		kernel.WriteProblem(w, r, 401, "invalid_access_token", "An ordinary application access token is required.")
		return
	}
	target := r.Clone(r.Context())
	target.Header.Set("Authorization", "Bearer "+body.AccessToken)
	s.requireApplicationActor(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if current := actor(r); current.DelegatedBy != "" || (current.Type != "client" && current.Type != "user") {
			kernel.WriteProblem(w, r, 401, "invalid_access_token", "An ordinary application access token is required.")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(204)
	})).ServeHTTP(w, target)
}
