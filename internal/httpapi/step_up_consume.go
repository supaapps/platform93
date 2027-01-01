package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/kernel"
)

type stepReceipt struct {
	Application string        `json:"application_id"`
	Subject     string        `json:"user_id"`
	Session     string        `json:"session_id"`
	Operation   stepOperation `json:"operation"`
	AuthTime    int64         `json:"auth_time"`
	Factor      string        `json:"factor"`
}

// Only the transaction committing the operation may consume its assertion.
// The ledger also rejects a different challenge for an already committed ID.
func (s *Server) consumeStep(r *http.Request, tx pgx.Tx, op stepOperation, token string) (stepReceipt, bool) {
	ctx, current, audience := r.Context(), actor(r), stepAudience(r)
	result := stepReceipt{Application: current.ApplicationID, Subject: current.ID, Session: current.SessionID, Operation: op}
	if !strings.HasPrefix(token, "p93_step_") || !op.valid(audience == "self") {
		return result, false
	}
	rules, ok := stepPolicy(ctx, tx, current)
	if !ok {
		return result, false
	}
	var challenge, method string
	var bound stepOperation
	var at time.Time
	err := tx.QueryRow(ctx, `SELECT id,operation,factor_id,factor,authenticated_at FROM step_up_challenges
 WHERE application_id=$1 AND user_id=$2 AND session_id=$3 AND audience=$4 AND assertion_digest=$5
 AND expires_at>clock_timestamp() AND consumed_at IS NULL AND cancelled_at IS NULL FOR UPDATE`,
		current.ApplicationID, current.ID, current.SessionID, audience, s.app.Vault.Digest(token)).Scan(&challenge, &bound, &method, &result.Factor, &at)
	if err != nil {
		return result, false
	}
	// The backend can tighten, but never relax, requirements between calls.
	requested := op.Requirement
	op.Requirement = bound.Requirement
	op.Digest = hex.EncodeToString(s.app.Vault.Digest("step-body:" + op.Digest))
	if bound != op {
		return result, false
	}
	op.Requirement.Age = min(requested.Age, bound.Requirement.Age)
	if requested.Strength == "passkey" {
		op.Requirement.Strength = "passkey"
	}
	limits, ok := limitsFor(ctx, tx, current, op, rules)
	if !ok || !(result.Factor == "totp" && limits.totp || result.Factor == "passkey_uv" && limits.passkey) {
		return result, false
	}
	var active string
	if tx.QueryRow(ctx, `SELECT method_type FROM user_authentication_methods WHERE id=$1 AND application_id=$2 AND user_id=$3 AND status='active' FOR SHARE`, method, current.ApplicationID, current.ID).Scan(&active) != nil ||
		(result.Factor == "totp" && active != "totp") || (result.Factor == "passkey_uv" && active != "webauthn") {
		return result, false
	}
	inserted, err := tx.Exec(ctx, `INSERT INTO step_up_operations(application_id,audience,user_id,operation_id) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`, current.ApplicationID, audience, current.ID, op.ID)
	if err != nil || inserted.RowsAffected() != 1 {
		return result, false
	}
	updated, err := tx.Exec(ctx, `UPDATE step_up_challenges SET consumed_at=clock_timestamp()
 WHERE id=$1 AND consumed_at IS NULL AND cancelled_at IS NULL AND expires_at>clock_timestamp()
 AND authenticated_at<=clock_timestamp() AND authenticated_at>clock_timestamp()-make_interval(secs=>$2)`, challenge, limits.rule.Age)
	result.AuthTime = at.Unix()
	return result, err == nil && updated.RowsAffected() == 1
}

func (s *Server) verifyStep(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Operation stepOperation `json:"operation"`
		Assertion string        `json:"assertion"`
	}
	if !kernel.DecodeJSON(w, r, &in) {
		return
	}
	ctx := r.Context()
	tx, err := s.app.DB.Begin(ctx)
	if err != nil {
		rejectStep(w, r)
		return
	}
	defer rollback(tx, ctx)
	receipt, ok := s.consumeStep(r, tx, in.Operation, in.Assertion)
	if !ok || tx.Commit(ctx) != nil {
		rejectStep(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	kernel.WriteJSON(w, 200, receipt)
}

type stepPayloadKey struct{}

// Preserve the exact bytes for the normal strict decoder. Never persist the body.
func captureStepPayload(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Step-Up-Assertion") != "" {
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
			if err != nil {
				rejectStep(w, r)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			sum := sha256.Sum256(body)
			r = r.WithContext(context.WithValue(r.Context(), stepPayloadKey{}, hex.EncodeToString(sum[:])))
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) selfStep(w http.ResponseWriter, r *http.Request, tx pgx.Tx, action, target string) bool {
	var required bool
	if err := tx.QueryRow(r.Context(), `SELECT step_up_rules ? $2 FROM applications WHERE id=$1 AND deleted_at IS NULL FOR SHARE`, chi.URLParam(r, "application_id"), action).Scan(&required); err != nil {
		rejectStep(w, r)
		return false
	}
	if !required && r.Header.Get("Step-Up-Assertion") == "" {
		return true
	}
	digest, _ := r.Context().Value(stepPayloadKey{}).(string)
	op := stepOperation{ID: r.Header.Get("Idempotency-Key"), Action: action, Target: target, Digest: digest, Requirement: stepRule{"mfa", 300}}
	if _, ok := s.consumeStep(r, tx, op, r.Header.Get("Step-Up-Assertion")); !ok {
		rejectStep(w, r)
		return false
	}
	return true
}
