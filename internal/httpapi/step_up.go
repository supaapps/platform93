package httpapi

import (
	"context"
	"encoding/hex"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/kernel"
	"github.com/supaapps/platform93/internal/secure"
)

type stepRule struct {
	Strength string `json:"strength"`
	Age      int    `json:"max_age_seconds"`
}
type stepOperation struct {
	ID          string   `json:"operation_id"`
	Action      string   `json:"action"`
	Target      string   `json:"target"`
	Digest      string   `json:"payload_sha256"`
	Workspace   string   `json:"workspace_id,omitempty"`
	Requirement stepRule `json:"requirement"`
}

var stepName = regexp.MustCompile(`^[a-z][a-z0-9._:-]{0,95}$`)
var stepDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)
var selfActions = []string{"me.password.change", "me.email.start", "me.email.verify", "me.delete", "me.anonymize", "me.identity.unlink", "me.mfa.remove", "me.recovery.regenerate"}

func (rule stepRule) valid() bool {
	return (rule.Strength == "mfa" || rule.Strength == "passkey") && rule.Age >= 1 && rule.Age <= 300
}
func stepUUID(s string) bool {
	id, err := uuid.Parse(s)
	return err == nil && id != uuid.Nil && id.String() == s
}
func (op stepOperation) valid(self bool) bool {
	if !stepUUID(op.ID) || !stepName.MatchString(op.Action) || !stepDigest.MatchString(op.Digest) || len(op.Target) > 256 || strings.TrimSpace(op.Target) == "" || !op.Requirement.valid() {
		return false
	}
	if self {
		return slices.Contains(selfActions, op.Action) && op.Workspace == ""
	}
	return !strings.HasPrefix(op.Action, "me.") && (op.Workspace == "" || stepUUID(op.Workspace))
}

func rejectStep(w http.ResponseWriter, r *http.Request) {
	kernel.WriteProblem(w, r, 403, "step_up_required", "A fresh assertion for this operation is required.")
}

func (s *Server) stepRules(w http.ResponseWriter, r *http.Request) {
	app := chi.URLParam(r, "application_id")
	rules := map[string]stepRule{}
	var err error
	if r.Method == "GET" {
		err = s.app.DB.QueryRow(r.Context(), `SELECT step_up_rules FROM applications WHERE id=$1 AND deleted_at IS NULL`, app).Scan(&rules)
	} else {
		var request struct {
			Rules map[string]stepRule `json:"rules"`
		}
		if !kernel.DecodeJSON(w, r, &request) {
			return
		}
		rules = request.Rules
		valid := rules != nil && len(rules) <= 100
		for name, rule := range rules {
			if !stepName.MatchString(name) || strings.HasPrefix(name, "me.") && !slices.Contains(selfActions, name) || !rule.valid() {
				valid = false
			}
		}
		if !valid {
			kernel.WriteProblem(w, r, 422, "invalid_step_up_rules", "Use supported action names, strength and age (1-300 seconds).")
			return
		}
		err = s.app.DB.QueryRow(r.Context(), `UPDATE applications SET step_up_rules=$2 WHERE id=$1 AND deleted_at IS NULL RETURNING step_up_rules`, app, rules).Scan(&rules)
	}
	if err != nil {
		kernel.WriteProblem(w, r, 503, "step_up_unavailable", "Action policy unavailable.")
		return
	}
	kernel.WriteJSON(w, 200, map[string]any{"rules": rules})
}

type stepAudienceKey struct{}

// A machine authenticates the backend, never the subject of the action.
func (s *Server) stepBackend(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		machine := actor(r)
		if !requireApplicationPermission(w, r, "step_up/manage") {
			return
		}
		if len(r.Header.Values("Step-Up-User")) != 1 {
			rejectStep(w, r)
			return
		}
		user := r.Clone(context.WithValue(r.Context(), stepAudienceKey{}, machine.ID))
		user.Header.Set("Authorization", "Bearer "+r.Header.Get("Step-Up-User"))
		s.requireUser(next).ServeHTTP(w, user)
	})
}
func stepAudience(r *http.Request) string {
	if client, ok := r.Context().Value(stepAudienceKey{}).(string); ok {
		return client
	}
	return "self"
}

func stepPolicy(ctx context.Context, tx pgx.Tx, current kernel.Actor) (map[string]stepRule, bool) {
	if current.Type != "user" || current.DelegatedBy != "" || current.SessionID == "" {
		return nil, false
	}
	var rules map[string]stepRule
	err := tx.QueryRow(ctx, `SELECT a.step_up_rules FROM applications a JOIN users u ON u.application_id=a.id
 JOIN user_sessions ss ON ss.user_id=u.id AND ss.application_id=a.id
 WHERE a.id=$1 AND a.deleted_at IS NULL AND u.id=$2 AND u.status='active' AND ss.id=$3
 AND ss.delegation_id IS NULL AND ss.revoked_at IS NULL AND ss.expires_at>clock_timestamp()
 FOR SHARE OF a,u,ss`, current.ApplicationID, current.ID, current.SessionID).Scan(&rules)
	return rules, err == nil && rules != nil
}

type stepLimits struct {
	rule          stepRule
	totp, passkey bool
}

func limitsFor(ctx context.Context, tx pgx.Tx, current kernel.Actor, op stepOperation, rules map[string]stepRule) (stepLimits, bool) {
	result := stepLimits{rule: op.Requirement}
	if live, found := rules[op.Action]; found {
		if !live.valid() {
			return result, false
		}
		result.rule.Age = min(result.rule.Age, live.Age)
		if live.Strength == "passkey" {
			result.rule.Strength = "passkey"
		}
	}
	if op.Workspace != "" {
		var workspace string
		if tx.QueryRow(ctx, `SELECT id FROM workspaces w WHERE w.application_id=$1 AND id=$2 AND deleted_at IS NULL
 AND (owner_user_id=$3 OR EXISTS(SELECT FROM workspace_memberships WHERE application_id=$1 AND workspace_id=$2 AND user_id=$3)) FOR SHARE`, current.ApplicationID, op.Workspace, current.ID).Scan(&workspace) != nil {
			return result, false
		}
	}
	a, ok := assurance(ctx, tx, current.ApplicationID, current.ID, op.Workspace, current.SessionID)
	if !ok || !a.allows(a.evidence) {
		return result, false
	}
	if a.Minimum > 0 {
		result.rule.Strength = "passkey"
	}
	result.totp = result.rule.Strength == "mfa" && slices.Contains(a.Methods, "totp") && slices.Contains(a.active, "totp")
	result.passkey = slices.Contains(a.Methods, "webauthn") && slices.Contains(a.active, "webauthn")
	return result, result.totp || result.passkey
}

func (s *Server) startStep(w http.ResponseWriter, r *http.Request) {
	var op stepOperation
	if !kernel.DecodeJSON(w, r, &op) {
		return
	}
	audience, current := stepAudience(r), actor(r)
	if !op.valid(audience == "self") {
		kernel.WriteProblem(w, r, 422, "invalid_operation", "Provide an immutable operation and requirements.")
		return
	}
	if !s.allowAuthAttempt(w, r, "step_start", current.ID, 30, 5*time.Minute) {
		return
	}
	ctx := r.Context()
	tx, err := s.app.DB.Begin(ctx)
	if err != nil {
		rejectStep(w, r)
		return
	}
	defer rollback(tx, ctx)
	rules, ok := stepPolicy(ctx, tx, current)
	if !ok {
		rejectStep(w, r)
		return
	}
	if _, exists := rules[op.Action]; audience == "self" && !exists {
		rejectStep(w, r)
		return
	}
	limits, ok := limitsFor(ctx, tx, current, op, rules)
	if !ok {
		rejectStep(w, r)
		return
	}
	// Keep the initial floor even if the policy is relaxed mid-ceremony.
	op.Requirement = limits.rule
	op.Digest = hex.EncodeToString(s.app.Vault.Digest("step-body:" + op.Digest))
	nonce, err := secure.RandomToken("", 32)
	if err != nil {
		rejectStep(w, r)
		return
	}
	id := kernel.NewID()
	var expires time.Time
	err = tx.QueryRow(ctx, `INSERT INTO step_up_challenges(id,application_id,user_id,session_id,audience,operation,nonce,expires_at)
 SELECT $1,$2,$3,$4,$5,$6,$7,clock_timestamp()+interval '5 minutes'
 WHERE NOT EXISTS(SELECT FROM step_up_operations WHERE application_id=$2 AND audience=$5 AND user_id=$3 AND operation_id=$8) RETURNING expires_at`, id, current.ApplicationID, current.ID, current.SessionID, audience, op, nonce, op.ID).Scan(&expires)
	if err != nil || tx.Commit(ctx) != nil {
		rejectStep(w, r)
		return
	}
	methods := []string{}
	if limits.totp {
		methods = append(methods, "totp")
	}
	if limits.passkey {
		methods = append(methods, "passkey_uv")
	}
	w.Header().Set("Cache-Control", "no-store")
	kernel.WriteJSON(w, 201, map[string]any{"challenge_id": id, "nonce": nonce, "expires_at": expires, "methods": methods, "requirement": limits.rule})
}

func (s *Server) cancelStep(w http.ResponseWriter, r *http.Request) {
	current := actor(r)
	if current.Type != "user" || current.DelegatedBy != "" {
		rejectStep(w, r)
		return
	}
	result, err := s.app.DB.Exec(r.Context(), `UPDATE step_up_challenges SET cancelled_at=clock_timestamp(),options_ciphertext=NULL WHERE id=$1 AND application_id=$2 AND user_id=$3 AND session_id=$4 AND consumed_at IS NULL AND cancelled_at IS NULL`, chi.URLParam(r, "challenge_id"), current.ApplicationID, current.ID, current.SessionID)
	if err != nil || result.RowsAffected() != 1 {
		rejectStep(w, r)
		return
	}
	w.WriteHeader(204)
}
