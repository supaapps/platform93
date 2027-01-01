package httpapi

import (
	"context"
	"net/http"
	"slices"

	"github.com/go-chi/chi/v5"
	"github.com/supaapps/platform93/internal/kernel"
)

type assurancePolicy struct {
	Mandatory bool     `json:"require_mfa"`
	Methods   []string `json:"methods"`
	Discover  bool     `json:"passkey_login"`
	Minimum   int      `json:"minimum_passkeys"`
}

func (p assurancePolicy) valid() bool {
	if p.Minimum < 0 || p.Minimum > 10 || p.Minimum > 0 && (!p.Discover || !p.Mandatory) || p.Discover && !slices.Contains(p.Methods, "webauthn") {
		return false
	}
	for i, m := range p.Methods {
		if m != "totp" && m != "webauthn" || slices.Contains(p.Methods[:i], m) {
			return false
		}
	}
	return len(p.Methods) > 0
}

type assuranceState struct {
	assurancePolicy
	active, evidence []string
	verified         int
	recovery         bool
}

func (p *assurancePolicy) strengthen(tiers ...string) bool {
	for _, t := range tiers {
		switch t {
		case "inherit":
			continue
		case "mfa":
		case "passkey":
			p.Minimum = max(p.Minimum, 1)
		case "two_passkeys":
			p.Minimum = max(p.Minimum, 2)
		default:
			return false
		}
		p.Mandatory = true
	}
	return p.valid()
}

func achieved(amr []string) string {
	switch {
	case slices.Contains(amr, "passkey_uv"):
		return "urn:platform93:passkey-uv"
	case slices.Contains(amr, "totp") || slices.Contains(amr, "webauthn"):
		return "urn:platform93:mfa"
	default:
		return "urn:platform93:primary"
	}
}

func (a assuranceState) ready() bool {
	if !a.Mandatory {
		return true
	}
	if a.Minimum > 0 {
		return a.verified >= a.Minimum
	}
	for _, m := range a.active {
		if slices.Contains(a.Methods, m) {
			return true
		}
	}
	return false
}

func (a assuranceState) allows(amr []string) bool {
	if !a.Mandatory {
		return true
	}
	if !a.ready() {
		return false
	}
	if slices.Contains(amr, "passkey_uv") {
		return a.Discover && a.verified > 0
	}
	if a.Minimum > 0 {
		return false
	}
	for _, m := range a.active {
		if slices.Contains(a.Methods, m) && slices.Contains(amr, m) {
			return true
		}
	}
	return false
}

const assuranceSQL = `SELECT a.assurance_policy,u.assurance_tier,COALESCE(w.assurance_tier,'inherit'),
 ARRAY(SELECT DISTINCT method_type FROM user_authentication_methods WHERE application_id=a.id AND user_id=u.id AND status='active' AND id IS DISTINCT FROM $5),
 (SELECT count(DISTINCT credential_id) FROM user_authentication_methods WHERE application_id=a.id AND user_id=u.id AND status='active' AND method_type='webauthn' AND id IS DISTINCT FROM $5 AND discoverable_verified_at IS NOT NULL),
 EXISTS(SELECT FROM user_recovery_codes WHERE application_id=a.id AND user_id=u.id AND used_at IS NULL),
 COALESCE((SELECT amr FROM user_sessions WHERE application_id=a.id AND user_id=u.id AND id=$4 AND revoked_at IS NULL AND expires_at>now() AND delegation_id IS NULL),'{}')
 FROM applications a JOIN users u ON u.application_id=a.id
 LEFT JOIN workspaces w ON w.application_id=a.id AND w.id=$3 AND w.deleted_at IS NULL
 WHERE a.id=$1 AND ($2::uuid IS NULL OR u.id=$2) AND a.deleted_at IS NULL AND ($3::uuid IS NULL OR w.id IS NOT NULL)`

func scanAssurance(row interface{ Scan(...any) error }) (a assuranceState, ok bool) {
	var user, workspace string
	if row.Scan(&a.assurancePolicy, &user, &workspace, &a.active, &a.verified, &a.recovery, &a.evidence) != nil {
		return a, false
	}
	if a.Methods == nil {
		a.Methods = []string{"totp", "webauthn"}
	}
	return a, a.strengthen(user, workspace)
}

func assurance(ctx context.Context, q tokenQueryer, app, user, workspace, sid string) (assuranceState, bool) {
	return scanAssurance(q.QueryRow(ctx, assuranceSQL, app, user, nullableActorID(workspace), nullableActorID(sid), nil))
}

// The HTTP router still enforces membership and resource existence. On an
// unconfigured scope leave missing workspaces to the original route handler.
func routeAssured(ctx context.Context, q tokenQueryer, app, user, workspace, sid string) bool {
	var unconfigured bool
	err := q.QueryRow(ctx, `SELECT a.assurance_policy='{}'::jsonb AND u.assurance_tier='inherit' AND COALESCE(w.assurance_tier,'inherit')='inherit'
 FROM applications a JOIN users u ON u.application_id=a.id AND u.id=$2
 LEFT JOIN workspaces w ON w.application_id=a.id AND w.id=$3 AND w.deleted_at IS NULL
 WHERE a.id=$1 AND a.deleted_at IS NULL`, app, user, nullableActorID(workspace)).Scan(&unconfigured)
	return err == nil && (unconfigured || assured(ctx, q, app, user, workspace, sid))
}

func assured(ctx context.Context, q tokenQueryer, app, user, workspace, sid string) bool {
	a, ok := assurance(ctx, q, app, user, workspace, sid)
	return ok && a.allows(a.evidence)
}
func stepUp(w http.ResponseWriter, r *http.Request) {
	kernel.WriteProblem(w, r, 403, "authentication_required", "Sign in again using a method required by the current policy.")
}

func (s *Server) getAssurance(w http.ResponseWriter, r *http.Request) {
	var p assurancePolicy
	if s.app.DB.QueryRow(r.Context(), `SELECT assurance_policy FROM applications WHERE id=$1 AND deleted_at IS NULL`, chi.URLParam(r, "application_id")).Scan(&p) != nil {
		kernel.WriteProblem(w, r, 503, "assurance_unavailable", "The policy could not be loaded.")
		return
	}
	if p.Methods == nil {
		p.Methods = []string{"totp", "webauthn"}
	}
	kernel.WriteJSON(w, 200, p)
}

func (s *Server) configureAssurance(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Policy    *assurancePolicy `json:"policy,omitempty"`
		User      string           `json:"user_id,omitempty"`
		Workspace string           `json:"workspace_id,omitempty"`
		Tier      string           `json:"tier,omitempty"`
		Preview   *bool            `json:"preview"`
	}
	if !kernel.DecodeJSON(w, r, &in) {
		return
	}
	ctx, app := r.Context(), chi.URLParam(r, "application_id")
	tx, err := s.app.DB.Begin(ctx)
	if err != nil {
		stepUp(w, r)
		return
	}
	defer rollback(tx, ctx)
	if _, err = tx.Exec(ctx, "SET LOCAL statement_timeout='10s'"); err != nil {
		kernel.WriteProblem(w, r, 503, "assurance_unavailable", "The assurance policy could not be evaluated.")
		return
	}
	invalid := func() {
		kernel.WriteProblem(w, r, 422, "invalid_assurance_policy", "Select one valid target and compatible requirements.")
	}
	var p assurancePolicy
	if in.Preview == nil {
		invalid()
		return
	}
	if tx.QueryRow(ctx, `SELECT assurance_policy FROM applications WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, app).Scan(&p) != nil {
		invalid()
		return
	}
	if p.Methods == nil {
		p.Methods = []string{"totp", "webauthn"}
	}
	previous := p
	var oldTier string
	if in.Policy != nil {
		p = *in.Policy
		if in.User != "" || in.Workspace != "" || in.Tier != "" || !p.valid() {
			invalid()
			return
		}
		if !p.Discover {
			var conflict bool
			err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM users WHERE application_id=$1 AND assurance_tier IN ('passkey','two_passkeys') UNION ALL SELECT FROM workspaces WHERE application_id=$1 AND assurance_tier IN ('passkey','two_passkeys'))`, app).Scan(&conflict)
			if err != nil || conflict {
				invalid()
				return
			}
		}
		_, err = tx.Exec(ctx, `UPDATE applications SET assurance_policy=$2 WHERE id=$1`, app, p)
	} else {
		if (in.User == "") == (in.Workspace == "") || !p.strengthen(in.Tier) {
			invalid()
			return
		}
		table, id := "users", in.User
		if id == "" {
			table, id = "workspaces", in.Workspace
		}
		err = tx.QueryRow(ctx, "SELECT assurance_tier FROM "+table+" WHERE application_id=$1 AND id=$2 FOR UPDATE", app, id).Scan(&oldTier)
		if err == nil {
			_, err = tx.Exec(ctx, "UPDATE "+table+" SET assurance_tier=$3 WHERE application_id=$1 AND id=$2", app, id, in.Tier)
		}
	}
	if err != nil {
		invalid()
		return
	}
	rows, err := tx.Query(ctx, assuranceSQL+` AND u.status='active' AND ($3::uuid IS NULL OR EXISTS(SELECT FROM workspace_memberships WHERE application_id=a.id AND workspace_id=w.id AND user_id=u.id) OR w.owner_user_id=u.id)`, app, nullableActorID(in.User), nullableActorID(in.Workspace), nil, nil)
	if err != nil {
		invalid()
		return
	}
	defer rows.Close()
	total, missing, noRecovery := 0, 0, 0
	for rows.Next() {
		a, ok := scanAssurance(rows)
		if !ok {
			invalid()
			return
		}
		total++
		if !a.ready() {
			missing++
		}
		if !a.recovery {
			noRecovery++
		}
	}
	if rows.Err() != nil || !*in.Preview && tx.Commit(ctx) != nil {
		invalid()
		return
	}
	kernel.WriteJSON(w, 200, map[string]any{"applied": !*in.Preview, "previous_policy": previous, "previous_tier": oldTier, "users": total, "needs_enrollment": missing, "without_recovery_codes": noRecovery})
}
