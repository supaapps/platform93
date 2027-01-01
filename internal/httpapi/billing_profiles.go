package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/mail"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/kernel"
	"golang.org/x/text/language"
)

type billingProfileQuerier interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func (s *Server) ensureBillingProfile(ctx context.Context, q billingProfileQuerier, applicationID, subjectType, subjectID string) (string, error) {
	id := kernel.NewID()
	var profileID string
	if subjectType == "user" {
		err := q.QueryRow(ctx, `INSERT INTO billing_profiles(id,application_id,subject_type,subject_id,name,email)
SELECT $1,u.application_id,'user',u.id,trim(concat_ws(' ',u.first_name,u.last_name)),u.email
FROM users u WHERE u.id=$2 AND u.application_id=$3 AND u.status='active'
ON CONFLICT (application_id,subject_type,subject_id) DO UPDATE SET updated_at=billing_profiles.updated_at
RETURNING id`, id, subjectID, applicationID).Scan(&profileID)
		return profileID, err
	}
	err := q.QueryRow(ctx, `INSERT INTO billing_profiles(id,application_id,subject_type,subject_id,name)
SELECT $1,w.application_id,'workspace',w.id,w.name FROM workspaces w
WHERE w.id=$2 AND w.application_id=$3 AND w.deleted_at IS NULL
ON CONFLICT (application_id,subject_type,subject_id) DO UPDATE SET updated_at=billing_profiles.updated_at
RETURNING id`, id, subjectID, applicationID).Scan(&profileID)
	return profileID, err
}

func (s *Server) addressSubject(w http.ResponseWriter, r *http.Request) (string, string, bool) {
	workspaceID := chi.URLParam(r, "workspace_id")
	if workspaceID == "" {
		return "user", actor(r).ID, true
	}
	if !s.canManageWorkspaceBilling(r) {
		kernel.WriteProblem(w, r, http.StatusForbidden, "workspace_billing_required", "Workspace billing permission is required.")
		return "", "", false
	}
	return "workspace", workspaceID, true
}

func (s *Server) canManageWorkspaceBilling(r *http.Request) bool {
	return s.canManageWorkspaceBillingFor(r, chi.URLParam(r, "workspace_id"))
}

func (s *Server) canManageWorkspaceBillingFor(r *http.Request, workspaceID string) bool {
	if actor(r).Type == "control_user" {
		return true
	}
	// Checkout supplies its subject in the body, so workspace_id is not always
	// present in the route. Check ownership against the explicit subject.
	var owner bool
	q := s.tokenQueryer(r.Context())
	_ = q.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM workspaces
WHERE id=$1 AND application_id=$2 AND owner_user_id=$3 AND deleted_at IS NULL)`, workspaceID, chi.URLParam(r, "application_id"), actor(r).ID).Scan(&owner)
	if owner {
		return true
	}
	var member bool
	_ = q.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM workspace_memberships m
JOIN workspaces w ON w.id=m.workspace_id AND w.application_id=m.application_id
WHERE m.workspace_id=$1 AND m.application_id=$2 AND m.user_id=$3 AND w.deleted_at IS NULL)`, workspaceID, chi.URLParam(r, "application_id"), actor(r).ID).Scan(&member)
	if !member {
		return false
	}
	app := chi.URLParam(r, "application_id")
	prefix := "/applications/" + app + "/workspaces/" + workspaceID
	ownerScope := prefix + "/*"
	for _, granted := range actor(r).Permissions {
		if granted != ownerScope && permissionMatches(granted, prefix+"/billing/manage") {
			return true
		}
	}
	// A legacy bearer may still contain the former owner's wildcard. Only
	// honor it for a member if it is independently granted today.
	if !containsString(actor(r).Permissions, ownerScope) {
		return false
	}
	id, err := uuid.Parse(app)
	if err != nil {
		return false
	}
	live, err := s.userEffectiveAccess(r, id, actor(r).ID)
	return err == nil && containsString(live.Scopes, ownerScope)
}

func (s *Server) getBillingProfile(w http.ResponseWriter, r *http.Request) {
	subjectType, subjectID, ok := s.addressSubject(w, r)
	if !ok {
		return
	}
	profileID, err := s.ensureBillingProfile(r.Context(), s.app.DB, chi.URLParam(r, "application_id"), subjectType, subjectID)
	if err != nil {
		kernel.WriteProblem(w, r, http.StatusNotFound, "billing_profile_not_found", "The billing profile was not found.")
		return
	}
	profile, err := s.readBillingProfile(r.Context(), chi.URLParam(r, "application_id"), profileID)
	if err != nil {
		kernel.WriteProblem(w, r, http.StatusNotFound, "billing_profile_not_found", "The billing profile was not found.")
		return
	}
	kernel.WriteJSON(w, http.StatusOK, profile)
}

func (s *Server) readBillingProfile(ctx context.Context, app, id string) (json.RawMessage, error) {
	var profile json.RawMessage
	err := s.app.DB.QueryRow(ctx, `SELECT row_to_json(profile) FROM (
SELECT p.id,p.subject_type,p.subject_id,p.name,p.email,p.tax_id,p.version,p.customer_type,
       p.legal_name,p.contact_name,p.billing_email,p.locale,p.tax_ids,p.merchant_id,p.accounting_reference,
       jsonb_build_object('default_strategy',p.default_strategy,
         'checkout_available',p.default_strategy='direct' AND NOT EXISTS(SELECT FROM workspaces w
           WHERE p.subject_type='workspace' AND w.application_id=p.application_id AND w.id=p.subject_id AND w.billing_review_required),
         'choices',ARRAY(SELECT option FROM billing_choice_policies c
           CROSS JOIN LATERAL unnest(c.allowlist) WITH ORDINALITY AS choices(option,position)
           WHERE c.application_id=p.application_id AND option=ANY(p.permitted_strategies)
           AND NOT EXISTS(SELECT FROM workspaces w WHERE p.subject_type='workspace' AND w.application_id=p.application_id
             AND w.id=p.subject_id AND w.billing_review_required)
           AND (option='direct' OR (option='postpaid' AND invoice_ready(p.application_id,p.id,p.merchant_id))
             OR (option='prepaid' AND EXISTS(
             SELECT FROM billing_prepaid_accounts a WHERE a.application_id=p.application_id AND a.merchant_id=p.merchant_id
             AND a.subject_type=p.subject_type AND a.subject_id=p.subject_id AND left(a.unit,6)='MONEY_')))
           ORDER BY position)) AS payment_options,
       addr.id AS default_address_id,addr.version AS default_address_version
FROM billing_profiles p LEFT JOIN LATERAL (
 SELECT a.id,a.version FROM addresses a WHERE a.application_id=p.application_id AND a.billing_profile_id=p.id AND a.is_active LIMIT 1
) addr ON true WHERE p.application_id=$1 AND p.id=$2) profile`, app, id).Scan(&profile)
	return profile, err
}

type billingTaxID struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

var taxIDType = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)

type billingIdentity struct {
	CustomerType *string         `json:"customer_type"`
	LegalName    *string         `json:"legal_name"`
	ContactName  *string         `json:"contact_name"`
	BillingEmail *string         `json:"billing_email"`
	Locale       *string         `json:"locale"`
	TaxIDs       *[]billingTaxID `json:"tax_ids"`
}

func (i billingIdentity) valid() bool {
	if t := i.CustomerType; t != nil && *t != "business" && *t != "individual" {
		return false
	}
	for _, field := range []*string{i.LegalName, i.ContactName} {
		if field != nil && utf8.RuneCountInString(*field) > 200 {
			return false
		}
	}
	if e := i.BillingEmail; e != nil && *e != "" {
		addr, err := mail.ParseAddress(*e)
		if err != nil || addr.Address != *e || len(*e) > 254 {
			return false
		}
	}
	if l := i.Locale; l != nil && *l != "" {
		if _, err := language.Parse(*l); err != nil || len(*l) > 64 {
			return false
		}
	}
	if i.TaxIDs != nil {
		if len(*i.TaxIDs) > 20 {
			return false
		}
		for _, id := range *i.TaxIDs {
			if !taxIDType.MatchString(id.Type) || strings.TrimSpace(id.Value) == "" || utf8.RuneCountInString(id.Value) > 100 {
				return false
			}
		}
	}
	return true
}

func (s *Server) updateBillingProfile(w http.ResponseWriter, r *http.Request) {
	subjectType, subjectID, ok := s.addressSubject(w, r)
	if !ok {
		return
	}
	var request struct {
		billingIdentity
		Name    *string `json:"name,omitempty"`
		Email   *string `json:"email,omitempty"`
		TaxID   *string `json:"tax_id,omitempty"`
		Version int64   `json:"version"`
	}
	if !kernel.DecodeJSON(w, r, &request) {
		return
	}
	if request.Version < 1 || request.Name != nil && strings.TrimSpace(*request.Name) == "" || !request.billingIdentity.valid() {
		kernel.WriteProblem(w, r, http.StatusUnprocessableEntity, "invalid_billing_profile", "Billing profile fields and the current version must be valid.")
		return
	}
	app := chi.URLParam(r, "application_id")
	profileID, err := s.ensureBillingProfile(r.Context(), s.app.DB, app, subjectType, subjectID)
	if err != nil {
		kernel.WriteProblem(w, r, http.StatusNotFound, "billing_profile_not_found", "The billing profile was not found.")
		return
	}
	result, err := s.app.DB.Exec(r.Context(), `UPDATE billing_profiles SET
name=COALESCE($1,name),email=CASE WHEN $2::text IS NULL THEN email ELSE NULLIF(trim($2),'') END,
tax_id=CASE WHEN $3::text IS NULL THEN tax_id ELSE NULLIF(trim($3),'') END,
customer_type=COALESCE($6,customer_type),legal_name=NULLIF(trim(COALESCE($7,legal_name)),''),
contact_name=NULLIF(trim(COALESCE($8,contact_name)),''),billing_email=NULLIF(COALESCE($9,billing_email),''),
locale=NULLIF(COALESCE($10,locale),''),tax_ids=COALESCE($11,tax_ids),version=version+1,updated_at=now()
WHERE id=$4 AND version=$5 AND application_id=$12`, request.Name, request.Email, request.TaxID, profileID, request.Version,
		request.CustomerType, request.LegalName, request.ContactName, request.BillingEmail, request.Locale, request.TaxIDs, app)
	if err != nil || result.RowsAffected() != 1 {
		kernel.WriteProblem(w, r, http.StatusConflict, "billing_profile_version_conflict", "The billing profile version has changed.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
