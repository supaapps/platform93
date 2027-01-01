package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/kernel"
	"golang.org/x/text/language"
)

type applicationAdminKey struct{}

// Equivalent UUID spellings must serialize on the same account lock.
func billingLockKey(app, kind, id string) string {
	if parsed, err := uuid.Parse(app); err == nil {
		app = parsed.String()
	}
	if parsed, err := uuid.Parse(id); err == nil {
		id = parsed.String()
	}
	return app + ":" + kind + ":" + id
}

// The normal control GET policy also admits read-only organization members.
// Customer data requires the same authority as changing commercial settings.
func requireBillingAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if actor(r).Type != "control_user" || r.Context().Value(applicationAdminKey{}) != true {
			kernel.WriteProblem(w, r, 403, "billing_admin_required", "An application administrator is required.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func billingUnavailable(w http.ResponseWriter, r *http.Request) {
	kernel.WriteProblem(w, r, 503, "billing_unavailable", "Billing settings could not be verified.")
}

func directCheckoutAllowed(w http.ResponseWriter, r *http.Request, q billingProfileQuerier, kind, id string) bool {
	var direct bool
	err := q.QueryRow(r.Context(), `SELECT NOT EXISTS(SELECT FROM billing_profiles WHERE application_id=$1
 AND subject_type=$2 AND subject_id=$3 AND default_strategy <> 'direct')`, chi.URLParam(r, "application_id"), kind, id).Scan(&direct)
	if err != nil {
		billingUnavailable(w, r)
		return false
	}
	if !direct {
		kernel.WriteProblem(w, r, 409, "order_routing_required", "This account cannot use direct checkout.")
	}
	return direct
}

func validStrategies(w http.ResponseWriter, r *http.Request, options []string) bool {
	for i, v := range options {
		if (v != "direct" && v != "prepaid" && v != "postpaid") || slices.Contains(options[:i], v) {
			kernel.WriteProblem(w, r, 422, "invalid_payment_options", "Use distinct supported payment strategies.")
			return false
		}
	}
	return true
}

func (s *Server) billingChoicePolicy(w http.ResponseWriter, r *http.Request) {
	app := chi.URLParam(r, "application_id")
	if r.Method == http.MethodGet {
		var version int64
		var list []string
		var expiry string
		var allowCapture bool
		if err := s.app.DB.QueryRow(r.Context(), `SELECT COALESCE(c.version,0),COALESCE(c.allowlist,'{}'),
 COALESCE(c.default_expiry_action,'release'),COALESCE(c.allow_capture_on_expiry,false)
   FROM applications a LEFT JOIN billing_choice_policies c ON c.application_id=a.id WHERE a.id=$1`, app).Scan(&version, &list, &expiry, &allowCapture); err != nil {
			billingUnavailable(w, r)
			return
		}
		result := map[string]any{"version": version, "allowlist": list, "default_expiry_action": expiry, "allow_capture_on_expiry": allowCapture}
		var limits json.RawMessage
		if err := s.app.DB.QueryRow(r.Context(), `SELECT jsonb_agg(jsonb_build_object(
 'currency', currency,'minimum_minor',minimum_minor,'maximum_minor',maximum_minor,
 'saved_charges_enabled',saved_charges_enabled,'allow_manual_capture',allow_manual_capture,'allow_partial_capture',allow_partial_capture) ORDER BY currency)
 FROM custom_checkout_policies WHERE application_id=$1 AND control_user_id=$2`, app, actor(r).ID).Scan(&limits); err != nil {
			billingUnavailable(w, r)
			return
		}
		if len(limits) > 0 {
			result["custom_checkout_limits"] = limits
		}
		kernel.WriteJSON(w, 200, result)
		return
	}
	var in struct {
		Version      *int64   `json:"version"`
		Allowlist    []string `json:"allowlist"`
		Expiry       *string  `json:"default_expiry_action"`
		AllowCapture *bool    `json:"allow_capture_on_expiry"`
	}
	if !kernel.DecodeJSON(w, r, &in) || !validStrategies(w, r, in.Allowlist) {
		return
	}
	if in.Version == nil || *in.Version < 0 || in.Allowlist == nil {
		kernel.WriteProblem(w, r, 422, "invalid_choice_policy", "Provide a version and an explicit allowlist; use [] to disable choice.")
		return
	}
	if slices.Contains(in.Allowlist, "postpaid") {
		var ready bool
		if err := s.app.DB.QueryRow(r.Context(), `SELECT EXISTS(SELECT FROM billing_profiles
		 WHERE application_id=$1 AND invoice_ready(application_id,id,merchant_id))`, app).Scan(&ready); err != nil {
			billingUnavailable(w, r)
			return
		}
		if !ready {
			kernel.WriteProblem(w, r, 403, "postpaid_approval_required", "An invoice-ready business approval is required.")
			return
		}
	}
	if (in.Expiry == nil) != (in.AllowCapture == nil) || in.Expiry != nil && *in.Expiry != "release" && !(*in.Expiry == "capture" && *in.AllowCapture) {
		kernel.WriteProblem(w, r, 422, "invalid_expiry_policy", "Supply both expiry settings and permit capture before selecting it.")
		return
	}
	query := `UPDATE billing_choice_policies SET allowlist=$2,version=version+1,
 default_expiry_action=coalesce($4,default_expiry_action),allow_capture_on_expiry=coalesce($5,allow_capture_on_expiry)
 WHERE application_id=$1 AND version=$3`
	if *in.Version == 0 {
		query = `INSERT INTO billing_choice_policies(application_id,allowlist,version,default_expiry_action,allow_capture_on_expiry)
 VALUES($1,$2,$3::bigint+1,coalesce($4,'release'),coalesce($5,false)) ON CONFLICT DO NOTHING`
	}
	result, err := s.app.DB.Exec(r.Context(), query, app, in.Allowlist, *in.Version, in.Expiry, in.AllowCapture)
	if err != nil {
		billingUnavailable(w, r)
		return
	}
	if result.RowsAffected() != 1 {
		kernel.WriteProblem(w, r, 409, "choice_policy_conflict", "Reload the application payment choices.")
		return
	}
	w.WriteHeader(204)
}

// Build a projection rather than redacting serialized profiles or addresses.
const customerQuery = `WITH subjects AS (
 SELECT id,'user' AS kind,trim(concat_ws(' ',first_name,last_name)) AS name,email FROM users WHERE application_id=$1 AND status='active'
 UNION ALL SELECT id,'workspace',name,NULL FROM workspaces WHERE application_id=$1 AND deleted_at IS NULL
), customers AS (
 SELECT s.kind AS subject_type,s.id AS subject_id,p.id AS profile_id,COALESCE(p.name,s.name) AS name,
 COALESCE(p.email,s.email) AS email,p.customer_type,p.legal_name,p.contact_name,p.billing_email,p.merchant_id,p.accounting_reference,
 COALESCE(p.version,0) AS version,COALESCE(p.default_strategy,'direct') AS default_strategy,
 COALESCE(p.permitted_strategies,'{direct}') AS permitted_strategies,
 ($6::boolean AND p.merchant_id IS NOT NULL AND p.default_strategy='direct' AND 'direct'=ANY(p.permitted_strategies)
 AND NOT EXISTS(SELECT FROM workspaces w WHERE s.kind='workspace' AND w.application_id=$1 AND w.id=s.id AND w.billing_review_required)) AS can_charge_catalog,
 CASE WHEN NULLIF(p.tax_id,'') IS NOT NULL OR jsonb_array_length(p.tax_ids)>0 THEN '****' END AS masked_tax_id,
 CASE WHEN a.id IS NOT NULL THEN json_build_object('id',a.id,'version',a.version,'name',a.name,'line1',a.line1,
 'line2',a.line2,'city',a.city,'region',a.region,'postal_code',a.postal_code,'country_code',a.country_code) END AS address
 FROM subjects s LEFT JOIN billing_profiles p ON p.application_id=$1 AND p.subject_type=s.kind AND p.subject_id=s.id
 LEFT JOIN addresses a ON a.application_id=$1 AND a.billing_profile_id=p.id AND a.is_active
)
SELECT jsonb_strip_nulls(to_jsonb(c)),subject_type||':'||subject_id FROM customers c
WHERE ($2='' OR (subject_type=$2 AND subject_id::text=$3))
AND strpos(lower(concat_ws(' ',subject_id,name,email,legal_name,contact_name,billing_email,accounting_reference)),lower($4))>0
AND subject_type||':'||subject_id > $5 ORDER BY subject_type||':'||subject_id LIMIT 51`

func (s *Server) billingCustomers(w http.ResponseWriter, r *http.Request) {
	app, kind, id := chi.URLParam(r, "application_id"), chi.URLParam(r, "subject_type"), chi.URLParam(r, "subject_id")
	q, cursor := strings.TrimSpace(r.URL.Query().Get("q")), r.URL.Query().Get("cursor")
	if kind != "" {
		q, cursor = "", ""
	}
	if len(q) > 256 || len(cursor) > 64 {
		kernel.WriteProblem(w, r, 422, "invalid_search", "Shorten the search or cursor.")
		return
	}
	recent := actor(r).Type == "control_user" && s.paymentAuthority(r, "charge", false)
	rows, err := s.app.DB.Query(r.Context(), customerQuery, app, kind, id, q, cursor, recent)
	if err != nil {
		billingUnavailable(w, r)
		return
	}
	defer rows.Close()
	items := []json.RawMessage{}
	var next *string
	var last string
	for rows.Next() {
		if len(items) == 50 {
			next = &last
			break
		}
		var item json.RawMessage
		if err = rows.Scan(&item, &last); err != nil {
			billingUnavailable(w, r)
			return
		}
		items = append(items, item)
	}
	if rows.Err() != nil {
		billingUnavailable(w, r)
		return
	}
	if kind != "" {
		if len(items) == 0 {
			kernel.WriteProblem(w, r, 404, "billing_subject_not_found", "Customer not found.")
			return
		}
		kernel.WriteJSON(w, 200, items[0])
		return
	}
	kernel.WriteJSON(w, 200, map[string]any{"items": items, "next_cursor": next})
}

type customerAddress struct {
	ID      *uuid.UUID `json:"id"`
	Version int64      `json:"version"`
	Name    string     `json:"name"`
	Line1   string     `json:"line1"`
	Line2   string     `json:"line2"`
	City    string     `json:"city"`
	Region  string     `json:"region"`
	Postal  string     `json:"postal_code"`
	Country string     `json:"country_code"`
}

func (a customerAddress) valid() bool {
	country, err := language.ParseRegion(a.Country)
	if err != nil || !country.IsCountry() || country.String() != a.Country || len(a.Country) != 2 {
		return false
	}
	for _, v := range []string{a.Line1, a.City, a.Postal} {
		if strings.TrimSpace(v) == "" {
			return false
		}
	}
	for _, v := range []string{a.Name, a.Line1, a.Line2, a.City, a.Region, a.Postal} {
		if utf8.RuneCountInString(v) > 200 {
			return false
		}
	}
	if (a.Country == "US" || a.Country == "CA" || a.Country == "AU") && strings.TrimSpace(a.Region) == "" {
		return false
	}
	return a.ID == nil && a.Version == 0 || a.ID != nil && a.Version > 0
}

type customerEdit struct {
	Version      *int64           `json:"version"`
	CustomerType *string          `json:"customer_type"`
	LegalName    *string          `json:"legal_name"`
	ContactName  *string          `json:"contact_name"`
	BillingEmail *string          `json:"billing_email"`
	Merchant     *uuid.UUID       `json:"merchant_id"`
	Reference    *string          `json:"accounting_reference"`
	Address      *customerAddress `json:"address"`
	Default      *string          `json:"default_strategy"`
	Permitted    []string         `json:"permitted_strategies"`
}

func (in customerEdit) validFields() bool {
	if in.Version == nil || *in.Version < 0 || in.Address != nil && !in.Address.valid() {
		return false
	}
	if in.Reference != nil && utf8.RuneCountInString(*in.Reference) > 200 {
		return false
	}
	if in.CustomerType == nil && in.LegalName == nil && in.ContactName == nil && in.BillingEmail == nil {
		return in.Default != nil || in.Reference != nil || in.Merchant != nil || in.Address != nil
	}
	identity := billingIdentity{CustomerType: in.CustomerType, LegalName: in.LegalName, ContactName: in.ContactName, BillingEmail: in.BillingEmail}
	if !identity.valid() || in.CustomerType == nil || in.BillingEmail == nil || *in.BillingEmail == "" {
		return false
	}
	required := in.ContactName
	if *in.CustomerType == "business" {
		required = in.LegalName
	}
	return required != nil && strings.TrimSpace(*required) != ""
}

func (s *Server) updateBillingCustomer(w http.ResponseWriter, r *http.Request) {
	var in customerEdit
	if !kernel.DecodeJSON(w, r, &in) || !validStrategies(w, r, in.Permitted) {
		return
	}
	if in.Default != nil && !validStrategies(w, r, []string{*in.Default}) {
		return
	}
	if in.Default == nil && in.Permitted != nil || in.Default != nil && !slices.Contains(in.Permitted, *in.Default) {
		kernel.WriteProblem(w, r, 422, "invalid_payment_options", "Supply one default and a list containing it.")
		return
	}
	if !in.validFields() {
		kernel.WriteProblem(w, r, 422, "invalid_billing_customer", "Check the version, customer type, contact, billing email and address.")
		return
	}
	app, kind, id := chi.URLParam(r, "application_id"), chi.URLParam(r, "subject_type"), chi.URLParam(r, "subject_id")
	ctx := r.Context()
	tx, err := s.app.DB.Begin(ctx)
	if err != nil {
		billingUnavailable(w, r)
		return
	}
	defer rollback(tx, ctx)
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, billingLockKey(app, kind, id)); err != nil {
		billingUnavailable(w, r)
		return
	}
	var created bool
	if *in.Version == 0 {
		result, err := tx.Exec(ctx, `INSERT INTO billing_profiles(application_id,subject_type,subject_id,name,email)
   SELECT application_id,'user',id,trim(concat_ws(' ',first_name,last_name)),email FROM users
   WHERE $2::text='user' AND application_id=$1 AND id::text=$3 AND status='active'
   UNION ALL SELECT application_id,'workspace',id,name,NULL FROM workspaces
   WHERE $2='workspace' AND application_id=$1 AND id::text=$3 AND deleted_at IS NULL
   ON CONFLICT DO NOTHING`, app, kind, id)
		if err != nil {
			billingUnavailable(w, r)
			return
		}
		created = result.RowsAffected() == 1
	}
	var profile, previous string
	var version int64
	err = tx.QueryRow(ctx, `SELECT id,version,default_strategy FROM billing_profiles p
 WHERE application_id=$1 AND subject_type=$2 AND subject_id::text=$3 AND (
 ($2='user' AND EXISTS(SELECT FROM users WHERE application_id=$1 AND id=p.subject_id AND status='active')) OR
 ($2='workspace' AND EXISTS(SELECT FROM workspaces WHERE application_id=$1 AND id=p.subject_id AND deleted_at IS NULL))) FOR UPDATE`, app, kind, id).Scan(&profile, &version, &previous)
	if errors.Is(err, pgx.ErrNoRows) {
		kernel.WriteProblem(w, r, 404, "billing_subject_not_found", "Customer not found.")
		return
	}
	if err != nil {
		billingUnavailable(w, r)
		return
	}
	conflict := func() {
		kernel.WriteProblem(w, r, 409, "billing_customer_conflict", "Reload the customer and check its version, active address and seller.")
	}
	if !created && version != *in.Version {
		conflict()
		return
	}
	if slices.Contains(in.Permitted, "postpaid") || in.CustomerType != nil && *in.CustomerType != "business" {
		var approved bool
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM billing_postpaid_policies a JOIN billing_profiles p
 ON p.application_id=a.application_id AND p.id=a.profile_id WHERE a.application_id=$1 AND a.profile_id=$2
 AND a.approved AND p.customer_type='business' AND p.merchant_id IS NOT NULL)`, app, profile).Scan(&approved)
		if err != nil {
			billingUnavailable(w, r)
			return
		}
		if !approved && slices.Contains(in.Permitted, "postpaid") {
			kernel.WriteProblem(w, r, 403, "postpaid_approval_required", "An active independent approval is required.")
			return
		}
		if approved && in.CustomerType != nil && *in.CustomerType != "business" {
			kernel.WriteProblem(w, r, 409, "postpaid_revocation_required", "Revoke postpaid approval before changing customer type.")
			return
		}
	}
	if in.Default != nil && *in.Default != previous {
		var pending bool
		// Match recovery: a completed recurring checkout may still need its subscription.
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM checkout_sessions c JOIN prices p ON p.id=c.price_id
 WHERE c.application_id=$1 AND c.subject_type=$2 AND c.subject_id=$3 AND
 (c.status IN ('open','pending') OR c.status='completed' AND p.mode='recurring' AND NOT EXISTS(
 SELECT FROM subscriptions s WHERE s.application_id=c.application_id AND s.metadata->>'platform93_checkout_id'=c.id::text)))`, app, kind, id).Scan(&pending); err != nil {
			billingUnavailable(w, r)
			return
		}
		if pending {
			kernel.WriteProblem(w, r, 409, "checkout_reconciliation_pending", "Close or reconcile existing checkout attempts first.")
			return
		}
	}
	result, err := tx.Exec(ctx, `UPDATE billing_profiles p SET customer_type=COALESCE($3,customer_type),
 legal_name=NULLIF(trim(COALESCE($4,legal_name)),''),contact_name=NULLIF(trim(COALESCE($5,contact_name)),''),
 billing_email=COALESCE($6,billing_email),merchant_id=COALESCE($7,merchant_id),
 accounting_reference=NULLIF(trim(COALESCE($8,accounting_reference)),''),
 default_strategy=COALESCE($9,default_strategy),permitted_strategies=COALESCE($10,permitted_strategies),
 version=version+1,updated_at=now() WHERE application_id=$1 AND id=$2
 AND ($7::uuid IS NULL OR ((merchant_id IS NULL OR merchant_id=$7) AND EXISTS(SELECT FROM billing_merchants WHERE application_id=$1 AND id=$7)))
 AND (NULLIF(trim($8),'') IS NULL OR COALESCE($7,merchant_id) IS NOT NULL)`, app, profile, in.CustomerType, in.LegalName, in.ContactName, in.BillingEmail, in.Merchant, in.Reference, in.Default, in.Permitted)
	if err != nil {
		billingUnavailable(w, r)
		return
	}
	if result.RowsAffected() != 1 {
		conflict()
		return
	}
	if a := in.Address; a != nil {
		args := []any{app, profile, a.Name, a.Line1, a.Line2, a.City, a.Region, a.Postal, a.Country}
		query := `INSERT INTO addresses(application_id,billing_profile_id,name,line1,line2,city,region,postal_code,country_code,is_active)
   VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,true) ON CONFLICT DO NOTHING`
		if a.ID != nil {
			query = `UPDATE addresses SET name=$3,line1=$4,line2=$5,city=$6,region=$7,postal_code=$8,country_code=$9,
    version=version+1,updated_at=now() WHERE application_id=$1 AND billing_profile_id=$2 AND is_active AND id=$10 AND version=$11`
			args = append(args, a.ID, a.Version)
		}
		result, err = tx.Exec(ctx, query, args...)
		if err != nil {
			billingUnavailable(w, r)
			return
		}
		if result.RowsAffected() != 1 {
			conflict()
			return
		}
	}
	if tx.Commit(ctx) != nil {
		billingUnavailable(w, r)
		return
	}
	w.WriteHeader(204)
}
