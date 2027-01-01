package httpapi

import (
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/kernel"
	"github.com/supaapps/platform93/internal/postpaid"
)

type postpaidUpdate struct {
	Version  *int64          `json:"version"`
	Approved *bool           `json:"approved"`
	Reason   string          `json:"reason"`
	Terms    *postpaid.Terms `json:"terms"`
}

func (in postpaidUpdate) valid() bool {
	return in.Version != nil && *in.Version >= 0 && in.Approved != nil && in.Reason != "" && utf8.RuneCountInString(in.Reason) <= 500 &&
		*in.Approved == (in.Terms != nil) && (in.Terms == nil || in.Terms.Valid())
}

func (s *Server) postpaidPolicy(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	app, err := applicationID(r)
	if err != nil {
		kernel.WriteProblem(w, r, 422, "invalid_application", "Invalid application.")
		return
	}
	kind, subject := chi.URLParam(r, "subject_type"), chi.URLParam(r, "subject_id")
	var in postpaidUpdate
	write := r.Method == http.MethodPut
	if write {
		if !kernel.DecodeJSON(w, r, &in) {
			return
		}
		in.Reason = strings.TrimSpace(in.Reason)
		if !in.valid() {
			kernel.WriteProblem(w, r, 422, "invalid_postpaid_policy", "Provide a version, reason and approval decision. Approval requires complete terms; omit terms for revocation.")
			return
		}
	}
	tx, err := s.app.DB.Begin(ctx)
	if err != nil {
		billingUnavailable(w, r)
		return
	}
	defer rollback(tx, ctx)
	var profile uuid.UUID
	var business bool
	query := `SELECT id,COALESCE(customer_type='business' AND merchant_id IS NOT NULL,false)
 FROM billing_profiles p WHERE application_id=$1 AND subject_type=$2 AND subject_id::text=$3 AND (
 ($2='user' AND EXISTS(SELECT FROM users WHERE application_id=$1 AND id=p.subject_id AND status='active')) OR
 ($2='workspace' AND EXISTS(SELECT FROM workspaces WHERE application_id=$1 AND id=p.subject_id AND deleted_at IS NULL)))`
	if write {
		query += " FOR UPDATE"
	} else {
		// Read policy and exposure under the same profile lock as writers.
		query += " FOR SHARE"
	}
	err = tx.QueryRow(ctx, query, app, kind, subject).Scan(&profile, &business)
	if errors.Is(err, pgx.ErrNoRows) {
		kernel.WriteProblem(w, r, 404, "billing_profile_not_found", "An existing billing profile is required.")
		return
	}
	if err != nil {
		billingUnavailable(w, r)
		return
	}
	before, err := postpaid.Load(ctx, tx, app, profile)
	if err != nil {
		billingUnavailable(w, r)
		return
	}
	if !write {
		if before.Terms == nil {
			kernel.WriteJSON(w, 200, before)
			return
		}
		exposure, err := postpaid.LoadExposure(ctx, tx, app, profile)
		if err != nil {
			billingUnavailable(w, r)
			return
		}
		kernel.WriteJSON(w, 200, struct {
			postpaid.Policy
			Exposure postpaid.Exposure `json:"exposure"`
		}{before, exposure})
		return
	}
	if before.Version != *in.Version || !*in.Approved && !before.Approved {
		kernel.WriteProblem(w, r, 409, "postpaid_conflict", "Reload the current approval before changing it.")
		return
	}
	if *in.Approved && !business {
		kernel.WriteProblem(w, r, 422, "business_account_required", "Postpaid requires a business profile bound to a seller.")
		return
	}
	after := postpaid.Policy{Version: before.Version + 1, Approved: *in.Approved, Terms: in.Terms}
	if !after.Approved {
		after.Terms = before.Terms
	}
	t := after.Terms
	if after.Approved {
		var mismatch bool
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM billing_ledger_balances b JOIN billing_profiles p
 ON p.application_id=b.application_id AND p.merchant_id=b.merchant_id AND p.subject_type=b.subject_type AND p.subject_id=b.subject_id
 WHERE p.application_id=$1 AND p.id=$2 AND b.unit<>$3 AND b.account IN ('postpaid_reserved','postpaid_receivable','postpaid_invoiced') AND b.balance>0)`, app, profile, t.Currency).Scan(&mismatch)
		if err != nil {
			billingUnavailable(w, r)
			return
		}
		if mismatch {
			kernel.WriteProblem(w, r, 409, "postpaid_currency_conflict", "Outstanding exposure must remain in its original currency.")
			return
		}
	}
	saved, err := tx.Exec(ctx, `INSERT INTO billing_postpaid_policies AS policy
 (application_id,profile_id,version,approved,currency,limit_mode,credit_limit_minor,invoice_cycle,payment_terms_days,suspension_enabled,grace_period_days)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
 ON CONFLICT(application_id,profile_id) DO UPDATE SET version=EXCLUDED.version,approved=EXCLUDED.approved,
 currency=EXCLUDED.currency,limit_mode=EXCLUDED.limit_mode,credit_limit_minor=EXCLUDED.credit_limit_minor,
 invoice_cycle=EXCLUDED.invoice_cycle,payment_terms_days=EXCLUDED.payment_terms_days,
 suspension_enabled=EXCLUDED.suspension_enabled,grace_period_days=EXCLUDED.grace_period_days
 WHERE policy.version=EXCLUDED.version-1`, app, profile, after.Version, after.Approved, t.Currency, t.LimitMode, t.CreditLimitMinor, t.InvoiceCycle, t.PaymentTermsDays, t.SuspensionEnabled, t.GracePeriodDays)
	if err != nil || saved.RowsAffected() != 1 {
		billingUnavailable(w, r)
		return
	}
	audit, err := tx.Exec(ctx, `INSERT INTO audit_records(id,organization_id,application_id,actor_type,actor_id,action,target_type,target_id,reason,request_id,changes)
 SELECT $1,a.organization_id,a.id,'control_user',$3,'billing.postpaid.updated','billing_profile',$4,$5,$6,$7
 FROM applications a WHERE a.id=$2`, kernel.NewID(), app, actor(r).ID, profile, in.Reason, kernel.RequestID(ctx), map[string]any{"before": before, "after": after})
	if err != nil || audit.RowsAffected() != 1 || tx.Commit(ctx) != nil {
		billingUnavailable(w, r)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
