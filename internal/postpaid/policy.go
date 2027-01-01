// Package postpaid checks commercial approval. It never grants funds, creates
// orders, or reserves capacity.
package postpaid

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/ledger"
	"golang.org/x/text/currency"
)

var (
	ErrApproval    = errors.New("active business postpaid approval required")
	ErrCurrency    = errors.New("postpaid currency mismatch")
	ErrLimit       = errors.New("postpaid credit limit exceeded")
	ErrEligibility = errors.New("postpaid billing eligibility not confirmed")
)

type Terms struct {
	Currency          string `json:"currency"`
	LimitMode         string `json:"limit_mode"`
	CreditLimitMinor  *int64 `json:"credit_limit_minor,omitempty"`
	InvoiceCycle      string `json:"invoice_cycle"`
	PaymentTermsDays  *int   `json:"payment_terms_days"`
	SuspensionEnabled bool   `json:"suspension_enabled"`
	GracePeriodDays   *int   `json:"grace_period_days,omitempty"`
}

// CurrencyExponent is the scale of both the approved credit limit and
// postpaid ledger entries. Use accounting minor units, not cash rounding.
func CurrencyExponent(code string) (int, error) {
	unit, err := currency.ParseISO(code)
	if err != nil || unit.String() != code || code == "XXX" || code == "XTS" {
		return 0, ErrCurrency
	}
	digits, _ := currency.Standard.Rounding(unit)
	return digits, nil
}

func (t Terms) Valid() bool {
	if _, err := CurrencyExponent(t.Currency); err != nil {
		return false
	}
	if t.InvoiceCycle != "weekly" && t.InvoiceCycle != "monthly" {
		return false
	}
	validDays := func(p *int) bool { return p != nil && *p >= 0 && *p <= 365 }
	if !validDays(t.PaymentTermsDays) || t.SuspensionEnabled != (t.GracePeriodDays != nil) || t.SuspensionEnabled && !validDays(t.GracePeriodDays) {
		return false
	}
	switch t.LimitMode {
	case "limited":
		return t.CreditLimitMinor != nil && *t.CreditLimitMinor >= 0
	case "unlimited":
		return t.CreditLimitMinor == nil
	}
	return false
}

type Policy struct {
	Version  int64  `json:"version"`
	Approved bool   `json:"approved"`
	Terms    *Terms `json:"terms,omitempty"`
}

// Load returns the disabled zero value when no administrator has acted.
func Load(ctx context.Context, tx pgx.Tx, app, profile uuid.UUID) (Policy, error) {
	var p Policy
	var t Terms
	err := tx.QueryRow(ctx, `SELECT version,approved,currency,limit_mode,credit_limit_minor,invoice_cycle,
 payment_terms_days,suspension_enabled,grace_period_days FROM billing_postpaid_policies
 WHERE application_id=$1 AND profile_id=$2`, app, profile).Scan(&p.Version, &p.Approved, &t.Currency, &t.LimitMode, &t.CreditLimitMinor, &t.InvoiceCycle, &t.PaymentTermsDays, &t.SuspensionEnabled, &t.GracePeriodDays)
	if errors.Is(err, pgx.ErrNoRows) {
		return Policy{}, nil
	}
	if err != nil {
		return Policy{}, err
	}
	p.Terms = &t
	return p, nil
}

// BillingCheck must verify invoicing readiness, suspension (including grace),
// and any additional subject eligibility in the locked transaction.
type BillingCheck func(context.Context, pgx.Tx, ledger.Partition, Terms) error

// CheckSpendTx locks the same profile as ledger posting. The order service
// must reserve in this same READ COMMITTED transaction before releasing it.
// The returned version and terms can be snapshotted with the order.
func CheckSpendTx(ctx context.Context, tx pgx.Tx, p ledger.Partition, amount int64, check BillingCheck) (Policy, error) {
	if amount <= 0 {
		return Policy{}, ErrEligibility
	}
	return checkExposure(ctx, tx, p, amount, check)
}

// CheckCapturedTx validates the projection after atomically replacing a hold
// with its charge. Roll back the transaction on any failure.
func CheckCapturedTx(ctx context.Context, tx pgx.Tx, p ledger.Partition, check BillingCheck) (Policy, error) {
	return checkExposure(ctx, tx, p, 0, check)
}

func checkExposure(ctx context.Context, tx pgx.Tx, p ledger.Partition, amount int64, check BillingCheck) (Policy, error) {
	var id uuid.UUID
	err := tx.QueryRow(ctx, `SELECT id FROM billing_profiles p
 WHERE application_id=$1 AND merchant_id=$2 AND subject_type=$3 AND subject_id=$4
 AND customer_type='business' AND 'postpaid'=ANY(permitted_strategies) AND (
 (subject_type='user' AND EXISTS (SELECT FROM users WHERE application_id=p.application_id AND id=p.subject_id AND status='active')) OR
 (subject_type='workspace' AND EXISTS (SELECT FROM workspaces WHERE application_id=p.application_id AND id=p.subject_id AND deleted_at IS NULL)))
 FOR UPDATE`, p.ApplicationID, p.MerchantID, p.SubjectType, p.SubjectID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return Policy{}, ErrApproval
	}
	if err != nil {
		return Policy{}, err
	}
	policy, err := Load(ctx, tx, p.ApplicationID, id)
	if err != nil {
		return Policy{}, err
	}
	if !policy.Approved || policy.Terms == nil || !policy.Terms.Valid() {
		return Policy{}, ErrApproval
	}
	t := policy.Terms
	if t.Currency != p.Unit {
		return Policy{}, ErrCurrency
	}
	if check == nil {
		return Policy{}, ErrEligibility
	}
	if t.LimitMode == "limited" {
		// SUM(bigint) is numeric. Never add amounts in int64 or let a negative
		// bucket cancel exposure in another bucket.
		var fits bool
		// Expired holds cannot be captured, even before the expiry worker
		// posts the reversal. Keep unmanaged reservations in exposure.
		err = tx.QueryRow(ctx, `WITH expired AS (
 SELECT coalesce(sum(e.amount),0) AS amount FROM billing_holds h
 JOIN billing_ledger_entries e ON e.application_id=h.application_id AND e.id=h.entry_id
 WHERE h.active_profile_id=$8 AND h.status='held' AND h.expires_at<=statement_timestamp()
 AND e.application_id=$1 AND e.merchant_id=$2 AND e.unit=$5 AND e.to_account='postpaid_reserved')
 SELECT $7::bigint - coalesce(sum(greatest(0,balance::numeric -
   CASE WHEN account='postpaid_reserved' THEN expired.amount ELSE 0 END)),0) >= $6::bigint
 FROM billing_ledger_balances CROSS JOIN expired WHERE application_id=$1 AND merchant_id=$2 AND subject_type=$3
 AND subject_id=$4 AND unit=$5 AND account IN ('postpaid_reserved','postpaid_receivable','postpaid_invoiced')`,
			p.ApplicationID, p.MerchantID, p.SubjectType, p.SubjectID, p.Unit, amount, *t.CreditLimitMinor, id).Scan(&fits)
		if err != nil {
			return Policy{}, err
		}
		if !fits {
			return Policy{}, ErrLimit
		}
	}
	if err = check(ctx, tx, p, *t); err != nil {
		return Policy{}, err
	}
	return policy, nil
}
