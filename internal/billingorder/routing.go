package billingorder

import (
	"context"
	"errors"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/ledger"
	"github.com/supaapps/platform93/internal/postpaid"
)

const Direct ledger.Strategy = "direct"

var (
	ErrChoice      = errors.New("payment strategy not permitted")
	ErrUnavailable = errors.New("payment route unavailable")
	ErrReview      = errors.New("workspace payer review required")
)

// Router never performs provider I/O. Check is a trusted, transactional check
// for invoicing readiness and suspension. Without it postpaid fails closed.
type Router struct {
	Book  ledger.Service
	Check postpaid.BillingCheck
}

type Decision struct {
	Strategy      ledger.Strategy  `json:"strategy"`
	Default       ledger.Strategy  `json:"default_strategy"`
	Permitted     []string         `json:"permitted"`
	Allowlist     []string         `json:"allowlist"`
	ChoiceVersion int64            `json:"choice_version"`
	Explicit      bool             `json:"explicit"`
	Approval      *postpaid.Policy `json:"approval,omitempty"`
}

type purchase struct {
	ledger.Partition
	Amount    int64
	Precision int
}

func (p purchase) checkPostpaidPrecision() error {
	digits, err := postpaid.CurrencyExponent(p.Unit)
	if err != nil || digits != p.Precision {
		return postpaid.ErrCurrency
	}
	return nil
}

func (p purchase) prepaid() ledger.PrepaidAccount {
	return ledger.PrepaidAccount{Partition: p.Partition, Denomination: ledger.Currency, Precision: p.Precision}
}

// loadDecision locks the profile through capture or debit. At order creation this
// is a preflight only: authorization must be repeated at actual collection.
func loadDecision(ctx context.Context, tx pgx.Tx, p *purchase, requested ledger.Strategy) (Decision, error) {
	var d Decision
	if p.SubjectType == "workspace" {
		var held bool
		err := tx.QueryRow(ctx, "SELECT billing_review_required FROM workspaces WHERE application_id=$1 AND id=$2 AND deleted_at IS NULL FOR SHARE", p.ApplicationID, p.SubjectID).Scan(&held)
		if err != nil {
			return d, err
		}
		if held {
			return d, ErrReview
		}
	}
	var merchant uuid.NullUUID
	err := tx.QueryRow(ctx, `SELECT p.default_strategy,p.permitted_strategies,p.merchant_id
 FROM billing_profiles p WHERE p.application_id=$1 AND p.subject_type=$2 AND p.subject_id=$3
 AND ($2<>'user' OR EXISTS(SELECT FROM users WHERE application_id=$1 AND id=$3 AND status='active'))
 FOR UPDATE OF p`, p.ApplicationID, p.SubjectType, p.SubjectID).
		Scan(&d.Default, &d.Permitted, &merchant)
	if err != nil {
		return d, err
	}
	if p.MerchantID != uuid.Nil && p.MerchantID != merchant.UUID {
		return d, pgx.ErrNoRows
	}
	p.MerchantID = merchant.UUID
	err = tx.QueryRow(ctx, "SELECT allowlist,version FROM billing_choice_policies WHERE application_id=$1 FOR SHARE", p.ApplicationID).Scan(&d.Allowlist, &d.ChoiceVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		d.Allowlist = []string{}
	} else if err != nil {
		return d, err
	}
	d.Strategy = d.Default
	if requested != "" {
		if !slices.Contains(d.Allowlist, string(requested)) {
			return d, ErrChoice
		}
		d.Strategy = requested
		d.Explicit = true
	}
	if !slices.Contains(d.Permitted, string(d.Strategy)) {
		return d, ErrChoice
	}
	return d, nil
}

func (r Router) checkCapacity(ctx context.Context, tx pgx.Tx, p purchase, d Decision) (Decision, error) {
	switch d.Strategy {
	case Direct:
		return d, nil
	case ledger.Prepaid:
		if p.MerchantID == uuid.Nil || p.Amount <= 0 {
			return d, ErrUnavailable
		}
		balance, err := r.Book.PrepaidBalanceTx(ctx, tx, p.prepaid())
		if err != nil {
			return d, err
		}
		if balance.Available < p.Amount {
			return d, ledger.ErrCapacity
		}
	case ledger.Postpaid:
		if err := p.checkPostpaidPrecision(); err != nil {
			return d, err
		}
		check := r.Check
		if check == nil {
			// Still surface approval and finite limit denials before readiness.
			check = func(context.Context, pgx.Tx, ledger.Partition, postpaid.Terms) error { return ErrUnavailable }
		}
		policy, err := postpaid.CheckSpendTx(ctx, tx, p.Partition, p.Amount, check)
		if err != nil {
			return d, err
		}
		d.Approval = &policy
	default:
		return d, ErrChoice
	}
	return d, nil
}

// CheckLegacy runs before recovery, which itself can call a provider. The
// legacy response requires a provider session, never a local debit or charge.
func (r Router) CheckLegacy(ctx context.Context, tx pgx.Tx, app, kind, subject, price string) error {
	var local bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM billing_profiles WHERE application_id=$1
 AND subject_type=$2 AND subject_id=$3 AND default_strategy<>'direct')`, app, kind, subject).Scan(&local)
	if err != nil || !local {
		return err
	}
	var p purchase
	p.SubjectType = kind
	err = tx.QueryRow(ctx, `SELECT application_id,$2::uuid,currency,currency_exponent,amount_minor
 FROM prices WHERE application_id=$1 AND id=$3 AND active AND mode IN ('one_time','recurring')`, app, subject, price).
		Scan(&p.ApplicationID, &p.SubjectID, &p.Unit, &p.Precision, &p.Amount)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrUnavailable
	}
	if err != nil {
		return err
	}
	d, err := loadDecision(ctx, tx, &p, "")
	if err != nil {
		return err
	}
	d, err = r.checkCapacity(ctx, tx, p, d)
	if err != nil {
		return err
	}
	if d.Strategy != Direct {
		return ErrUnavailable
	}
	return nil
}
