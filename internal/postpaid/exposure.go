package postpaid

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Share the admission calculation. Exclude expired managed holds even if the
// expiry job hasn't run; unmanaged reservations still consume capacity.
const exposureSQL = `WITH buckets AS (
 SELECT p.application_id,p.profile_id,b.merchant_id,p.currency,p.credit_limit_minor,
 greatest(0,coalesce(sum(balance) FILTER(WHERE account='postpaid_reserved'),0) -
 (SELECT coalesce(sum(e.amount),0) FROM billing_holds h
 JOIN billing_ledger_entries e ON e.application_id=h.application_id AND e.id=h.entry_id
 WHERE h.active_profile_id=p.profile_id AND h.status='held' AND h.expires_at<=statement_timestamp()
 AND e.application_id=p.application_id AND e.merchant_id=b.merchant_id AND e.unit=p.currency
 AND e.to_account='postpaid_reserved')) AS reserved,
 greatest(0,sum(balance) FILTER(WHERE account='postpaid_receivable')) AS receivable,
 greatest(0,sum(balance) FILTER(WHERE account='postpaid_invoiced')) AS invoiced
 FROM billing_postpaid_policies p
 JOIN billing_profiles b ON b.application_id=p.application_id AND b.id=p.profile_id
 LEFT JOIN billing_ledger_balances l ON l.application_id=b.application_id AND l.merchant_id=b.merchant_id
 AND l.subject_type=b.subject_type AND l.subject_id=b.subject_id AND l.unit=p.currency
 WHERE p.application_id=$1 AND p.profile_id=$2
 GROUP BY p.application_id,p.profile_id,b.merchant_id,p.currency,p.credit_limit_minor
), exposure AS (SELECT *,reserved+receivable+invoiced AS total FROM buckets)`

type Exposure struct {
	Reserved   string     `json:"reserved_minor"`
	Uninvoiced string     `json:"uninvoiced_minor"`
	Invoiced   string     `json:"invoiced_minor"`
	Total      string     `json:"total_minor"`
	Remaining  *string    `json:"remaining_minor,omitempty"`
	Overdue    string     `json:"overdue_minor"`
	Oldest     *time.Time `json:"oldest_overdue_at,omitempty"`
	Grace      *time.Time `json:"grace_ends_at,omitempty"`
	Restricted bool       `json:"restricted"`
}

func LoadExposure(ctx context.Context, tx pgx.Tx, app, profile uuid.UUID) (Exposure, error) {
	var e Exposure
	err := tx.QueryRow(ctx, exposureSQL+`
 SELECT reserved::text,receivable::text,invoiced::text,total::text,
 CASE WHEN x.credit_limit_minor IS NOT NULL THEN greatest(0,x.credit_limit_minor-total)::text END,
 d.overdue::text,d.oldest,cutoff.ends,coalesce(cutoff.ends<=statement_timestamp(),false)
 FROM exposure x JOIN billing_postpaid_policies p USING(application_id,profile_id,currency)
 LEFT JOIN billing_invoice_readiness r USING(application_id,profile_id,merchant_id,currency)
 CROSS JOIN LATERAL (
 SELECT coalesce(sum(open_minor),0) AS overdue,min(overdue_at) AS oldest,min(grace_ends_at) AS ends
 FROM postpaid_overdue_lines l WHERE l.application_id=x.application_id AND l.profile_id=x.profile_id
 AND l.merchant_id=x.merchant_id AND l.currency=x.currency) d
 CROSS JOIN LATERAL (SELECT least(d.ends,CASE WHEN p.approved AND p.suspension_enabled
 THEN r.oldest_unpaid_due_at+p.grace_period_days*interval '24 hours' END) AS ends) cutoff`,
		app, profile).Scan(&e.Reserved, &e.Uninvoiced, &e.Invoiced, &e.Total, &e.Remaining, &e.Overdue, &e.Oldest, &e.Grace, &e.Restricted)
	return e, err
}
