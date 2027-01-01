package postpaid

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/ledger"
)

// SetReadinessTx is the billing run adapter's write boundary. Publish the
// earliest unpaid due date together with invoice/payment ledger movements.
// Missing or disabled configurations never authorize a purchase.
func SetReadinessTx(ctx context.Context, tx pgx.Tx, p ledger.Partition, ready bool, oldestUnpaidDueAt *time.Time) error {
	tag, err := tx.Exec(ctx, `INSERT INTO billing_invoice_readiness
 (application_id,profile_id,merchant_id,currency,ready,oldest_unpaid_due_at)
 SELECT application_id,id,merchant_id,$5,$6,$7 FROM billing_profiles
 WHERE application_id=$1 AND merchant_id=$2 AND subject_type=$3 AND subject_id=$4 FOR UPDATE
 ON CONFLICT(application_id,profile_id,merchant_id,currency) DO UPDATE
 SET ready=excluded.ready,oldest_unpaid_due_at=excluded.oldest_unpaid_due_at`,
		p.ApplicationID, p.MerchantID, p.SubjectType, p.SubjectID, p.Unit, ready, oldestUnpaidDueAt)
	if err == nil && tag.RowsAffected() != 1 {
		return ErrEligibility
	}
	return err
}

// InvoiceReady is called with the profile locked and currency already validated.
func InvoiceReady(ctx context.Context, tx pgx.Tx, p ledger.Partition, _ Terms) error {
	var ready bool
	err := tx.QueryRow(ctx, `SELECT invoice_ready(application_id,id,merchant_id) FROM billing_profiles
 WHERE application_id=$1 AND merchant_id=$2 AND subject_type=$3 AND subject_id=$4`,
		p.ApplicationID, p.MerchantID, p.SubjectType, p.SubjectID).Scan(&ready)
	if err == nil && !ready {
		return ErrEligibility
	}
	return err
}
