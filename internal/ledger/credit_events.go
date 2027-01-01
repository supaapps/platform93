package ledger

import (
	"context"
	"errors"
	"strconv"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Call only under the profile lock. A new credit starts a new notification
// cycle; multiple small debits, retries and capture after reserve do not.
func (s Service) creditNotices(ctx context.Context, tx pgx.Tx, p Partition, id uuid.UUID, expiry bool) error {
	var available int64
	var low bool
	var cycle string
	err := tx.QueryRow(ctx, `SELECT b.amount,b.amount<=power(10::numeric,u.precision_digits),
 (SELECT id::text FROM billing_ledger_entries WHERE application_id=$1 AND merchant_id=$2 AND subject_type=$3
 AND subject_id=$4 AND unit=$5 AND kind='prepaid_credit' ORDER BY created_at DESC,id DESC LIMIT 1)
 FROM billing_prepaid_units u CROSS JOIN LATERAL
 (SELECT coalesce(sum(available),0)::bigint AS amount FROM prepaid_available($1,$2,$3,$4,$5,statement_timestamp())) b
 WHERE u.application_id=$1 AND u.merchant_id=$2 AND u.unit=$5
 AND ($7 OR EXISTS(SELECT FROM billing_prepaid_allocations WHERE application_id=$1 AND entry_id=$6))`, p.ApplicationID, p.MerchantID, p.SubjectType, p.SubjectID, p.Unit, id, expiry).Scan(&available, &low, &cycle)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	emit := func(kind, key string) error {
		var sent bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM billing_credit_notices WHERE application_id=$1 AND notice_key=$2)", p.ApplicationID, key).Scan(&sent); err != nil || sent {
			return err
		}
		event, err := s.App.Emit(ctx, tx, &p.ApplicationID, "billing.credit."+kind, "ledger/"+id.String(), map[string]string{"type": "system", "id": "prepaid"}, map[string]string{
			"entry_id": id.String(), "available": strconv.FormatInt(available, 10), "unit": p.Unit, "subject_type": p.SubjectType, "subject_id": p.SubjectID.String(), "merchant_id": p.MerchantID.String()})
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "INSERT INTO billing_credit_notices(application_id,notice_key,event_id) VALUES($1,$2,$3)", p.ApplicationID, key, event)
		return err
	}
	if expiry {
		if err := emit("expired", "expiry:"+id.String()); err != nil {
			return err
		}
	}
	if low {
		return emit("low_balance", "low:"+cycle)
	}
	return nil
}

// NotifyExpiredCredits is bounded and safe to run on overlapping workers.
// Spending checks wall time independently of notification delivery.
func (s Service) NotifyExpiredCredits(ctx context.Context, limit int) error {
	for range limit {
		err := pgx.BeginFunc(ctx, s.App.DB, func(tx pgx.Tx) error {
			var p Partition
			var id uuid.UUID
			err := tx.QueryRow(ctx, `SELECT e.application_id,e.merchant_id,e.subject_type,e.subject_id,e.unit,e.id
 FROM billing_ledger_entries e JOIN billing_profiles p USING(application_id,merchant_id,subject_type,subject_id)
 WHERE e.prepaid_expires_at<=statement_timestamp() AND NOT EXISTS
 (SELECT FROM billing_credit_notices n WHERE n.application_id=e.application_id AND n.notice_key='expiry:'||e.id::text)
 ORDER BY e.prepaid_expires_at,e.id LIMIT 1 FOR UPDATE OF p SKIP LOCKED`).Scan(&p.ApplicationID, &p.MerchantID, &p.SubjectType, &p.SubjectID, &p.Unit, &id)
			if err != nil {
				return err
			}
			return s.creditNotices(ctx, tx, p, id, true)
		})
		if errors.Is(err, pgx.ErrNoRows) {
			break
		}
		if err != nil {
			return err
		}
	}
	return nil
}
