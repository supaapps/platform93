package ledger

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// ExpireDue processes at most limit local holds within the caller's scope.
// Each transaction takes the profile lock first, skipping busy subjects.
func (s Service) ExpireDue(ctx context.Context, limit int) (int, error) {
	count := 0
	for range limit {
		err := pgx.BeginFunc(ctx, s.App.DB, func(tx pgx.Tx) error {
			c := Command{Kind: Reversal, ActorType: "system", ActorID: "hold-expiry", Reason: "Local hold expired"}
			var b buckets
			err := tx.QueryRow(ctx, `SELECT h.entry_id,e.application_id,e.merchant_id,e.subject_type,e.subject_id,e.unit,e.from_account
 FROM billing_holds h JOIN billing_ledger_entries e ON e.id=h.entry_id AND e.application_id=h.application_id
 JOIN billing_profiles p ON p.id=h.active_profile_id AND p.application_id=h.application_id
 WHERE h.status='held' AND h.expires_at<=statement_timestamp()
 ORDER BY h.expires_at,h.entry_id LIMIT 1 FOR UPDATE OF p SKIP LOCKED`).Scan(&c.OriginalID, &c.ApplicationID, &c.MerchantID, &c.SubjectType, &c.SubjectID, &c.Unit, &b.available)
			if err != nil {
				return err
			}
			c.ExternalReference = c.OriginalID.String()
			c.IdempotencyKey = "hold-expiry:" + c.ExternalReference
			_, err = s.finish(ctx, tx, c, b, expire, 0, false)
			return err
		})
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return count, nil
		case errors.Is(err, ErrExpired), errors.Is(err, ErrClosed):
			continue
		case err != nil:
			return count, err
		default:
			count++
		}
	}
	return count, nil
}
