package ledger

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Difference contains exact signed amounts. A nil side means a missing row,
// which is distinct from a recorded zero. Activity breaks replay down by kind.
type Difference struct {
	MerchantID  uuid.UUID         `json:"merchant_id"`
	SubjectType string            `json:"subject_type"`
	SubjectID   uuid.UUID         `json:"subject_id"`
	Unit        string            `json:"unit"`
	Account     string            `json:"account"`
	Projected   *string           `json:"projected"`
	Replayed    *string           `json:"replayed"`
	Holds       *string           `json:"holds,omitempty"`
	Activity    map[string]string `json:"activity"`
}

// Reconcile streams discrepancies for one authorized application. It never
// acquires a write transaction or expands the caller's database scope.
func (s Service) Reconcile(ctx context.Context, applicationID uuid.UUID, report func(Difference) error) error {
	if applicationID == uuid.Nil || report == nil {
		return ErrInvalid
	}
	return s.readSnapshot(ctx, func(tx pgx.Tx) error {
		var visible bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM applications WHERE id=$1)", applicationID).Scan(&visible); err != nil {
			return err
		}
		if !visible {
			return ErrInvalid
		}
		rows, err := tx.Query(ctx, `WITH activity AS (
 SELECT e.merchant_id,e.subject_type,e.subject_id,e.unit,leg.account,
 CASE WHEN e.kind='reversal' AND original.kind='reservation' THEN 'release'
      ELSE coalesce(a.category,e.kind) END AS category,
 sum(leg.delta) AS amount
 FROM billing_ledger_entries e
 LEFT JOIN prepaid_accounting a ON a.application_id=e.application_id AND a.entry_id=e.id
 LEFT JOIN billing_ledger_entries original ON original.application_id=e.application_id AND original.id=e.original_id
 CROSS JOIN LATERAL (VALUES(e.from_account,-e.amount),(e.to_account,e.amount)) leg(account,delta)
 WHERE e.application_id=$1
 GROUP BY 1,2,3,4,5,6
), replay AS (
 SELECT merchant_id,subject_type,subject_id,unit,account,sum(amount) AS expected,
 CASE WHEN account IN ('reserved','postpaid_reserved')
 THEN coalesce(sum(amount) FILTER (WHERE category IN ('reservation','release')),0) END AS holds,
 jsonb_object_agg(category,amount::text) AS breakdown
 FROM activity GROUP BY 1,2,3,4,5
), projection AS (
 SELECT * FROM billing_ledger_balances WHERE application_id=$1
)
SELECT merchant_id,subject_type,subject_id,unit,account,balance::text,expected::text,holds::text,coalesce(breakdown,'{}')
FROM replay FULL JOIN projection USING(merchant_id,subject_type,subject_id,unit,account)
WHERE balance IS DISTINCT FROM expected OR (holds IS NOT NULL AND holds<>expected)
ORDER BY 1,2,3,4,5`, applicationID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			d, err := pgx.RowToStructByPos[Difference](rows)
			if err != nil {
				return err
			}
			if err = report(d); err != nil {
				return err
			}
		}
		return rows.Err()
	})
}
