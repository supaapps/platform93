package ledger

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/database"
)

// HistoryQuery requires a seller and subject. An empty Unit includes all units,
// with separate balances. Entry filters do not change current balances.
type HistoryQuery struct {
	Partition
	Kind                                Kind
	Reference                           string
	OrderID, AttemptID, EntryID, Cursor *uuid.UUID
	Limit                               int
}

type Entry struct {
	ID                uuid.UUID  `json:"id"`
	CreatedAt         time.Time  `json:"created_at"`
	Kind              Kind       `json:"kind"`
	Unit              string     `json:"unit"`
	From              string     `json:"from_account"`
	To                string     `json:"to_account"`
	Amount            string     `json:"amount"`
	OriginalID        *uuid.UUID `json:"original_id,omitempty"`
	OrderID           *uuid.UUID `json:"order_id,omitempty"`
	AttemptID         *uuid.UUID `json:"attempt_id,omitempty"`
	ExternalReference string     `json:"external_reference"`
	ActorType         string     `json:"actor_type"`
	ActorID           string     `json:"actor_id"`
	Reason            string     `json:"reason"`
	EventID           uuid.UUID  `json:"event_id"`
}

type Totals struct {
	Unit              string            `json:"unit"`
	Available         string            `json:"available"`
	Reserved          string            `json:"reserved"`
	Posted            string            `json:"posted"`
	PostpaidAvailable string            `json:"postpaid_available"`
	PostpaidReserved  string            `json:"postpaid_reserved"`
	PostpaidPosted    string            `json:"postpaid_posted"`
	Accounts          map[string]string `json:"accounts"`
}

type Page struct {
	Items      []Entry    `json:"items"`
	Totals     []Totals   `json:"totals"`
	NextCursor *uuid.UUID `json:"next_cursor"`
}

func (s Service) readSnapshot(ctx context.Context, read func(pgx.Tx) error) error {
	return pgx.BeginTxFunc(ctx, s.App.DB.Pool, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		if err := database.Bind(ctx, tx); err != nil {
			return err
		}
		return read(tx)
	})
}

// History uses a stable (timestamp, ID) boundary, not a row offset. Amounts
// remain exact even for clients whose native numbers are IEEE doubles.
func (s Service) History(ctx context.Context, q HistoryQuery) (Page, error) {
	if q.ApplicationID == uuid.Nil || q.MerchantID == uuid.Nil || q.SubjectID == uuid.Nil ||
		(q.SubjectType != "user" && q.SubjectType != "workspace") || (q.Unit != "" && !unitName.MatchString(q.Unit)) || q.Limit < 1 || q.Limit > 100 {
		return Page{}, ErrInvalid
	}
	switch q.Kind {
	case "", Reservation, Payment, Charge, Reversal, PostpaidWaiver, OriginalPaymentRefund:
	default:
		return Page{}, ErrInvalid
	}
	page := Page{Items: []Entry{}, Totals: []Totals{}}
	err := s.readSnapshot(ctx, func(tx pgx.Tx) error {
		args := []any{q.ApplicationID, q.MerchantID, q.SubjectType, q.SubjectID, q.Unit}
		const scope = ` WHERE application_id=$1 AND merchant_id=$2 AND subject_type=$3 AND subject_id=$4 AND ($5='' OR unit=$5)`
		var before *time.Time
		if q.Cursor != nil {
			err := tx.QueryRow(ctx, "SELECT created_at FROM billing_ledger_entries"+scope+" AND id=$6", append(args, q.Cursor)...).Scan(&before)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrInvalid
			}
			if err != nil {
				return err
			}
		}
		rows, err := tx.Query(ctx, `SELECT id,created_at,kind,unit,from_account,to_account,amount::text,original_id,order_id,attempt_id,
 external_reference,actor_type,actor_id,reason,event_id FROM billing_ledger_entries`+scope+`
 AND kind<>'invoice_transfer' AND ($6='' OR kind=$6) AND ($7='' OR external_reference=$7)
 AND ($8::uuid IS NULL OR order_id=$8) AND ($9::uuid IS NULL OR attempt_id=$9)
 AND ($10::uuid IS NULL OR id=$10)
 AND ($11::timestamptz IS NULL OR (created_at,id)<($11,$12::uuid))
 ORDER BY created_at DESC,id DESC LIMIT $13`, append(args, q.Kind, q.Reference, q.OrderID, q.AttemptID, q.EntryID, before, q.Cursor, q.Limit+1)...)
		if err != nil {
			return err
		}
		page.Items, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Entry])
		if err != nil {
			return err
		}
		if len(page.Items) > q.Limit {
			page.Items = page.Items[:q.Limit]
			page.NextCursor = &page.Items[q.Limit-1].ID
		}
		rows, err = tx.Query(ctx, `SELECT unit,
 coalesce(sum(balance) FILTER (WHERE account='customer'),0)::text,
 coalesce(sum(balance) FILTER (WHERE account='reserved'),0)::text,
 coalesce(sum(balance) FILTER (WHERE account IN ('customer','reserved')),0)::text,
 coalesce(sum(balance) FILTER (WHERE account='postpaid_available'),0)::text,
 coalesce(sum(balance) FILTER (WHERE account='postpaid_reserved'),0)::text,
 coalesce(sum(balance) FILTER (WHERE account IN ('postpaid_available','postpaid_reserved')),0)::text,
 jsonb_object_agg(account,balance::text) FROM billing_ledger_balances`+scope+" GROUP BY unit ORDER BY unit", args...)
		if err != nil {
			return err
		}
		page.Totals, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Totals])
		return err
	})
	if err != nil {
		return Page{}, err
	}
	return page, nil
}
