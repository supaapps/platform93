// Package ledger records balanced billing transfers. Callers authorize the actor
// and supply an already scoped context; posting never widens the database scope.
package ledger

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/kernel"
	"github.com/supaapps/platform93/internal/platform"
)

type Kind string

const (
	Reservation           Kind = "reservation"
	Charge                Kind = "charge"
	Payment               Kind = "payment"
	OriginalPaymentRefund Kind = "original_payment_refund"
	PostpaidWaiver        Kind = "postpaid_waiver"
	Reversal              Kind = "reversal"
)

var (
	ErrInvalid  = errors.New("invalid ledger command")
	ErrUnbound  = errors.New("billing profile not bound to seller")
	ErrConflict = errors.New("ledger idempotency key reused with different data")
	ErrOriginal = errors.New("original entry missing, incompatible or already compensated")
	accountName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	unitName    = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,31}$`)
)

type Partition struct {
	ApplicationID, MerchantID uuid.UUID
	SubjectType               string
	SubjectID                 uuid.UUID
	Unit                      string
}

// Command amounts are in the smallest indivisible unit. For a compensation
// supply OriginalID instead of accounts, amount and optional correlation IDs.
type Command struct {
	Partition
	Kind                      Kind
	IdempotencyKey            string
	ActorType, ActorID        string
	Reason, ExternalReference string
	From, To                  string
	Amount                    int64
	OrderID, AttemptID        uuid.UUID
	OriginalID                uuid.UUID
	prepaidExpiry             time.Time
	returnID                  uuid.UUID
	settlement                bool
}

func (c Command) valid() bool {
	if c.ApplicationID == uuid.Nil || c.MerchantID == uuid.Nil || c.SubjectID == uuid.Nil ||
		(c.SubjectType != "user" && c.SubjectType != "workspace") || !unitName.MatchString(c.Unit) || len(c.IdempotencyKey) > 255 {
		return false
	}
	for _, s := range []string{c.IdempotencyKey, c.ActorType, c.ActorID, c.Reason, c.ExternalReference} {
		if strings.TrimSpace(s) == "" || !utf8.ValidString(s) {
			return false
		}
	}
	if c.returnID != uuid.Nil && c.Kind == OriginalPaymentRefund {
		return c.OriginalID == uuid.Nil && c.Amount > 0 && c.From == "customer" && (c.To == "refund" || c.To == "chargeback")
	}
	if c.settlement && c.OriginalID == uuid.Nil && c.From == "postpaid_invoiced" && c.Amount > 0 && strings.HasPrefix(c.IdempotencyKey, "settlement:") {
		if c.Kind == PostpaidWaiver && c.To == "invoice_waived" || c.Kind == Reversal && c.To == "invoice_credited" {
			return true
		}
	}
	switch c.Kind {
	case invoiceTransfer:
		return c.OrderID != uuid.Nil && c.OriginalID == uuid.Nil && c.Amount > 0 && strings.HasPrefix(c.IdempotencyKey, "invoice:") &&
			(c.From == "postpaid_receivable" && c.To == "postpaid_invoiced" || c.To == "postpaid_receivable" && c.From == "postpaid_invoiced")
	case prepaidCredit:
		return strings.HasPrefix(c.IdempotencyKey, "prepaid:") && c.OriginalID == uuid.Nil && c.Amount > 0 && c.To == "customer" &&
			(c.From == "promotional" || ((c.From == "purchased" || c.From == "adjusted") && c.prepaidExpiry.IsZero()))
	case Reservation, Charge, Payment:
		return c.OriginalID == uuid.Nil && c.Amount > 0 && c.From != c.To && accountName.MatchString(c.From) && accountName.MatchString(c.To)
	case OriginalPaymentRefund, PostpaidWaiver, Reversal:
		return c.OriginalID != uuid.Nil && c.Amount == 0 && c.From == "" && c.To == "" && c.OrderID == uuid.Nil && c.AttemptID == uuid.Nil
	}
	return false
}

type Service struct{ App *platform.App }

// Post commits a command or returns its existing entry ID on an identical retry.
func (s Service) Post(ctx context.Context, c Command) (uuid.UUID, error) {
	return s.post(ctx, s.App.DB, c)
}

// PostTx uses a savepoint. The caller must commit the parent transaction.
func (s Service) PostTx(ctx context.Context, tx pgx.Tx, c Command) (uuid.UUID, error) {
	return s.post(ctx, tx, c)
}

func (s Service) post(ctx context.Context, db interface {
	Begin(context.Context) (pgx.Tx, error)
}, c Command) (uuid.UUID, error) {
	if !c.valid() {
		return uuid.Nil, ErrInvalid
	}
	var id uuid.UUID
	err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		// Serialize retries and competing compensations for a single billing profile.
		var profile uuid.UUID
		err := tx.QueryRow(ctx, `SELECT id FROM billing_profiles WHERE application_id=$1 AND merchant_id=$2
 AND subject_type=$3 AND subject_id=$4 FOR UPDATE`, c.ApplicationID, c.MerchantID, c.SubjectType, c.SubjectID).Scan(&profile)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUnbound
		}
		if err != nil {
			return err
		}

		id, err = c.replay(ctx, tx)
		if err != nil || id != uuid.Nil {
			return err
		}
		if c.OriginalID != uuid.Nil {
			if err := c.compensate(ctx, tx); err != nil {
				return err
			}
		}

		id = kernel.NewID()
		event, err := s.App.Emit(ctx, tx, &c.ApplicationID, "billing.ledger.posted", "ledger/"+id.String(),
			map[string]string{"type": c.ActorType, "id": c.ActorID}, map[string]string{"entry_id": id.String()})
		if err != nil {
			return err
		}
		// Ordinary postings also run during upgrades before return tracking.
		columns := `id,application_id,merchant_id,subject_type,subject_id,unit,kind,from_account,to_account,amount,
 original_id,order_id,attempt_id,actor_type,actor_id,reason,external_reference,idempotency_key,event_id,prepaid_expires_at`
		values := "$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20"
		args := []any{
			id, c.ApplicationID, c.MerchantID, c.SubjectType, c.SubjectID, c.Unit, c.Kind, c.From, c.To, c.Amount,
			optionalID(c.OriginalID), optionalID(c.OrderID), optionalID(c.AttemptID), c.ActorType, c.ActorID, c.Reason, c.ExternalReference, c.IdempotencyKey, event, optionalExpiry(c.prepaidExpiry)}
		if c.returnID != uuid.Nil {
			columns += ",return_id"
			values += ",$21"
			args = append(args, c.returnID)
		}
		_, err = tx.Exec(ctx, "INSERT INTO billing_ledger_entries ("+columns+") VALUES ("+values+")", args...)
		if err == nil && (c.Kind == Reservation || c.Kind == Charge) && c.From == "customer" && (strings.HasPrefix(c.Unit, "UNIT_") || strings.HasPrefix(c.Unit, "MONEY_")) {
			return s.creditNotices(ctx, tx, c.Partition, id, false)
		}
		if err == nil && c.OriginalID != uuid.Nil && c.OrderID != uuid.Nil && (c.From == "postpaid_receivable" || c.To == "postpaid_receivable") {
			return s.adjustInvoiced(ctx, tx, c, id)
		}
		return err
	})
	if err != nil {
		return uuid.Nil, prepaidError(err)
	}
	return id, nil
}

// Compare the command as submitted. A compensation derives its legs and
// correlation from the original, so those fields aren't part of its input.
func (c Command) replay(ctx context.Context, tx pgx.Tx) (uuid.UUID, error) {
	var id uuid.UUID
	var original, order, attempt, returned uuid.NullUUID
	var expiry *time.Time
	stored := Command{Partition: c.Partition, IdempotencyKey: c.IdempotencyKey, settlement: c.settlement}
	err := tx.QueryRow(ctx, `SELECT id,kind,actor_type,actor_id,reason,external_reference,
 original_id,order_id,attempt_id,from_account,to_account,amount,prepaid_expires_at,
 (to_jsonb(e)->>'return_id')::uuid FROM billing_ledger_entries e
 WHERE application_id=$1 AND merchant_id=$2 AND subject_type=$3 AND subject_id=$4 AND unit=$5 AND idempotency_key=$6`,
		c.ApplicationID, c.MerchantID, c.SubjectType, c.SubjectID, c.Unit, c.IdempotencyKey).Scan(
		&id, &stored.Kind, &stored.ActorType, &stored.ActorID, &stored.Reason, &stored.ExternalReference,
		&original, &order, &attempt, &stored.From, &stored.To, &stored.Amount, &expiry, &returned)
	stored.returnID = returned.UUID
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, nil
	}
	if err != nil {
		return uuid.Nil, err
	}
	if original.Valid {
		stored.OriginalID = original.UUID
		stored.From, stored.To, stored.Amount = "", "", 0
	} else {
		stored.OrderID, stored.AttemptID = order.UUID, attempt.UUID
	}
	if expiry != nil {
		stored.prepaidExpiry = expiry.UTC()
	}
	if stored != c {
		return uuid.Nil, ErrConflict
	}
	return id, nil
}

func optionalID(id uuid.UUID) *uuid.UUID {
	if id == uuid.Nil {
		return nil
	}
	return &id
}

func (c *Command) compensate(ctx context.Context, tx pgx.Tx) error {
	var order, attempt *uuid.UUID
	err := tx.QueryRow(ctx, `SELECT e.to_account,e.from_account,e.amount,e.order_id,e.attempt_id
 FROM billing_ledger_entries e WHERE e.id=$1 AND e.application_id=$2 AND e.merchant_id=$3
 AND e.subject_type=$4 AND e.subject_id=$5 AND e.unit=$6
 AND e.kind<>'invoice_transfer'
 AND (NOT EXISTS (SELECT FROM billing_settlements s WHERE s.application_id=e.application_id AND s.ledger_id=e.id)
      OR ($7='reversal' AND $8))
 AND ($7='reversal' OR ($7='original_payment_refund' AND e.kind='payment')
 OR ($7='postpaid_waiver' AND e.kind='charge'))
 AND NOT EXISTS (SELECT FROM billing_ledger_entries x WHERE x.original_id=e.id)`,
		c.OriginalID, c.ApplicationID, c.MerchantID, c.SubjectType, c.SubjectID, c.Unit, c.Kind, c.settlement).Scan(&c.From, &c.To, &c.Amount, &order, &attempt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrOriginal
	}
	if err != nil {
		return err
	}
	if order != nil {
		c.OrderID = *order
	}
	if attempt != nil {
		c.AttemptID = *attempt
	}
	return nil
}
