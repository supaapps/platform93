package ledger

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type HoldAction string
type Strategy string

const (
	Reserve HoldAction = "reserve"
	Capture HoldAction = "capture"
	Release HoldAction = "release"
	expire  HoldAction = "expire"

	Prepaid  Strategy = "prepaid"
	Postpaid Strategy = "postpaid"
)

var (
	ErrCapacity    = errors.New("insufficient local capacity")
	ErrHold        = errors.New("local hold not found in partition and strategy")
	ErrExpired     = errors.New("local hold expired")
	ErrClosed      = errors.New("local hold already settled")
	ErrOverCapture = errors.New("capture exceeds hold")
)

// HoldCommand selects exactly one partition and funding strategy. Reserve
// accepts a positive amount and TTL; Capture and Release identify the hold.
// Only Reserve accepts order/attempt IDs. Settlement inherits them.
type HoldCommand struct {
	Partition
	Strategy                  Strategy
	Action                    HoldAction
	HoldID                    uuid.UUID
	Amount                    int64
	TTL                       time.Duration
	OrderID, AttemptID        uuid.UUID
	IdempotencyKey            string
	ActorType, ActorID        string
	Reason, ExternalReference string
}

type HoldResult struct {
	HoldID             uuid.UUID
	Status             string
	Reserved, Captured int64
	ExpiresAt          time.Time
	ChargeID           uuid.UUID
}

type buckets struct{ available, reserved, charged string }

func (h HoldCommand) posting() (Command, buckets, error) {
	var b buckets
	switch h.Strategy {
	case Prepaid:
		b = buckets{"customer", "reserved", "revenue"}
	case Postpaid:
		b = buckets{"postpaid_available", "postpaid_reserved", "postpaid_receivable"}
	default:
		return Command{}, b, ErrInvalid
	}
	c := Command{
		Partition: h.Partition, IdempotencyKey: "hold:" + h.IdempotencyKey,
		ActorType: h.ActorType, ActorID: h.ActorID, Reason: h.Reason, ExternalReference: h.ExternalReference,
	}
	switch h.Action {
	case Reserve:
		if h.HoldID != uuid.Nil || h.TTL <= 0 || h.TTL%time.Millisecond != 0 {
			return Command{}, b, ErrInvalid
		}
		c.Kind, c.From, c.To, c.Amount, c.OrderID, c.AttemptID = Reservation, b.available, b.reserved, h.Amount, h.OrderID, h.AttemptID
	case Capture, Release:
		if h.TTL != 0 || h.OrderID != uuid.Nil || h.AttemptID != uuid.Nil || (h.Action == Capture && h.Amount <= 0) || (h.Action == Release && h.Amount != 0) {
			return Command{}, b, ErrInvalid
		}
		c.Kind, c.OriginalID = Reversal, h.HoldID
	default:
		return Command{}, b, ErrInvalid
	}
	if !c.valid() || strings.TrimSpace(h.IdempotencyKey) == "" {
		return Command{}, b, ErrInvalid
	}
	return c, b, nil
}

func (s Service) ApplyHold(ctx context.Context, h HoldCommand) (HoldResult, error) {
	return s.applyHold(ctx, s.App.DB, h)
}

// ApplyHoldTx leaves the commit to the caller. A failed operation rolls back
// its savepoint, including projection and outbox changes.
func (s Service) ApplyHoldTx(ctx context.Context, tx pgx.Tx, h HoldCommand) (HoldResult, error) {
	return s.applyHold(ctx, tx, h)
}

func (s Service) applyHold(ctx context.Context, db interface {
	Begin(context.Context) (pgx.Tx, error)
}, h HoldCommand) (HoldResult, error) {
	c, b, err := h.posting()
	if err != nil {
		return HoldResult{}, err
	}
	var result HoldResult
	err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		// Take the same lock as Service.Post before checking either replay or capacity.
		var profile uuid.UUID
		err := tx.QueryRow(ctx, `SELECT id FROM billing_profiles WHERE application_id=$1 AND merchant_id=$2
 AND subject_type=$3 AND subject_id=$4 FOR UPDATE`, h.ApplicationID, h.MerchantID, h.SubjectType, h.SubjectID).Scan(&profile)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUnbound
		}
		if err != nil {
			return err
		}
		prior, err := c.replay(ctx, tx)
		if err != nil {
			return err
		}
		if h.Action == Reserve {
			result, err = s.reserve(ctx, tx, c, h.TTL, prior)
		} else {
			result, err = s.finish(ctx, tx, c, b, h.Action, h.Amount, prior != uuid.Nil)
		}
		return err
	})
	if err != nil {
		return HoldResult{}, prepaidError(err)
	}
	result.ExpiresAt = result.ExpiresAt.UTC()
	return result, nil
}

func (s Service) reserve(ctx context.Context, tx pgx.Tx, c Command, ttl time.Duration, prior uuid.UUID) (HoldResult, error) {
	r := HoldResult{HoldID: prior, Reserved: c.Amount, Status: "held"}
	if prior != uuid.Nil {
		// A retry after settlement still returns the original reservation receipt.
		err := tx.QueryRow(ctx, `SELECT expires_at FROM billing_holds WHERE application_id=$1 AND entry_id=$2 AND ttl_ms=$3`, c.ApplicationID, prior, ttl.Milliseconds()).Scan(&r.ExpiresAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return r, ErrConflict
		}
		return r, err
	}
	var available int64
	err := tx.QueryRow(ctx, `SELECT balance FROM billing_ledger_balances WHERE application_id=$1 AND merchant_id=$2
 AND subject_type=$3 AND subject_id=$4 AND unit=$5 AND account=$6 FOR UPDATE`, c.ApplicationID, c.MerchantID, c.SubjectType, c.SubjectID, c.Unit, c.From).Scan(&available)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, ErrCapacity
	}
	if err != nil {
		return r, err
	}
	if available < c.Amount {
		return r, ErrCapacity
	}
	r.HoldID, err = s.PostTx(ctx, tx, c)
	if err != nil {
		return r, err
	}
	err = tx.QueryRow(ctx, `INSERT INTO billing_holds(application_id,entry_id,ttl_ms) VALUES($1,$2,$3) RETURNING expires_at`, c.ApplicationID, r.HoldID, ttl.Milliseconds()).Scan(&r.ExpiresAt)
	return r, err
}

func (s Service) finish(ctx context.Context, tx pgx.Tx, c Command, b buckets, action HoldAction, amount int64, replay bool) (HoldResult, error) {
	r := HoldResult{HoldID: c.OriginalID}
	var order, attempt uuid.NullUUID
	err := tx.QueryRow(ctx, `SELECT h.status,h.expires_at,h.captured,e.amount,e.order_id,e.attempt_id
 FROM billing_holds h JOIN billing_ledger_entries e ON e.id=h.entry_id AND e.application_id=h.application_id
 WHERE h.application_id=$1 AND e.merchant_id=$2 AND e.subject_type=$3 AND e.subject_id=$4
 AND e.unit=$5 AND h.entry_id=$6 AND e.from_account=$7 FOR UPDATE OF h`,
		c.ApplicationID, c.MerchantID, c.SubjectType, c.SubjectID, c.Unit, c.OriginalID, b.available).Scan(&r.Status, &r.ExpiresAt, &r.Captured, &r.Reserved, &order, &attempt)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, ErrHold
	}
	if err != nil {
		return r, err
	}

	target := map[HoldAction]string{Release: "released", Capture: "captured", expire: "expired"}[action]
	charge := Command{Partition: c.Partition, Kind: Charge, From: b.available, To: b.charged, Amount: amount,
		OrderID: order.UUID, AttemptID: attempt.UUID, IdempotencyKey: "hold-charge:" + r.HoldID.String(),
		ActorType: c.ActorType, ActorID: c.ActorID, Reason: c.Reason, ExternalReference: c.ExternalReference}
	if replay {
		if r.Status != target || r.Captured != amount {
			return r, ErrConflict
		}
		if action == Capture {
			r.ChargeID, err = charge.replay(ctx, tx)
		}
		return r, err
	}
	if r.Status == "expired" {
		return r, ErrExpired
	}
	if r.Status != "held" {
		return r, ErrClosed
	}
	if amount > r.Reserved {
		return r, ErrOverCapture
	}

	// Sample wall time AFTER both locks. Transaction time can predate a long
	// wait; the conditional update, not the sweep schedule, decides the winner.
	tag, err := tx.Exec(ctx, `WITH instant AS MATERIALIZED (SELECT clock_timestamp() AS ts)
 UPDATE billing_holds SET status=$3,captured=$4,closed_at=instant.ts FROM instant
 WHERE application_id=$1 AND entry_id=$2 AND status='held'
 AND (($3='expired' AND expires_at<=instant.ts) OR ($3<>'expired' AND expires_at>instant.ts))`,
		c.ApplicationID, r.HoldID, target, amount)
	if err != nil {
		return r, err
	}
	if tag.RowsAffected() != 1 {
		return r, ErrExpired
	}
	// Undo the entire availability transfer before booking just the charge.
	// No intermediate balance is visible outside this transaction.
	if _, err = s.PostTx(ctx, tx, c); err != nil {
		return r, err
	}
	if action == Capture {
		r.ChargeID, err = s.PostTx(ctx, tx, charge)
	}
	r.Status, r.Captured = target, amount
	return r, err
}
