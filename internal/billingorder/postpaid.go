package billingorder

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/ledger"
	"github.com/supaapps/platform93/internal/postpaid"
)

var ErrOperation = errors.New("invalid postpaid operation")

type PostpaidCommand struct {
	Approval
	Action      string
	AmountMinor *int64
}

type Receipt struct {
	AttemptID   uuid.UUID  `json:"attempt_id"`
	Status      string     `json:"status"`
	AmountMinor int64      `json:"amount_minor"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	ChargeID    *uuid.UUID `json:"charge_id,omitempty"`
}

// Policy credit is not prefunded money. CheckSpendTx already authorized
// the full amount under the profile lock; do not mint an available balance.
func (r Router) reservePostpaid(ctx context.Context, tx pgx.Tx, p purchase, a Approval) (uuid.NullUUID, error) {
	id, err := r.Book.PostTx(ctx, tx, ledger.Command{Partition: p.Partition, Kind: ledger.Reservation, Amount: p.Amount,
		From: "postpaid_available", To: "postpaid_reserved", ActorType: a.ActorType, ActorID: a.ActorID,
		IdempotencyKey: "postpaid-reserve:" + a.ID.String(), OrderID: a.OrderID, AttemptID: a.ID,
		Reason: "Postpaid order reservation", ExternalReference: a.OrderID.String()})
	if err != nil {
		return uuid.NullUUID{}, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO billing_holds(application_id,entry_id,ttl_ms) VALUES($1,$2,$3)`, a.ApplicationID, id, (15 * time.Minute).Milliseconds())
	return uuid.NullUUID{UUID: id, Valid: true}, err
}

// PostpaidTx runs entirely in the caller's transaction. Commit terminal
// denials (no posting); roll back on every error, including grant failures.
func (r Router) PostpaidTx(ctx context.Context, tx pgx.Tx, c PostpaidCommand) (Receipt, error) {
	out := Receipt{AttemptID: c.ID}
	start := c.Action == "purchase" || c.Action == "reserve"
	if c.Strategy != ledger.Postpaid || c.ID == uuid.Nil || (!start && (c.PreviousID != uuid.Nil || (c.Action != "capture" && c.Action != "release"))) ||
		(c.AmountMinor != nil && (c.Action != "capture" || *c.AmountMinor <= 0)) {
		return out, ErrOperation
	}
	o, err := lockOrder(ctx, tx, c.Approval)
	if err != nil {
		return out, err
	}
	if start {
		result, _, err := r.startTx(ctx, tx, c.Approval, o, c.Action == "reserve")
		if err != nil {
			return out, err
		}
		if result.DenialCode != "" {
			out.Status = result.DenialCode
			return out, nil
		}
		out.AmountMinor = o.Amount
		if c.Action == "reserve" {
			out.Status = "reserved"
			err = tx.QueryRow(ctx, `SELECT h.expires_at FROM billing_route_attempts a JOIN billing_holds h
 ON h.application_id=a.application_id AND h.entry_id=a.hold_id WHERE a.application_id=$1 AND a.id=$2`, c.ApplicationID, c.ID).Scan(&out.ExpiresAt)
			return out, err
		}
		out.Status, out.ChargeID = "charged", &result.ChargeID.UUID
		return out, nil
	}
	return r.closePostpaid(ctx, tx, c, o)
}

func (r Router) closePostpaid(ctx context.Context, tx pgx.Tx, c PostpaidCommand, o lockedOrder) (Receipt, error) {
	out := Receipt{AttemptID: c.ID}
	p, lines, fulfilled := o.purchase, o.lines, o.fulfilled
	var hold uuid.UUID
	var status string
	var captured int64
	var decision Decision
	var prior uuid.NullUUID
	err := tx.QueryRow(ctx, `SELECT a.hold_id,h.status,h.captured,a.decision,a.charge_id
 FROM billing_route_attempts a JOIN billing_holds h ON h.application_id=a.application_id AND h.entry_id=a.hold_id
 WHERE a.application_id=$1 AND a.order_id=$2 AND a.id=$3 AND a.strategy='postpaid' AND a.actor_type=$4 AND a.actor_id=$5`,
		c.ApplicationID, c.OrderID, c.ID, c.ActorType, c.ActorID).Scan(&hold, &status, &captured, &decision, &prior)
	if err != nil {
		return out, err
	}
	action := ledger.HoldAction(c.Action)
	if action == ledger.Capture {
		out.AmountMinor = p.Amount
		if c.AmountMinor != nil {
			out.AmountMinor = *c.AmountMinor
		}
		if out.AmountMinor > p.Amount || (out.AmountMinor < p.Amount && (len(lines) != 1 || lines[0].PriceID != "")) {
			return out, ErrOperation
		}
		out.Status = "charged"
		if status == "captured" && captured == out.AmountMinor && prior.Valid && fulfilled == prior {
			out.ChargeID = &prior.UUID
			return out, nil
		}
	} else {
		out.Status = "released"
		if status == "released" {
			return out, nil
		}
	}
	if status != "held" || fulfilled.Valid {
		return out, ErrConflict
	}
	if action == ledger.Capture {
		// Earlier reservations may predate the order precision check.
		// They can still be released, but must not become receivables.
		if err := p.checkPostpaidPrecision(); err != nil {
			return out, err
		}
		var requested ledger.Strategy
		if decision.Explicit {
			requested = ledger.Postpaid
		}
		d, err := loadDecision(ctx, tx, &p, requested)
		if err != nil {
			return out, err
		}
		if d.Strategy != ledger.Postpaid {
			return out, ErrChoice
		}
	}
	result, err := r.Book.ApplyHoldTx(ctx, tx, ledger.HoldCommand{Partition: p.Partition, Strategy: ledger.Postpaid,
		Action: action, HoldID: hold, Amount: out.AmountMinor, ActorType: c.ActorType, ActorID: c.ActorID,
		IdempotencyKey: "postpaid-close:" + c.ID.String(), Reason: "Postpaid order " + c.Action, ExternalReference: c.OrderID.String()})
	if err != nil || action == ledger.Release {
		return out, err
	}
	policy, err := postpaid.CheckCapturedTx(ctx, tx, p.Partition, r.Check)
	if err != nil {
		return out, err
	}
	// Never substitute new payment terms on an existing reservation.
	if decision.Approval == nil || policy.Version != decision.Approval.Version {
		return out, ErrConflict
	}
	charge := result.ChargeID
	out.ChargeID = &charge
	tag, err := tx.Exec(ctx, `UPDATE billing_route_attempts SET status='charged',charge_id=$3
 WHERE application_id=$1 AND id=$2 AND status='pending'`, c.ApplicationID, c.ID, charge)
	if err != nil {
		return out, err
	}
	if tag.RowsAffected() != 1 {
		return out, ErrConflict
	}
	return out, r.fulfill(ctx, tx, o, c.OrderID, charge)
}

func (r Router) fulfill(ctx context.Context, tx pgx.Tx, o lockedOrder, order, charge uuid.UUID) error {
	tag, err := tx.Exec(ctx, `UPDATE billing_orders SET fulfillment_source_id=$3
 WHERE application_id=$1 AND id=$2 AND fulfillment_source_id IS NULL`, o.ApplicationID, order, charge)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrConflict
	}
	for _, line := range o.lines {
		if line.PriceID != "" && len(line.CreditBalance) == 0 && (line.FulfillmentMode == "" || line.FulfillmentMode == "entitlement") {
			if err = r.grant(ctx, tx, o.purchase, line); err != nil {
				return err
			}
		}
	}
	return nil
}
