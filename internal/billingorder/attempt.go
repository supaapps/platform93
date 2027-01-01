package billingorder

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/billingsnapshot"
	"github.com/supaapps/platform93/internal/ledger"
	"github.com/supaapps/platform93/internal/postpaid"
)

// Approval is supplied by a trusted payment track after authorizing the actor.
// ID is the stable retry key for this approval. A replacement must explicitly
// name both the denied predecessor and the newly approved strategy.
type Approval struct {
	ApplicationID, OrderID, ID, PreviousID uuid.UUID
	Strategy                               ledger.Strategy
	ActorType, ActorID                     string
	credit                                 *creditTrack
}

type Attempt struct {
	Status     string
	DenialCode string
	ChargeID   uuid.NullUUID
}

// CollectTx is for backend orders only. Commit a pending direct attempt before
// provider I/O; never dispatch again on replay. Local charges are atomic with
// the attempt. A capacity denial after order creation is a durable result:
// commit it and return DenialCode. The caller must roll back on error.
func (r Router) CollectTx(ctx context.Context, tx pgx.Tx, a Approval) (result Attempt, replay bool, err error) {
	o, err := lockOrder(ctx, tx, a)
	if err != nil {
		return result, false, err
	}
	return r.startTx(ctx, tx, a, o, false)
}

type lockedOrder struct {
	purchase
	initial   Decision
	lines     []billingsnapshot.Line
	fulfilled uuid.NullUUID
}

func lockOrder(ctx context.Context, tx pgx.Tx, a Approval) (lockedOrder, error) {
	var o lockedOrder
	var paymentOnly bool
	if a.ID == uuid.Nil || a.Strategy == "" || strings.TrimSpace(a.ActorID) == "" || strings.TrimSpace(a.ActorType) == "" {
		return o, ErrChoice
	}
	err := tx.QueryRow(ctx, `SELECT o.application_id,s.subject_type,s.subject_id,(s.seller->>'merchant_id')::uuid,s.currency,s.total_minor,
 s.lines,o.routing_snapshot,o.fulfillment_source_id,
 o.policy_snapshot->>'source' IS NOT DISTINCT FROM 'custom_checkout'
 FROM billing_orders o JOIN billing_snapshots s ON s.application_id=o.application_id AND s.id=o.snapshot_id
 WHERE o.application_id=$1 AND o.id=$2 AND s.source_type='order' AND o.routing_snapshot IS NOT NULL
 AND o.settled_attempt_id IS NULL FOR UPDATE OF o`, a.ApplicationID, a.OrderID).
		Scan(&o.ApplicationID, &o.SubjectType, &o.SubjectID, &o.MerchantID, &o.Unit, &o.Amount, &o.lines, &o.initial, &o.fulfilled, &paymentOnly)
	if err == nil {
		if paymentOnly && (a.PreviousID != uuid.Nil || a.Strategy != Direct) {
			return o, ErrChoice
		}
		if len(o.lines) == 0 {
			return o, ErrUnavailable
		}
		o.Precision = o.lines[0].CurrencyExponent
	}
	return o, err
}

func (r Router) startTx(ctx context.Context, tx pgx.Tx, a Approval, o lockedOrder, reserve bool) (result Attempt, replay bool, err error) {
	p, initial := o.purchase, o.initial
	var same bool
	previous := uuid.NullUUID{UUID: a.PreviousID, Valid: a.PreviousID != uuid.Nil}
	err = tx.QueryRow(ctx, `SELECT status,coalesce(denial_code,''),charge_id,order_id=$3 AND strategy=$4 AND previous_id IS NOT DISTINCT FROM $5::uuid
 AND actor_type=$6 AND actor_id=$7 AND reserve_requested=$8 FROM billing_route_attempts WHERE application_id=$1 AND id=$2`,
		a.ApplicationID, a.ID, a.OrderID, a.Strategy, previous, a.ActorType, a.ActorID, reserve).Scan(&result.Status, &result.DenialCode, &result.ChargeID, &same)
	if err == nil {
		if !same {
			return Attempt{}, false, ErrConflict
		}
		return result, true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return result, false, err
	}
	if o.fulfilled.Valid {
		return result, false, ErrConflict
	}
	var predecessor uuid.UUID
	var status string
	err = tx.QueryRow(ctx, `SELECT a.id,a.status FROM billing_route_attempts a WHERE a.application_id=$1 AND a.order_id=$2
 AND NOT EXISTS(SELECT FROM billing_route_attempts n WHERE n.application_id=a.application_id AND n.order_id=a.order_id AND n.previous_id=a.id)
 FOR UPDATE`, a.ApplicationID, a.OrderID).Scan(&predecessor, &status)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return result, false, err
	}
	if predecessor != a.PreviousID || (previous.Valid && status != "denied") {
		return result, false, ErrConflict
	}
	requested := a.Strategy
	if !previous.Valid {
		if initial.Strategy != a.Strategy {
			return result, false, ErrChoice
		}
		if !initial.Explicit {
			requested = ""
		}
	}
	if err = a.checkReservation(ctx, tx); err != nil {
		return result, false, err
	}
	if a.credit != nil && a.credit.Action == "release" {
		_, err = a.credit.post(ctx, tx, r.Book, p.prepaid(), "", a.ID)
		return result, false, err
	}
	d, err := loadDecision(ctx, tx, &p, requested)
	if err != nil {
		return result, false, err
	}
	if d.Strategy != a.Strategy || p.Amount <= 0 {
		return result, false, ErrChoice
	}
	var hold uuid.NullUUID
	var charge uuid.UUID
	if a.credit != nil {
		// Held funds are no longer available for a new debit. Capture uses
		// the original allocation; never reselect lots or top up a shortfall.
		charge, err = a.credit.post(ctx, tx, r.Book, p.prepaid(), p.decimalAmount(), a.ID)
		if err != nil || a.credit.Action == "reserve" {
			return result, false, err
		}
	} else {
		d, err = r.checkCapacity(ctx, tx, p, d)
		if err == nil && reserve {
			hold, err = r.reservePostpaid(ctx, tx, p, a)
		} else if err == nil && d.Strategy != Direct {
			charge, err = r.charge(ctx, tx, p, a)
		}
	}
	switch {
	case errors.Is(err, ledger.ErrCapacity):
		result.Status, result.DenialCode = "denied", "insufficient_balance"
	case errors.Is(err, postpaid.ErrLimit):
		result.Status, result.DenialCode = "denied", "credit_limit_exceeded"
	case err != nil:
		return result, false, err
	case d.Strategy == Direct || reserve:
		result.Status = "pending"
	default:
		result.Status = "charged"
		result.ChargeID = uuid.NullUUID{UUID: charge, Valid: true}
	}
	_, err = tx.Exec(ctx, `INSERT INTO billing_route_attempts
 (application_id,order_id,id,previous_id,strategy,decision,actor_type,actor_id,status,charge_id,denial_code,reserve_requested,hold_id)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,nullif($11,''),$12,$13)`, a.ApplicationID, a.OrderID, a.ID, previous, d.Strategy, d, a.ActorType, a.ActorID, result.Status, result.ChargeID, result.DenialCode, reserve, hold)
	if err == nil && d.Strategy == ledger.Postpaid && result.Status == "charged" {
		err = r.fulfill(ctx, tx, o, a.OrderID, charge)
	}
	return result, false, err
}

func (p purchase) decimalAmount() string {
	amount := fmt.Sprintf("%0*d", p.Precision+1, p.Amount)
	if p.Precision > 0 {
		i := len(amount) - p.Precision
		amount = amount[:i] + "." + amount[i:]
	}
	return amount
}

func (r Router) charge(ctx context.Context, tx pgx.Tx, p purchase, a Approval) (uuid.UUID, error) {
	key := "order:" + a.OrderID.String() + ":" + a.ID.String()
	switch a.Strategy {
	case ledger.Prepaid:
		return r.Book.ApplyPrepaidTx(ctx, tx, ledger.PrepaidCommand{Account: p.prepaid(), Action: ledger.Spend, Amount: p.decimalAmount(),
			ActorType: a.ActorType, ActorID: a.ActorID, IdempotencyKey: key, OrderID: a.OrderID, AttemptID: a.ID,
			Reason: "Prepaid order charge", ExternalReference: a.OrderID.String()})
	case ledger.Postpaid:
		return r.Book.PostTx(ctx, tx, ledger.Command{Partition: p.Partition, Kind: ledger.Charge, Amount: p.Amount,
			From: "postpaid_available", To: "postpaid_receivable", ActorType: a.ActorType, ActorID: a.ActorID,
			IdempotencyKey: key, OrderID: a.OrderID, AttemptID: a.ID, Reason: "Postpaid order charge", ExternalReference: a.OrderID.String()})
	default:
		return uuid.Nil, ErrChoice
	}
}

// RecordDirectTx is a trusted adapter boundary, not a customer action.
// Report denied only with authoritative evidence of non-collection. Timeouts
// are uncertain; only a reconciler may close them with a verified result.
func RecordDirectTx(ctx context.Context, tx pgx.Tx, app, order, attempt uuid.UUID, status string, reconciled bool) error {
	if status != "denied" && status != "uncertain" && status != "charged" {
		return ErrConflict
	}
	tag, err := tx.Exec(ctx, `UPDATE billing_route_attempts SET status=$4
 WHERE application_id=$1 AND order_id=$2 AND id=$3 AND strategy='direct'
 AND (status='pending' OR (status='uncertain' AND $5))`, app, order, attempt, status, reconciled)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		var current string
		err = tx.QueryRow(ctx, "SELECT status FROM billing_route_attempts WHERE application_id=$1 AND order_id=$2 AND id=$3 AND strategy='direct'", app, order, attempt).Scan(&current)
		if err != nil {
			return err
		}
		if current != status {
			return ErrConflict
		}
	}
	return nil
}
