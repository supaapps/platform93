package billingorder

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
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
	if a.ID == uuid.Nil || a.Strategy == "" || strings.TrimSpace(a.ActorID) == "" || strings.TrimSpace(a.ActorType) == "" {
		return result, false, ErrChoice
	}
	p := purchase{Partition: ledger.Partition{ApplicationID: a.ApplicationID}}
	var initial Decision
	err = tx.QueryRow(ctx, `SELECT s.subject_type,s.subject_id,(s.seller->>'merchant_id')::uuid,s.currency,s.total_minor,
 (s.lines#>>'{0,currency_exponent}')::int,o.routing_snapshot
 FROM billing_orders o JOIN billing_snapshots s ON s.application_id=o.application_id AND s.id=o.snapshot_id
 WHERE o.application_id=$1 AND o.id=$2 AND s.source_type='order' AND o.routing_snapshot IS NOT NULL
 AND o.settled_attempt_id IS NULL AND o.fulfillment_source_id IS NULL FOR UPDATE OF o`, a.ApplicationID, a.OrderID).
		Scan(&p.SubjectType, &p.SubjectID, &p.MerchantID, &p.Unit, &p.Amount, &p.Precision, &initial)
	if err != nil {
		return result, false, err
	}
	var same bool
	previous := uuid.NullUUID{UUID: a.PreviousID, Valid: a.PreviousID != uuid.Nil}
	err = tx.QueryRow(ctx, `SELECT status,coalesce(denial_code,''),charge_id,order_id=$3 AND strategy=$4 AND previous_id IS NOT DISTINCT FROM $5::uuid
 AND actor_type=$6 AND actor_id=$7 FROM billing_route_attempts WHERE application_id=$1 AND id=$2`,
		a.ApplicationID, a.ID, a.OrderID, a.Strategy, previous, a.ActorType, a.ActorID).Scan(&result.Status, &result.DenialCode, &result.ChargeID, &same)
	if err == nil {
		if !same {
			return Attempt{}, false, ErrConflict
		}
		return result, true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return result, false, err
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
	d, err := loadDecision(ctx, tx, &p, requested)
	if err != nil {
		return result, false, err
	}
	if d.Strategy != a.Strategy || p.Amount <= 0 {
		return result, false, ErrChoice
	}
	d, err = r.checkCapacity(ctx, tx, p, d)
	var charge uuid.UUID
	if err == nil && d.Strategy != Direct {
		charge, err = r.charge(ctx, tx, p, a)
	}
	switch {
	case errors.Is(err, ledger.ErrCapacity):
		result.Status, result.DenialCode = "denied", "insufficient_balance"
	case errors.Is(err, postpaid.ErrLimit):
		result.Status, result.DenialCode = "denied", "credit_limit_exceeded"
	case err != nil:
		return result, false, err
	case d.Strategy == Direct:
		result.Status = "pending"
	default:
		result.Status = "charged"
		result.ChargeID = uuid.NullUUID{UUID: charge, Valid: true}
	}
	_, err = tx.Exec(ctx, `INSERT INTO billing_route_attempts
 (application_id,order_id,id,previous_id,strategy,decision,actor_type,actor_id,status,charge_id,denial_code)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,nullif($11,''))`, a.ApplicationID, a.OrderID, a.ID, previous, d.Strategy, d, a.ActorType, a.ActorID, result.Status, result.ChargeID, result.DenialCode)
	return result, false, err
}

func (r Router) charge(ctx context.Context, tx pgx.Tx, p purchase, a Approval) (uuid.UUID, error) {
	key := "order:" + a.OrderID.String() + ":" + a.ID.String()
	switch a.Strategy {
	case ledger.Prepaid:
		// The lot API takes a decimal string, never a float.
		amount := fmt.Sprintf("%0*d", p.Precision+1, p.Amount)
		if p.Precision > 0 {
			i := len(amount) - p.Precision
			amount = amount[:i] + "." + amount[i:]
		}
		return r.Book.ApplyPrepaidTx(ctx, tx, ledger.PrepaidCommand{Account: p.prepaid(), Action: ledger.Spend, Amount: amount,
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
