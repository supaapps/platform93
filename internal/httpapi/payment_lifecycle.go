package httpapi

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/ledger"
)

// Serialize every source of observations on the payment, including signed
// receipts, provider replies and repair of payments predating the worker.
func (s *Server) paymentEvent(ctx context.Context, tx pgx.Tx, app, id, kind, reason string) error {
	var c ledger.Command
	var status string
	var deadline *time.Time
	var authorized, available int64
	var customerOK bool
	err := tx.QueryRow(ctx, `SELECT p.application_id,(s.seller->>'merchant_id')::uuid,s.subject_type,s.subject_id,p.currency,
 p.authorized_minor,p.capturable_minor,p.captured_minor,p.capture_before,p.status,o.id,c.id,
 coalesce(nullif(btrim(s.external_reference),''),p.id::text),
 EXISTS(SELECT FROM billing_customers b WHERE b.application_id=p.application_id AND b.id=p.billing_customer_id
 AND b.provider_connection_id=p.provider_connection_id AND b.provider_customer_id=p.provider_customer_id
 AND (b.subject_type,b.subject_id)=(s.subject_type,s.subject_id))
 FROM payments p JOIN billing_snapshots s ON s.application_id=p.application_id AND s.id=p.authorization_snapshot_id
 JOIN checkout_sessions c ON c.application_id=p.application_id AND c.id=p.checkout_session_id
 AND (c.subject_type,c.subject_id)=(s.subject_type,s.subject_id) AND c.provider_connection_id=p.provider_connection_id
 AND c.manual_intent_id=p.provider_payment_id
 JOIN billing_orders o ON o.application_id=p.application_id AND o.id=c.order_id AND o.snapshot_id=s.id
 AND o.strategy='direct' AND o.policy_snapshot->>'capture_method'='manual'
 WHERE p.application_id=$1 AND p.id=$2 AND p.payment_method_type='card' AND s.currency=p.currency
 AND s.total_minor=p.authorized_minor FOR UPDATE OF p`, app, id).Scan(&c.ApplicationID, &c.MerchantID, &c.SubjectType, &c.SubjectID, &c.Unit,
		&authorized, &available, &c.Amount, &deadline, &status, &c.OrderID, &c.AttemptID, &c.ExternalReference, &customerOK)
	if err != nil {
		return err
	}
	if kind == "canceled" {
		kind = "authorization_released"
		if reason == "expired" {
			kind = "authorization_expired"
		}
	}
	if kind == "captured" {
		if status != "succeeded" || available != 0 || c.Amount <= 0 || c.Amount > authorized || !customerOK {
			return errStripeAssociation
		}
	} else if kind == "authorization_released" || kind == "authorization_expired" {
		if status != "canceled" || available != 0 || c.Amount != 0 {
			return errStripeAssociation
		}
	} else if status != "requires_capture" {
		return nil
	}
	eventType := "payment." + kind
	var exists bool
	if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM payment_lifecycle WHERE application_id=$1 AND payment_id=$2 AND event_type=$3)", app, id, eventType).Scan(&exists); err != nil || exists {
		return err
	}
	var entry *uuid.UUID
	if kind == "captured" {
		c.Kind = ledger.Payment
		c.ActorType, c.ActorID = "provider", id
		c.From, c.To = "stripe_clearing", "revenue"
		c.Reason, c.IdempotencyKey = "Confirmed card capture", "card-capture:"+id
		posted, err := (ledger.Service{App: s.app}).PostTx(ctx, tx, c)
		if err != nil {
			return err
		}
		entry = &posted
	}
	event, err := s.app.Emit(ctx, tx, &c.ApplicationID, eventType, "payment/"+id, map[string]string{"type": "system"},
		map[string]any{"payment_id": id, "merchant_id": c.MerchantID, "currency": c.Unit, "authorized_minor": authorized,
			"captured_minor": c.Amount, "capture_before": deadline, "reason": reason})
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO payment_lifecycle(application_id,payment_id,event_type,event_id,entry_id) VALUES($1,$2,$3,$4,$5)`, app, id, eventType, event, entry)
	return err
}

func (s *Server) observeCard(ctx context.Context, tx pgx.Tx, app, id string, a *cardAuthorization, obj map[string]any) error {
	switch obj["status"] {
	case "succeeded":
		return s.paymentEvent(ctx, tx, app, id, "captured", "provider_confirmed")
	case "canceled":
		reason := "canceled"
		canceled := unixTimeValue(obj["canceled_at"])
		if obj["cancellation_reason"] == "expired" || canceled != nil && a.deadline != nil && !canceled.Before(*a.deadline) {
			reason = "expired"
		}
		return s.paymentEvent(ctx, tx, app, id, "canceled", reason)
	case "requires_capture":
		if a.deadline == nil {
			if err := s.paymentEvent(ctx, tx, app, id, "action_required", "missing_cutoff"); err != nil {
				return err
			}
		}
		return s.paymentEvent(ctx, tx, app, id, "authorized", "provider_confirmed")
	}
	return nil
}

// Non-terminal failure and action notifications cannot overwrite a hold.
func (s *Server) cardAttention(ctx context.Context, tx pgx.Tx, app, connection string, obj map[string]any) error {
	var payment string
	err := tx.QueryRow(ctx, `SELECT id FROM payments WHERE application_id=$1 AND provider_connection_id=$2
 AND provider_payment_id=$3 AND authorization_snapshot_id IS NOT NULL AND status='requires_capture'
 AND ($4::timestamptz IS NULL OR authorization_observed_at IS NULL OR $4>=authorization_observed_at)`, app, connection, obj["id"], ctx.Value(stripeObservationTime{})).Scan(&payment)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if obj["status"] == "requires_payment_method" {
		if err = s.paymentEvent(ctx, tx, app, payment, "capture_failed", "provider_failed"); err != nil {
			return err
		}
	}
	return s.paymentEvent(ctx, tx, app, payment, "action_required", "review_provider_state")
}
