package httpapi

import (
	"context"
	"errors"
	"regexp"

	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/kernel"
)

var paymentIntentID = regexp.MustCompile("^pi_[a-zA-Z0-9_]+$")

type holdChecks struct {
	ready, partial, eligible bool
	minimum                  int64
}

func (op *paymentOperation) lockHold(ctx context.Context, tx pgx.Tx, checks *holdChecks) error {
	err := tx.QueryRow(ctx, `SELECT p.provider_connection_id,p.provider_payment_id,p.provider_customer_id,
 p.authorization_snapshot_id,c.id,p.currency,p.authorized_minor,p.capturable_minor,pc.secret_ciphertext,pc.api_version,
 c.subject_type,c.subject_id,coalesce(price.product_id::text,''),coalesce(c.price_id::text,''),
 coalesce(p.status='requires_capture' AND p.captured_minor=0 AND p.amount_received_minor=0
 AND ($3='release' OR o.settled_attempt_id IS NULL)
 AND p.capture_before>clock_timestamp() AND p.capturable_minor BETWEEN 1 AND p.authorized_minor,false),
 coalesce((o.policy_snapshot->>'allow_partial_capture')::boolean,false),
 coalesce(c.price_id IS NOT NULL AND c.status IN ('open','completed') AND public.eligible_entitlement_line(s.lines,c.price_id)
 AND s.lines#>>'{0,product_id}'=price.product_id::text,false),
 CASE WHEN c.custom_attempt_id IS NOT NULL THEN (o.policy_snapshot->>'minimum_capture_minor')::bigint ELSE 1 END
 FROM payments p
 JOIN applications app ON app.id=p.application_id AND app.deleted_at IS NULL
 JOIN provider_connections pc ON pc.id=p.provider_connection_id AND pc.provider='stripe' AND pc.status='active'
 AND (pc.application_id=app.id OR (pc.application_id IS NULL AND pc.inheritable
 AND (pc.organization_id IS NULL OR pc.organization_id=app.organization_id)))
 JOIN checkout_sessions c ON c.application_id=p.application_id AND c.id=p.checkout_session_id
 AND c.provider_connection_id=pc.id AND c.manual_intent_id=p.provider_payment_id
 LEFT JOIN prices price ON price.application_id=c.application_id AND price.id=c.price_id AND price.capture_method='manual'
 JOIN billing_orders o ON o.application_id=c.application_id AND o.id=c.order_id AND o.strategy='direct'
 AND o.purpose='purchase' AND o.snapshot_id=p.authorization_snapshot_id AND o.policy_snapshot->>'capture_method'='manual'
 JOIN billing_snapshots s ON s.application_id=p.application_id AND s.id=o.snapshot_id
 AND ((s.source_type='checkout' AND price.id IS NOT NULL) OR
 (s.source_type='order' AND c.custom_attempt_id IS NOT NULL AND c.custom_customer_id=p.provider_customer_id
 AND c.status='completed' AND o.policy_snapshot->>'source'='custom_checkout'))
 AND NOT (s.lines->0 ? 'credit_balance')
 AND ($3='release' OR EXISTS(SELECT FROM billing_profiles profile WHERE profile.application_id=s.application_id
 AND profile.id=s.profile_id AND profile.merchant_id=(s.seller->>'merchant_id')::uuid))
 AND ($3='release' OR NOT EXISTS(SELECT FROM jsonb_array_elements(s.lines) item WHERE item ? 'credit_balance' OR item->>'fulfillment_mode'='credit_balance'))
 AND (s.subject_type,s.subject_id)=(c.subject_type,c.subject_id) AND s.currency=p.currency AND s.total_minor=p.authorized_minor
 JOIN billing_customers b ON b.application_id=p.application_id AND b.id=p.billing_customer_id
 AND b.provider_connection_id=pc.id AND b.provider_customer_id=p.provider_customer_id
 AND (b.subject_type,b.subject_id)=(c.subject_type,c.subject_id)
 WHERE p.application_id=$1 AND p.id=$2 AND p.payment_method_type='card' AND p.amount_minor=p.authorized_minor
 AND ((c.subject_type='user' AND EXISTS(SELECT FROM users WHERE application_id=$1 AND id=c.subject_id AND status='active'))
 OR (c.subject_type='workspace' AND EXISTS(SELECT FROM workspaces WHERE application_id=$1 AND id=c.subject_id
 AND deleted_at IS NULL AND NOT billing_review_required))) FOR UPDATE OF c,p`, op.app, op.payment, op.action).Scan(
		&op.connection, &op.intent, &op.customer, &op.snapshot, &op.checkout, &op.currency, &op.initial, &op.available, &op.cipher, &op.version,
		&op.subjectType, &op.subjectID, &op.productID, &op.priceID, &checks.ready, &checks.partial, &checks.eligible, &checks.minimum)
	if errors.Is(err, pgx.ErrNoRows) {
		return errHoldMissing
	}
	if err != nil {
		return err
	}
	if !paymentIntentID.MatchString(op.intent) || op.customer == "" {
		return errDecisionConflict
	}
	return nil
}

// One permanent decision per authorization, not per endpoint. The short lease
// protects I/O without holding a database transaction across provider calls.
func (op *paymentOperation) reserve(ctx context.Context, tx pgx.Tx, a kernel.Actor, key string, hash []byte, in paymentDecision) error {
	var checks holdChecks
	if err := op.lockHold(ctx, tx, &checks); err != nil {
		return err
	}
	var matches, busy bool
	err := tx.QueryRow(ctx, `SELECT id,amount_minor,completed_at IS NOT NULL,dispatched_at IS NOT NULL,lease_until>clock_timestamp(),
 actor_type=$3 AND actor_id=$4 AND request_key=$5 AND request_hash=$6 AND action=$7
 AND provider_connection_id=$8 AND provider_payment_id=$9 AND provider_customer_id=$10
 AND snapshot_id=$11 AND currency=$12 AND initial_minor=$13 AND fulfill_entitlement=$14
 FROM payment_operations WHERE application_id=$1 AND payment_id=$2 FOR UPDATE`, op.app, op.payment, a.Type, a.ID, key, hash, op.action,
		op.connection, op.intent, op.customer, op.snapshot, op.currency, op.initial, op.fulfill).Scan(&op.id, &op.amount, &op.complete, &op.dispatched, &busy, &matches)
	if err == nil {
		if !matches || !op.complete && busy {
			return errDecisionConflict
		}
		if op.complete {
			return nil
		}
		return tx.QueryRow(ctx, `UPDATE payment_operations SET lease_until=clock_timestamp()+interval '1 minute'
 WHERE application_id=$1 AND id=$2 RETURNING lease_until`, op.app, op.id).Scan(&op.lease)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if !checks.ready || in.Currency != nil && *in.Currency != op.currency || op.fulfill && !checks.eligible {
		return errDecisionConflict
	}
	if op.action == "capture" {
		op.amount = op.initial
		if in.Amount != 0 {
			op.amount = int64(in.Amount)
		}
		if op.amount < checks.minimum || op.amount > op.available || op.amount < op.initial && !checks.partial {
			return errDecisionConflict
		}
	}
	if op.id == "" {
		op.id = kernel.NewID().String()
	}
	err = tx.QueryRow(ctx, `INSERT INTO payment_operations(id,application_id,payment_id,actor_type,actor_id,request_key,request_hash,
 action,reason,currency,initial_minor,amount_minor,fulfill_entitlement,provider_connection_id,provider_payment_id,provider_customer_id,snapshot_id,lease_until)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,clock_timestamp()+interval '1 minute')
 ON CONFLICT DO NOTHING RETURNING lease_until`, op.id, op.app, op.payment, a.Type, a.ID, key, hash, op.action, in.Reason, op.currency, op.initial, op.amount, op.fulfill, op.connection, op.intent, op.customer, op.snapshot).Scan(&op.lease)
	if errors.Is(err, pgx.ErrNoRows) {
		return errDecisionConflict
	}
	return err
}

// Shared by signed receipts and synchronous reconciliation. A mismatched
// terminal observation is not confirmation of our decision.
func completePaymentOperation(ctx context.Context, tx pgx.Tx, app, payment string) error {
	_, err := tx.Exec(ctx, `UPDATE payment_operations d SET completed_at=clock_timestamp() FROM payments p
 WHERE d.application_id=$1 AND d.payment_id=$2 AND d.dispatched_at IS NOT NULL AND d.completed_at IS NULL
 AND p.application_id=d.application_id AND p.id=d.payment_id AND p.provider_connection_id=d.provider_connection_id
 AND p.provider_payment_id=d.provider_payment_id AND p.provider_customer_id=d.provider_customer_id
 AND p.authorization_snapshot_id=d.snapshot_id AND p.currency=d.currency AND p.authorized_minor=d.initial_minor
 AND p.captured_minor=d.amount_minor AND p.capturable_minor=0
 AND ((d.action='capture' AND p.status='succeeded') OR (d.action='release' AND p.status='canceled'))`, app, payment)
	return err
}
