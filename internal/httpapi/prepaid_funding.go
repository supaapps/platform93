package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/billingorder"
	"github.com/supaapps/platform93/internal/kernel"
	"github.com/supaapps/platform93/internal/ledger"
)

type creditBalance struct {
	Denomination ledger.Denomination `json:"denomination"`
	Unit         string              `json:"unit"`
	Precision    *int                `json:"precision"`
	Amount       string              `json:"amount"`
}

func (q creditBalance) valid() bool {
	return q.Precision != nil && ledger.ValidateQuantity(q.Denomination, q.Unit, *q.Precision, q.Amount) == nil
}

func (q creditBalance) account(p ledger.Partition) ledger.PrepaidAccount {
	p.Unit = q.Unit
	return ledger.PrepaidAccount{Partition: p, Denomination: q.Denomination, Precision: *q.Precision}
}

// Configure only the unit and account at checkout; no lot exists until settlement.
func (s *Server) prepareRecharge(ctx context.Context, tx pgx.Tx, app, order string) error {
	var p ledger.Partition
	var q creditBalance
	err := tx.QueryRow(ctx, `SELECT b.application_id,b.merchant_id,b.subject_type,b.subject_id,s.lines#>'{0,credit_balance}'
 FROM billing_orders o JOIN billing_snapshots s ON s.application_id=o.application_id AND s.id=o.snapshot_id
 JOIN billing_profiles b ON b.application_id=s.application_id AND b.id=s.profile_id AND b.merchant_id=(s.seller->>'merchant_id')::uuid
 WHERE o.application_id=$1 AND o.id=$2 AND o.purpose='recharge' AND 'prepaid'=ANY(b.permitted_strategies)`, app, order).Scan(&p.ApplicationID, &p.MerchantID, &p.SubjectType, &p.SubjectID, &q)
	if err != nil {
		return err
	}
	if !q.valid() {
		return ledger.ErrInvalid
	}
	return (ledger.Service{App: s.app}).ConfigurePrepaidTx(ctx, tx, q.account(p))
}

type stripeReceiptType struct{}

func bindRechargeIntent(ctx context.Context, tx pgx.Tx, app, connection, checkout, intent string) error {
	tag, err := tx.Exec(ctx, `UPDATE checkout_sessions SET recharge_intent_id=$4
 WHERE application_id=$1 AND provider_connection_id=$2 AND id=$3
 AND (recharge_intent_id IS NULL OR recharge_intent_id=$4)`, app, connection, checkout, intent)
	if uniqueConstraint(err, "recharge_intent") || err == nil && tag.RowsAffected() != 1 {
		return errStripeAssociation
	}
	return err
}

// The payment upsert and order lock serialize different receipts for the same
// payment or attempt. Never re-read the catalog to determine the lot quantity.
func (s *Server) settlePayment(ctx context.Context, tx pgx.Tx, app, connection, checkout, payment, intent string, object map[string]any) error {
	var p ledger.Partition
	var q creditBalance
	var order, attempt uuid.UUID
	var reference string
	var eligible, fulfilled bool
	err := tx.QueryRow(ctx, `SELECT o.id,a.id,s.application_id,(s.seller->>'merchant_id')::uuid,s.subject_type,s.subject_id,
 s.lines#>'{0,credit_balance}',s.external_reference,o.fulfillment_source_id IS NOT NULL,
 (pay.status='succeeded' AND pay.provider_payment_id=$5 AND pay.external_reference=s.external_reference
 AND pay.currency=s.currency AND pay.amount_received_minor=pay.amount_minor AND s.total_minor>0
 AND (pay.amount_minor=s.total_minor OR (o.policy_snapshot->>'automatic_tax'='true' AND pay.amount_minor>s.total_minor))
 AND EXISTS(SELECT FROM billing_customers b WHERE b.application_id=s.application_id AND b.id=pay.billing_customer_id
 AND b.subject_type=s.subject_type AND b.subject_id=s.subject_id AND b.provider_connection_id=a.provider_connection_id AND b.provider_customer_id=pay.provider_customer_id))
 FROM checkout_sessions a JOIN billing_orders o ON o.application_id=a.application_id AND o.id=a.order_id
 JOIN billing_snapshots s ON s.application_id=o.application_id AND s.id=o.snapshot_id
 JOIN payments pay ON pay.application_id=a.application_id AND pay.provider_connection_id=a.provider_connection_id AND pay.checkout_session_id=a.id
 WHERE a.application_id=$1 AND a.provider_connection_id=$2 AND a.id=$3 AND pay.id=$4 AND o.purpose='recharge'
 FOR UPDATE OF o`, app, connection, checkout, payment, intent).Scan(&order, &attempt, &p.ApplicationID, &p.MerchantID, &p.SubjectType, &p.SubjectID, &q, &reference, &fulfilled, &eligible)
	if errors.Is(err, pgx.ErrNoRows) {
		_, err = billingorder.Observe(ctx, tx, app, connection, checkout, true, intent, "")
		return err
	}
	if err != nil {
		return err
	}
	method := stringValue(object["capture_method"])
	event, _ := ctx.Value(stripeReceiptType{}).(string)
	// Reject fractional or inexact minor units before funding.
	for _, field := range []string{"amount", "amount_received"} {
		if value, ok := object[field].(float64); ok && (value != float64(int64(value)) || value > 1<<53-1) {
			return errStripeAssociation
		}
	}
	if !eligible || !q.valid() || metadataString(object, "platform93_external_reference") != reference ||
		stripeObjectID(object["customer"]) == "" || len(stringValue(object["currency"])) != 3 ||
		(event != "" && event != "payment_intent.succeeded") || (method != "automatic" && method != "automatic_async") {
		return errStripeAssociation
	}
	if charge := stripeObjectID(object["latest_charge"]); charge != "" {
		tag, err := tx.Exec(ctx, `UPDATE payments SET funding_charge_id=$3 WHERE application_id=$1 AND id=$2 AND (funding_charge_id IS NULL OR funding_charge_id=$3)`, app, payment, charge)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return errStripeAssociation
		}
	}
	if fulfilled {
		_, err = billingorder.Observe(ctx, tx, app, connection, checkout, true, intent, "")
		if errors.Is(err, billingorder.ErrConflict) {
			return errStripeAssociation
		}
		return err
	}
	if err = bindRechargeIntent(ctx, tx, app, connection, checkout, intent); err != nil {
		return err
	}
	entry, err := (ledger.Service{App: s.app}).ApplyPrepaidTx(ctx, tx, ledger.PrepaidCommand{
		Account: q.account(p), Action: ledger.Purchased, Amount: q.Amount, OrderID: order, AttemptID: attempt,
		IdempotencyKey: "recharge:" + order.String(), ActorType: "provider", ActorID: connection, Reason: "Confirmed automatic payment", ExternalReference: reference,
	})
	if err != nil {
		return err
	}
	_, err = billingorder.Observe(ctx, tx, app, connection, checkout, true, intent, entry.String())
	if err != nil {
		return err
	}
	return s.priorReturns(ctx, tx, app, connection, intent)
}

func requireBalanceAdjustment(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requireApplicationPermission(w, r, "billing/adjust") {
			next.ServeHTTP(w, r)
		}
	})
}

func (s *Server) adjustBalance(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Merchant    uuid.UUID            `json:"merchant_id"`
		SubjectType string               `json:"subject_type"`
		Subject     uuid.UUID            `json:"subject_id"`
		Credit      creditBalance        `json:"credit_balance"`
		Source      ledger.PrepaidAction `json:"source"`
		Reason      string               `json:"reason"`
		Reference   string               `json:"external_reference"`
		Expires     *time.Time           `json:"expires_at"`
	}
	if strings.TrimSpace(r.Header.Get("Idempotency-Key")) == "" {
		kernel.WriteProblem(w, r, 400, "invalid_idempotency_key", "A balance adjustment requires an Idempotency-Key.")
		return
	}
	if !kernel.DecodeJSON(w, r, &in) {
		return
	}
	app, err := applicationID(r)
	in.Reason = strings.TrimSpace(in.Reason)
	if err != nil || !in.Credit.valid() || (in.Source != ledger.Adjusted && in.Source != ledger.Promotional) || in.Reason == "" || len(in.Reason) > 500 || strings.TrimSpace(in.Reference) == "" || len(in.Reference) > 255 || in.Expires != nil && (in.Source != ledger.Promotional || in.Expires.IsZero()) {
		kernel.WriteProblem(w, r, 422, "invalid_adjustment", "Provide a positive quantity, adjustment source, reason and reference. Only promotional credit can expire.")
		return
	}
	book := ledger.Service{App: s.app}
	c := ledger.PrepaidCommand{Account: in.Credit.account(ledger.Partition{ApplicationID: app, MerchantID: in.Merchant, SubjectType: in.SubjectType, SubjectID: in.Subject}),
		Action: in.Source, Amount: in.Credit.Amount, ActorType: actor(r).Type, ActorID: actor(r).ID, Reason: in.Reason, ExternalReference: in.Reference, IdempotencyKey: "adjust:" + checkoutRequestKey(r)}
	if in.Expires != nil {
		c.ExpiresAt = *in.Expires
	}
	var entry uuid.UUID
	ctx := r.Context()
	err = pgx.BeginFunc(ctx, s.app.DB, func(tx pgx.Tx) error {
		if err := book.ConfigurePrepaidTx(ctx, tx, c.Account); err != nil {
			return err
		}
		id, err := book.ApplyPrepaidTx(ctx, tx, c)
		if err != nil {
			return err
		}
		entry = id
		changes, _ := json.Marshal(in)
		// Use the journal ID as the audit ID so a replay after HTTP cache expiry
		// is still one adjustment with exactly one audit record.
		tag, err := tx.Exec(ctx, `INSERT INTO audit_records(id,organization_id,application_id,actor_type,actor_id,action,target_type,target_id,reason,request_id,changes)
 SELECT $1,organization_id,id,$3,$4,'billing.balance.adjusted','ledger_entry',$1,$5,$6,$7
 FROM applications WHERE id=$2 ON CONFLICT(id) DO NOTHING`, entry, app, c.ActorType, c.ActorID, in.Reason, kernel.RequestID(ctx), changes)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			var exists bool
			return tx.QueryRow(ctx, `SELECT true FROM audit_records WHERE id=$1 AND application_id=$2 AND action='billing.balance.adjusted'`, entry, app).Scan(&exists)
		}
		return nil
	})
	switch {
	case errors.Is(err, ledger.ErrConflict):
		kernel.WriteProblem(w, r, 409, "adjustment_conflict", "The adjustment key was already used.")
	case errors.Is(err, ledger.ErrInvalid), errors.Is(err, ledger.ErrUnbound), errors.Is(err, ledger.ErrPrepaidAccount):
		kernel.WriteProblem(w, r, 422, "invalid_adjustment", "Check the bound seller, subject, unit, quantity and expiry.")
	case err != nil:
		billingUnavailable(w, r)
	default:
		kernel.WriteJSON(w, 201, map[string]any{"entry_id": entry})
	}
}
