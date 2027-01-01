package ledger

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/kernel"
)

// Return identifies one provider object, or a request not yet acknowledged
// by the provider. A request reserves capacity but cannot post a cash return.
type Return struct {
	Application, Connection, Intent    string
	Kind, ProviderID, Status, Currency string
	RequestKey                         string
	Amount                             int64
}

type ReturnResult struct {
	Funding, Stale, ReconcileOnly bool
	Amount                        int64
}

type originalFunding struct {
	Partition
	payment, lot, order, attempt uuid.UUID
	received, quantity           int64
	currency                     string
}

// ReturnTx serializes the provider payment first, then the same profile that
// spends, holds and captures lock. No provider calls occur inside this lock.
func (s Service) ReturnTx(ctx context.Context, tx pgx.Tx, r Return) (ReturnResult, error) {
	var f originalFunding
	var out ReturnResult
	err := tx.QueryRow(ctx, `SELECT p.id,p.amount_received_minor,p.currency,e.id,e.order_id,e.attempt_id,e.amount,
 e.application_id,e.merchant_id,e.subject_type,e.subject_id,e.unit
 FROM payments p JOIN billing_orders o ON o.application_id=p.application_id AND o.settled_connection_id=p.provider_connection_id
 AND o.provider_intent_id=p.provider_payment_id AND o.settled_attempt_id=p.checkout_session_id AND o.purpose='recharge'
 JOIN billing_ledger_entries e ON e.application_id=o.application_id AND e.id=o.fulfillment_source_id
 WHERE p.application_id=$1 AND p.provider_connection_id=$2 AND p.provider_payment_id=$3 AND p.status='succeeded'
 AND e.kind='prepaid_credit' AND e.from_account='purchased' FOR UPDATE OF p`, r.Application, r.Connection, r.Intent).
		Scan(&f.payment, &f.received, &f.currency, &f.lot, &f.order, &f.attempt, &f.quantity, &f.ApplicationID, &f.MerchantID, &f.SubjectType, &f.SubjectID, &f.Unit)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	out.Funding = true
	request := r.ProviderID == ""
	if f.currency != r.Currency || f.received <= 0 || (r.Kind != "refund" && r.Kind != "chargeback") || (request && (r.RequestKey == "" || r.Kind != "refund")) {
		return out, ErrInvalid
	}
	var profile uuid.UUID
	err = tx.QueryRow(ctx, `SELECT id FROM billing_profiles WHERE application_id=$1 AND merchant_id=$2 AND subject_type=$3 AND subject_id=$4 FOR UPDATE`, f.ApplicationID, f.MerchantID, f.SubjectType, f.SubjectID).Scan(&profile)
	if err != nil {
		return out, err
	}

	var id uuid.UUID
	var state, provider, status string
	var retryable bool
	var atoms int64
	err = tx.QueryRow(ctx, `SELECT id,state,coalesce(provider_id,''),status,amount_minor,atoms,
 created_at>clock_timestamp()-interval '23 hours' FROM billing_prepaid_returns
 WHERE application_id=$1 AND lot_id=$2 AND kind=$3 AND (provider_id=$4 OR request_key=nullif($5,'')) FOR UPDATE`,
		f.ApplicationID, f.lot, r.Kind, r.ProviderID, r.RequestKey).Scan(&id, &state, &provider, &status, &out.Amount, &atoms, &retryable)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		var remaining, unclaimed, available int64
		// Numeric multiplication avoids overflow. Round up fractional atoms
		// conservatively; the final return takes only the remaining principal.
		err = tx.QueryRow(ctx, `SELECT greatest(0,$2::numeric-coalesce(sum(amount_minor),0))::bigint,
 greatest(0,$3::numeric-coalesce(sum(atoms),0))::bigint,
 coalesce((SELECT available FROM prepaid_available($4,$5,$6,$7,$8,clock_timestamp()) WHERE lot_id=$1),0)
 FROM billing_prepaid_returns WHERE lot_id=$1 AND state<>'released'`, f.lot, f.received, f.quantity, f.ApplicationID, f.MerchantID, f.SubjectType, f.SubjectID, f.Unit).Scan(&remaining, &unclaimed, &available)
		if err != nil {
			return out, err
		}
		if request && r.Amount == 0 {
			r.Amount = remaining
		}
		if r.Amount <= 0 {
			return out, ErrInvalid
		}
		out.Amount = r.Amount
		atoms = unclaimed
		if r.Amount < remaining {
			err = tx.QueryRow(ctx, `SELECT least($1::bigint,div($2::numeric*$3::numeric+$4::numeric-1,$4::numeric))::bigint`, unclaimed, f.quantity, r.Amount, f.received).Scan(&atoms)
			if err != nil {
				return out, err
			}
		}
		state = "held"
		if r.Amount > remaining || atoms > available || atoms == 0 {
			if request {
				return out, ErrCapacity
			}
			state = "review"
		}
		id = kernel.NewID()
		_, err = tx.Exec(ctx, `INSERT INTO billing_prepaid_returns(id,application_id,lot_id,payment_id,provider_connection_id,provider_payment_id,kind,provider_id,request_key,amount_minor,atoms,state,status)
 VALUES($1,$2,$3,$4,$5,$6,$7,nullif($8,''),nullif($9,''),$10,$11,$12,$13)`, id, f.ApplicationID, f.lot, f.payment, r.Connection, r.Intent, r.Kind, r.ProviderID, r.RequestKey, r.Amount, atoms, state, r.Status)
		if err != nil {
			return out, err
		}
	case err != nil:
		return out, err
	default:
		if (out.Amount != r.Amount && !(request && r.Amount == 0)) || (provider != "" && provider != r.ProviderID) {
			return out, ErrConflict
		}
		if request {
			// Do not resubmit ambiguous requests past provider key retention.
			if state != "held" {
				return out, ErrConflict
			}
			out.ReconcileOnly = !retryable
			return out, nil
		}
		if state == "released" || (state == "posted" && !r.released()) || (status == r.Status && provider != "") {
			out.Stale = true
			return out, nil
		}
	}
	if request {
		return out, nil
	}
	previous := state
	switch {
	case r.released():
		state = "released"
	case state != "review" && (r.Kind == "refund" && r.Status == "succeeded" || r.Kind == "chargeback" && r.Status == "lost"):
		state = "posted"
	}
	_, err = tx.Exec(ctx, `UPDATE billing_prepaid_returns SET provider_id=$2,status=$3,state=$4,updated_at=clock_timestamp() WHERE id=$1`, id, r.ProviderID, r.Status, state)
	if err != nil {
		return out, err
	}
	c := Command{Partition: f.Partition, returnID: id, ActorType: "provider", ActorID: r.Connection, ExternalReference: r.ProviderID, Reason: "Prepaid " + r.Kind + ": " + r.Status}
	switch {
	case state == "posted":
		c.Kind, c.From, c.To, c.Amount = OriginalPaymentRefund, "customer", r.Kind, atoms
		c.OrderID, c.AttemptID = f.order, f.attempt
		c.IdempotencyKey = "return:" + id.String()
	case previous == "posted" && state == "released":
		c.Kind = Reversal
		c.IdempotencyKey = "reinstate:" + id.String()
		err = tx.QueryRow(ctx, `SELECT e.id FROM billing_prepaid_returns r JOIN billing_ledger_entries e
 ON e.application_id=r.application_id AND (e.return_id=r.id OR e.id=r.legacy_entry_id)
 WHERE r.id=$1 AND e.kind='original_payment_refund'`, id).Scan(&c.OriginalID)
		if err != nil {
			return out, err
		}
	default:
		return out, nil
	}
	_, err = s.PostTx(ctx, tx, c)
	return out, err
}

func (r Return) released() bool {
	if r.Kind == "refund" {
		return r.Status == "failed" || r.Status == "canceled"
	}
	return r.Status == "won" || r.Status == "warning_closed" || r.Status == "prevented"
}
