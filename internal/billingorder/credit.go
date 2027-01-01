package billingorder

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/kernel"
	"github.com/supaapps/platform93/internal/ledger"
)

// CreditOperation targets either immutable order terms or a named service.
// The caller owns authorization, receipt serialization and the transaction.
type CreditOperation struct {
	Action                                   string
	ApplicationID, ClientID, OrderID, HoldID uuid.UUID
	Service                                  ledger.PrepaidAccount
	Amount, Reason, Reference, Key           string
	TTL                                      time.Duration
}

type CreditReceipt struct {
	Status    string     `json:"status"`
	Unit      string     `json:"unit"`
	Precision int        `json:"precision"`
	Reserved  string     `json:"reserved"`
	Consumed  string     `json:"consumed"`
	Released  string     `json:"released"`
	HoldID    string     `json:"hold_id,omitempty"`
	ChargeID  string     `json:"charge_id,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

type creditTrack struct {
	CreditOperation
	result CreditReceipt
}

func (r Router) CreditTx(ctx context.Context, tx pgx.Tx, c CreditOperation) (CreditReceipt, error) {
	t := creditTrack{CreditOperation: c}
	if c.ApplicationID == uuid.Nil || c.ClientID == uuid.Nil || c.Key == "" || c.TTL < 0 || c.TTL > 24*time.Hour ||
		(c.Action == "reserve") != (c.TTL > 0) || (c.Action == "capture" || c.Action == "release") != (c.HoldID != uuid.Nil) {
		return CreditReceipt{}, ledger.ErrInvalid
	}
	switch c.Action {
	case "consume", "reserve", "capture", "release":
	default:
		return CreditReceipt{}, ledger.ErrInvalid
	}
	if c.OrderID != uuid.Nil {
		if c.Service != (ledger.PrepaidAccount{}) || c.Amount != "" {
			return CreditReceipt{}, ledger.ErrInvalid
		}
		a := Approval{ApplicationID: c.ApplicationID, OrderID: c.OrderID, ID: kernel.NewID(), Strategy: ledger.Prepaid, ActorType: "client", ActorID: c.ClientID.String(), credit: &t}
		attempt, _, err := r.CollectTx(ctx, tx, a)
		if err == nil && attempt.Status == "denied" {
			err = ledger.ErrCapacity
		}
		return t.result, err
	}
	if c.Service.ApplicationID != c.ApplicationID || c.Service.Denomination != ledger.ServiceUnit || c.Service.MerchantID == uuid.Nil {
		return CreditReceipt{}, ledger.ErrInvalid
	}
	if (c.Action == "release") != (c.Amount == "") {
		return CreditReceipt{}, ledger.ErrInvalid
	}
	if c.Action != "release" {
		p := purchase{Partition: c.Service.Partition}
		d, err := loadDecision(ctx, tx, &p, "")
		if err != nil {
			return CreditReceipt{}, err
		}
		if d.Strategy != ledger.Prepaid {
			if _, err = loadDecision(ctx, tx, &p, ledger.Prepaid); err != nil {
				return CreditReceipt{}, err
			}
		}
	}
	_, err := t.post(ctx, tx, r.Book, c.Service, c.Amount, uuid.Nil)
	return t.result, err
}

// Orders are locked before testing for pending reservations. All routes,
// including ordinary collection, must respect the same exclusive hold.
func (a *Approval) checkReservation(ctx context.Context, tx pgx.Tx) error {
	var held, attempt uuid.UUID
	err := tx.QueryRow(ctx, `SELECT h.entry_id,e.attempt_id FROM billing_holds h JOIN billing_ledger_entries e
 ON h.entry_id=e.id AND h.application_id=e.application_id
 WHERE e.application_id=$1 AND e.order_id=$2 AND h.status='held' AND e.kind='reservation' AND e.from_account='customer'`, a.ApplicationID, a.OrderID).Scan(&held, &attempt)
	if errors.Is(err, pgx.ErrNoRows) {
		if a.credit != nil && a.credit.HoldID != uuid.Nil {
			return ledger.ErrClosed
		}
		return nil
	}
	if err != nil {
		return err
	}
	if a.credit == nil || a.credit.HoldID != held {
		return ErrConflict
	}
	a.ID = attempt
	return nil
}

func (t *creditTrack) post(ctx context.Context, tx pgx.Tx, book ledger.Service, account ledger.PrepaidAccount, amount string, attempt uuid.UUID) (uuid.UUID, error) {
	p, err := account.LedgerPartition()
	if err != nil {
		return uuid.Nil, err
	}
	t.result = CreditReceipt{Unit: p.Unit, Precision: account.Precision, Reserved: "0", Consumed: "0", Released: "0"}
	if t.Action == "consume" {
		atoms, err := account.Atoms(amount)
		if err != nil {
			return uuid.Nil, err
		}
		id, err := book.ApplyPrepaidTx(ctx, tx, ledger.PrepaidCommand{Account: account, Action: ledger.Spend, Amount: amount,
			OrderID: t.OrderID, AttemptID: attempt, ActorType: "client", ActorID: t.ClientID.String(), Reason: t.Reason, ExternalReference: t.Reference, IdempotencyKey: "credit:" + t.Key})
		t.result.Status = "consumed"
		t.result.ChargeID = id.String()
		t.result.Consumed = strconv.FormatInt(atoms, 10)
		return id, err
	}
	h := ledger.PrepaidHoldCommand{Account: account, Action: ledger.HoldAction(t.Action), Amount: amount, HoldID: t.HoldID, TTL: t.TTL,
		ActorType: "client", ActorID: t.ClientID.String(), Reason: t.Reason, ExternalReference: t.Reference, IdempotencyKey: "credit:" + t.Key}
	if t.Action == "reserve" {
		h.OrderID, h.AttemptID = t.OrderID, attempt
	} else {
		var owned bool
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM billing_ledger_entries WHERE application_id=$1 AND id=$2
 AND actor_type='client' AND actor_id=$3 AND idempotency_key LIKE 'hold:credit:%' AND order_id IS NOT DISTINCT FROM $4::uuid)`,
			t.ApplicationID, t.HoldID, t.ClientID.String(), uuid.NullUUID{UUID: t.OrderID, Valid: t.OrderID != uuid.Nil}).Scan(&owned)
		if err != nil {
			return uuid.Nil, err
		}
		if !owned {
			return uuid.Nil, ledger.ErrHold
		}
	}
	result, err := book.ApplyPrepaidHoldTx(ctx, tx, h)
	if err != nil {
		return uuid.Nil, err
	}
	t.result.Status = result.Status
	t.result.HoldID = result.HoldID.String()
	t.result.ExpiresAt = &result.ExpiresAt
	if result.ChargeID != uuid.Nil {
		t.result.ChargeID = result.ChargeID.String()
	}
	t.result.Consumed = strconv.FormatInt(result.Captured, 10)
	if t.Action == "reserve" {
		t.result.Reserved = strconv.FormatInt(result.Reserved, 10)
	} else {
		t.result.Released = strconv.FormatInt(result.Reserved-result.Captured, 10)
	}
	return result.ChargeID, nil
}
