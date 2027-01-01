// Package billingorder records approved purchases. Callers authorize the actor
// and own the application-scoped transaction. Creating an order never collects.
package billingorder

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/billingsnapshot"
	"github.com/supaapps/platform93/internal/kernel"
	"github.com/supaapps/platform93/internal/ledger"
)

var ErrConflict = errors.New("order key or outcome conflict")

type Command struct {
	Terms      billingsnapshot.Obligation
	MerchantID string
	Key        string
	Hash       []byte
	Policy     json.RawMessage
}

type Result struct {
	ID       string
	Snapshot billingsnapshot.Snapshot
	Replay   bool
}

// Create serializes retries even when there is no row yet. A checkout retry
// reuses the original commercial terms, not the current catalog or profile.
func Create(ctx context.Context, tx pgx.Tx, c Command) (Result, error) {
	o := c.Terms
	checkout := o.SourceType == "checkout"
	if (!checkout && (o.SourceType != "order" || c.MerchantID == "" || c.Key == "")) || len(c.Hash) == 0 || len(o.Lines) == 0 || len(o.Lines) > 100 {
		return Result{}, billingsnapshot.ErrInvalid
	}
	var result Result
	if c.Key != "" {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", o.ApplicationID+":"+c.Key); err != nil {
			return Result{}, err
		}
		var stored []byte
		var source string
		err := tx.QueryRow(ctx, `SELECT b.id,b.request_hash,s.source_type FROM billing_orders b JOIN billing_snapshots s
 ON s.application_id=b.application_id AND s.id=b.snapshot_id WHERE b.application_id=$1 AND b.request_key=$2 FOR UPDATE OF b`, o.ApplicationID, c.Key).Scan(&result.ID, &stored, &source)
		if err == nil {
			if source != o.SourceType || !bytes.Equal(stored, c.Hash) {
				return Result{}, ErrConflict
			}
			result.Replay = true
			if checkout {
				s := &result.Snapshot
				err = tx.QueryRow(ctx, `SELECT s.id,s.lines,coalesce(s.customer->>'legal_name',s.customer->>'name'),
 coalesce(s.customer->>'billing_email',s.customer->>'email',''),nullif(s.customer->'address','null'::jsonb)
 FROM billing_orders b JOIN billing_snapshots s ON s.application_id=b.application_id AND s.id=b.snapshot_id
 JOIN billing_profiles p ON p.application_id=s.application_id AND p.id=s.profile_id
 WHERE b.application_id=$1 AND b.id=$2 AND b.policy_snapshot=$3 AND b.settled_attempt_id IS NULL
 AND b.fulfillment_source_id IS NULL AND s.customer IS NOT NULL AND p.merchant_id IS NOT DISTINCT FROM (s.seller->>'merchant_id')::uuid
 AND NOT EXISTS(SELECT FROM checkout_sessions WHERE application_id=$1 AND order_id=$2 AND status NOT IN ('failed','expired'))`, o.ApplicationID, result.ID, c.Policy).Scan(&s.ID, &s.Lines, &s.Customer.Name, &s.Customer.Email, &s.Customer.Address)
				if errors.Is(err, pgx.ErrNoRows) {
					return Result{}, ErrConflict
				}
			}
			return result, err
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return Result{}, err
		}
	}
	result.ID = kernel.NewID().String()
	if !checkout {
		o.SourceID = result.ID
		var bound bool
		err := tx.QueryRow(ctx, `SELECT true FROM billing_profiles WHERE application_id=$1 AND subject_type=$2 AND subject_id=$3 AND merchant_id=$4 FOR SHARE`, o.ApplicationID, o.SubjectType, o.SubjectID, c.MerchantID).Scan(&bound)
		if err != nil {
			return Result{}, err
		}
	}
	o.Lines = append([]billingsnapshot.Line(nil), o.Lines...)
	for i := range o.Lines {
		o.Lines[i].ID = kernel.NewID().String()
	}
	snapshot, err := billingsnapshot.Capture(ctx, tx, o)
	if err != nil {
		return Result{}, err
	}
	result.Snapshot = snapshot
	_, err = tx.Exec(ctx, `INSERT INTO billing_orders(id,application_id,snapshot_id,strategy,policy_snapshot,request_key,request_hash)
 VALUES($1,$2,$3,'direct',$4,NULLIF($5,''),$6)`, result.ID, o.ApplicationID, snapshot.ID, c.Policy, c.Key, c.Hash)
	return result, err
}

// Post validates the correlation before delegating to the existing journal.
// Posting (especially reserving funds) never marks an order paid or fulfilled.
func Post(ctx context.Context, tx pgx.Tx, book ledger.Service, c ledger.Command) (uuid.UUID, error) {
	var valid bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM billing_orders o JOIN billing_snapshots s
 ON s.application_id=o.application_id AND s.id=o.snapshot_id
 WHERE o.application_id=$1 AND o.id=$2 AND s.subject_type=$3 AND s.subject_id=$4
 AND (s.seller->>'merchant_id')::uuid=$5 AND s.currency=$6
 AND ($7::uuid IS NULL OR EXISTS(SELECT FROM checkout_sessions a WHERE a.application_id=o.application_id AND a.order_id=o.id AND a.id=$7)))`,
		c.ApplicationID, c.OrderID, c.SubjectType, c.SubjectID, c.MerchantID, c.Unit, uuid.NullUUID{UUID: c.AttemptID, Valid: c.AttemptID != uuid.Nil}).Scan(&valid)
	if err != nil {
		return uuid.Nil, err
	}
	if !valid || c.OriginalID != uuid.Nil {
		return uuid.Nil, ledger.ErrInvalid
	}
	return book.PostTx(ctx, tx, c)
}
