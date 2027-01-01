package platform

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// SweepOverdue serializes notifications with settlement and policy edits.
// Recheck in a fresh statement after acquiring the profile lock: the candidate
// snapshot may predate another worker's commit. Access never waits on dispatch.
func (a *App) SweepOverdue(ctx context.Context, limit int) (int, error) {
	count := 0
	for range limit {
		var found, changed bool
		err := pgx.BeginFunc(ctx, a.DB, func(tx pgx.Tx) error {
			var app, invoice uuid.UUID
			err := tx.QueryRow(ctx, `SELECT q.application_id,q.invoice_id FROM pending_overdue_notices q
 JOIN billing_external_invoices i ON i.application_id=q.application_id AND i.id=q.invoice_id
 JOIN billing_profiles p ON p.application_id=i.application_id AND p.id=i.profile_id
 ORDER BY q.application_id,q.invoice_id LIMIT 1 FOR UPDATE OF p SKIP LOCKED`).Scan(&app, &invoice)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			if err != nil {
				return err
			}
			found = true
			changed, err = a.dispatchOverdue(ctx, tx, app, invoice)
			return err
		})
		if err != nil || !found {
			return count, err
		}
		if changed {
			count++
		}
	}
	return count, nil
}

func (a *App) dispatchOverdue(ctx context.Context, tx pgx.Tx, app, invoice uuid.UUID) (bool, error) {
	var remind, restricted bool
	err := tx.QueryRow(ctx, `SELECT remind,restricted FROM pending_overdue_notices WHERE application_id=$1 AND invoice_id=$2`, app, invoice).Scan(&remind, &restricted)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO billing_overdue_notices(application_id,invoice_id,restricted)
 VALUES($1,$2,$3) ON CONFLICT(application_id,invoice_id) DO UPDATE SET restricted=excluded.restricted`, app, invoice, restricted)
	if err != nil {
		return false, err
	}
	subject := "invoices/" + invoice.String()
	emit := func(stage string) error {
		_, err := a.Emit(ctx, tx, &app, "billing.invoice.overdue", subject, nil, map[string]string{"invoice_id": invoice.String(), "stage": stage})
		return err
	}
	if remind {
		// Imports and partial settlements may already have published overdue.
		var published bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM domain_events WHERE application_id=$1 AND subject=$2
 AND event_type='billing.invoice.status_changed' AND data->>'status'='overdue')`, app, subject).Scan(&published); err != nil {
			return false, err
		}
		if !published {
			if err := a.EmitInvoiceStatus(ctx, tx, app, invoice); err != nil {
				return false, err
			}
		}
		if err := emit("reminder"); err != nil {
			return false, err
		}
	}
	if restricted {
		return true, emit("restricted")
	}
	if !remind {
		return true, emit("restored")
	}
	return true, nil
}
