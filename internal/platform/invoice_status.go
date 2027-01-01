package platform

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// EmitInvoiceStatus sends no amounts, payer identifiers, references or reasons.
func (a *App) EmitInvoiceStatus(ctx context.Context, tx pgx.Tx, tenant, invoice uuid.UUID) error {
	var status string
	if err := tx.QueryRow(ctx, `SELECT status FROM invoice_settlement_status WHERE application_id=$1 AND invoice_id=$2`, tenant, invoice).Scan(&status); err != nil {
		return err
	}
	_, err := a.Emit(ctx, tx, &tenant, "billing.invoice.status_changed", "invoices/"+invoice.String(), nil,
		map[string]string{"invoice_id": invoice.String(), "status": status})
	return err
}
