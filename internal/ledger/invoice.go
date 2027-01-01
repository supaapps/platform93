package ledger

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// A classification is neither a second charge nor a payment. Keep it out
// of the legacy history kind enum; both balances remain visible.
const invoiceTransfer Kind = "invoice_transfer"

func (s Service) InvoiceTx(ctx context.Context, tx pgx.Tx, c Command) (uuid.UUID, error) {
	c.Kind = invoiceTransfer
	c.From, c.To = "postpaid_receivable", "postpaid_invoiced"
	return s.PostTx(ctx, tx, c)
}

// A waiver compensates the original charge's legs, even if part of the
// charge has since been invoiced. Move that part back in the same transaction.
// For a reversal before the next export, restore the previous classification.
// Once a negative run exists, a later positive run needs its own invoice.
func (s Service) adjustInvoiced(ctx context.Context, tx pgx.Tx, c Command, id uuid.UUID) error {
	var amount int64
	err := tx.QueryRow(ctx, `WITH RECURSIVE ancestors AS (
 SELECT id,original_id,0 AS depth FROM billing_ledger_entries WHERE application_id=$1 AND id=$2
 UNION ALL
 SELECT e.id,e.original_id,a.depth+1 FROM ancestors a JOIN billing_ledger_entries e
 ON e.application_id=$1 AND e.id=a.original_id
 ), exported AS (
 SELECT a.id FROM ancestors a JOIN billing_run_entries r ON r.application_id=$1 AND r.entry_id=a.id
 ORDER BY a.depth LIMIT 1)
 SELECT coalesce(sum(amount_minor),0) FROM billing_invoice_allocations
 WHERE application_id=$1 AND entry_id=(SELECT id FROM exported) AND amount_minor>0`, c.ApplicationID, c.OriginalID).Scan(&amount)
	if err != nil || amount == 0 {
		return err
	}
	from, to := "postpaid_receivable", "postpaid_invoiced"
	if c.From == "postpaid_receivable" {
		from, to = to, from
	}
	_, err = s.PostTx(ctx, tx, Command{Partition: c.Partition, Kind: invoiceTransfer, Amount: amount, From: from, To: to,
		OrderID: c.OrderID, ActorType: c.ActorType, ActorID: c.ActorID, Reason: "Reclassify corrected service",
		IdempotencyKey: "invoice:correction:" + id.String(), ExternalReference: id.String()})
	return err
}
