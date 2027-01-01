package externalinvoice

import (
	"context"
	"errors"
	"math/big"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/billingrun"
)

// Notes on the original run are invoice adjustments. Notes on a later
// negative service run follow the existing evidence-only allocation path.
func (rec *Record) invoiceCredit(ctx context.Context, tx pgx.Tx, r billingrun.Report) (map[uuid.UUID]int64, error) {
	d := rec.Document
	var originalRun uuid.UUID
	err := tx.QueryRow(ctx, `SELECT run_id FROM billing_external_invoices WHERE application_id=$1 AND id=$2
 AND profile_id=$3 AND merchant_id=$4 AND source=$5 AND kind='invoice' AND status='matched'`,
		r.Application, d.Corrects, d.Profile, d.Merchant, d.Source).Scan(&originalRun)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrScope
	}
	if err != nil {
		return nil, err
	}
	if originalRun != r.ID {
		return nil, nil
	}
	if r.Filter.Currency != d.Currency || !d.Totals.addsUp() {
		return nil, ErrInvalid
	}
	index := map[string]billingrun.Line{}
	for _, l := range r.Lines {
		index[l.ID] = l
	}
	requested := map[uuid.UUID]int64{}
	var gross, net big.Int
	for _, l := range d.Lines {
		s, ok := index[l.ID]
		if !ok || s.Amount <= 0 {
			return nil, ErrScope
		}
		if !l.Totals.addsUp() {
			return nil, ErrInvalid
		}
		gross.Add(&gross, big.NewInt(*l.Gross))
		net.Add(&net, big.NewInt(*l.Net))
		requested[uuid.MustParse(s.Item.ID)] = -*l.Gross
		rec.Links = append(rec.Links, Link{ID: s.ID, Order: s.Order, OrderLine: s.Item.ID, Snapshot: s.Snapshot, Charge: s.Charge})
	}
	if gross.Cmp(big.NewInt(*d.Gross)) != 0 || net.Cmp(big.NewInt(*d.Net)) != 0 {
		return nil, ErrInvalid
	}
	var count int
	var unlinked bool
	ids := make([]string, 0, len(requested))
	for id := range requested {
		ids = append(ids, id.String())
	}
	err = tx.QueryRow(ctx, `SELECT count(*),EXISTS(SELECT FROM billing_settlements s JOIN billing_settlement_parts p
 ON s.application_id=p.application_id AND s.id=p.settlement_id
 WHERE s.application_id=$1 AND s.invoice_id=$2 AND p.order_line_id=ANY($3::uuid[]) AND s.kind='waiver'
 AND NOT EXISTS(SELECT FROM billing_settlements x WHERE x.application_id=s.application_id AND (x.reverses_id=s.id OR x.waiver_id=s.id)))
 FROM billing_invoice_allocations WHERE application_id=$1 AND invoice_id=$2 AND order_line_id=ANY($3::uuid[])`,
		r.Application, d.Corrects, ids).Scan(&count, &unlinked)
	if err != nil {
		return nil, err
	}
	if count != len(ids) {
		return nil, ErrScope
	}
	if unlinked && d.Waiver == nil {
		return nil, ErrConflict
	}
	rec.Reasons = []string{}
	return requested, nil
}
