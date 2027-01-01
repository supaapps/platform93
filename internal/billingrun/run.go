package billingrun

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/supaapps/platform93/internal/billingsnapshot"
	"github.com/supaapps/platform93/internal/platform"
)

// original_id is unique. Follow each charge to its current leaf, carrying
// the last exported state. An unexported charge and waiver cancel out;
// reversing an exported waiver restores a positive line. Filter the leaf,
// not the original delivery, so later corrections cross period boundaries.
const candidates = `WITH RECURSIVE chain AS (
 SELECT v.charge_id,e.id,e.created_at,e.external_reference,e.kind,true AS positive,
        a.run_id,a.entry_id IS NOT NULL AS exported_positive
 FROM billing_postpaid_services v
 JOIN billing_snapshots s ON s.application_id=v.application_id AND s.id=v.snapshot_id
 JOIN billing_ledger_entries e ON e.application_id=v.application_id AND e.id=v.charge_id
 LEFT JOIN billing_run_entries a ON a.application_id=e.application_id AND a.entry_id=e.id
 WHERE v.application_id=$1 AND v.merchant_id=$2 AND s.profile_id=$3 AND v.currency=$4
   AND s.currency=v.currency AND s.seller->>'merchant_id'=v.merchant_id::text AND s.customer IS NOT NULL
   AND s.subject_type=v.subject_type AND s.subject_id=v.subject_id
   AND e.kind='charge' AND e.to_account='postpaid_receivable'
 UNION ALL
 SELECT c.charge_id,e.id,e.created_at,e.external_reference,e.kind,NOT c.positive,
        coalesce(a.run_id,c.run_id),CASE WHEN a.entry_id IS NULL THEN c.exported_positive ELSE NOT c.positive END
 FROM chain c JOIN billing_ledger_entries e ON e.application_id=$1 AND e.original_id=c.id
 LEFT JOIN billing_run_entries a ON a.application_id=e.application_id AND a.entry_id=e.id
)
SELECT dense_rank() OVER (ORDER BY s.seller,s.customer,s.lines->0->'currency_exponent'),
 s.subject_type,s.subject_id,s.seller,
 jsonb_strip_nulls(jsonb_build_object('name',s.customer->'name','legal_name',s.customer->'legal_name',
 'customer_type',s.customer->'customer_type','billing_email',coalesce(s.customer->>'billing_email',s.customer->>'email'),
 'accounting_reference',s.customer->'accounting_reference','version',s.customer->'version',
 'address',CASE WHEN s.customer->'address'->>'line1' IS NOT NULL THEN
   jsonb_build_object('name',s.customer->'address'->'name','line1',s.customer->'address'->'line1',
    'line2',s.customer->'address'->'line2','city',s.customer->'address'->'city','region',s.customer->'address'->'region',
    'postal_code',s.customer->'address'->'postal_code','country_code',s.customer->'address'->'country_code') END,
 'masked_tax_id',CASE WHEN nullif(s.customer->>'tax_id','') IS NOT NULL OR jsonb_array_length(s.customer->'tax_ids')>0 THEN '****' END)),
 v.order_id,v.snapshot_id,v.charge_id,c.id,coalesce(c.run_id::text,''),c.kind,v.delivered_at,c.created_at,
 coalesce(s.external_reference,''),c.external_reference,s.lines,s.total_minor,v.amount_minor,c.positive
FROM chain c JOIN billing_postpaid_services v ON v.application_id=$1 AND v.charge_id=c.charge_id
JOIN billing_snapshots s ON s.application_id=v.application_id AND s.id=v.snapshot_id
WHERE c.positive<>c.exported_positive AND c.created_at>=$5 AND c.created_at<$6
 AND NOT EXISTS(SELECT FROM billing_ledger_entries x WHERE x.application_id=$1 AND x.original_id=c.id)
ORDER BY 1,c.created_at,c.id`

func preview(ctx context.Context, tx pgx.Tx, app uuid.UUID, f Filter, start, end time.Time) ([]Report, error) {
	rows, err := tx.Query(ctx, candidates, app, f.Merchant, f.Profile, f.Currency, start, end)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	reports := []Report{}
	for rows.Next() {
		var group int
		var report Report
		var base Line
		var items []billingsnapshot.Line
		var gross, captured int64
		var positive bool
		if err = rows.Scan(&group, &report.SubjectType, &report.Subject, &report.Seller, &report.Customer,
			&base.Order, &base.Snapshot, &base.Charge, &base.Entry, &base.Previous, &base.Kind, &base.Delivered, &base.Posted,
			&base.ExternalReference, &base.LedgerReference, &items, &gross, &captured, &positive); err != nil {
			return nil, err
		}
		if group > len(reports) {
			report.Application, report.Label, report.Filter, report.Start, report.End = app, "NOT AN INVOICE", f, start, end
			reports = append(reports, report)
		}
		r := &reports[group-1]
		amounts, err := allocate(items, gross, captured)
		if err != nil {
			return nil, err
		}
		base.Posted, base.Delivered = base.Posted.UTC(), base.Delivered.UTC()
		for i, item := range items {
			if amounts[i] == 0 {
				continue
			}
			line := base
			line.ID = base.Entry + ":" + item.ID
			line.Item = item
			line.Amount = amounts[i]
			line.Adjustment = line.Amount - item.Quantity*item.UnitAmountMinor
			if !positive {
				line.Amount = -line.Amount
				line.Adjustment = line.Amount
			}
			r.Lines = append(r.Lines, line)
		}
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	for i := range reports {
		if err = reports[i].identify(); err != nil {
			return nil, err
		}
	}
	return reports, nil
}

func Preview(ctx context.Context, app *platform.App, tenant uuid.UUID, f Filter) ([]Report, error) {
	start, end, err := f.bounds()
	if err != nil {
		return nil, err
	}
	tx, err := app.DB.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	return preview(ctx, tx, tenant, f, start, end)
}

func key(tenant, id uuid.UUID, format string) string {
	return "billing-run:" + tenant.String() + ":" + id.String() + ":" + format
}

// Finalize accepts the content ID returned by preview, not client-supplied
// lines. Lock the same profile as ledger posting before re-reading the group.
func Finalize(ctx context.Context, app *platform.App, tenant, id uuid.UUID, f Filter, actorID string) error {
	start, end, err := f.bounds()
	if err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, app.DB, func(tx pgx.Tx) error {
		var profile uuid.UUID
		err := tx.QueryRow(ctx, `SELECT id FROM billing_profiles WHERE application_id=$1 AND id=$2 AND merchant_id=$3 FOR UPDATE`, tenant, f.Profile, f.Merchant).Scan(&profile)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		var same bool
		err = tx.QueryRow(ctx, `SELECT profile_id=$3 AND merchant_id=$4 AND currency=$5 AND timezone=$6 AND starts_at=$7 AND ends_at=$8
 FROM billing_runs WHERE application_id=$1 AND id=$2`, tenant, id, f.Profile, f.Merchant, f.Currency, f.Zone, start, end).Scan(&same)
		if err == nil {
			if same {
				return nil
			}
			return ErrConflict
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		groups, err := preview(ctx, tx, tenant, f, start, end)
		if err != nil {
			return err
		}
		for _, r := range groups {
			if r.ID != id {
				continue
			}
			raw, err := json.Marshal(r)
			if err != nil {
				return err
			}
			table, err := r.csv()
			if err != nil {
				return err
			}
			jsonCipher, err := app.Vault.Encrypt(raw, key(tenant, id, "json"))
			if err != nil {
				return err
			}
			csvCipher, err := app.Vault.Encrypt(table, key(tenant, id, "csv"))
			if err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `INSERT INTO billing_runs(application_id,id,profile_id,merchant_id,currency,timezone,starts_at,ends_at,json_ciphertext,csv_ciphertext)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, tenant, id, f.Profile, f.Merchant, f.Currency, f.Zone, start, end, jsonCipher, csvCipher)
			if err != nil {
				return err
			}
			entries := []string{}
			for _, line := range r.Lines {
				if len(entries) == 0 || entries[len(entries)-1] != line.Entry {
					entries = append(entries, line.Entry)
				}
			}
			_, err = tx.Exec(ctx, `INSERT INTO billing_run_entries(application_id,run_id,entry_id) SELECT $1,$2,unnest($3::uuid[])`, tenant, id, entries)
			if err != nil {
				return err
			}
			_, err = app.Emit(ctx, tx, &tenant, "billing.run.ready", "billing-runs/"+id.String(), map[string]string{"type": "control_user", "id": actorID}, map[string]string{"run_id": id.String()})
			return err
		}
		return ErrConflict
	})
}

func Download(ctx context.Context, app *platform.App, tenant, id uuid.UUID, format string) ([]byte, error) {
	return download(ctx, app, app.DB, tenant, id, format)
}

// ReadTx uses the same immutable, authenticated bytes as the admin download.
func ReadTx(ctx context.Context, app *platform.App, tx pgx.Tx, tenant, id uuid.UUID) (Report, error) {
	var report Report
	raw, err := download(ctx, app, tx, tenant, id, "json")
	if err != nil {
		return report, err
	}
	err = json.Unmarshal(raw, &report)
	return report, err
}

func download(ctx context.Context, app *platform.App, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, tenant, id uuid.UUID, format string) ([]byte, error) {
	var cipher string
	err := q.QueryRow(ctx, `SELECT CASE WHEN $3='csv' THEN csv_ciphertext ELSE json_ciphertext END
 FROM billing_runs WHERE application_id=$1 AND id=$2 AND json_ciphertext IS NOT NULL`, tenant, id, format).Scan(&cipher)
	if err != nil {
		return nil, err
	}
	return app.Vault.Decrypt(cipher, key(tenant, id, format))
}
