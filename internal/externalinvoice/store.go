package externalinvoice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"sort"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/supaapps/platform93/internal/billingrun"
	"github.com/supaapps/platform93/internal/kernel"
	"github.com/supaapps/platform93/internal/ledger"
	"github.com/supaapps/platform93/internal/platform"
)

func key(app, id uuid.UUID, part string) string {
	return "external-invoice:" + app.String() + ":" + id.String() + ":" + part
}

func Store(ctx context.Context, app *platform.App, tenant, actor uuid.UUID, in Import) (Record, error) {
	if !in.valid() {
		return Record{}, ErrInvalid
	}
	sort.Slice(in.Lines, func(i, j int) bool { return in.Lines[i].ID < in.Lines[j].ID })
	original := in.Bytes
	if in.Format == "reference" {
		original = []byte(in.Reference)
	}
	digest := sha256.Sum256(original)
	rec := Record{Document: in.Document, Format: in.Format, Checksum: hex.EncodeToString(digest[:])}
	raw, err := json.Marshal(rec)
	if err != nil {
		return Record{}, err
	}
	hash := sha256.Sum256(raw)
	prefix := "external-invoice:" + tenant.String() + ":" + in.Merchant.String() + ":" + in.Source + ":"
	external := []byte(app.Vault.Digest(prefix + "id:" + in.External))
	number := []byte(app.Vault.Digest(prefix + "number:" + in.Number))
	err = pgx.BeginFunc(ctx, app.DB, func(tx pgx.Tx) error {
		// Serialize with service posting, allocation and profile erasure.
		var profile uuid.UUID
		err := tx.QueryRow(ctx, `SELECT p.id FROM billing_profiles p JOIN billing_runs r
 ON r.application_id=p.application_id AND r.profile_id=p.id AND r.merchant_id=p.merchant_id
 WHERE p.application_id=$1 AND p.id=$2 AND p.merchant_id=$3 AND r.id=$4 AND r.json_ciphertext IS NOT NULL FOR UPDATE OF p`,
			tenant, in.Profile, in.Merchant, in.Run).Scan(&profile)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrScope
		}
		if err != nil {
			return err
		}
		var stored []byte
		var cipher string
		err = tx.QueryRow(ctx, `SELECT id,request_hash,metadata_ciphertext FROM billing_external_invoices
 WHERE application_id=$1 AND merchant_id=$2 AND source=$3 AND external_key=$4 AND metadata_ciphertext IS NOT NULL`,
			tenant, in.Merchant, in.Source, external).Scan(&rec.ID, &stored, &cipher)
		if err == nil {
			if !bytes.Equal(stored, hash[:]) {
				return ErrConflict
			}
			data, err := app.Vault.Decrypt(cipher, key(tenant, rec.ID, "metadata"))
			if err != nil {
				return err
			}
			return json.Unmarshal(data, &rec)
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		r, err := billingrun.ReadTx(ctx, app, tx, tenant, in.Run)
		if err != nil {
			return err
		}
		if r.Application != tenant || r.Filter.Profile != in.Profile || r.Filter.Merchant != in.Merchant || r.ID != in.Run {
			return ErrScope
		}
		rec.ID = kernel.NewID()
		var lines []billingrun.Line
		var credit map[uuid.UUID]int64
		if in.Kind == "credit_note" {
			credit, err = rec.invoiceCredit(ctx, tx, r)
			if err != nil {
				return err
			}
		}
		if credit == nil {
			if in.Waiver != nil {
				return ErrInvalid
			}
			lines, rec.Reasons, err = in.Document.reconcile(r)
			if err != nil {
				return err
			}
			if err = rec.checkLinks(ctx, tx, r, lines); err != nil {
				return err
			}
		}
		rec.Status = "matched"
		if len(rec.Reasons) > 0 {
			rec.Status = "review"
		}
		data, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		metadata, err := app.Vault.Encrypt(data, key(tenant, rec.ID, "metadata"))
		if err != nil {
			return err
		}
		content, err := app.Vault.Encrypt(original, key(tenant, rec.ID, "original"))
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO billing_external_invoices(application_id,id,run_id,profile_id,merchant_id,source,
 external_key,number_key,request_hash,kind,corrects_id,status,imported_by,metadata_ciphertext,original_ciphertext)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
			tenant, rec.ID, in.Run, in.Profile, in.Merchant, in.Source, external, number, hash[:], in.Kind, in.Corrects, rec.Status, actor, metadata, content)
		if err != nil {
			return err
		}
		if rec.Status == "review" {
			if in.Kind == "invoice" {
				return app.EmitInvoiceStatus(ctx, tx, tenant, rec.ID)
			}
			return nil
		}
		if credit != nil {
			a, err := lockInvoice(ctx, tx, app, tenant, *in.Corrects)
			if err != nil {
				return err
			}
			_, err = a.apply(ctx, tx, app, kernel.Actor{Type: "control_user", ID: actor.String()},
				Settlement{Kind: "credit", Source: in.Source, Reference: in.External, Currency: in.Currency, Amount: -*in.Gross},
				&rec.ID, in.Waiver, credit)
			return err
		}
		if err = rec.allocate(ctx, tx, ledger.Service{App: app}, actor, r, lines); err != nil {
			return err
		}
		if in.Kind == "credit_note" {
			return app.EmitInvoiceStatus(ctx, tx, tenant, *in.Corrects)
		}
		if err = RegisterLines(ctx, tx, tenant, rec); err != nil {
			return err
		}
		return app.EmitInvoiceStatus(ctx, tx, tenant, rec.ID)
	})
	if err != nil {
		var db *pgconn.PgError
		if errors.As(err, &db) && db.Code == "23505" {
			return Record{}, ErrConflict
		}
		return Record{}, err
	}
	return rec, nil
}

func (rec *Record) checkLinks(ctx context.Context, tx pgx.Tx, r billingrun.Report, lines []billingrun.Line) error {
	d := rec.Document
	if d.Corrects != nil {
		var valid bool
		err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM billing_external_invoices
 WHERE application_id=$1 AND id=$2 AND profile_id=$3 AND merchant_id=$4 AND source=$5 AND kind='invoice'
 AND (($6='credit_note' AND status='matched') OR ($6='invoice' AND status='review' AND run_id=$7)))`,
			r.Application, d.Corrects, d.Profile, d.Merchant, d.Source, d.Kind, r.ID).Scan(&valid)
		if err != nil {
			return err
		}
		if !valid {
			return ErrScope
		}
	}
	stale := false
	var amount big.Int
	entries, items := make([]string, len(lines)), make([]string, len(lines))
	for i, l := range lines {
		entries[i], items[i] = l.Entry, l.Item.ID
		amount.Add(&amount, big.NewInt(l.Amount))
		rec.Links = append(rec.Links, Link{ID: l.ID, Order: l.Order, OrderLine: l.Item.ID, Snapshot: l.Snapshot, Charge: l.Charge})
		if d.Kind == "credit_note" {
			var match bool
			err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM billing_invoice_allocations a JOIN billing_external_invoices i
 ON i.application_id=a.application_id AND i.id=a.invoice_id WHERE a.application_id=$1 AND i.id=$2 AND i.run_id=$3
 AND a.order_id=$4 AND a.order_line_id=$5 AND a.amount_minor=$6)`,
				r.Application, d.Corrects, l.Previous, l.Order, l.Item.ID, -l.Amount).Scan(&match)
			if err != nil {
				return err
			}
			if !match {
				return ErrScope
			}
		} else {
			// A charge can be waived after export but before import. An unexported
			// waiver followed by its reversal restores the original service.
			var active bool
			err := tx.QueryRow(ctx, `WITH RECURSIVE changes(id,positive) AS (
 SELECT $2::uuid,true UNION ALL
 SELECT e.id,NOT c.positive FROM changes c JOIN billing_ledger_entries e
 ON e.application_id=$1 AND e.original_id=c.id)
 SELECT NOT EXISTS(SELECT FROM changes c WHERE
 (NOT c.positive AND NOT EXISTS(SELECT FROM billing_ledger_entries e WHERE e.application_id=$1 AND e.original_id=c.id))
 OR (c.id<>$2 AND EXISTS(SELECT FROM billing_run_entries a WHERE a.application_id=$1 AND a.entry_id=c.id)))`, r.Application, l.Entry).Scan(&active)
			if err != nil {
				return err
			}
			stale = stale || !active
		}
	}
	if stale {
		rec.Reasons = append(rec.Reasons, "service_corrected")
	}
	if len(rec.Reasons) > 0 {
		return nil
	}
	var used bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM unnest($2::uuid[],$3::uuid[]) AS l(entry_id,order_line_id)
 JOIN billing_invoice_allocations a USING(entry_id,order_line_id) WHERE a.application_id=$1)`,
		r.Application, entries, items).Scan(&used)
	if err != nil {
		return err
	}
	if used {
		return ErrConflict
	}
	if d.Kind == "invoice" {
		// Moving a negative balance would change the exposure calculation,
		// which counts only positive balances in each postpaid account.
		var sufficient bool
		err = tx.QueryRow(ctx, `SELECT coalesce(sum(balance) FILTER(WHERE account='postpaid_receivable'),0)>=$6::numeric
 AND coalesce(sum(balance) FILTER(WHERE account='postpaid_invoiced'),0) BETWEEN 0 AND 9223372036854775807::numeric-$6::numeric
 FROM billing_ledger_balances WHERE application_id=$1 AND merchant_id=$2 AND subject_type=$3 AND subject_id=$4 AND unit=$5`,
			r.Application, d.Merchant, r.SubjectType, r.Subject, d.Currency, amount.String()).Scan(&sufficient)
		if err != nil {
			return err
		}
		if !sufficient {
			rec.Reasons = append(rec.Reasons, "balance_mismatch")
		}
	}
	return nil
}

func (rec Record) allocate(ctx context.Context, tx pgx.Tx, book ledger.Service, actor uuid.UUID, r billingrun.Report, lines []billingrun.Line) error {
	p := ledger.Partition{ApplicationID: r.Application, MerchantID: r.Filter.Merchant, SubjectType: r.SubjectType, SubjectID: uuid.MustParse(r.Subject), Unit: r.Filter.Currency}
	for _, l := range lines {
		var transfer *uuid.UUID
		if l.Amount > 0 {
			// Use only the approved service amount, not tax supplied by accounting.
			id, err := book.InvoiceTx(ctx, tx, ledger.Command{Partition: p, OrderID: uuid.MustParse(l.Order), Amount: l.Amount, ActorType: "control_user", ActorID: actor.String(),
				Reason: "Classify invoiced service", ExternalReference: rec.ID.String(), IdempotencyKey: "invoice:line:" + l.ID})
			if errors.Is(err, ledger.ErrConflict) {
				return ErrConflict
			}
			if err != nil {
				return err
			}
			transfer = &id
		}
		_, err := tx.Exec(ctx, `INSERT INTO billing_invoice_allocations
 (application_id,invoice_id,entry_id,order_id,order_line_id,amount_minor,transfer_id)
 VALUES($1,$2,$3,$4,$5,$6,$7)`, r.Application, rec.ID, l.Entry, l.Order, l.Item.ID, l.Amount, transfer)
		if err != nil {
			return err
		}
	}
	return nil
}

func Read(ctx context.Context, app *platform.App, tenant, id uuid.UUID, original bool) (Record, []byte, error) {
	var cipher, body string
	err := app.DB.QueryRow(ctx, `SELECT metadata_ciphertext,CASE WHEN $3 THEN original_ciphertext ELSE '' END
 FROM billing_external_invoices WHERE application_id=$1 AND id=$2 AND metadata_ciphertext IS NOT NULL`, tenant, id, original).Scan(&cipher, &body)
	if errors.Is(err, pgx.ErrNoRows) {
		return Record{}, nil, ErrScope
	}
	if err != nil {
		return Record{}, nil, err
	}
	rec, err := Metadata(app, tenant, id, cipher)
	if err != nil || !original {
		return rec, nil, err
	}
	content, err := Original(app, tenant, id, body)
	return rec, content, err
}

// Metadata decrypts only the header and allocation record selected under the caller's scope.
func Metadata(app *platform.App, tenant, id uuid.UUID, cipher string) (Record, error) {
	data, err := app.Vault.Decrypt(cipher, key(tenant, id, "metadata"))
	if err != nil {
		return Record{}, err
	}
	var rec Record
	err = json.Unmarshal(data, &rec)
	return rec, err
}

func Original(app *platform.App, tenant, id uuid.UUID, body string) ([]byte, error) {
	return app.Vault.Decrypt(body, key(tenant, id, "original"))
}
