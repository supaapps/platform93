package externalinvoice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math/big"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/supaapps/platform93/internal/kernel"
	"github.com/supaapps/platform93/internal/ledger"
	"github.com/supaapps/platform93/internal/platform"
)

type Settlement struct {
	Kind          string     `json:"kind"`
	Source        string     `json:"source"`
	Reference     string     `json:"reference"`
	Currency      string     `json:"currency"`
	Amount        int64      `json:"amount_minor"`
	Reason        string     `json:"reason,omitempty"`
	Reverses      *uuid.UUID `json:"reverses_id,omitempty"`
	ConfirmWaiver bool       `json:"confirm_waiver,omitempty"`
}

type Status struct {
	Invoice  uuid.UUID  `json:"invoice_id"`
	Entry    *uuid.UUID `json:"settlement_id,omitempty"`
	Currency string     `json:"currency"`
	State    string     `json:"status"`
	Open     int64      `json:"open_minor"`
	Paid     int64      `json:"paid_minor"`
	Credited int64      `json:"credited_minor"`
	Waived   int64      `json:"waived_minor"`
}

type account struct {
	ledger.Partition
	invoice uuid.UUID
	source  string
}

func (a account) status(ctx context.Context, tx pgx.Tx, entry *uuid.UUID) (Status, error) {
	s := Status{Invoice: a.invoice, Entry: entry, Currency: a.Unit}
	err := tx.QueryRow(ctx, `SELECT status,open_minor,paid_minor,credited_minor,waived_minor FROM invoice_settlement_status
 WHERE application_id=$1 AND invoice_id=$2`, a.ApplicationID, a.invoice).Scan(&s.State, &s.Open, &s.Paid, &s.Credited, &s.Waived)
	return s, err
}

// RegisterLines restores a matched invoice from authenticated metadata. Callers
// hold at least a shared profile lock. Concurrent history readers can restore
// the same immutable lines, in the same document order.
func RegisterLines(ctx context.Context, tx pgx.Tx, tenant uuid.UUID, rec Record) error {
	if rec.Status != "matched" || rec.Document.Kind != "invoice" || rec.Document.Gross == nil ||
		len(rec.Links) == 0 || len(rec.Links) != len(rec.Document.Lines) {
		return ErrInvalid
	}
	var due *time.Time
	if rec.Document.Due != "" {
		d, err := time.Parse(time.DateOnly, rec.Document.Due)
		if err != nil {
			return ErrInvalid
		}
		due = &d
	}
	// Match by line identity, never by the order of the uploaded array.
	links := map[string]uuid.UUID{}
	seen := map[uuid.UUID]bool{}
	for _, link := range rec.Links {
		id, err := uuid.Parse(link.OrderLine)
		if err != nil || id == uuid.Nil || seen[id] || link.ID == "" {
			return ErrInvalid
		}
		seen[id] = true
		links[link.ID] = id
	}
	ids := make([]uuid.UUID, 0, len(rec.Links))
	amounts := make([]int64, 0, len(rec.Links))
	remaining := *rec.Document.Gross
	for _, line := range rec.Document.Lines {
		id, ok := links[line.ID]
		if !ok || line.Gross == nil || *line.Gross <= 0 || *line.Gross > remaining {
			return ErrInvalid
		}
		delete(links, line.ID)
		remaining -= *line.Gross
		ids = append(ids, id)
		amounts = append(amounts, *line.Gross)
	}
	if remaining != 0 {
		return ErrInvalid
	}
	_, err := tx.Exec(ctx, `INSERT INTO billing_settlement_lines(application_id,invoice_id,order_line_id,gross_minor,due_on)
 SELECT $1,$2,id,gross,$3 FROM unnest($4::uuid[],$5::bigint[]) AS l(id,gross)
 ON CONFLICT (application_id,invoice_id,order_line_id) DO NOTHING`, tenant, rec.ID, due, ids, amounts)
	return err
}

func lockInvoice(ctx context.Context, tx pgx.Tx, app *platform.App, tenant, id uuid.UUID) (account, error) {
	a := account{Partition: ledger.Partition{ApplicationID: tenant}, invoice: id}
	var matched bool
	err := tx.QueryRow(ctx, `SELECT p.merchant_id,p.subject_type,p.subject_id,r.currency,i.source,i.status='matched'
 FROM billing_external_invoices i JOIN billing_runs r ON r.application_id=i.application_id AND r.id=i.run_id
 JOIN billing_profiles p ON p.application_id=i.application_id AND p.id=i.profile_id AND p.merchant_id=i.merchant_id
 WHERE i.application_id=$1 AND i.id=$2 AND i.kind='invoice' AND i.metadata_ciphertext IS NOT NULL FOR UPDATE OF p`, tenant, id).
		Scan(&a.MerchantID, &a.SubjectType, &a.SubjectID, &a.Unit, &a.source, &matched)
	if errors.Is(err, pgx.ErrNoRows) {
		return a, ErrScope
	}
	if err != nil || !matched {
		return a, err
	}
	// Older imports keep the due date and gross values only in encrypted metadata.
	var cipher string
	err = tx.QueryRow(ctx, `SELECT metadata_ciphertext FROM billing_external_invoices i WHERE application_id=$1 AND id=$2
 AND NOT EXISTS(SELECT FROM billing_settlement_lines WHERE application_id=$1 AND invoice_id=$2)`, tenant, id).Scan(&cipher)
	if errors.Is(err, pgx.ErrNoRows) {
		return a, nil
	}
	if err != nil {
		return a, err
	}
	rec, err := Metadata(app, tenant, id, cipher)
	if err != nil {
		return a, err
	}
	if rec.ID != id {
		return a, ErrScope
	}
	return a, RegisterLines(ctx, tx, tenant, rec)
}

// A nil input reads the current projection. Never authorize a waiver via a
// machine credential, even if its caller has a wildcard billing permission.
func Reconcile(ctx context.Context, app *platform.App, tenant, id uuid.UUID, actor kernel.Actor, in *Settlement) (Status, error) {
	var result Status
	if actor.Type != "client" && actor.Type != "control_user" {
		return result, ErrScope
	}
	if in != nil {
		if in.Kind != "payment" && in.Kind != "waiver" && in.Kind != "reversal" || in.Amount <= 0 || !text(in.Reference) ||
			!sourcePattern.MatchString(in.Source) || !currencyPattern.MatchString(in.Currency) || (in.Kind == "reversal") != (in.Reverses != nil) ||
			(in.Kind == "waiver") != in.ConfirmWaiver || actor.Type == "client" && in.Kind == "waiver" ||
			(actor.Type == "control_user" || in.Reason != "") && !text(in.Reason) {
			return result, ErrInvalid
		}
	}
	err := pgx.BeginFunc(ctx, app.DB, func(tx pgx.Tx) error {
		a, err := lockInvoice(ctx, tx, app, tenant, id)
		if err != nil {
			return err
		}
		var entry *uuid.UUID
		if in != nil {
			if in.Currency != a.Unit || in.Source != a.source {
				return ErrInvalid
			}
			entry, err = a.apply(ctx, tx, app, actor, *in, nil, nil, nil)
			if err != nil {
				return err
			}
		}
		result, err = a.status(ctx, tx, entry)
		return err
	})
	var db *pgconn.PgError
	if errors.As(err, &db) && db.Code == "23505" {
		return Status{}, ErrConflict
	}
	return result, err
}

type part struct {
	line            uuid.UUID
	gross, exposure int64
}

// Allocate against remaining line amounts. Round down interim exposure
// releases; the last payment consumes the exact remainder. Reversals restore
// the stored split rather than recomputing it at a different balance.
func (a account) split(ctx context.Context, tx pgx.Tx, amount int64, wanted map[uuid.UUID]int64) ([]part, error) {
	rows, err := tx.Query(ctx, `SELECT order_line_id,gross_minor-paid_minor-credited_minor-waived_minor,exposure_minor
 FROM invoice_line_outstanding WHERE application_id=$1 AND invoice_id=$2 ORDER BY order_line_id`, a.ApplicationID, a.invoice)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var parts []part
	for rows.Next() {
		var p part
		var open, remaining int64
		if err = rows.Scan(&p.line, &open, &remaining); err != nil {
			return nil, err
		}
		p.gross = min(amount, open)
		if wanted != nil {
			p.gross = wanted[p.line]
		}
		if p.gross == 0 {
			continue
		}
		if p.gross < 0 || p.gross > open || p.gross > amount || remaining < 0 {
			return nil, ErrConflict
		}
		n := new(big.Int).Mul(big.NewInt(p.gross), big.NewInt(remaining))
		p.exposure = n.Quo(n, big.NewInt(open)).Int64()
		parts = append(parts, p)
		amount -= p.gross
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if amount != 0 {
		return nil, ErrConflict
	}
	return parts, nil
}

func (a account) apply(ctx context.Context, tx pgx.Tx, app *platform.App, actor kernel.Actor, in Settlement, note, waiver *uuid.UUID, wanted map[uuid.UUID]int64) (*uuid.UUID, error) {
	actorID, err := uuid.Parse(actor.ID)
	if err != nil {
		return nil, ErrScope
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(raw)
	namespace := "settlement:"
	if note != nil {
		namespace = "credit:"
	}
	ref := []byte(app.Vault.Digest(namespace + in.Reference))
	var existing uuid.UUID
	var same bool
	var previous []byte
	err = tx.QueryRow(ctx, `SELECT id,invoice_id=$5 AND credit_note_id IS NOT DISTINCT FROM $6::uuid,request_hash
 FROM billing_settlements WHERE application_id=$1 AND merchant_id=$2 AND source=$3 AND reference_key=$4`,
		a.ApplicationID, a.MerchantID, a.source, ref, a.invoice, note).Scan(&existing, &same, &previous)
	if err == nil {
		if !same || !bytes.Equal(previous, digest[:]) {
			return nil, ErrConflict
		}
		return &existing, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	state, err := a.status(ctx, tx, nil)
	if err != nil {
		return nil, err
	}
	if state.State == "review" {
		return nil, ErrConflict
	}
	id := kernel.NewID()
	cmd := ledger.Command{Partition: a.Partition, ActorType: actor.Type, ActorID: actor.ID, ExternalReference: id.String(),
		IdempotencyKey: "settlement:" + id.String(), Reason: "Invoice " + in.Kind, From: "postpaid_invoiced"}
	var parts []part
	var posting *uuid.UUID
	switch {
	case in.Reverses != nil:
		var original *uuid.UUID
		err = tx.QueryRow(ctx, `SELECT ledger_id FROM billing_settlements s WHERE application_id=$1 AND invoice_id=$2 AND id=$3
 AND amount_minor=$4 AND kind IN ('payment','waiver') AND ($5 OR (actor_type='client' AND actor_id=$6))
 AND NOT EXISTS(SELECT FROM billing_settlements x WHERE x.application_id=s.application_id AND (x.reverses_id=s.id OR x.waiver_id=s.id))`,
			a.ApplicationID, a.invoice, in.Reverses, in.Amount, actor.Type == "control_user", actorID).Scan(&original)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrConflict
		}
		if err != nil {
			return nil, err
		}
		if original != nil {
			cmd.Kind = ledger.Reversal
			cmd.OriginalID = *original
			cmd.From = ""
		}
	case waiver != nil:
		if err = a.confirmWaiver(ctx, tx, *waiver, wanted); err != nil {
			return nil, err
		}
	default:
		if in.Amount > state.Open {
			return nil, ErrConflict
		}
		parts, err = a.split(ctx, tx, in.Amount, wanted)
		if err != nil {
			return nil, err
		}
		for _, p := range parts {
			cmd.Amount += p.exposure
		}
		switch in.Kind {
		case "payment":
			cmd.Kind, cmd.To = ledger.Payment, "invoice_settled"
		case "waiver":
			cmd.Kind, cmd.To = ledger.PostpaidWaiver, "invoice_waived"
		case "credit":
			cmd.Kind, cmd.To = ledger.Reversal, "invoice_credited"
		default:
			return nil, ErrInvalid
		}
	}
	// Older integrations may have posted a payment directly to the ledger.
	// Never turn an unmatched reduction into a negative invoiced balance.
	if cmd.Amount > 0 {
		var fits bool
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM billing_ledger_balances
 WHERE application_id=$1 AND merchant_id=$2 AND subject_type=$3 AND subject_id=$4 AND unit=$5
 AND account='postpaid_invoiced' AND balance>=$6)`, a.ApplicationID, a.MerchantID, a.SubjectType, a.SubjectID, a.Unit, cmd.Amount).Scan(&fits)
		if err != nil {
			return nil, err
		}
		if !fits {
			return nil, ErrConflict
		}
	}
	if cmd.Amount > 0 || cmd.OriginalID != uuid.Nil {
		entry, err := (ledger.Service{App: app}).SettlementTx(ctx, tx, cmd)
		if err != nil {
			return nil, err
		}
		posting = &entry
	}
	evidence, err := app.Vault.Encrypt(raw, "invoice-settlement:"+a.ApplicationID.String()+":"+id.String())
	if err != nil {
		return nil, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO billing_settlements(application_id,invoice_id,id,merchant_id,source,reference_key,request_hash,
 evidence_ciphertext,actor_type,actor_id,kind,amount_minor,currency,ledger_id,reverses_id,waiver_id,credit_note_id)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)`, a.ApplicationID, a.invoice, id, a.MerchantID, a.source,
		ref, digest[:], evidence, actor.Type, actorID, in.Kind, in.Amount, in.Currency, posting, in.Reverses, waiver, note)
	if err != nil {
		return nil, err
	}
	for _, p := range parts {
		_, err = tx.Exec(ctx, `INSERT INTO billing_settlement_parts(application_id,invoice_id,settlement_id,order_line_id,amount_minor,exposure_minor)
 VALUES($1,$2,$3,$4,$5,$6)`, a.ApplicationID, a.invoice, id, p.line, p.gross, p.exposure)
		if err != nil {
			return nil, err
		}
	}
	return &id, app.EmitInvoiceStatus(ctx, tx, a.ApplicationID, a.invoice)
}

func (a account) confirmWaiver(ctx context.Context, tx pgx.Tx, waiver uuid.UUID, wanted map[uuid.UUID]int64) error {
	rows, err := tx.Query(ctx, `SELECT p.order_line_id,p.amount_minor FROM billing_settlements s JOIN billing_settlement_parts p
 ON p.application_id=s.application_id AND p.settlement_id=s.id WHERE s.application_id=$1 AND s.invoice_id=$2 AND s.id=$3 AND s.kind='waiver'
 AND NOT EXISTS(SELECT FROM billing_settlements x WHERE x.application_id=s.application_id AND (x.reverses_id=s.id OR x.waiver_id=s.id))`, a.ApplicationID, a.invoice, waiver)
	if err != nil {
		return err
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var line uuid.UUID
		var amount int64
		if err = rows.Scan(&line, &amount); err != nil {
			return err
		}
		if wanted[line] != amount {
			return ErrConflict
		}
		count++
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if count != len(wanted) {
		return ErrConflict
	}
	return nil
}
