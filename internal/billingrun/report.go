// Package billingrun exports fulfilled services without posting money or issuing invoices.
package billingrun

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/json"
	"errors"
	"math/big"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/supaapps/platform93/internal/billingsnapshot"
)

var ErrInvalid = errors.New("invalid billing period or account")
var ErrConflict = errors.New("billing preview no longer current")

type Filter struct {
	Merchant uuid.UUID `json:"merchant_id"`
	Profile  uuid.UUID `json:"profile_id"`
	Currency string    `json:"currency"`
	Start    string    `json:"start"`
	End      string    `json:"end"`
	Zone     string    `json:"timezone"`
}

func (f *Filter) bounds() (time.Time, time.Time, error) {
	if f.Zone == "" {
		f.Zone = "UTC"
	}
	loc, err := time.LoadLocation(f.Zone)
	if err != nil || f.Zone == "Local" || f.Merchant == uuid.Nil || f.Profile == uuid.Nil || len(f.Currency) != 3 || strings.Trim(f.Currency, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" {
		return time.Time{}, time.Time{}, ErrInvalid
	}
	start, e1 := time.ParseInLocation(time.DateOnly, f.Start, loc)
	end, e2 := time.ParseInLocation(time.DateOnly, f.End, loc)
	if e1 != nil || e2 != nil || !end.After(start) || start.Year() < 1 || start.Format(time.DateOnly) != f.Start || end.Format(time.DateOnly) != f.End {
		return time.Time{}, time.Time{}, ErrInvalid
	}
	return start.UTC(), end.UTC(), nil
}

type Line struct {
	ID                string               `json:"line_id"`
	Order             string               `json:"order_id"`
	Snapshot          string               `json:"snapshot_id"`
	Charge            string               `json:"charge_id"`
	Entry             string               `json:"entry_id"`
	Previous          string               `json:"previous_run_id,omitempty"`
	Kind              string               `json:"kind"`
	Delivered         time.Time            `json:"delivered_at"`
	Posted            time.Time            `json:"posted_at"`
	ExternalReference string               `json:"external_reference,omitempty"`
	LedgerReference   string               `json:"ledger_reference"`
	Item              billingsnapshot.Line `json:"order_line"`
	Discount          int64                `json:"discount_minor"`
	Adjustment        int64                `json:"adjustment_minor"`
	Amount            int64                `json:"amount_minor"`
}

type Report struct {
	ID          uuid.UUID       `json:"run_id"`
	Application uuid.UUID       `json:"application_id"`
	Label       string          `json:"label"`
	Filter      Filter          `json:"filter"`
	Start       time.Time       `json:"starts_at"`
	End         time.Time       `json:"ends_at"`
	SubjectType string          `json:"subject_type"`
	Subject     string          `json:"subject_id"`
	Seller      json.RawMessage `json:"seller"`
	Customer    json.RawMessage `json:"customer"`
	Lines       []Line          `json:"lines"`
	Total       string          `json:"total_minor"`
}

// Round cumulative shares half up, then difference them. This conserves the
// exact captured amount and makes a later credit its precise negative.
func allocate(items []billingsnapshot.Line, total, captured int64) ([]int64, error) {
	if total <= 0 || captured <= 0 || captured > total {
		return nil, ErrInvalid
	}
	var gross, allocated int64
	result := make([]int64, len(items))
	for i, item := range items {
		if item.Quantity <= 0 || item.UnitAmountMinor < 0 || item.UnitAmountMinor > (total-gross)/item.Quantity {
			return nil, ErrInvalid
		}
		gross += item.Quantity * item.UnitAmountMinor
		n := new(big.Int).Mul(big.NewInt(gross), big.NewInt(captured))
		n.Add(n, big.NewInt(total/2))
		next := n.Quo(n, big.NewInt(total)).Int64()
		result[i] = next - allocated
		allocated = next
	}
	if gross != total {
		return nil, ErrInvalid
	}
	return result, nil
}

func (r *Report) identify() error {
	var sum big.Int
	for _, l := range r.Lines {
		sum.Add(&sum, big.NewInt(l.Amount))
	}
	r.Total = sum.String()
	body, err := json.Marshal(r)
	if err != nil {
		return err
	}
	r.ID = uuid.NewHash(sha256.New(), r.Application, body, 8)
	return nil
}

// csv.Writer handles delimiters, not formulas. Prefix dangerous text even
// after leading whitespace or a BOM. Numeric columns are server-generated.
func cell(s string) string {
	trimmed := strings.TrimLeftFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) || r == '\ufeff' })
	if strings.IndexAny(s, "\t\r\n") == 0 || strings.IndexAny(trimmed, "=+-@＝＋－＠") == 0 {
		return "'" + s
	}
	return s
}

func timestamp(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }
func optionalDate(t *time.Time) string {
	if t == nil {
		return ""
	}
	return timestamp(*t)
}
func number(n int64) string { return strconv.FormatInt(n, 10) }

func (r Report) csv() ([]byte, error) {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	header := []string{"label", "run_id", "application_id", "merchant_id", "profile_id", "timezone", "starts_at", "ends_at", "seller", "customer",
		"subject_type", "subject_id", "line_id", "order_id", "order_line_id", "snapshot_id", "charge_id", "entry_id", "previous_run_id", "kind", "delivered_at", "posted_at",
		"external_reference", "ledger_reference", "reference", "invoice_line_reference", "service_start", "service_end", "description", "quantity", "unit", "currency", "currency_exponent", "unit_amount_minor", "discount_minor", "adjustment_minor", "amount_minor", "tax_behavior", "order_line"}
	if err := w.Write(header); err != nil {
		return nil, err
	}
	for _, l := range r.Lines {
		i := l.Item
		ref := ""
		if i.Reference != nil {
			ref = *i.Reference
		}
		raw, err := json.Marshal(i)
		if err != nil {
			return nil, err
		}
		row := []string{r.Label, r.ID.String(), r.Application.String(), r.Filter.Merchant.String(), r.Filter.Profile.String(), cell(r.Filter.Zone), timestamp(r.Start), timestamp(r.End), string(r.Seller), string(r.Customer),
			cell(r.SubjectType), cell(r.Subject), l.ID, l.Order, cell(i.ID), l.Snapshot, l.Charge, l.Entry, l.Previous, cell(l.Kind), timestamp(l.Delivered), timestamp(l.Posted),
			cell(l.ExternalReference), cell(l.LedgerReference), cell(ref), cell(i.InvoiceLineReference), optionalDate(i.ServiceStart), optionalDate(i.ServiceEnd), cell(i.Description), number(i.Quantity), cell(i.Unit), cell(i.Currency), strconv.Itoa(i.CurrencyExponent), number(i.UnitAmountMinor), number(l.Discount), number(l.Adjustment), number(l.Amount), cell(i.TaxBehavior), string(raw)}
		if err = w.Write(row); err != nil {
			return nil, err
		}
	}
	w.Flush()
	return b.Bytes(), w.Error()
}
