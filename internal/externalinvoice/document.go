// Package externalinvoice reconciles externally issued documents. It neither
// creates invoices nor determines tax or the validity of accounting records.
package externalinvoice

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"math/big"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"

	"github.com/supaapps/platform93/internal/billingrun"
)

var (
	ErrInvalid      = errors.New("invalid invoice document")
	ErrConflict     = errors.New("invoice identity or line already used")
	ErrScope        = errors.New("billing association not found")
	sourcePattern   = regexp.MustCompile("^[a-z][a-z0-9._-]{0,62}$")
	currencyPattern = regexp.MustCompile("^[A-Z]{3}$")
)

type Totals struct {
	Net   *int64 `json:"net_minor"`
	Tax   *int64 `json:"tax_minor"`
	Gross *int64 `json:"gross_minor"`
}

type Line struct {
	ID       string `json:"line_id"`
	External string `json:"external_line_id"`
	Totals
}

type Document struct {
	Run      uuid.UUID  `json:"run_id"`
	Merchant uuid.UUID  `json:"merchant_id"`
	Profile  uuid.UUID  `json:"profile_id"`
	Source   string     `json:"source"`
	External string     `json:"external_id"`
	Number   string     `json:"number"`
	Kind     string     `json:"kind"`
	Corrects *uuid.UUID `json:"corrects_id,omitempty"`
	Waiver   *uuid.UUID `json:"waiver_id,omitempty"`
	Issued   string     `json:"issued_on"`
	Due      string     `json:"due_on,omitempty"`
	Currency string     `json:"currency"`
	Totals
	Lines []Line `json:"lines"`
}

type Import struct {
	Document
	Format    string `json:"format"`
	Bytes     []byte `json:"content_base64,omitempty"`
	Reference string `json:"reference,omitempty"`
}

type Link struct {
	ID        string `json:"line_id"`
	Order     string `json:"order_id"`
	OrderLine string `json:"order_line_id"`
	Snapshot  string `json:"snapshot_id"`
	Charge    string `json:"charge_id"`
}

type Record struct {
	ID       uuid.UUID `json:"id"`
	Document Document  `json:"document"`
	Format   string    `json:"format"`
	Checksum string    `json:"sha256"`
	Status   string    `json:"status"`
	Reasons  []string  `json:"discrepancies"`
	Links    []Link    `json:"links"`
}

func text(s string) bool {
	return s != "" && len(s) <= 255 && strings.TrimSpace(s) == s && strings.IndexFunc(s, unicode.IsControl) < 0
}

func (t Totals) valid(credit bool) bool {
	if t.Net == nil || t.Tax == nil || t.Gross == nil {
		return false
	}
	if credit {
		return *t.Net <= 0 && *t.Tax <= 0 && *t.Gross < 0 && *t.Gross > -1<<63
	}
	return *t.Net >= 0 && *t.Tax >= 0 && *t.Gross > 0
}

func (in Import) valid() bool {
	credit := in.Kind == "credit_note"
	if !credit && in.Waiver != nil {
		return false
	}
	if in.Run == uuid.Nil || in.Merchant == uuid.Nil || in.Profile == uuid.Nil || !sourcePattern.MatchString(in.Source) ||
		!text(in.External) || !text(in.Number) || (!credit && in.Kind != "invoice") || credit && in.Corrects == nil ||
		!currencyPattern.MatchString(in.Currency) || !in.Totals.valid(credit) || len(in.Lines) == 0 || len(in.Lines) > 1000 {
		return false
	}
	issued, err := time.Parse(time.DateOnly, in.Issued)
	if err != nil || issued.Year() == 0 {
		return false
	}
	if in.Due != "" {
		due, err := time.Parse(time.DateOnly, in.Due)
		if err != nil || due.Before(issued) {
			return false
		}
	}
	seen, external := map[string]bool{}, map[string]bool{}
	for _, l := range in.Lines {
		if !text(l.ID) || !text(l.External) || seen[l.ID] || external[l.External] || !l.Totals.valid(credit) {
			return false
		}
		seen[l.ID], external[l.External] = true, true
	}
	if in.Format == "reference" {
		u, err := url.Parse(in.Reference)
		return len(in.Bytes) == 0 && len(in.Reference) <= 4096 && err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && strings.IndexFunc(in.Reference, unicode.IsSpace) < 0
	}
	if in.Reference != "" || len(in.Bytes) == 0 || len(in.Bytes) > 8<<20 {
		return false
	}
	switch in.Format {
	case "pdf", "zugferd":
		return bytes.HasPrefix(in.Bytes, []byte("%PDF-"))
	case "xrechnung":
		return xmlDocument(in.Bytes)
	}
	return false
}

// Only check the container. Never resolve external entities or rewrite bytes.
func xmlDocument(b []byte) bool {
	d := xml.NewDecoder(bytes.NewReader(bytes.TrimPrefix(b, []byte{0xef, 0xbb, 0xbf})))
	depth, roots := 0, 0
	for {
		tok, err := d.Token()
		if err == io.EOF {
			return roots == 1 && depth == 0
		}
		if err != nil {
			return false
		}
		switch v := tok.(type) {
		case xml.Directive:
			return false
		case xml.StartElement:
			if depth == 0 {
				roots++
			}
			depth++
			if depth > 256 {
				return false
			}
		case xml.EndElement:
			depth--
		case xml.CharData:
			if depth == 0 && len(bytes.TrimSpace(v)) != 0 {
				return false
			}
		}
	}
}

func (t Totals) addsUp() bool {
	return new(big.Int).Add(big.NewInt(*t.Net), big.NewInt(*t.Tax)).Cmp(big.NewInt(*t.Gross)) == 0
}

// Compare reported amounts; never infer or calculate the statutory tax.
func (d Document) reconcile(r billingrun.Report) ([]billingrun.Line, []string, error) {
	index := make(map[string]billingrun.Line, len(r.Lines))
	for _, l := range r.Lines {
		index[l.ID] = l
	}
	reasons := []string{}
	if d.Currency != r.Filter.Currency {
		reasons = append(reasons, "currency_mismatch")
	}
	var net, tax, gross big.Int
	totalsOK, amountsOK := d.Totals.addsUp(), true
	lines := make([]billingrun.Line, 0, len(d.Lines))
	for _, l := range d.Lines {
		s, ok := index[l.ID]
		if !ok || (s.Amount < 0) != (d.Kind == "credit_note") {
			return nil, nil, ErrScope
		}
		lines = append(lines, s)
		net.Add(&net, big.NewInt(*l.Net))
		tax.Add(&tax, big.NewInt(*l.Tax))
		gross.Add(&gross, big.NewInt(*l.Gross))
		totalsOK = totalsOK && l.Totals.addsUp()
		switch s.Item.TaxBehavior {
		case "exclusive":
			amountsOK = amountsOK && s.Amount == *l.Net
		case "inclusive":
			amountsOK = amountsOK && s.Amount == *l.Gross
		default:
			amountsOK = amountsOK && s.Amount == *l.Net && *l.Tax == 0
		}
	}
	if !totalsOK || net.Cmp(big.NewInt(*d.Net)) != 0 || tax.Cmp(big.NewInt(*d.Tax)) != 0 || gross.Cmp(big.NewInt(*d.Gross)) != 0 {
		reasons = append(reasons, "totals_mismatch")
	}
	if !amountsOK {
		reasons = append(reasons, "line_mismatch")
	}
	return lines, reasons, nil
}
