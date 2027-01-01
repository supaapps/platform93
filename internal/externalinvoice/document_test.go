package externalinvoice

import (
	"math"
	"testing"

	"github.com/google/uuid"

	"github.com/supaapps/platform93/internal/billingrun"
	"github.com/supaapps/platform93/internal/billingsnapshot"
)

func sample(net, tax, gross int64) Import {
	t := Totals{&net, &tax, &gross}
	return Import{Document: Document{Run: uuid.New(), Profile: uuid.New(), Merchant: uuid.New(), Source: "third-party",
		External: "id", Number: "number", Issued: "2024-02-29", Currency: "EUR", Kind: "invoice", Totals: t,
		Lines: []Line{{ID: "service", External: "line", Totals: t}}}, Format: "pdf", Bytes: []byte("%PDF-1.7")}
}

func TestRegisterLinesRejectsIncompleteMetadata(t *testing.T) {
	for name, tweak := range map[string]func(*Record){
		"missing link":       func(r *Record) { r.Links = nil },
		"wrong line":         func(r *Record) { r.Links[0].ID = "other" },
		"invalid order line": func(r *Record) { r.Links[0].OrderLine = "invalid" },
		"missing gross":      func(r *Record) { r.Document.Lines[0].Gross = nil },
		"wrong total":        func(r *Record) { r.Document.Gross = r.Document.Net },
	} {
		t.Run(name, func(t *testing.T) {
			rec := Record{ID: uuid.New(), Status: "matched", Document: sample(10, 2, 12).Document,
				Links: []Link{{ID: "service", OrderLine: uuid.NewString()}}}
			tweak(&rec)
			if err := RegisterLines(t.Context(), nil, uuid.New(), rec); err != ErrInvalid {
				t.Fatal(err)
			}
		})
	}
}

func TestOriginalAndMetadataValidation(t *testing.T) {
	for name, tweak := range map[string]func(*Import){
		"two originals":   func(x *Import) { x.Reference = "https://example.test/record" },
		"no original":     func(x *Import) { x.Bytes = nil },
		"bad date":        func(x *Import) { x.Issued = "2023-02-29" },
		"early due":       func(x *Import) { x.Due = "2024-01-01" },
		"missing amount":  func(x *Import) { x.Tax = nil },
		"bad sign":        func(x *Import) { bad := int64(-1); x.Net = &bad },
		"invalid PDF":     func(x *Import) { x.Bytes = []byte("html") },
		"oversized":       func(x *Import) { x.Bytes = append(x.Bytes, make([]byte, 8<<20)...) },
		"unsupported":     func(x *Import) { x.Format = "html" },
		"bad reference":   func(x *Import) { x.Format = "reference"; x.Reference = "http://example.test/file"; x.Bytes = nil },
		"userinfo":        func(x *Import) { x.Format = "reference"; x.Reference = "https://user@example.test/file"; x.Bytes = nil },
		"duplicate":       func(x *Import) { x.Lines = append(x.Lines, x.Lines[0]) },
		"unlinked credit": func(x *Import) { *x = sample(-10, -2, -12); x.Kind = "credit_note" },
	} {
		t.Run(name, func(t *testing.T) {
			x := sample(10, 2, 12)
			tweak(&x)
			if x.valid() {
				t.Fatal("invalid import accepted")
			}
		})
	}
	for _, raw := range []string{"<open>", "<a/><b/>", "not XML", "<!DOCTYPE a SYSTEM 'https://example.test/entity'><a/>"} {
		if xmlDocument([]byte(raw)) {
			t.Fatal(raw)
		}
	}
}

func TestTaxComparison(t *testing.T) {
	for _, test := range []struct {
		behavior string
		amount   int64
		match    bool
	}{
		{"inclusive", 12, true}, {"exclusive", 10, true}, {"unspecified", 10, false}, {"inclusive", 10, false}, {"exclusive", 12, false},
	} {
		x := sample(10, 2, 12)
		_, issues, err := x.Document.reconcile(billingrun.Report{Filter: billingrun.Filter{Currency: "EUR"}, Lines: []billingrun.Line{{ID: "service", Amount: test.amount, Item: billingsnapshot.Line{TaxBehavior: test.behavior}}}})
		if err != nil || (len(issues) == 0) != test.match {
			t.Fatal(test, issues, err)
		}
	}
	if sample(math.MaxInt64, 1, math.MaxInt64).Totals.addsUp() {
		t.Fatal("overflow accepted")
	}
}
