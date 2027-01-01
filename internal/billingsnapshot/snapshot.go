// Package billingsnapshot records approved obligations in the caller's transaction.
package billingsnapshot

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/kernel"
)

type Obligation struct {
	ApplicationID, SubjectType, SubjectID string
	SourceType, SourceID                  string
	ExternalReference, CorrectsID         *string
	Currency                              string
	TotalMinor                            int64
	Lines                                 []Line
}

// Line is either catalog-backed (both IDs, resolved at capture) or backend-priced
// (neither ID). Only explicitly approved exclusive tax adds to the line amount.
type Line struct {
	CreditBalance        json.RawMessage `json:"credit_balance,omitempty"`
	ID                   string          `json:"id,omitempty"`
	InvoiceLineReference string          `json:"invoice_line_reference,omitempty"`
	ProductID            string          `json:"product_id,omitempty"`
	PriceID              string          `json:"price_id,omitempty"`
	ProductName          string          `json:"product_name,omitempty"`
	ProductKey           string          `json:"product_key,omitempty"`
	PriceKey             string          `json:"price_key,omitempty"`
	Description          string          `json:"description"`
	Quantity             int64           `json:"quantity"`
	Unit                 string          `json:"unit"`
	UnitAmountMinor      int64           `json:"unit_amount_minor"`
	Currency             string          `json:"currency"`
	CurrencyExponent     int             `json:"currency_exponent"`
	TaxBehavior          string          `json:"tax_behavior"`
	Reference            *string         `json:"reference,omitempty"`
	ServiceStart         *time.Time      `json:"service_start,omitempty"`
	ServiceEnd           *time.Time      `json:"service_end,omitempty"`
	Mode                 string          `json:"mode,omitempty"`
	FulfillmentMode      string          `json:"fulfillment_mode,omitempty"`
	Interval             *string         `json:"interval_unit,omitempty"`
	IntervalCount        *int            `json:"interval_count,omitempty"`
	ValiditySeconds      *int64          `json:"validity_seconds,omitempty"`
	GraceSeconds         int64           `json:"grace_seconds"`
	TaxCode              string          `json:"tax_code,omitempty"`
	TaxMinor             *int64          `json:"tax_minor,omitempty"`
}

type Customer struct {
	Name, Email string
	Address     json.RawMessage
}

type Snapshot struct {
	ID       string
	Customer Customer
	Lines    []Line
}

var ErrInvalid = errors.New("invalid billing obligation")

// ValidateTotal checks approval arithmetic without persisting an obligation.
func (o Obligation) ValidateTotal() error {
	return validate(o.Currency, o.TotalMinor, o.Lines)
}

func validate(currency string, total int64, lines []Line) error {
	if len(lines) == 0 || len(currency) != 3 || total < 0 {
		return ErrInvalid
	}
	for _, l := range lines {
		if l.Currency != currency || l.CurrencyExponent != lines[0].CurrencyExponent || l.CurrencyExponent < 0 {
			return ErrInvalid
		}
		// Check against the remaining approved amount before multiplying.
		if strings.TrimSpace(l.Unit) == "" || l.Quantity <= 0 || l.UnitAmountMinor < 0 || l.UnitAmountMinor > total/l.Quantity {
			return ErrInvalid
		}
		if (l.ProductID == "") != (l.PriceID == "") || (l.PriceID == "" && strings.TrimSpace(l.Description) == "") {
			return ErrInvalid
		}
		if (l.ServiceStart == nil) != (l.ServiceEnd == nil) || (l.ServiceStart != nil && !l.ServiceStart.Before(*l.ServiceEnd)) {
			return ErrInvalid
		}
		switch l.TaxBehavior {
		case "inclusive", "exclusive", "unspecified":
		default:
			return ErrInvalid
		}
		amount := l.Quantity * l.UnitAmountMinor
		total -= amount
		if l.TaxMinor != nil {
			if l.TaxCode == "" || *l.TaxMinor < 0 || (l.TaxBehavior == "inclusive" && *l.TaxMinor > amount) {
				return ErrInvalid
			}
			if l.TaxBehavior == "exclusive" {
				if *l.TaxMinor > total {
					return ErrInvalid
				}
				total -= *l.TaxMinor
			}
		}
	}
	if total != 0 {
		return ErrInvalid
	}
	return nil
}

// GrantTerms reads a price's complete access bundle, including false and zero
// feature values. Keep it separate from the commercial line projection.
func GrantTerms(ctx context.Context, tx pgx.Tx, app, price string) (json.RawMessage, error) {
	var terms json.RawMessage
	err := tx.QueryRow(ctx, `SELECT jsonb_build_object('configuration',pr.entitlement_config,
 'feature_values',coalesce((SELECT jsonb_object_agg(f.key,coalesce(to_jsonb(pf.boolean_value),
 to_jsonb(pf.quantity_value),pf.free_form_value)) FROM price_features pf JOIN features f ON f.id=pf.feature_id
 AND f.application_id=pr.application_id WHERE pf.price_id=pr.id),'{}'::jsonb))
 FROM prices pr WHERE pr.application_id=$1 AND pr.id=$2`, app, price).Scan(&terms)
	return terms, err
}

// Capture requires an existing billing profile. The source key is unique per
// application; callers replay their original result instead of recapturing.
// Keep tax identifiers inside the database, never in the provider projection.
func Capture(ctx context.Context, tx pgx.Tx, o Obligation) (Snapshot, error) {
	s := Snapshot{ID: kernel.NewID().String(), Lines: append([]Line(nil), o.Lines...)}
	for i := range s.Lines {
		l := &s.Lines[i]
		if l.ProductID == "" || l.PriceID == "" {
			l.FulfillmentMode = "payment_only"
			continue
		}
		err := tx.QueryRow(ctx, `SELECT p.key,p.name,p.description,p.fulfillment_mode,pr.key,pr.mode,pr.amount_minor,pr.currency,pr.currency_exponent,
      pr.tax_behavior,pr.interval_unit,pr.interval_count,pr.validity_seconds,pr.grace_seconds,p.credit_balance
    FROM prices pr JOIN products p ON p.application_id=pr.application_id AND p.id=pr.product_id
    WHERE pr.application_id=$1 AND p.id=$2 AND pr.id=$3 AND pr.active AND p.status='active'
    FOR SHARE OF pr,p`, o.ApplicationID, l.ProductID, l.PriceID).Scan(&l.ProductKey, &l.ProductName, &l.Description, &l.FulfillmentMode, &l.PriceKey, &l.Mode,
			&l.UnitAmountMinor, &l.Currency, &l.CurrencyExponent, &l.TaxBehavior, &l.Interval, &l.IntervalCount, &l.ValiditySeconds, &l.GraceSeconds, &l.CreditBalance)
		if err != nil {
			return Snapshot{}, err
		}
	}
	if err := validate(o.Currency, o.TotalMinor, s.Lines); err != nil {
		return Snapshot{}, err
	}
	var terms json.RawMessage
	if len(s.Lines) == 1 && s.Lines[0].FulfillmentMode == "entitlement" && s.Lines[0].Mode == "one_time" {
		var err error
		terms, err = GrantTerms(ctx, tx, o.ApplicationID, s.Lines[0].PriceID)
		if err != nil {
			return Snapshot{}, err
		}
	}
	err := tx.QueryRow(ctx, `INSERT INTO billing_snapshots
 (id,application_id,source_type,source_id,subject_type,subject_id,profile_id,seller,customer,currency,total_minor,lines,external_reference,corrects_id,entitlement_terms)
 SELECT $1,a.id,$3,$4,b.subject_type,b.subject_id,b.id,
   jsonb_build_object('organization_id',org.id,'organization_name',org.name,'application_name',a.name,
                      'merchant_id',m.id,'legal_name',m.legal_name),
   jsonb_build_object('name',b.name,'email',b.email,'customer_type',b.customer_type,'legal_name',b.legal_name,
     'contact_name',b.contact_name,'billing_email',b.billing_email,'locale',b.locale,'version',b.version,
     'tax_id',b.tax_id,'tax_ids',b.tax_ids,'accounting_reference',b.accounting_reference,'address',to_jsonb(addr),
     'workspace_name',w.name,'workspace_owner_id',w.owner_user_id),
   $7,$8,$9,$10,$11,$12
 FROM billing_profiles b JOIN applications a ON a.id=b.application_id
 JOIN organizations org ON org.id=a.organization_id
 LEFT JOIN workspaces w ON b.subject_type='workspace' AND w.application_id=a.id AND w.id=b.subject_id
 LEFT JOIN billing_merchants m ON m.application_id=a.id AND m.id=b.merchant_id
 LEFT JOIN addresses addr ON addr.application_id=a.id AND addr.billing_profile_id=b.id AND addr.is_active
 WHERE a.id=$2 AND b.subject_type=$5 AND b.subject_id=$6
 FOR SHARE OF b
 RETURNING coalesce(customer->>'legal_name',customer->>'name'),coalesce(customer->>'billing_email',customer->>'email',''),
 nullif(customer->'address','null'::jsonb)`, s.ID, o.ApplicationID, o.SourceType, o.SourceID, o.SubjectType, o.SubjectID, o.Currency, o.TotalMinor, s.Lines, o.ExternalReference, o.CorrectsID, terms).
		Scan(&s.Customer.Name, &s.Customer.Email, &s.Customer.Address)
	if err != nil {
		return Snapshot{}, err
	}
	return s, nil
}
