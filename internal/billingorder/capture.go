package billingorder

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

type CaptureDefaults struct {
	DefaultExpiryAction  string `json:"default_expiry_action"`
	AllowCaptureOnExpiry bool   `json:"allow_capture_on_expiry"`
}

type CapturePolicy struct {
	CaptureMethod       string `json:"capture_method"`
	AllowPartialCapture bool   `json:"allow_partial_capture"`
	ExpiryAction        string `json:"expiry_action,omitempty"`
}

// CaptureTerms comes from an approved direct purchase. No price lookup is
// required. OverrideAuthorized is a trusted caller decision, never request JSON.
type CaptureTerms struct {
	Mode               string
	AmountMinor        int64
	PaymentMethods     []string
	Policy             CapturePolicy
	ExpiryOverride     string
	OverrideAuthorized bool `json:"-"`
}

var ErrCapturePolicy = errors.New("manual capture requires a positive one-time card payment and a permitted expiry action")

// CaptureDecision includes the provider method list. An empty list would
// enable dynamic payment methods in Checkout, which is unsafe for a hold.
type CaptureDecision struct {
	CapturePolicy
	PaymentMethods []string `json:"payment_methods"`
}

func (p CapturePolicy) Methods(requested []string) ([]string, error) {
	if p.CaptureMethod != "manual" {
		return requested, nil
	}
	if len(requested) > 0 && (len(requested) != 1 || requested[0] != "card") {
		return nil, ErrCapturePolicy
	}
	return []string{"card"}, nil
}

func ResolveCapture(defaults CaptureDefaults, terms CaptureTerms) (CaptureDecision, error) {
	methods, err := terms.Policy.Methods(terms.PaymentMethods)
	if err != nil {
		return CaptureDecision{}, err
	}
	p := CaptureDecision{CapturePolicy: terms.Policy, PaymentMethods: methods}
	if p.CaptureMethod == "" {
		p.CaptureMethod = "automatic"
	}
	if p.CaptureMethod == "automatic" && !p.AllowPartialCapture && p.ExpiryAction == "" && terms.ExpiryOverride == "" {
		return p, nil
	}
	if p.CaptureMethod != "manual" || terms.Mode != "one_time" || terms.AmountMinor <= 0 {
		return CaptureDecision{}, ErrCapturePolicy
	}
	if p.ExpiryAction == "" {
		p.ExpiryAction = defaults.DefaultExpiryAction
	}
	if p.ExpiryAction == "" {
		p.ExpiryAction = "release"
	}
	if terms.ExpiryOverride != "" {
		if !terms.OverrideAuthorized {
			return CaptureDecision{}, ErrCapturePolicy
		}
		p.ExpiryAction = terms.ExpiryOverride
	}
	if p.ExpiryAction != "release" && !(p.ExpiryAction == "capture" && defaults.AllowCaptureOnExpiry) {
		return CaptureDecision{}, ErrCapturePolicy
	}
	return p, nil
}

func ResolveCaptureTx(ctx context.Context, tx pgx.Tx, app string, terms CaptureTerms) (CaptureDecision, error) {
	var d CaptureDefaults
	if terms.Policy.CaptureMethod == "manual" {
		err := tx.QueryRow(ctx, `SELECT default_expiry_action,allow_capture_on_expiry FROM billing_choice_policies
 WHERE application_id=$1 FOR SHARE`, app).Scan(&d.DefaultExpiryAction, &d.AllowCaptureOnExpiry)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return CaptureDecision{}, err
		}
	}
	return ResolveCapture(d, terms)
}
