package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/billingorder"
	"github.com/supaapps/platform93/internal/billingsnapshot"
	"github.com/supaapps/platform93/internal/generated"
	"github.com/supaapps/platform93/internal/kernel"
)

type customStripe struct {
	secret, version, key string
}

func (c customStripe) post(ctx context.Context, path string, params url.Values, out any) error {
	data, err := stripeRequest(ctx, "POST", "https://api.stripe.com/v1/"+path, c.secret, c.version, c.key+":"+path, params)
	if err != nil || json.Unmarshal(data, out) != nil {
		return errCustomProvider
	}
	return nil
}

type taxLines struct {
	More bool `json:"has_more"`
	Data []struct {
		Reference string
		Amount    int64
		Tax       *int64 `json:"amount_tax"`
		Quantity  int64
		Code      string `json:"tax_code"`
		Behavior  string `json:"tax_behavior"`
	}
}

func (c customStripe) calculate(ctx context.Context, address map[string]string, currency string, total int64, lines []billingsnapshot.Line) (string, error) {
	form := url.Values{"currency": {currency}, "customer_details[address_source]": {"billing"}, "expand[]": {"line_items"}}
	for name, v := range address {
		if v != "" {
			form.Set("customer_details[address]["+name+"]", v)
		}
	}
	expected := make(map[string]billingsnapshot.Line, len(lines))
	for i, line := range lines {
		expected[line.ID] = line
		prefix := fmt.Sprintf("line_items[%d]", i)
		form.Set(prefix+"[reference]", line.ID)
		form.Set(prefix+"[amount]", strconv.FormatInt(line.UnitAmountMinor*line.Quantity, 10))
		form.Set(prefix+"[quantity]", strconv.FormatInt(line.Quantity, 10))
		form.Set(prefix+"[tax_code]", line.TaxCode)
		form.Set(prefix+"[tax_behavior]", line.TaxBehavior)
	}
	var calc struct {
		ID, Currency string
		Total        int64    `json:"amount_total"`
		Expires      int64    `json:"expires_at"`
		Lines        taxLines `json:"line_items"`
	}
	if err := c.post(ctx, "tax/calculations", form, &calc); err != nil {
		return "", err
	}
	if !strings.HasPrefix(calc.ID, "taxcalc_") || calc.Expires <= time.Now().Add(24*time.Hour).Unix() {
		return "", errCustomProvider
	}
	if calc.Currency != currency || calc.Total != total {
		return "", errCustomTax
	}
	if calc.Lines.More {
		data, err := stripeRequest(ctx, "GET", "https://api.stripe.com/v1/tax/calculations/"+url.PathEscape(calc.ID)+"/line_items", c.secret, c.version, "", url.Values{"limit": {"100"}})
		if err != nil || json.Unmarshal(data, &calc.Lines) != nil || calc.Lines.More {
			return "", errCustomProvider
		}
	}
	for _, item := range calc.Lines.Data {
		l, ok := expected[item.Reference]
		if !ok || item.Tax == nil || *item.Tax != *l.TaxMinor || item.Amount != l.Quantity*l.UnitAmountMinor || item.Quantity != l.Quantity || item.Code != l.TaxCode || item.Behavior != l.TaxBehavior {
			return "", errCustomTax
		}
		delete(expected, item.Reference)
	}
	if len(expected) != 0 {
		return "", errCustomTax
	}
	return calc.ID, nil
}

// Tax is frozen by the calculation. Do not recalculate it from editable
// Checkout fields or allow currency conversion, promotions or quantity edits.
func customForm(app, attempt, currency string, in generated.CustomCheckoutCreate, lines []billingsnapshot.Line) url.Values {
	form := url.Values{"mode": {"payment"}, "success_url": {in.SuccessUri}, "cancel_url": {in.CancelUri},
		"client_reference_id": {attempt}, "payment_method_types[0]": {string(in.PaymentMethod)},
		"adaptive_pricing[enabled]": {"false"}, "automatic_tax[enabled]": {"false"}}
	for _, prefix := range []string{"metadata", "payment_intent_data[metadata]"} {
		form.Set(prefix+"[platform93_application_id]", app)
		form.Set(prefix+"[platform93_custom_attempt]", attempt)
		form.Set(prefix+"[platform93_external_reference]", in.ExternalReference)
	}
	add := func(i int, description string, qty, amount int64) string {
		p := fmt.Sprintf("line_items[%d]", i)
		form.Set(p+"[quantity]", strconv.FormatInt(qty, 10))
		p += "[price_data]"
		form.Set(p+"[currency]", currency)
		form.Set(p+"[unit_amount]", strconv.FormatInt(amount, 10))
		form.Set(p+"[product_data][name]", description)
		return p
	}
	var exclusive int64
	for i, l := range lines {
		p := add(i, l.Description, l.Quantity, l.UnitAmountMinor)
		form.Set(p+"[product_data][metadata][platform93_line_id]", l.ID)
		form.Set(p+"[product_data][tax_code]", l.TaxCode)
		form.Set(p+"[tax_behavior]", l.TaxBehavior)
		if l.TaxBehavior == "exclusive" {
			exclusive += *l.TaxMinor
		}
	}
	if exclusive > 0 {
		add(len(lines), "Tax", 1, exclusive)
	}
	return form
}

func (s *Server) dispatchCustom(ctx context.Context, a kernel.Actor, terms billingsnapshot.Obligation, in generated.CustomCheckoutCreate, order string) (out generated.CustomCheckout, err error) {
	app := terms.ApplicationID
	out.OrderId = uuid.MustParse(order)
	var rejected bool
	err = pgx.BeginFunc(ctx, s.app.DB, func(tx pgx.Tx) error {
		provider, _, e := customPolicy(ctx, tx, a, terms, in)
		if e != nil {
			return e
		}
		var sealed, encrypted, status string
		var c customStripe
		var current bool
		var addr map[string]string
		var lines []billingsnapshot.Line
		// Serialize dispatch and bounded recovery on the attempt. The original
		// approval is durable even if the provider times out or this transaction fails.
		e = tx.QueryRow(ctx, `SELECT x.attempt_id,coalesce(x.session_id,''),coalesce(x.url_ciphertext,''),r.status,
 pc.secret_ciphertext,pc.api_version,s.lines,
 coalesce(ad.id=$4 AND ad.version=$5 AND to_jsonb(ad)=s.customer->'address',false),
 jsonb_build_object('line1',ad.line1,'line2',ad.line2,'city',ad.city,'state',ad.region,'postal_code',ad.postal_code,'country',ad.country_code)
 FROM custom_checkouts x
 JOIN billing_route_attempts r ON r.application_id=x.application_id AND r.id=x.attempt_id
 JOIN provider_connections pc ON pc.id=x.provider_connection_id
 JOIN billing_orders o ON o.application_id=x.application_id AND o.id=x.order_id
 JOIN billing_snapshots s ON s.application_id=o.application_id AND s.id=o.snapshot_id
 JOIN billing_profiles p ON p.application_id=s.application_id AND p.id=s.profile_id
 LEFT JOIN addresses ad ON ad.application_id=p.application_id AND ad.billing_profile_id=p.id AND ad.is_active
 WHERE x.application_id=$1 AND x.order_id=$2 AND x.provider_connection_id=$3 AND x.created_at>now()-interval '20 hours'
 AND p.default_strategy='direct' AND 'direct'=ANY(p.permitted_strategies) AND p.merchant_id=$6
 AND ((p.subject_type='workspace' AND EXISTS (SELECT FROM workspaces WHERE application_id=$1 AND id=p.subject_id AND deleted_at IS NULL AND NOT billing_review_required FOR SHARE))
 OR (p.subject_type='user' AND EXISTS (SELECT FROM users WHERE application_id=$1 AND id=p.subject_id AND status='active' FOR SHARE)))
 FOR UPDATE OF x,r FOR SHARE OF p`, app, order, provider, in.AddressId, in.AddressVersion, in.MerchantId).Scan(&out.AttemptId, &out.ProviderSessionId, &encrypted, &status, &sealed, &c.version, &lines, &current, &addr)
		if errors.Is(e, pgx.ErrNoRows) {
			return billingorder.ErrConflict
		}
		if e != nil {
			return e
		}
		if status != "pending" {
			return billingorder.ErrConflict
		}
		attempt := out.AttemptId.String()
		c.key = "custom:" + attempt
		if out.ProviderSessionId != "" {
			if !current {
				return errCustomTax
			}
			raw, e := s.app.Vault.Decrypt(encrypted, c.key)
			out.Url = string(raw)
			return e
		}
		secret, e := s.app.Vault.Decrypt(sealed, "billing-provider:"+provider+":secret")
		if e != nil {
			return e
		}
		c.secret = string(secret)
		currency := strings.ToLower(terms.Currency)
		var calculation string
		if !current {
			e = errCustomTax
		} else {
			calculation, e = c.calculate(ctx, addr, currency, terms.TotalMinor, lines)
		}
		if e == nil {
			// A location change while Stripe calculated tax invalidates approval.
			e = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM addresses
 WHERE application_id=$1 AND id=$2 AND version=$3 AND is_active FOR SHARE)`,
				app, in.AddressId, in.AddressVersion).Scan(&current)
			if e == nil && !current {
				e = errCustomTax
			}
		}
		if errors.Is(e, errCustomTax) {
			rejected = true
			return billingorder.RecordDirectTx(ctx, tx, uuid.MustParse(app), out.OrderId, out.AttemptId, "denied", false)
		}
		if e != nil {
			return e
		}
		var session struct {
			ID, URL, Currency, Status, Mode string
			Total                           int64 `json:"amount_total"`
		}
		form := customForm(app, attempt, currency, in, lines)
		if customManual(in) {
			var data billingsnapshot.Customer
			if e = tx.QueryRow(ctx, `SELECT coalesce(s.customer->>'legal_name',s.customer->>'name',''),
 coalesce(s.customer->>'billing_email',s.customer->>'email',''),s.customer->'address'
 FROM billing_snapshots s JOIN billing_orders o ON o.snapshot_id=s.id AND o.application_id=s.application_id
 WHERE o.application_id=$1 AND o.id=$2`, app, order).Scan(&data.Name, &data.Email, &data.Address); e != nil {
				return e
			}
			customer, e := s.stripeCustomer(ctx, app, provider, terms.SubjectType, terms.SubjectID, c.secret, c.version, &data)
			if e != nil || customer == "" {
				return errCustomProvider
			}
			form.Set("customer", customer)
			form.Set("payment_intent_data[capture_method]", "manual")
		}
		if e = c.post(ctx, "checkout/sessions", form, &session); e != nil {
			return e
		}
		if !strings.HasPrefix(session.ID, "cs_") || !strings.HasPrefix(session.URL, "https://") || session.Mode != "payment" || session.Status != "open" || session.Total != terms.TotalMinor || session.Currency != currency {
			return errCustomProvider
		}
		out.ProviderSessionId, out.Url = session.ID, session.URL
		encrypted, e = s.app.Vault.Encrypt([]byte(session.URL), c.key)
		if e != nil {
			return e
		}
		_, e = tx.Exec(ctx, `UPDATE custom_checkouts SET session_id=$3,url_ciphertext=$4,calculation_id=$5 WHERE application_id=$1 AND order_id=$2`, app, order, session.ID, encrypted, calculation)
		if e == nil && customManual(in) {
			_, e = tx.Exec(ctx, `INSERT INTO checkout_sessions
 (application_id,order_id,id,provider_connection_id,provider_session_id,subject_type,subject_id,custom_customer_id,
 payment_methods,policy_snapshot,success_uri,cancel_uri,external_reference,status,expiry_capture_actor)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,ARRAY['card'],(SELECT policy_snapshot FROM billing_orders WHERE application_id=$1 AND id=$2),$9,$10,$11,'open',CASE WHEN $12 THEN $13::uuid END)`,
				app, order, attempt, provider, session.ID, terms.SubjectType, terms.SubjectID, form.Get("customer"),
				in.SuccessUri, in.CancelUri, in.ExternalReference, in.AgreeToExpiryCapture != nil && *in.AgreeToExpiryCapture, a.ID)
		}
		return e
	})
	if err == nil && rejected {
		err = errCustomTax
	}
	return
}
