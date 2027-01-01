package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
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
	"github.com/supaapps/platform93/internal/platform"
)

// Bound each saved-order transaction, including lock acquisition and provider I/O.
const customChargeLockBudget = 5 * time.Second

// A method is not itself authority. Lock the original payer, profile, seller,
// provider generation and exact single-use agreement through dispatch.
func lockCustomConsent(ctx context.Context, tx pgx.Tx, app, provider string, req generated.CustomChargeRequest, order string) error {
	o := req.Order
	var enabled bool
	if err := tx.QueryRow(ctx, `SELECT saved_charges_enabled FROM custom_checkout_policies WHERE application_id=$1
 AND provider_connection_id=$2 AND currency=$3 AND $4 BETWEEN minimum_minor AND maximum_minor FOR SHARE`,
		app, provider, o.Currency, o.TotalMinor).Scan(&enabled); err != nil || !enabled {
		return errCustomDenied
	}
	var current bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM payment_method_consents m
 JOIN billing_profiles p ON p.application_id=m.application_id AND p.id=m.profile_id AND p.merchant_id=m.merchant_id
 JOIN billing_orders b ON b.application_id=p.application_id AND b.id=$4 AND b.strategy='direct'
 JOIN billing_snapshots s ON s.application_id=b.application_id AND s.id=b.snapshot_id AND s.profile_id=p.id
 JOIN provider_connections pc ON pc.id=m.provider_connection_id AND pc.webhook_secret_ciphertext IS NOT NULL
 WHERE m.application_id=$1 AND m.id=$2 AND m.provider_connection_id=$3 AND m.merchant_id=$5
 AND m.subject_type=$6 AND m.subject_id=$7 AND m.purpose='custom' AND m.timing='once'
 AND m.custom_digest=$8 AND m.custom_method=$9 AND m.max_amount_minor=s.total_minor AND m.currency=s.currency
 AND m.activated_at IS NOT NULL AND m.revoked_at IS NULL AND m.agreed_at>clock_timestamp()-interval '23 hours'
 AND (m.sepa_mandate IS NOT NULL OR make_date(m.exp_year,m.exp_month,1)+interval '1 month'>now() AT TIME ZONE 'UTC')
 AND p.default_strategy='direct' AND 'direct'=ANY(p.permitted_strategies)
 AND NOT EXISTS(SELECT FROM custom_checkouts WHERE application_id=$1 AND saved_method_id=m.id AND order_id<>b.id)
 FOR SHARE OF m,p,pc)`, app, req.PaymentMethodId, provider, order, o.MerchantId, o.SubjectType, o.SubjectId, customDigest(o), o.PaymentMethod).Scan(&current)
	if err != nil {
		return err
	}
	if !current || platform.CheckMethodConsent(ctx, tx, uuid.MustParse(app), req.PaymentMethodId) != nil {
		return billingorder.ErrConflict
	}
	return nil
}

func customAddress(ctx context.Context, tx pgx.Tx, app, order string, o generated.CustomCheckoutCreate, lock bool) (map[string]string, error) {
	query := `SELECT jsonb_build_object('line1',ad.line1,'line2',ad.line2,'city',ad.city,'state',ad.region,'postal_code',ad.postal_code,'country',ad.country_code)
 FROM billing_orders b JOIN billing_snapshots s ON s.application_id=b.application_id AND s.id=b.snapshot_id
 JOIN addresses ad ON ad.application_id=s.application_id AND ad.billing_profile_id=s.profile_id AND ad.is_active
 WHERE b.application_id=$1 AND b.id=$2 AND ad.id=$3 AND ad.version=$4 AND to_jsonb(ad)=s.customer->'address'`
	if lock {
		query += " FOR SHARE OF ad"
	}
	var addr map[string]string
	if err := tx.QueryRow(ctx, query, app, order, o.AddressId, o.AddressVersion).Scan(&addr); err != nil {
		return nil, errCustomTax
	}
	return addr, nil
}

func (s *Server) prepareCustomCharge(ctx context.Context, tx pgx.Tx, app, provider string, req generated.CustomChargeRequest, order billingorder.Result, attempt uuid.UUID) (string, error) {
	if err := lockCustomConsent(ctx, tx, app, provider, req, order.ID); err != nil {
		return "", err
	}
	addr, err := customAddress(ctx, tx, app, order.ID, req.Order, false)
	if err != nil {
		return "", err
	}
	p, err := s.methodProvider(ctx, uuid.MustParse(app), req.PaymentMethodId, uuid.MustParse(provider))
	if err != nil || p.closed || !validMethodRef(p.method, "pm") {
		return "", billingorder.ErrConflict
	}
	var method map[string]any
	if p.request(ctx, "GET", "payment_methods/"+p.method, "", nil, &method) != nil {
		return "", errCustomProvider
	}
	if method["id"] != p.method || method["type"] != p.kind || stripeObjectID(method["customer"]) != p.customer ||
		(p.kind == "sepa_debit" && !p.activeMandate(ctx, p.mandate, p.method)) {
		return "", billingorder.ErrConflict
	}
	c := customStripe{secret: p.secret, version: p.version, key: "custom:" + attempt.String()}
	calc, err := c.calculate(ctx, addr, strings.ToLower(string(req.Order.Currency)), req.Order.TotalMinor, order.Snapshot.Lines)
	if err != nil {
		return "", err
	}
	_, err = customAddress(ctx, tx, app, order.ID, req.Order, true)
	return calc, err
}

func (s *Server) syncCustomCharge(w http.ResponseWriter, r *http.Request, terms billingsnapshot.Obligation, req generated.CustomChargeRequest, order billingorder.Result) {
	ctx := r.Context()
	app := terms.ApplicationID
	var id, connection uuid.UUID
	var status, intent string
	err := s.app.DB.QueryRow(ctx, `SELECT attempt_id,provider_connection_id,saved_status,coalesce(intent_id,'')
 FROM custom_checkouts WHERE application_id=$1 AND order_id=$2 AND saved_method_id=$3`, app, order.ID, req.PaymentMethodId).Scan(&id, &connection, &status, &intent)
	if err != nil {
		billingUnavailable(w, r)
		return
	}
	if order.Replay {
		w.Header().Set("Idempotent-Replayed", "true")
	}
	respond := func() {
		kernel.WriteJSON(w, 200, map[string]any{"order_id": order.ID, "attempt_id": id, "status": status, "amount_minor": terms.TotalMinor, "currency": terms.Currency})
	}
	if status == "pending" || status == "action_required" {
		p, e := s.methodProvider(ctx, uuid.MustParse(app), req.PaymentMethodId, connection)
		if e == nil {
			var obj map[string]any
			if order.Replay {
				obj = p.findCustomIntent(ctx, id.String(), intent)
			} else if !p.closed && intent == "" {
				// The reservation is already durable. Never dispatch on replay, even
				// after a timeout, lost response, or failed local reconciliation.
				ctx, cancel := context.WithTimeout(ctx, customChargeLockBudget)
				submitted := false
				e = pgx.BeginFunc(ctx, s.app.DB, func(tx pgx.Tx) error {
					provider, _, err := customPolicy(ctx, tx, actor(r), terms, req.Order)
					if err != nil || provider != connection.String() || !liveCatalogGrant(r.WithContext(ctx), tx) {
						return errCustomDenied
					}
					if err = lockCustomConsent(ctx, tx, app, provider, req, order.ID); err != nil {
						return err
					}
					if _, err = customAddress(ctx, tx, app, order.ID, req.Order, true); err != nil {
						return err
					}
					form := url.Values{"customer": {p.customer}, "payment_method": {p.method}, "amount": {strconv.FormatInt(terms.TotalMinor, 10)},
						"currency": {strings.ToLower(terms.Currency)}, "payment_method_types[]": {p.kind}, "confirm": {"true"}, "off_session": {"true"},
						"metadata[platform93_application_id]": {app}, "metadata[platform93_custom_attempt]": {id.String()},
						"metadata[platform93_external_reference]": {req.Order.ExternalReference}}
					if p.kind == "sepa_debit" {
						form.Set("mandate", p.mandate)
					} else {
						form.Set("capture_method", "automatic")
					}
					submitted = true
					body, err := stripeResponse(ctx, "POST", "https://api.stripe.com/v1/payment_intents", p.secret, p.version, "custom-saved-"+id.String(), form, true)
					if err == nil && json.Unmarshal(body, &obj) != nil {
						obj = nil
					}
					return nil
				})
				expired := ctx.Err() != nil
				cancel()
				if e != nil && !submitted {
					if expired {
						billingUnavailable(w, r)
						return
					}
					kernel.WriteProblem(w, r, 409, "custom_approval_changed", "Recheck consent and payment terms with the payer.")
					return
				}
				if submitted && (e != nil || obj == nil) {
					// A failed commit cannot undo a provider submission. Reconcile
					// by webhook or read-only replay, not a second approval.
					respond()
					return
				}
			}
			if metadataString(obj, "platform93_custom_attempt") == id.String() {
				_ = s.normalizeStripePayment(ctx, app, connection.String(), obj)
			}
		}
		if s.app.DB.QueryRow(ctx, "SELECT saved_status FROM custom_checkouts WHERE application_id=$1 AND order_id=$2", app, order.ID).Scan(&status) != nil {
			billingUnavailable(w, r)
			return
		}
	}
	respond()
}

func matchesCustomIntent(obj map[string]any, app, attempt, customer, method, kind, reference string, amount int64, currency string) bool {
	pm := stripeObjectID(obj["payment_method"])
	if pm == "" && obj["status"] == "requires_payment_method" {
		pm = stripeObjectID(nestedValue(obj, "last_payment_error", "payment_method"))
	}
	types, _ := obj["payment_method_types"].([]any)
	return validMethodRef(stringValue(obj["id"]), "pi") && metadataString(obj, "platform93_application_id") == app &&
		metadataString(obj, "platform93_custom_attempt") == attempt && metadataString(obj, "platform93_external_reference") == reference &&
		metadataString(obj, "platform93_checkout_id") == "" && metadataString(obj, "platform93_saved_attempt") == "" &&
		len(types) == 1 && types[0] == kind && customer != "" && stripeObjectID(obj["customer"]) == customer && method != "" && pm == method &&
		stripeObjectID(obj["invoice"]) == "" && (obj["capture_method"] == "automatic" || obj["capture_method"] == "automatic_async") &&
		obj["amount"] == float64(amount) && normalizedCurrency(obj["currency"]) == currency &&
		(obj["status"] != "succeeded" || obj["amount_received"] == float64(amount))
}

func (s *Server) authenticateCustom(w http.ResponseWriter, r *http.Request, m *methodScope, attempt uuid.UUID) {
	ctx := r.Context()
	var connection uuid.UUID
	var intent, reference, currency string
	var amount int64
	err := m.tx.QueryRow(ctx, `SELECT x.provider_connection_id,x.intent_id,x.external_reference,s.currency,s.total_minor
 FROM custom_checkouts x JOIN payment_method_consents c ON c.application_id=x.application_id AND c.id=x.saved_method_id
 JOIN billing_orders b ON b.application_id=x.application_id AND b.id=x.order_id
 JOIN billing_snapshots s ON s.application_id=b.application_id AND s.id=b.snapshot_id
 JOIN custom_checkout_policies p ON p.application_id=x.application_id AND p.currency=s.currency AND p.provider_connection_id=x.provider_connection_id
 JOIN addresses a ON a.application_id=s.application_id AND a.billing_profile_id=s.profile_id AND a.is_active AND to_jsonb(a)=s.customer->'address'
 WHERE x.application_id=$1 AND x.attempt_id=$2 AND x.saved_status='action_required' AND c.id=$3 AND c.payer_id=$4
 AND c.subject_type=$5 AND c.subject_id=$6 AND c.custom_method='card' AND c.agreed_at>clock_timestamp()-interval '23 hours'
 AND p.saved_charges_enabled AND s.total_minor BETWEEN p.minimum_minor AND p.maximum_minor FOR SHARE OF c,x,a,p`,
		m.app, attempt, m.method, m.payer, m.kind, m.subject).Scan(&connection, &intent, &reference, &currency, &amount)
	if err != nil || actor(r).SessionID == "" || platform.CheckMethodConsent(ctx, m.tx, m.app, m.method) != nil {
		methodDenied(w, r)
		return
	}
	p, err := s.methodProvider(ctx, m.app, m.method, connection)
	var obj map[string]any
	if err != nil || p.closed || !validMethodRef(intent, "pi") || p.request(ctx, "GET", "payment_intents/"+intent, "", nil, &obj) != nil ||
		obj["id"] != intent || !matchesCustomIntent(obj, m.app.String(), attempt.String(), p.customer, p.method, p.kind, reference, amount, currency) ||
		catalogState(obj) != "action_required" || !strings.HasPrefix(stringValue(obj["client_secret"]), intent+"_secret_") {
		methodDenied(w, r)
		return
	}
	kernel.WriteJSON(w, 200, map[string]string{"client_secret": stringValue(obj["client_secret"]), "status": stringValue(obj["status"])})
}

func (p methodProvider) findCustomIntent(ctx context.Context, attempt, intent string) map[string]any {
	var obj map[string]any
	if intent != "" {
		if !validMethodRef(intent, "pi") || p.request(ctx, "GET", "payment_intents/"+intent, "", nil, &obj) != nil || obj["id"] != intent {
			return nil
		}
		return obj
	}
	var page struct {
		Data []map[string]any
		More *bool `json:"has_more"`
	}
	if p.request(ctx, "GET", "payment_intents", "", url.Values{"customer": {p.customer}, "limit": {"100"}}, &page) != nil || page.More == nil || *page.More {
		return nil
	}
	for _, candidate := range page.Data {
		if metadataString(candidate, "platform93_custom_attempt") == attempt {
			if obj != nil {
				return nil
			}
			obj = candidate
		}
	}
	return obj
}
