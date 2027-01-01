package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/billingorder"
	"github.com/supaapps/platform93/internal/kernel"
	"github.com/supaapps/platform93/internal/platform"
)

// Check the dedicated Stripe customer without holding database locks. The
// immutable consent, seller and payer are checked again under lock at reserve.
func (s *Server) checkCatalogCard(ctx context.Context, app uuid.UUID, in catalogRequest) error {
	var connection uuid.UUID
	err := s.app.DB.QueryRow(ctx, `SELECT provider_connection_id FROM payment_method_consents
 WHERE application_id=$1 AND id=$2 AND subject_type=$3 AND subject_id=$4 AND merchant_id=$5
 AND catalog_price_id=$6 AND activated_at IS NOT NULL AND revoked_at IS NULL`,
		app, in.Method, in.Kind, in.Subject, in.Merchant, in.Price).Scan(&connection)
	if err != nil {
		return err
	}
	p, err := s.methodProvider(ctx, app, in.Method, connection)
	if err != nil {
		return err
	}
	if p.closed || !validMethodRef(p.method, "pm") || !validMethodRef(p.customer, "cus") {
		return platform.ErrPayerConsent
	}
	var card map[string]any
	if err = p.request(ctx, "GET", "payment_methods/"+p.method, "", nil, &card); err != nil {
		return err
	}
	if card["id"] != p.method || card["type"] != "card" || stripeObjectID(card["customer"]) != p.customer {
		return platform.ErrPayerConsent
	}
	return nil
}

func (s *Server) loadCatalog(ctx context.Context, app, id uuid.UUID) (catalogAttempt, methodProvider, error) {
	c := catalogAttempt{app: app, id: id}
	var p methodProvider
	err := s.app.DB.QueryRow(ctx, `SELECT a.provider_connection_id,a.saved_method_id,coalesce(a.saved_intent_id,''),a.saved_status,
 s.external_reference,s.currency,s.total_minor FROM checkout_sessions a
 JOIN billing_orders o ON o.application_id=a.application_id AND o.id=a.order_id
 JOIN billing_snapshots s ON s.application_id=a.application_id AND s.id=o.snapshot_id
 WHERE a.application_id=$1 AND a.id=$2 AND a.saved_method_id IS NOT NULL AND o.strategy='direct'`, app, id).
		Scan(&c.connection, &c.method, &c.intent, &c.status, &c.reference, &c.currency, &c.amount)
	if err == nil {
		p, err = s.methodProvider(ctx, app, c.method, c.connection)
	}
	return c, p, err
}

// Provider failures leave a pending attempt. Replays can only read Stripe;
// a missing result is not proof that it is safe to charge again.
func (s *Server) syncCatalog(ctx context.Context, app, id uuid.UUID, dispatch bool) {
	c, p, err := s.loadCatalog(ctx, app, id)
	if err != nil || c.status == "succeeded" || c.status == "declined" {
		return
	}
	var obj map[string]any
	switch {
	case dispatch:
		if p.closed || c.intent != "" || c.status != "pending" {
			return
		}
		form := url.Values{"customer": {p.customer}, "payment_method": {p.method}, "amount": {strconv.FormatInt(c.amount, 10)}, "currency": {strings.ToLower(c.currency)},
			"payment_method_types[]": {"card"}, "capture_method": {"automatic"}, "confirm": {"true"}, "off_session": {"true"},
			"metadata[platform93_application_id]": {app.String()}, "metadata[platform93_checkout_id]": {id.String()}, "metadata[platform93_saved_attempt]": {id.String()}}
		raw, e := stripeResponse(ctx, "POST", "https://api.stripe.com/v1/payment_intents", p.secret, p.version, "catalog-"+id.String(), form, true)
		if e != nil || json.Unmarshal(raw, &obj) != nil {
			return
		}
	case c.intent != "":
		if p.request(ctx, "GET", "payment_intents/"+c.intent, "", nil, &obj) != nil || stringValue(obj["id"]) != c.intent {
			return
		}
	default:
		// Setup creates a dedicated Stripe customer per consent.
		var list struct{ Data []map[string]any }
		if p.request(ctx, "GET", "payment_intents", "", url.Values{"customer": {p.customer}, "limit": {"100"}}, &list) != nil {
			return
		}
		for _, candidate := range list.Data {
			if metadataString(candidate, "platform93_saved_attempt") == id.String() {
				if obj != nil {
					return
				}
				obj = candidate
			}
		}
	}
	if metadataString(obj, "platform93_saved_attempt") == id.String() && metadataString(obj, "platform93_checkout_id") == id.String() {
		_ = s.normalizeStripePayment(ctx, app.String(), c.connection.String(), obj)
	}
}

func catalogState(obj map[string]any) string {
	switch obj["status"] {
	case "succeeded":
		return "succeeded"
	case "requires_action":
		return "action_required"
	case "requires_payment_method":
		if nestedValue(obj, "last_payment_error", "code") == "authentication_required" || nestedValue(obj, "last_payment_error", "decline_code") == "authentication_required" {
			return "action_required"
		}
		return "declined"
	case "canceled":
		return "declined"
	case "processing", "requires_confirmation":
		return "pending"
	}
	return ""
}

func (c catalogAttempt) matches(obj map[string]any, customer, method string) bool {
	pm := stripeObjectID(obj["payment_method"])
	if pm == "" && obj["status"] == "requires_payment_method" {
		pm = stripeObjectID(nestedValue(obj, "last_payment_error", "payment_method"))
	}
	capture := stringValue(obj["capture_method"])
	amount, ok := obj["amount"].(float64)
	return ok && amount == float64(c.amount) && (obj["status"] != "succeeded" || obj["amount_received"] == amount) &&
		validMethodRef(stringValue(obj["id"]), "pi") && (c.intent == "" || obj["id"] == c.intent) &&
		metadataString(obj, "platform93_application_id") == c.app.String() && metadataString(obj, "platform93_checkout_id") == c.id.String() &&
		metadataString(obj, "platform93_saved_attempt") == c.id.String() && metadataString(obj, "platform93_custom_attempt") == "" &&
		stripeObjectID(obj["customer"]) == customer && pm == method && stripeObjectID(obj["invoice"]) == "" &&
		(capture == "automatic" || capture == "automatic_async") && normalizedCurrency(obj["currency"]) == c.currency
}

// Serialize webhook, immediate response and read-back on the same attempt.
// A confirmed success is terminal, even if an earlier failure arrives late.
func observeCatalog(ctx context.Context, tx pgx.Tx, app, connection string, checkout *string, obj map[string]any) (bool, bool, error) {
	tagged := metadataString(obj, "platform93_saved_attempt") != ""
	if checkout == nil {
		if tagged {
			return false, false, errStripeAssociation
		}
		return false, false, nil
	}
	var c catalogAttempt
	var customer, method string
	err := tx.QueryRow(ctx, `SELECT a.application_id,a.id,a.saved_status,coalesce(a.saved_intent_id,''),s.currency,s.total_minor,s.external_reference,m.provider_customer_id,m.payment_method_id
 FROM checkout_sessions a JOIN payment_method_consents m ON m.application_id=a.application_id AND m.id=a.saved_method_id
 JOIN billing_orders o ON o.application_id=a.application_id AND o.id=a.order_id
 JOIN billing_snapshots s ON s.application_id=o.application_id AND s.id=o.snapshot_id
 WHERE a.application_id=$1 AND a.provider_connection_id=$2 AND a.id=$3 FOR UPDATE OF a`, app, connection, *checkout).
		Scan(&c.app, &c.id, &c.status, &c.intent, &c.currency, &c.amount, &c.reference, &customer, &method)
	if errors.Is(err, pgx.ErrNoRows) && !tagged {
		return false, false, nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return false, false, errStripeAssociation
	}
	if err != nil {
		return false, false, err
	}
	state := catalogState(obj)
	if state == "" || !c.matches(obj, customer, method) {
		return false, false, errStripeAssociation
	}
	if c.status == "succeeded" || (c.status == "declined" && state != "succeeded") || (c.status == "action_required" && state != "succeeded" && state != "declined") {
		return true, true, nil
	}
	// Never persist provider error text or accept a provider-supplied reference.
	delete(obj, "last_payment_error")
	mapValue(obj["metadata"])["platform93_external_reference"] = c.reference
	_, err = tx.Exec(ctx, `UPDATE checkout_sessions SET saved_status=$3,saved_intent_id=$4,
 status=CASE $3 WHEN 'succeeded' THEN 'completed' WHEN 'declined' THEN 'failed' ELSE 'open' END,updated_at=now()
 WHERE application_id=$1 AND id=$2`, app, *checkout, state, obj["id"])
	return true, false, err
}

func (s *Server) fulfillCatalog(ctx context.Context, tx pgx.Tx, app, connection, id, intent string) error {
	var kind, subject, product, price, ref string
	var validity *int64
	var grant bool
	err := tx.QueryRow(ctx, `SELECT c.subject_type,c.subject_id,s.lines#>>'{0,product_id}',c.price_id,s.external_reference,
 (s.lines#>>'{0,validity_seconds}')::bigint,public.eligible_entitlement_line(s.lines,c.price_id)
 FROM checkout_sessions c JOIN billing_orders o ON o.application_id=c.application_id AND o.id=c.order_id
 JOIN billing_snapshots s ON s.application_id=o.application_id AND s.id=o.snapshot_id
 WHERE c.application_id=$1 AND c.id=$2 AND c.saved_intent_id=$3 AND c.saved_status='succeeded'`, app, id, intent).Scan(&kind, &subject, &product, &price, &ref, &validity, &grant)
	if err != nil || !grant {
		return err
	}
	first, err := billingorder.Observe(ctx, tx, app, connection, id, true, intent, id)
	if err != nil || !first {
		return err
	}
	var expires *time.Time
	if validity != nil {
		end := s.app.Now().Add(time.Duration(*validity) * time.Second)
		expires = &end
	}
	return s.upsertProviderGrant(ctx, tx, app, kind, subject, product, price, "one_time", id, &ref, expires, false)
}

func (s *Server) authenticateCatalog(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Attempt uuid.UUID `json:"attempt_id"`
	}
	if !kernel.DecodeJSON(w, r, &in) {
		return
	}
	m := s.methodAccess(w, r)
	if m == nil {
		return
	}
	ctx := r.Context()
	defer m.tx.Rollback(ctx)
	var approved bool
	err := m.tx.QueryRow(ctx, `SELECT true FROM payment_method_consents m JOIN checkout_sessions a
 ON a.application_id=m.application_id AND a.saved_method_id=m.id
 WHERE m.application_id=$1 AND m.id=$2 AND m.payer_id=$3 AND m.subject_type=$4 AND m.subject_id=$5 AND a.id=$6
 AND a.saved_status='action_required' AND m.revoked_at IS NULL FOR SHARE OF m`, m.app, m.method, m.payer, m.kind, m.subject, in.Attempt).Scan(&approved)
	if errors.Is(err, pgx.ErrNoRows) {
		s.authenticateCustom(w, r, m, in.Attempt)
		return
	}
	if err != nil || !approved || actor(r).SessionID == "" || platform.CheckMethodConsent(ctx, m.tx, m.app, m.method) != nil {
		methodDenied(w, r)
		return
	}
	c, p, err := s.loadCatalog(ctx, m.app, in.Attempt)
	var obj map[string]any
	if err != nil || p.closed || c.intent == "" || p.request(ctx, "GET", "payment_intents/"+c.intent, "", nil, &obj) != nil ||
		!c.matches(obj, p.customer, p.method) || catalogState(obj) != "action_required" || !strings.HasPrefix(stringValue(obj["client_secret"]), c.intent+"_secret_") {
		catalogConflict(w, r)
		return
	}
	kernel.WriteJSON(w, 200, map[string]string{"client_secret": stringValue(obj["client_secret"]), "status": stringValue(obj["status"])})
}
