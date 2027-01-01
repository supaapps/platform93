package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/billingorder"
)

type cardAuthorization struct {
	snapshot                         string
	authorized, capturable, captured int64
	deadline                         *time.Time
	reference                        *string
}

var stripeChargeID = regexp.MustCompile(`^ch_[a-zA-Z0-9_]+$`)

// Stripe normally sends latest_charge as an ID. Only follow that ID on the
// approved connection; never infer a deadline from the event or checkout time.
func (s *Server) cardDeadline(ctx context.Context, tx pgx.Tx, connection string, intent map[string]any) (*time.Time, error) {
	charge, expanded := intent["latest_charge"].(map[string]any)
	if !expanded {
		id := stripeObjectID(intent["latest_charge"])
		if !stripeChargeID.MatchString(id) {
			return nil, errStripeMappingPending
		}
		var cipher, version string
		if err := tx.QueryRow(ctx, `SELECT secret_ciphertext,api_version FROM provider_connections WHERE id=$1 AND provider='stripe' AND status='active'`, connection).Scan(&cipher, &version); err != nil {
			return nil, err
		}
		secret, err := s.app.Vault.Decrypt(cipher, "billing-provider:"+connection+":secret")
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		raw, err := stripeRequest(ctx, http.MethodGet, "https://api.stripe.com/v1/charges/"+id, string(secret), version, "", nil)
		if err != nil {
			return nil, err
		}
		if json.Unmarshal(raw, &charge) != nil || stripeObjectID(charge) != id || stripeObjectID(charge["payment_intent"]) != stringValue(intent["id"]) {
			return nil, errStripeAssociation
		}
	}
	if linked := stripeObjectID(charge["payment_intent"]); linked != "" && linked != stringValue(intent["id"]) {
		return nil, errStripeAssociation
	}
	details := charge["payment_method_details"]
	if method := stringValue(nestedValue(details, "type")); method != "" && method != "card" {
		return nil, errStripeAssociation
	}
	deadline := unixTimeValue(nestedValue(details, "card", "capture_before"))
	if deadline == nil || deadline.Unix() <= 0 {
		return nil, errStripeMappingPending
	}
	return deadline, nil
}

// The intent can be known before settlement. Never use the order's settled
// pointer to correlate an authorization.
func bindManualIntent(ctx context.Context, tx pgx.Tx, app, connection, checkout, intent string) error {
	tag, err := tx.Exec(ctx, `UPDATE checkout_sessions SET manual_intent_id=$4
 WHERE application_id=$1 AND provider_connection_id=$2 AND id=$3
 AND (manual_intent_id IS NULL OR manual_intent_id=$4)`, app, connection, checkout, intent)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errStripeAssociation
	}
	return nil
}

// Lock the attempt before inspecting prior payment state. A late intent.created
// or amount_capturable_updated cannot reopen a terminal authorization.
func (s *Server) readAuthorization(ctx context.Context, tx pgx.Tx, app, connection string, checkout *string, intent map[string]any) (*cardAuthorization, bool, error) {
	if checkout == nil {
		return nil, false, nil
	}
	var a cardAuthorization
	var currency string
	var partial bool
	err := tx.QueryRow(ctx, `SELECT s.id,s.currency,s.external_reference,(o.policy_snapshot->>'allow_partial_capture')::boolean
 FROM checkout_sessions c JOIN prices p ON p.application_id=c.application_id AND p.id=c.price_id
 JOIN billing_orders o ON o.application_id=c.application_id AND o.id=c.order_id
 JOIN billing_snapshots s ON s.application_id=o.application_id AND s.id=o.snapshot_id
 WHERE c.application_id=$1 AND c.provider_connection_id=$2 AND c.id=$3 AND p.capture_method='manual'
 AND o.policy_snapshot->>'capture_method'='manual' AND o.strategy='direct' FOR UPDATE OF c`, app, connection, *checkout).Scan(&a.snapshot, &currency, &a.reference, &partial)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var old string
	var previous *int64
	err = tx.QueryRow(ctx, `SELECT status,authorized_minor,capture_before FROM payments
 WHERE application_id=$1 AND provider_connection_id=$2 AND provider_payment_id=$3 FOR UPDATE`, app, connection, intent["id"]).Scan(&old, &previous, &a.deadline)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, false, err
	}
	status := stringValue(intent["status"])
	if old == "succeeded" || old == "canceled" || old == "requires_capture" && status != "requires_capture" && status != "succeeded" && status != "canceled" {
		return nil, true, nil
	}
	if method := stringValue(intent["capture_method"]); method != "" && method != "manual" {
		return nil, false, errStripeAssociation
	}
	if methods, ok := intent["payment_method_types"].([]any); ok && (len(methods) != 1 || methods[0] != "card") {
		return nil, false, errStripeAssociation
	}
	a.authorized = int64Number(intent["amount"])
	a.captured = int64Number(intent["amount_received"])
	a.capturable = int64Number(intent["amount_capturable"])
	if a.authorized <= 0 || normalizedCurrency(intent["currency"]) != currency || previous != nil && *previous != a.authorized ||
		a.captured < 0 || a.capturable < 0 || a.capturable > a.authorized-a.captured {
		return nil, false, errStripeAssociation
	}
	switch status {
	case "requires_capture":
		if a.capturable == 0 || a.captured != 0 {
			return nil, false, errStripeAssociation
		}
		a.deadline, err = s.cardDeadline(ctx, tx, connection, intent)
		if err != nil {
			return nil, false, err
		}
	case "succeeded":
		if a.captured == 0 || a.capturable != 0 || !partial && a.captured != a.authorized {
			return nil, false, errStripeAssociation
		}
	case "canceled":
		if previous == nil {
			return nil, false, nil
		}
		a.capturable = 0
	default:
		if a.captured != 0 || a.capturable != 0 {
			return nil, false, errStripeAssociation
		}
		return nil, false, nil
	}
	if err := bindManualIntent(ctx, tx, app, connection, *checkout, stringValue(intent["id"])); err != nil {
		return nil, false, err
	}
	return &a, false, nil
}

// Either receipt can arrive first. Both a completed session and an actual
// capture are required; Observe fences grants against retries and other intents.
func (s *Server) fulfillCapturedCard(ctx context.Context, tx pgx.Tx, app, connection, checkout, intent string) error {
	var subjectType, subjectID, product, price string
	var reference *string
	var validity *int64
	err := tx.QueryRow(ctx, `SELECT c.subject_type,c.subject_id,s.lines#>>'{0,product_id}',c.price_id,s.external_reference,
 (s.lines#>>'{0,validity_seconds}')::bigint FROM checkout_sessions c
 JOIN payments p ON p.application_id=c.application_id AND p.checkout_session_id=c.id AND p.provider_connection_id=c.provider_connection_id
 JOIN billing_snapshots s ON s.application_id=p.application_id AND s.id=p.authorization_snapshot_id
 WHERE c.application_id=$1 AND c.provider_connection_id=$2 AND c.id=$3 AND c.status='completed'
 AND p.provider_payment_id=$4 AND p.status='succeeded' AND p.captured_minor>0`, app, connection, checkout, intent).Scan(&subjectType, &subjectID, &product, &price, &reference, &validity)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	first, err := billingorder.Observe(ctx, tx, app, connection, checkout, true, intent, checkout)
	if err != nil || !first {
		return err
	}
	var expires *time.Time
	if validity != nil {
		v := s.app.Now().Add(time.Duration(*validity) * time.Second)
		expires = &v
	}
	return s.upsertProviderGrant(ctx, tx, app, subjectType, subjectID, product, price, "one_time", checkout, reference, expires, false)
}
