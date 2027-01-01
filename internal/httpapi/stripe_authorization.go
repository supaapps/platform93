package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/supaapps/platform93/internal/billingorder"
)

type cardAuthorization struct {
	snapshot                         string
	authorized, capturable, captured int64
	deadline                         *time.Time
	reference                        *string
}

var stripeChargeID = regexp.MustCompile(`^ch_[a-zA-Z0-9_]+$`)

type chargeLookup struct{ connection, intent, charge string }

func (*chargeLookup) Error() string { return "Stripe charge details required" }

// Roll back the discovery pass before any provider I/O. Run the entire
// receipt check again under lock: another delivery may have won meanwhile.
func (s *Server) withChargeLookup(ctx context.Context, run func(context.Context, pgx.Tx) error) error {
	attempt := func(ctx context.Context) error {
		return s.withStripeTransaction(ctx, func(tx pgx.Tx) error { return run(ctx, tx) })
	}
	err := attempt(ctx)
	var lookup *chargeLookup
	if !errors.As(err, &lookup) {
		return err
	}
	var cipher, version string
	if err := s.app.DB.QueryRow(ctx, `SELECT secret_ciphertext,api_version FROM provider_connections WHERE id=$1 AND provider='stripe' AND status='active'`, lookup.connection).Scan(&cipher, &version); err != nil {
		return err
	}
	secret, err := s.app.Vault.Decrypt(cipher, "billing-provider:"+lookup.connection+":secret")
	if err != nil {
		return err
	}
	fetch, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	raw, err := stripeRequest(fetch, http.MethodGet, "https://api.stripe.com/v1/charges/"+lookup.charge, string(secret), version, "", nil)
	if err != nil {
		return err
	}
	var charge map[string]any
	if json.Unmarshal(raw, &charge) != nil || stripeObjectID(charge) != lookup.charge || stripeObjectID(charge["payment_intent"]) != lookup.intent {
		return errStripeAssociation
	}
	return attempt(context.WithValue(ctx, *lookup, charge))
}

func cardDeadline(ctx context.Context, connection string, intent map[string]any, stored *time.Time) (*time.Time, error) {
	charge, expanded := intent["latest_charge"].(map[string]any)
	if !expanded {
		if stored != nil {
			return stored, nil
		}
		id := stripeObjectID(intent["latest_charge"])
		if !stripeChargeID.MatchString(id) {
			return nil, errStripeMappingPending
		}
		key := chargeLookup{connection, stringValue(intent["id"]), id}
		charge, _ = ctx.Value(key).(map[string]any)
		if charge == nil {
			return nil, &key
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
	var customer *string
	var total int64
	err := tx.QueryRow(ctx, `SELECT s.id,s.currency,s.external_reference,(o.policy_snapshot->>'allow_partial_capture')::boolean,c.custom_customer_id,s.total_minor
 FROM checkout_sessions c LEFT JOIN prices p ON p.application_id=c.application_id AND p.id=c.price_id
 JOIN billing_orders o ON o.application_id=c.application_id AND o.id=c.order_id
 JOIN billing_snapshots s ON s.application_id=o.application_id AND s.id=o.snapshot_id
 WHERE c.application_id=$1 AND c.provider_connection_id=$2 AND c.id=$3 AND (p.capture_method='manual' OR c.custom_attempt_id IS NOT NULL)
 AND o.policy_snapshot->>'capture_method'='manual' AND o.strategy='direct' FOR UPDATE OF c,o`, app, connection, *checkout).Scan(&a.snapshot, &currency, &a.reference, &partial, &customer, &total)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if customer != nil {
		methods, _ := intent["payment_method_types"].([]any)
		if stripeObjectID(intent["customer"]) != *customer || intent["amount"] != float64(total) || intent["invoice"] != nil ||
			intent["capture_method"] != "manual" || len(methods) != 1 || methods[0] != "card" || metadataString(intent, "platform93_checkout_id") != "" {
			return nil, false, errStripeAssociation
		}
		for _, k := range []string{"amount_received", "amount_capturable"} {
			if v, ok := intent[k].(float64); !ok || v != float64(int64Number(v)) {
				return nil, false, errStripeAssociation
			}
		}
	}
	var old string
	var previous *int64
	var observed *time.Time
	err = tx.QueryRow(ctx, `SELECT status,authorized_minor,capture_before,authorization_observed_at FROM payments
 WHERE application_id=$1 AND provider_connection_id=$2 AND provider_payment_id=$3 FOR UPDATE`, app, connection, intent["id"]).Scan(&old, &previous, &a.deadline, &observed)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, false, err
	}
	status := stringValue(intent["status"])
	if at, ok := ctx.Value(stripeObservationTime{}).(time.Time); ok && observed != nil && at.Before(*observed) && status != "succeeded" && status != "canceled" {
		return nil, true, nil
	}
	if old == "succeeded" || old == "canceled" || old == "requires_capture" && status != "requires_capture" && status != "succeeded" && status != "canceled" {
		return nil, true, nil
	}
	if method := stringValue(intent["capture_method"]); method != "" && method != "manual" {
		return nil, false, errStripeAssociation
	}
	if methods, ok := intent["payment_method_types"].([]any); ok && (len(methods) != 1 || methods[0] != "card") {
		return nil, false, errStripeAssociation
	}
	if status == "succeeded" || status == "canceled" && previous != nil {
		methods, _ := intent["payment_method_types"].([]any)
		if intent["capture_method"] != "manual" || len(methods) != 1 || methods[0] != "card" {
			return nil, false, errStripeAssociation
		}
		// Missing or fractional terminal amounts are not evidence of zero.
		for _, key := range []string{"amount", "amount_received", "amount_capturable"} {
			n, ok := intent[key].(float64)
			if !ok || n != float64(int64Number(n)) {
				return nil, false, errStripeAssociation
			}
		}
	}
	a.authorized = int64Number(intent["amount"])
	a.captured = int64Number(intent["amount_received"])
	a.capturable = int64Number(intent["amount_capturable"])
	if a.authorized <= 0 || normalizedCurrency(intent["currency"]) != currency || previous != nil && *previous != a.authorized ||
		a.captured < 0 || a.capturable < 0 || a.capturable > a.authorized-a.captured {
		return nil, false, errStripeAssociation
	}
	// Expired or failed attempts can still deliver late provider events.
	// Check under the order lock before requesting charge details.
	if status == "requires_capture" || status == "succeeded" {
		var conflict bool
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM payments WHERE application_id=$1
 AND authorization_snapshot_id=$2 AND status IN ('requires_capture','succeeded')
 AND (provider_connection_id,provider_payment_id)<>($3,$4))`, app, a.snapshot, connection, intent["id"]).Scan(&conflict)
		if err != nil {
			return nil, false, err
		}
		if conflict {
			return nil, false, errStripeAssociation
		}
	}
	switch status {
	case "requires_capture":
		if a.capturable == 0 || a.captured != 0 {
			return nil, false, errStripeAssociation
		}
		if ctx.Value(blockedCardRecovery{}) == stringValue(intent["id"]) {
			if previous != nil {
				return nil, true, nil
			}
			a.capturable = 0
			break
		}
		a.deadline, err = cardDeadline(ctx, connection, intent, a.deadline)
		if err != nil {
			return nil, false, err
		}
	case "succeeded":
		if a.captured == 0 || a.capturable != 0 || !partial && a.captured != a.authorized {
			return nil, false, errStripeAssociation
		}
	case "canceled":
		if previous == nil {
			// A cancellation alone is not evidence that funds were held.
			// Keep correlation so later metadata-free events stay terminal.
			return nil, false, bindManualIntent(ctx, tx, app, connection, *checkout, stringValue(intent["id"]))
		}
		if a.capturable != 0 || a.captured != 0 {
			return nil, false, errStripeAssociation
		}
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

func authorizationWriteError(err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23505" && pg.ConstraintName == "one_live_authorization" {
		return errStripeAssociation
	}
	return err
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
 JOIN payment_operations op ON op.application_id=p.application_id AND op.payment_id=p.id
 AND op.completed_at IS NOT NULL AND op.fulfill_entitlement AND op.action='capture'
 AND op.amount_minor=p.captured_minor AND op.snapshot_id=p.authorization_snapshot_id
 JOIN billing_snapshots s ON s.application_id=p.application_id AND s.id=p.authorization_snapshot_id
 AND (s.subject_type,s.subject_id)=(c.subject_type,c.subject_id)
 AND public.eligible_entitlement_line(s.lines,c.price_id)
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
