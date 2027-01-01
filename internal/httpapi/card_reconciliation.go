package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/database"
	"github.com/supaapps/platform93/internal/kernel"
	"github.com/supaapps/platform93/internal/platform"
)

// Only claim IDs with installation authority. Provider credentials and all
// mutations use the application's scope. A crash leaves a bounded polling delay.
func RunCardReconciliation(ctx context.Context, app *platform.App) error {
	s := &Server{app: app}
	var failures error
	for range 50 {
		var tenant, checkout string
		err := app.DB.QueryRow(ctx, `WITH due AS (
 SELECT c.id,c.application_id FROM checkout_sessions c
 LEFT JOIN prices price ON price.application_id=c.application_id AND price.id=c.price_id AND price.capture_method='manual'
 LEFT JOIN payments p ON p.application_id=c.application_id AND p.checkout_session_id=c.id AND p.authorization_snapshot_id IS NOT NULL
 WHERE c.policy_snapshot->>'capture_method'='manual' AND c.card_check_after<=clock_timestamp()
 AND (price.id IS NOT NULL OR c.custom_attempt_id IS NOT NULL)
 AND NOT EXISTS(SELECT FROM payments ended WHERE ended.application_id=c.application_id AND ended.checkout_session_id=c.id
 AND ended.provider_connection_id=c.provider_connection_id AND ended.provider_payment_id=c.manual_intent_id
 AND ended.status='canceled' AND ended.authorization_snapshot_id IS NULL)
 AND (p.id IS NOT NULL OR c.status IN ('open','completed')) AND (c.provider_session_id IS NOT NULL OR c.manual_intent_id IS NOT NULL)
 AND (p.id IS NULL OR p.status='requires_capture' OR
 (p.status='succeeded' AND p.captured_minor=p.authorized_minor AND c.custom_attempt_id IS NOT NULL AND EXISTS(
 SELECT FROM custom_checkouts x JOIN payment_lifecycle l ON l.application_id=x.application_id AND l.payment_id=p.id
 WHERE x.application_id=c.application_id AND x.attempt_id=c.id AND x.paid AND x.tax_transaction_id IS NULL
 AND l.event_type='payment.captured' AND l.created_at>clock_timestamp()-interval '20 hours'))
 OR (p.status IN ('succeeded','canceled') AND NOT EXISTS(
 SELECT FROM payment_lifecycle l WHERE l.application_id=p.application_id AND l.payment_id=p.id
 AND l.event_type IN ('payment.captured','payment.authorization_released','payment.authorization_expired'))))
 ORDER BY c.card_check_after,c.id LIMIT 1 FOR UPDATE OF c SKIP LOCKED)
 UPDATE checkout_sessions c SET card_check_after=clock_timestamp()+interval '2 minutes'
 FROM due WHERE c.application_id=due.application_id AND c.id=due.id RETURNING c.application_id,c.id`).Scan(&tenant, &checkout)
		if errors.Is(err, pgx.ErrNoRows) {
			break
		}
		if err != nil {
			return err
		}
		scope := database.Application(ctx, tenant)
		item, cancel := context.WithTimeout(scope, 50*time.Second)
		err = s.reconcileCheckout(item, tenant, checkout)
		cancel()
		if err != nil {
			failures = errors.Join(failures, err)
		}
	}
	return failures
}

type cardPoll struct {
	paymentOperation
	session, sessionStatus, status, actionPolicy, owner string
	deadline                                            *time.Time
	agreed                                              bool
}

func (s *Server) reconcileCheckout(ctx context.Context, app, checkout string) error {
	var p cardPoll
	p.app, p.checkout = app, checkout
	err := s.app.DB.QueryRow(ctx, `SELECT c.status,coalesce(c.provider_session_id,''),coalesce(c.manual_intent_id,''),
 pc.id,pc.secret_ciphertext,pc.api_version,coalesce(b.provider_customer_id,''),s.currency,s.total_minor,
 coalesce(pay.id::text,''),coalesce(pay.status,''),pay.capture_before,coalesce(pay.capturable_minor,0),
 coalesce(o.policy_snapshot->>'expiry_action','release'),c.expiry_capture_actor IS NOT NULL AND o.policy_snapshot @> '{"expiry_capture_agreed":true}',coalesce(d.actor_type,''),
 s.subject_type,s.subject_id,coalesce(price.product_id::text,''),coalesce(c.price_id::text,'')
 FROM checkout_sessions c JOIN applications a ON a.id=c.application_id AND a.deleted_at IS NULL
 LEFT JOIN prices price ON price.application_id=c.application_id AND price.id=c.price_id AND price.capture_method='manual'
 JOIN provider_connections pc ON pc.id=c.provider_connection_id AND pc.provider='stripe' AND pc.status='active'
 AND (pc.application_id=c.application_id OR (pc.application_id IS NULL AND pc.inheritable AND (pc.organization_id IS NULL OR pc.organization_id=a.organization_id)))
 JOIN billing_orders o ON o.application_id=c.application_id AND o.id=c.order_id AND o.strategy='direct'
 AND o.purpose='purchase' AND o.policy_snapshot=c.policy_snapshot AND o.policy_snapshot->>'capture_method'='manual'
 JOIN billing_snapshots s ON s.application_id=c.application_id AND s.id=o.snapshot_id
 AND ((s.source_type='checkout' AND price.id IS NOT NULL) OR (s.source_type='order' AND c.custom_attempt_id IS NOT NULL))
 AND NOT (s.lines->0 ? 'credit_balance')
 AND (s.subject_type,s.subject_id)=(c.subject_type,c.subject_id)
 LEFT JOIN billing_customers b ON b.application_id=c.application_id AND b.provider_connection_id=pc.id
 AND (c.custom_customer_id IS NULL OR c.custom_customer_id=b.provider_customer_id)
 AND (b.subject_type,b.subject_id)=(s.subject_type,s.subject_id)
 LEFT JOIN payments pay ON pay.application_id=c.application_id AND pay.checkout_session_id=c.id
 AND pay.provider_connection_id=pc.id AND pay.provider_payment_id=c.manual_intent_id AND pay.authorization_snapshot_id=s.id
 LEFT JOIN payment_operations d ON d.application_id=c.application_id AND d.payment_id=pay.id
 WHERE c.application_id=$1 AND c.id=$2`, app, checkout).Scan(&p.sessionStatus, &p.session, &p.intent, &p.connection, &p.cipher, &p.version, &p.customer, &p.currency, &p.initial, &p.payment, &p.status, &p.deadline, &p.available, &p.actionPolicy, &p.agreed, &p.owner,
		&p.subjectType, &p.subjectID, &p.productID, &p.priceID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			// Disabled connections still need a merchant notification.
			err = s.app.DB.QueryRow(ctx, "SELECT id FROM payments WHERE application_id=$1 AND checkout_session_id=$2 AND authorization_snapshot_id IS NOT NULL", app, checkout).Scan(&p.payment)
			if err == nil || errors.Is(err, pgx.ErrNoRows) {
				return s.recordCardCheck(ctx, p, "connection_unavailable", true)
			}
		}
		return err
	}
	result, attention, err := s.pollCard(ctx, p)
	if err != nil {
		var provider stripeHTTPError
		if errors.As(err, &provider) && provider.StatusCode == 402 && p.actionPolicy == "capture" {
			result = "capture_failed"
		} else {
			result = "unconfirmed"
		}
		attention = true
	}
	return s.recordCardCheck(ctx, p, result, attention)
}

func (s *Server) recordCardCheck(ctx context.Context, p cardPoll, result string, attention bool) error {
	// A provider timeout must not cancel the local outcome and notification.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return s.withStripeTransaction(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE checkout_sessions SET card_check_result=$3 WHERE application_id=$1 AND id=$2`, p.app, p.checkout, result)
		if err != nil || p.payment == "" {
			return err
		}
		if result == "capture_failed" {
			if err = s.paymentEvent(ctx, tx, p.app, p.payment, "capture_failed", result); err != nil {
				return err
			}
		}
		if attention {
			return s.paymentEvent(ctx, tx, p.app, p.payment, "action_required", result)
		}
		return nil
	})
}

func expandCharge() url.Values { return url.Values{"expand[]": {"latest_charge"}} }

// Only a directly verified intent can recover a hold without a usable cutoff.
type blockedCardRecovery struct{}

func matchesCutoff(raw []byte, intent string, deadline time.Time) bool {
	var obj map[string]any
	if json.Unmarshal(raw, &obj) != nil {
		return false
	}
	charge := obj["latest_charge"]
	cutoff, ok := nestedValue(charge, "payment_method_details", "card", "capture_before").(float64)
	return stripeChargeID.MatchString(stripeObjectID(charge)) && stripeObjectID(nestedValue(charge, "payment_intent")) == intent &&
		nestedValue(charge, "payment_method_details", "type") == "card" && ok && cutoff == float64(deadline.Unix()) && deadline.Nanosecond() == 0
}

func (s *Server) pollCard(ctx context.Context, p cardPoll) (string, bool, error) {
	secret, err := s.app.Vault.Decrypt(p.cipher, "billing-provider:"+p.connection+":secret")
	if err != nil {
		return "", true, err
	}
	if p.intent == "" {
		return s.pollOpenSession(ctx, p, string(secret))
	}
	if p.priceID == "" && p.status == "succeeded" {
		return "tax_recorded", false, s.recordCustomCardTax(ctx, p, string(secret))
	}
	if !paymentIntentID.MatchString(p.intent) || p.customer == "" {
		return "invalid_association", true, nil
	}
	raw, err := stripeRequest(ctx, http.MethodGet, "https://api.stripe.com/v1/payment_intents/"+p.intent, string(secret), p.version, "", expandCharge())
	if err != nil {
		return "", true, err
	}
	obj, err := p.validateIntent(raw)
	if err != nil {
		return "", true, err
	}
	if obj["status"] == "succeeded" || obj["status"] == "canceled" {
		var source map[string]any
		if err = json.Unmarshal(raw, &source); err != nil {
			return "", true, err
		}
		obj["canceled_at"], obj["cancellation_reason"] = source["canceled_at"], source["cancellation_reason"]
		return "terminal", false, s.withStripeTransaction(ctx, func(tx pgx.Tx) error {
			if p.status == "succeeded" || p.status == "canceled" {
				// Backfill only after a provider read agrees with the prior terminal observation.
				var captured int64
				if err := tx.QueryRow(ctx, "SELECT captured_minor FROM payments WHERE application_id=$1 AND id=$2 FOR UPDATE", p.app, p.payment).Scan(&captured); err != nil {
					return err
				}
				if p.status != obj["status"] || captured != int64Number(obj["amount_received"]) || int64Number(obj["amount_capturable"]) != 0 {
					return errStripeAssociation
				}
				return s.observeCard(ctx, tx, p.app, p.payment, &cardAuthorization{deadline: p.deadline}, obj)
			}
			return s.normalizeStripePaymentTx(ctx, tx, p.app, p.connection, obj)
		})
	}
	if obj["status"] != "requires_capture" || int64Number(obj["amount_received"]) != 0 {
		return "ambiguous_status", true, nil
	}
	if p.payment == "" || p.deadline == nil {
		// Recover an intent whose authorization webhook never arrived.
		var expanded map[string]any
		if err = json.Unmarshal(raw, &expanded); err != nil {
			return "", true, err
		}
		obj["latest_charge"] = expanded["latest_charge"]
		deadline := unixTimeValue(nestedValue(obj["latest_charge"], "payment_method_details", "card", "capture_before"))
		if deadline == nil || deadline.Unix() <= 0 || !matchesCutoff(raw, p.intent, *deadline) {
			if p.payment != "" {
				return "missing_cutoff", true, nil
			}
			// Persist the verified hold and its alert together, but make no
			// amount available to either dispatch path until recovery.
			ctx = context.WithValue(ctx, blockedCardRecovery{}, p.intent)
			return "missing_cutoff", true, s.normalizeStripePayment(ctx, p.app, p.connection, obj)
		}
		return "recovered", false, s.normalizeStripePayment(ctx, p.app, p.connection, obj)
	}
	if p.deadline == nil || !matchesCutoff(raw, p.intent, *p.deadline) || int64Number(obj["amount_capturable"]) != p.available {
		return "stale_authorization", true, nil
	}
	remaining := p.deadline.Sub(s.app.Now())
	if remaining <= 30*time.Second {
		return "cutoff_elapsed", true, nil
	}
	if remaining <= 24*time.Hour {
		if err = s.withStripeTransaction(ctx, func(tx pgx.Tx) error {
			return s.paymentEvent(ctx, tx, p.app, p.payment, "authorization_expiring", "deadline_approaching")
		}); err != nil {
			return "", false, err
		}
	}
	if remaining > 10*time.Minute {
		return "authorized", false, nil
	}
	if p.owner != "" && p.owner != "scheduler" {
		return "manual_decision_pending", true, nil
	}
	if p.sessionStatus != "completed" {
		if p.sessionStatus == "open" && p.session != "" {
			// A delayed Checkout receipt must not hide an already bound hold.
			// Refresh the session, then re-read the intent on the next pass.
			if result, _, err := s.pollOpenSession(ctx, p, string(secret)); err != nil || result == "checkout_observed" {
				return result, err != nil, err
			}
		}
		return "checkout_incomplete", true, nil
	}
	switch p.actionPolicy {
	case "capture":
		if !p.agreed || p.available != p.initial {
			return "missing_capture_agreement", true, nil
		}
	case "release":
	default:
		return "invalid_policy", true, nil
	}
	return "scheduled_" + p.actionPolicy, false, s.scheduleDecision(ctx, p)
}

func (s *Server) scheduleDecision(ctx context.Context, p cardPoll) error {
	key := "card-expiry:" + p.app + ":" + p.payment
	hash := sha256.Sum256([]byte(key + ":" + p.actionPolicy))
	op := p.paymentOperation
	op.action = p.actionPolicy
	op.id = uuid.NewSHA1(uuid.NameSpaceURL, []byte(key)).String()
	err := s.withStripeTransaction(ctx, func(tx pgx.Tx) error {
		return op.reserve(ctx, tx, kernel.Actor{Type: "scheduler", ID: p.payment}, key, hash[:], paymentDecision{Reason: "Scheduled card authorization expiry"})
	})
	if err != nil || op.complete {
		return err
	}
	return s.performPayment(ctx, op, p.deadline)
}

var checkoutSessionID = regexp.MustCompile("^cs_[a-zA-Z0-9_]+$")

func (s *Server) pollOpenSession(ctx context.Context, p cardPoll, secret string) (string, bool, error) {
	if !checkoutSessionID.MatchString(p.session) {
		return "invalid_session", true, nil
	}
	endpoint := "https://api.stripe.com/v1/checkout/sessions/" + p.session
	raw, err := stripeRequest(ctx, http.MethodGet, endpoint, secret, p.version, "", nil)
	if err != nil {
		return "", true, err
	}
	var obj map[string]any
	if json.Unmarshal(raw, &obj) != nil || obj["id"] != p.session {
		return "", true, errStripeAssociation
	}
	if id := metadataString(obj, "platform93_checkout_id"); id != "" && id != p.checkout {
		return "", true, errStripeAssociation
	}
	if app := metadataString(obj, "platform93_application_id"); app != "" && app != p.app {
		return "", true, errStripeAssociation
	}
	if customer := stripeObjectID(obj["customer"]); customer != "" && p.customer != "" && customer != p.customer {
		return "", true, errStripeAssociation
	}
	if p.priceID == "" && (p.customer == "" || stripeObjectID(obj["customer"]) != p.customer ||
		metadataString(obj, "platform93_custom_attempt") != p.checkout || metadataString(obj, "platform93_application_id") != p.app ||
		metadataString(obj, "platform93_checkout_id") != "" || obj["mode"] != "payment" || obj["amount_total"] != float64(p.initial) ||
		normalizedCurrency(obj["currency"]) != p.currency) {
		return "", true, errStripeAssociation
	}
	if obj["status"] == "complete" {
		id := stripeObjectID(obj["payment_intent"])
		if !paymentIntentID.MatchString(id) || p.intent != "" && p.intent != id {
			return "", true, errStripeAssociation
		}
	}
	if obj["status"] == "open" {
		expires := unixTimeValue(obj["expires_at"])
		if expires == nil || expires.After(s.app.Now()) || p.sessionStatus != "open" || p.intent != "" || stripeObjectID(obj["payment_intent"]) != "" {
			return "checkout_open", false, nil
		}
		var unbound bool
		if err = s.app.DB.QueryRow(ctx, `SELECT EXISTS(SELECT FROM checkout_sessions WHERE application_id=$1 AND id=$2
 AND status='open' AND manual_intent_id IS NULL AND provider_session_id=$3 AND provider_connection_id=$4)`, p.app, p.checkout, p.session, p.connection).Scan(&unbound); err != nil {
			return "", true, err
		}
		if !unbound {
			return "checkout_changed", false, nil
		}
		raw, err = stripeRequest(ctx, http.MethodPost, endpoint+"/expire", secret, p.version, "expire-checkout:"+p.checkout, url.Values{})
		if err != nil {
			return "", true, err
		}
		obj = nil
		if json.Unmarshal(raw, &obj) != nil || obj["id"] != p.session || obj["status"] != "expired" {
			return "", true, errStripeAssociation
		}
	}
	if obj["status"] != "complete" && obj["status"] != "expired" {
		return "ambiguous_session", true, nil
	}
	if p.priceID != "" {
		obj["metadata"] = map[string]any{"platform93_checkout_id": p.checkout}
	} else if metadataString(obj, "platform93_custom_attempt") != p.checkout || metadataString(obj, "platform93_application_id") != p.app {
		return "", true, errStripeAssociation
	}
	return "checkout_observed", false, s.normalizeStripeCheckout(ctx, p.app, p.connection, obj, obj["status"] == "complete")
}
