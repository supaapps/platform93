package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

// Always read first, including after a lost response. Never replay a mutation
// outside the provider's idempotency window, even if the hold still looks open.
func (s *Server) executePayment(ctx context.Context, op paymentOperation) error {
	return s.performPayment(ctx, op, nil)
}

func (s *Server) performPayment(ctx context.Context, op paymentOperation, scheduledCutoff *time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	secret, err := s.app.Vault.Decrypt(op.cipher, "billing-provider:"+op.connection+":secret")
	if err != nil {
		return err
	}
	endpoint := "https://api.stripe.com/v1/payment_intents/" + op.intent
	var query url.Values
	if scheduledCutoff != nil {
		query = expandCharge()
	}
	raw, err := stripeRequest(ctx, http.MethodGet, endpoint, string(secret), op.version, "", query)
	if err != nil {
		return err
	}
	intent, err := op.validateIntent(raw)
	if err != nil {
		return err
	}
	if intent["status"] == "requires_capture" {
		if scheduledCutoff != nil && !matchesCutoff(raw, op.intent, *scheduledCutoff) {
			return errStripeAssociation
		}
		if int64Number(intent["amount_received"]) != 0 || int64Number(intent["amount_capturable"]) != op.available {
			return errStripeAssociation
		}
		err = s.withStripeTransaction(ctx, func(tx pgx.Tx) error {
			// The provider read can take seconds. Recheck the locked authorization,
			// subject and eligibility before committing the dispatch marker.
			current := op
			var checks holdChecks
			if err := current.lockHold(ctx, tx, &checks); err != nil {
				return err
			}
			if current != op || !checks.ready || op.fulfill && !checks.eligible || op.amount > op.available {
				return errDecisionConflict
			}
			if scheduledCutoff != nil {
				var safe bool
				err := tx.QueryRow(ctx, `SELECT p.capture_before=$3 AND p.capture_before>clock_timestamp()+interval '30 seconds'
 AND p.capture_before<=clock_timestamp()+interval '10 minutes'
 AND c.status='completed' AND c.manual_intent_id=p.provider_payment_id
 AND ($4='release' OR (c.expiry_capture_actor IS NOT NULL AND c.policy_snapshot @> '{"expiry_action":"capture","expiry_capture_agreed":true}'
 AND p.capturable_minor=p.authorized_minor)) FROM payments p JOIN checkout_sessions c
 ON c.application_id=p.application_id AND c.id=p.checkout_session_id WHERE p.application_id=$1 AND p.id=$2`,
					op.app, op.payment, *scheduledCutoff, op.action).Scan(&safe)
				if err != nil {
					return err
				}
				if !safe {
					return errDecisionConflict
				}
			}
			tag, err := tx.Exec(ctx, `UPDATE payment_operations d SET dispatched_at=coalesce(d.dispatched_at,clock_timestamp())
 WHERE d.application_id=$1 AND d.id=$2 AND d.completed_at IS NULL
 AND d.lease_until=$3 AND d.lease_until>clock_timestamp()
 AND (d.dispatched_at IS NULL OR d.dispatched_at>clock_timestamp()-interval '23 hours')`, op.app, op.id, op.lease)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return errDecisionConflict
			}
			return nil
		})
		if err != nil {
			return err
		}
		suffix := "/cancel"
		form := url.Values{}
		if op.action == "capture" {
			suffix = "/capture"
			form.Set("amount_to_capture", strconv.FormatInt(op.amount, 10))
			form.Set("final_capture", "true")
		}
		raw, err = stripeRequest(ctx, http.MethodPost, endpoint+suffix, string(secret), op.version, "payment-operation:"+op.id, form)
		if err != nil {
			return err
		}
		intent, err = op.validateIntent(raw)
		if err != nil {
			return err
		}
		op.dispatched = true
	}
	terminal := "succeeded"
	if op.action == "release" {
		terminal = "canceled"
	}
	if !op.dispatched || intent["status"] != terminal || int64Number(intent["amount_received"]) != op.amount || int64Number(intent["amount_capturable"]) != 0 {
		return errStripeAssociation
	}
	return s.withStripeTransaction(ctx, func(tx pgx.Tx) error {
		if err := s.normalizeStripePaymentTx(ctx, tx, op.app, op.connection, intent); err != nil {
			return err
		}
		var confirmed bool
		if err := tx.QueryRow(ctx, `SELECT completed_at IS NOT NULL FROM payment_operations WHERE application_id=$1 AND id=$2`, op.app, op.id).Scan(&confirmed); err != nil {
			return err
		}
		if !confirmed {
			return errDecisionConflict
		}
		return nil
	})
}

func (op paymentOperation) validateIntent(raw []byte) (map[string]any, error) {
	var obj map[string]any
	if json.Unmarshal(raw, &obj) != nil || obj["id"] != op.intent || stripeObjectID(obj["customer"]) != op.customer ||
		normalizedCurrency(obj["currency"]) != op.currency || obj["capture_method"] != "manual" || obj["amount"] != float64(op.initial) {
		return nil, errStripeAssociation
	}
	methods, _ := obj["payment_method_types"].([]any)
	if len(methods) != 1 || methods[0] != "card" {
		return nil, errStripeAssociation
	}
	for _, k := range []string{"amount_received", "amount_capturable"} {
		if v, ok := obj[k].(float64); !ok || v != float64(int64Number(v)) {
			return nil, errStripeAssociation
		}
	}
	metadata, ok := obj["metadata"].(map[string]any)
	if !ok && obj["metadata"] != nil {
		return nil, errStripeAssociation
	}
	if op.priceID == "" {
		if metadata["platform93_custom_attempt"] != op.checkout || metadata["platform93_application_id"] != op.app ||
			metadata["platform93_checkout_id"] != nil || metadata["platform93_saved_attempt"] != nil || obj["invoice"] != nil {
			return nil, errStripeAssociation
		}
	} else if metadata["platform93_custom_attempt"] != nil {
		return nil, errStripeAssociation
	}
	for k, v := range map[string]string{
		"platform93_application_id": op.app, "platform93_checkout_id": op.checkout,
		"platform93_subject_type": op.subjectType, "platform93_subject_id": op.subjectID,
		"platform93_product_id": op.productID, "platform93_price_id": op.priceID,
	} {
		if got, present := metadata[k]; present && got != v {
			return nil, errStripeAssociation
		}
	}
	// Correlate only through the already bound intent, never arbitrary metadata.
	clean := map[string]any{}
	for _, k := range []string{"id", "status", "amount", "amount_received", "amount_capturable", "customer", "currency", "payment_method_types", "capture_method"} {
		clean[k] = obj[k]
	}
	return clean, nil
}
