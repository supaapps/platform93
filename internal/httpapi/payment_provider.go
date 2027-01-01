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
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	secret, err := s.app.Vault.Decrypt(op.cipher, "billing-provider:"+op.connection+":secret")
	if err != nil {
		return err
	}
	endpoint := "https://api.stripe.com/v1/payment_intents/" + op.intent
	raw, err := stripeRequest(ctx, http.MethodGet, endpoint, string(secret), op.version, "", nil)
	if err != nil {
		return err
	}
	intent, err := op.validateIntent(raw)
	if err != nil {
		return err
	}
	if intent["status"] == "requires_capture" {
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
	if !ok && obj["metadata"] != nil || metadata["platform93_custom_attempt"] != nil {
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
