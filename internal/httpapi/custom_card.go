package httpapi

import (
	"context"
	"errors"
	"net/url"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/supaapps/platform93/internal/billingorder"
)

var customCardTaxUnconfirmed = promauto.NewCounter(prometheus.CounterOpts{
	Name: "platform93_custom_card_tax_unconfirmed_total",
	Help: "Manual custom card tax recording attempts without confirmed local persistence.",
})

// Tax recording is independent of collection. Never report a partial
// payment as the full approved calculation, or replay beyond the retry window.
func (s *Server) recordCustomCardTax(ctx context.Context, p cardPoll, secret string) (err error) {
	defer func() {
		if err != nil {
			customCardTaxUnconfirmed.Inc()
		}
	}()
	var calculation, order string
	err = s.app.DB.QueryRow(ctx, `SELECT x.calculation_id,x.order_id FROM custom_checkouts x
 JOIN payments pay ON pay.application_id=x.application_id AND pay.checkout_session_id=x.attempt_id
 AND pay.provider_connection_id=x.provider_connection_id AND pay.provider_payment_id=x.intent_id
 JOIN payment_lifecycle l ON l.application_id=pay.application_id AND l.payment_id=pay.id
 WHERE x.application_id=$1 AND x.attempt_id=$2 AND x.provider_connection_id=$3 AND pay.id=$4
 AND pay.status='succeeded' AND pay.captured_minor=pay.authorized_minor AND x.paid AND x.tax_transaction_id IS NULL
 AND l.event_type='payment.captured' AND l.created_at>clock_timestamp()-interval '20 hours'`, p.app, p.checkout, p.connection, p.payment).Scan(&calculation, &order)
	if err != nil {
		return err
	}
	c := customStripe{secret: secret, version: p.version, key: "custom:" + p.checkout}
	var result struct{ ID string }
	if err = c.post(ctx, "tax/transactions/create_from_calculation", url.Values{"calculation": {calculation}, "reference": {order}}, &result); err != nil || strings.TrimSpace(result.ID) == "" {
		return errCustomProvider
	}
	tag, err := s.app.DB.Exec(ctx, `UPDATE custom_checkouts SET tax_transaction_id=$3
 WHERE application_id=$1 AND attempt_id=$2 AND (tax_transaction_id IS NULL OR tax_transaction_id=$3)`, p.app, p.checkout, result.ID)
	if err == nil && tag.RowsAffected() != 1 {
		return errStripeAssociation
	}
	return err
}

// A Checkout completion correlates the intent, but is never evidence of
// capture. Lock the custom attempt before its card session in both paths.
func customCardSession(ctx context.Context, tx pgx.Tx, app string, order, attempt uuid.UUID, obj map[string]any, failed bool) error {
	var customer, status, bound string
	err := tx.QueryRow(ctx, `SELECT custom_customer_id,status,coalesce(manual_intent_id,'') FROM checkout_sessions
 WHERE application_id=$1 AND custom_attempt_id=$2 AND provider_session_id=$3 FOR UPDATE`, app, attempt, obj["id"]).Scan(&customer, &status, &bound)
	if err != nil {
		return err
	}
	if stripeObjectID(obj["customer"]) != customer {
		return errStripeAssociation
	}
	if failed {
		if status != "open" || bound != "" || obj["status"] != "expired" {
			return nil
		}
		if _, err = tx.Exec(ctx, "UPDATE checkout_sessions SET status='expired',updated_at=now() WHERE application_id=$1 AND id=$2", app, attempt); err != nil {
			return err
		}
		return billingorder.RecordDirectTx(ctx, tx, uuid.MustParse(app), order, attempt, "denied", true)
	}
	id := stripeObjectID(obj["payment_intent"])
	if !paymentIntentID.MatchString(id) || bound != "" && bound != id || status == "expired" {
		return errStripeAssociation
	}
	_, err = tx.Exec(ctx, `UPDATE checkout_sessions SET status='completed',manual_intent_id=$3,updated_at=now()
 WHERE application_id=$1 AND id=$2`, app, attempt, id)
	return err
}

// Provider reads have already been validated and stripped of metadata.
// They can only resolve through the stored connection and bound intent.
func resolveCustomCard(ctx context.Context, tx pgx.Tx, app, connection string, checkout *string, obj map[string]any) (*string, error) {
	attempt := metadataString(obj, "platform93_custom_attempt")
	if attempt != "" {
		if uuid.Validate(attempt) != nil || metadataString(obj, "platform93_application_id") != app || metadataString(obj, "platform93_checkout_id") != "" || checkout != nil && *checkout != attempt {
			return nil, errStripeAssociation
		}
	} else if checkout != nil {
		attempt = *checkout
	} else {
		return nil, nil
	}
	var id string
	err := tx.QueryRow(ctx, `SELECT c.id FROM custom_checkouts x JOIN checkout_sessions c
 ON c.application_id=x.application_id AND c.custom_attempt_id=x.attempt_id AND c.provider_connection_id=x.provider_connection_id
 WHERE x.application_id=$1 AND x.attempt_id=$2 AND x.provider_connection_id=$3
 AND (c.manual_intent_id IS NULL OR c.manual_intent_id=$4) AND (x.intent_id IS NULL OR x.intent_id=$4)
 FOR UPDATE OF x`, app, attempt, connection, obj["id"]).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &id, nil
}

func recordCustomCard(ctx context.Context, tx pgx.Tx, app, attempt string, obj map[string]any) error {
	status := stringValue(obj["status"])
	if status != "requires_capture" && status != "canceled" && status != "succeeded" {
		return nil
	}
	var order uuid.UUID
	err := tx.QueryRow(ctx, `UPDATE custom_checkouts SET intent_id=$3,paid=$4 WHERE application_id=$1 AND attempt_id=$2
 AND (intent_id IS NULL OR intent_id=$3) RETURNING order_id`, app, attempt, obj["id"], status == "succeeded").Scan(&order)
	if err != nil || status == "requires_capture" {
		return err
	}
	outcome := "denied"
	if status == "succeeded" {
		outcome = "charged"
	}
	return billingorder.RecordDirectTx(ctx, tx, uuid.MustParse(app), order, uuid.MustParse(attempt), outcome, true)
}
