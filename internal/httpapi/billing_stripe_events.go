package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/billingorder"
	"github.com/supaapps/platform93/internal/kernel"
)

type stripeObservationTime struct{}

func (s *Server) normalizeStripeCheckout(ctx context.Context, applicationID, connectionID string, object map[string]any, completed bool) error {
	return s.withStripeTransaction(ctx, func(tx pgx.Tx) error {
		return s.normalizeStripeCheckoutTx(ctx, tx, applicationID, connectionID, object, completed)
	})
}

func (s *Server) normalizeStripeCheckoutTx(ctx context.Context, tx pgx.Tx, applicationID, connectionID string, object map[string]any, completed bool) error {
	if metadataString(object, "platform93_custom_attempt") != "" {
		return s.observeCustom(ctx, tx, applicationID, connectionID, object, true, !completed)
	}
	var err error
	checkoutID := metadataString(object, "platform93_checkout_id")
	if checkoutID == "" {
		err = tx.QueryRow(ctx, `SELECT id FROM checkout_sessions WHERE application_id=$1 AND provider_connection_id=$2
AND (provider_session_id=$3 OR id::text=$4) ORDER BY (provider_session_id=$3) DESC LIMIT 1`, applicationID, connectionID, stringValue(object["id"]), stringValue(object["client_reference_id"])).Scan(&checkoutID)
		if errors.Is(err, pgx.ErrNoRows) {
			return errStripeMappingPending
		}
		if err != nil {
			return err
		}
	}
	status := "expired"
	if completed {
		status = "completed"
	}
	var mode, subjectType, subjectID, productID, priceID string
	var externalReference *string
	var validity *int64
	var recharge, manual, eligible bool
	err = tx.QueryRow(ctx, `WITH changed AS (
UPDATE checkout_sessions c SET status=$1,provider_session_id=COALESCE(NULLIF($2,''),provider_session_id),updated_at=now()
WHERE c.id=$3 AND c.application_id=$4 AND c.provider_connection_id=$5 AND c.saved_method_id IS NULL
AND c.price_id IS NOT NULL
AND (c.order_id IS NULL OR c.provider_session_id IS NULL OR c.provider_session_id=NULLIF($2,'') OR $2='')
AND (c.status<>'completed' OR $1='completed')
RETURNING c.application_id,c.order_id,c.subject_type,c.subject_id,c.price_id,c.external_reference)
SELECT CASE WHEN c.order_id IS NULL THEN pr.mode ELSE s.lines#>>'{0,mode}' END,c.subject_type,c.subject_id,
 CASE WHEN c.order_id IS NULL THEN pr.product_id ELSE (s.lines#>>'{0,product_id}')::uuid END,c.price_id,
 CASE WHEN c.order_id IS NULL THEN pr.validity_seconds ELSE (s.lines#>>'{0,validity_seconds}')::bigint END,c.external_reference,
 COALESCE(o.purpose='recharge',false),coalesce(o.policy_snapshot->>'capture_method',pr.capture_method)='manual',
 CASE WHEN c.order_id IS NULL THEN product.fulfillment_mode='entitlement' ELSE public.eligible_entitlement_line(s.lines,c.price_id) END
FROM changed c JOIN prices pr ON pr.application_id=c.application_id AND pr.id=c.price_id
JOIN products product ON product.application_id=c.application_id AND product.id=pr.product_id
LEFT JOIN billing_orders o ON o.application_id=c.application_id AND o.id=c.order_id
LEFT JOIN billing_snapshots s ON s.application_id=o.application_id AND s.id=o.snapshot_id`, status, stringValue(object["id"]), checkoutID, applicationID, connectionID).
		Scan(&mode, &subjectType, &subjectID, &productID, &priceID, &validity, &externalReference, &recharge, &manual, &eligible)
	if err == pgx.ErrNoRows {
		return nil
	}
	if err != nil {
		return fmt.Errorf("resolve checkout %s: %w", checkoutID, err)
	}
	// Checkout completion records the session only. Funding is fulfilled by
	// an independently confirmed automatic payment, never an entitlement.
	if recharge {
		if intent := stripeObjectID(object["payment_intent"]); completed && intent != "" {
			return bindRechargeIntent(ctx, tx, applicationID, connectionID, checkoutID, intent)
		}
		return nil
	}
	paymentStatus := stringValue(object["payment_status"])
	paid := completed && (paymentStatus == "paid" || paymentStatus == "no_payment_required")
	intent := stripeObjectID(object["payment_intent"])
	if manual && completed {
		// Completing the hosted form proves neither collection nor fulfillment.
		if intent != "" {
			if err := bindManualIntent(ctx, tx, applicationID, connectionID, checkoutID, intent); err != nil {
				return err
			}
		}
		return s.fulfillCapturedCard(ctx, tx, applicationID, connectionID, checkoutID, intent)
	}
	if paid {
		fulfillment := ""
		if mode == "one_time" && eligible {
			fulfillment = checkoutID
		}
		first, err := billingorder.Observe(ctx, tx, applicationID, connectionID, checkoutID, true, stripeObjectID(object["payment_intent"]), fulfillment)
		if err != nil {
			return err
		}
		if first && fulfillment != "" {
			var expires *time.Time
			if validity != nil {
				value := s.app.Now().Add(time.Duration(*validity) * time.Second)
				expires = &value
			}
			if err = s.upsertProviderGrant(ctx, tx, applicationID, subjectType, subjectID, productID, priceID, "one_time", checkoutID, externalReference, expires, false); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Server) normalizeStripeSubscription(ctx context.Context, applicationID, connectionID string, object map[string]any) error {
	return s.withStripeTransaction(ctx, func(tx pgx.Tx) error {
		return s.normalizeStripeSubscriptionTx(ctx, tx, applicationID, connectionID, object)
	})
}

func (s *Server) normalizeStripeSubscriptionTx(ctx context.Context, tx pgx.Tx, applicationID, connectionID string, object map[string]any) error {
	var err error
	providerSubscriptionID := stringValue(object["id"])
	if providerSubscriptionID == "" {
		return fmt.Errorf("Stripe subscription is missing id")
	}
	checkoutID := metadataString(object, "platform93_checkout_id")
	var subjectType, subjectID, priceID string
	var externalReference *string
	if checkoutID != "" {
		_ = tx.QueryRow(ctx, `SELECT subject_type,subject_id,price_id,external_reference FROM checkout_sessions
WHERE id=$1 AND application_id=$2 AND provider_connection_id=$3`, checkoutID, applicationID, connectionID).
			Scan(&subjectType, &subjectID, &priceID, &externalReference)
	}
	if priceID == "" {
		_ = tx.QueryRow(ctx, `SELECT subject_type,subject_id,price_id FROM subscriptions
WHERE provider_connection_id=$1 AND provider_subscription_id=$2 AND application_id=$3`, connectionID, providerSubscriptionID, applicationID).
			Scan(&subjectType, &subjectID, &priceID)
	}
	if priceID == "" {
		return errStripeMappingPending
	}
	item := firstStripeListObject(object["items"])
	providerItemID := stringValue(item["id"])
	var mappedPriceID string
	err = tx.QueryRow(ctx, `SELECT internal_id FROM provider_mappings WHERE provider_connection_id=$1 AND object_type='price' AND provider_id=$2 AND application_id=$3`, connectionID, stripeObjectID(item["price"]), applicationID).Scan(&mappedPriceID)
	if err != nil && err != pgx.ErrNoRows {
		return err
	}
	if mappedPriceID != "" {
		priceID = mappedPriceID
	}
	periodStart := unixTimeValue(item["current_period_start"])
	periodEnd := unixTimeValue(item["current_period_end"])
	if periodStart == nil {
		periodStart = unixTimeValue(object["current_period_start"])
	}
	if periodEnd == nil {
		periodEnd = unixTimeValue(object["current_period_end"])
	}
	status := stringValue(object["status"])
	if status == "" {
		status = "unknown"
	}
	metadata, _ := json.Marshal(mapValue(object["metadata"]))
	observedAt, _ := ctx.Value(stripeObservationTime{}).(time.Time)
	if observedAt.IsZero() || observedAt.After(s.app.Now()) {
		observedAt = s.app.Now()
	}
	var subscriptionID, productID string
	err = tx.QueryRow(ctx, `INSERT INTO subscriptions
(id,application_id,subject_type,subject_id,price_id,provider_connection_id,provider_subscription_id,provider_item_id,status,
current_period_start,current_period_end,cancel_at,canceled_at,trial_end,cancel_at_period_end,metadata,external_reference,past_due_since,provider_event_at)
VALUES($1,$2,$3,$4,$5,$6,$7,NULLIF($8,''),$9,$10,$11,$12,$13,$14,$15,$16,$17,CASE WHEN $9='past_due' THEN $18::timestamptz END,$18)
ON CONFLICT(provider_connection_id,provider_subscription_id) DO UPDATE SET
price_id=EXCLUDED.price_id,provider_item_id=COALESCE(EXCLUDED.provider_item_id,subscriptions.provider_item_id),status=EXCLUDED.status,
current_period_start=EXCLUDED.current_period_start,current_period_end=EXCLUDED.current_period_end,cancel_at=EXCLUDED.cancel_at,
canceled_at=EXCLUDED.canceled_at,trial_end=EXCLUDED.trial_end,cancel_at_period_end=EXCLUDED.cancel_at_period_end,
past_due_since=CASE WHEN EXCLUDED.status='past_due' THEN LEAST(COALESCE(subscriptions.past_due_since,EXCLUDED.past_due_since),EXCLUDED.past_due_since) END,
provider_event_at=EXCLUDED.provider_event_at,
metadata=EXCLUDED.metadata,external_reference=COALESCE(EXCLUDED.external_reference,subscriptions.external_reference),updated_at=now()
WHERE subscriptions.application_id=EXCLUDED.application_id AND (subscriptions.provider_event_at IS NULL OR EXCLUDED.provider_event_at>=subscriptions.provider_event_at) RETURNING id`, kernel.NewID(), applicationID, subjectType, subjectID, priceID,
		connectionID, providerSubscriptionID, providerItemID, status, periodStart, periodEnd, unixTimeValue(object["cancel_at"]),
		unixTimeValue(object["canceled_at"]), unixTimeValue(object["trial_end"]), boolValue(object["cancel_at_period_end"]), metadata, externalReference, observedAt).
		Scan(&subscriptionID)
	if err == pgx.ErrNoRows {
		return nil
	}
	var eligible bool
	if err == nil {
		err = tx.QueryRow(ctx, `SELECT pr.product_id,p.fulfillment_mode='entitlement' AND pr.mode='recurring'
 FROM prices pr JOIN products p ON p.application_id=pr.application_id AND p.id=pr.product_id
 WHERE pr.id=$1 AND pr.application_id=$2 AND p.credit_balance IS NULL`, priceID, applicationID).Scan(&productID, &eligible)
	}
	if err != nil {
		return err
	}
	active := status == "active" || status == "trialing" || status == "past_due"
	if active && checkoutID != "" && eligible {
		if _, err = billingorder.Observe(ctx, tx, applicationID, connectionID, checkoutID, false, "", subscriptionID); err != nil {
			return err
		}
	}
	if eligible {
		if err = s.upsertProviderGrant(ctx, tx, applicationID, subjectType, subjectID, productID, priceID, "subscription", subscriptionID, externalReference, periodEnd, !active); err != nil {
			return err
		}
	}
	if _, err = tx.Exec(ctx, `UPDATE invoices SET subscription_id=$1,
external_reference=COALESCE(external_reference,$4),updated_at=now()
WHERE provider_connection_id=$2 AND provider_subscription_id=$3
AND (subscription_id IS NULL OR external_reference IS NULL)`, subscriptionID, connectionID, providerSubscriptionID, externalReference); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `UPDATE payments p SET external_reference=COALESCE(p.external_reference,i.external_reference),updated_at=now()
FROM invoices i WHERE p.invoice_id=i.id AND i.subscription_id=$1 AND p.external_reference IS NULL`, subscriptionID); err != nil {
		return err
	}
	parsedApplicationID, parseErr := uuid.Parse(applicationID)
	if parseErr != nil {
		return parseErr
	}
	if _, err = s.app.Emit(ctx, tx, &parsedApplicationID, "billing.subscription.updated", "subscription/"+subscriptionID, map[string]any{"type": "provider"}, map[string]any{"subscription_id": subscriptionID, "status": status, "subject_type": subjectType, "subject_id": subjectID, "external_reference": externalReference}); err != nil {
		return err
	}
	return nil
}

func (s *Server) normalizeStripeInvoice(ctx context.Context, applicationID, connectionID string, object map[string]any) error {
	return s.withStripeTransaction(ctx, func(tx pgx.Tx) error { return s.normalizeStripeInvoiceTx(ctx, tx, applicationID, connectionID, object) })
}

func (s *Server) normalizeStripeInvoiceTx(ctx context.Context, tx pgx.Tx, applicationID, connectionID string, object map[string]any) error {
	var err error
	providerInvoiceID := stringValue(object["id"])
	if providerInvoiceID == "" {
		return fmt.Errorf("Stripe invoice is missing id")
	}
	customerID, err := stripeRelatedID(ctx, tx, applicationID, connectionID, "billing_customers", "provider_customer_id", stripeObjectID(object["customer"]))
	if err != nil {
		return err
	}
	providerSubscriptionID := stripeObjectID(nestedValue(object, "parent", "subscription_details", "subscription"))
	if providerSubscriptionID == "" {
		providerSubscriptionID = stripeObjectID(object["subscription"])
	}
	subscriptionID, err := stripeRelatedID(ctx, tx, applicationID, connectionID, "subscriptions", "provider_subscription_id", providerSubscriptionID)
	if err != nil {
		return err
	}
	status := stringValue(object["status"])
	if status == "" {
		status = "draft"
	}
	providerCustomerID := stripeObjectID(object["customer"])
	externalReference := metadataString(object, "platform93_external_reference")
	if externalReference == "" && subscriptionID != nil {
		_ = tx.QueryRow(ctx, `SELECT COALESCE(external_reference,'') FROM subscriptions WHERE id=$1`, *subscriptionID).Scan(&externalReference)
	}
	var invoiceID string
	err = tx.QueryRow(ctx, `INSERT INTO invoices
(id,application_id,provider_connection_id,provider_invoice_id,provider_customer_id,provider_subscription_id,billing_customer_id,subscription_id,status,
amount_due_minor,amount_paid_minor,tax_minor,currency,due_at,paid_at,hosted_uri,external_reference)
VALUES($1,$2,$3,$4,NULLIF($5,''),NULLIF($6,''),$7,$8,$9,$10,$11,$12,upper($13),$14,$15,NULLIF($16,''),NULLIF($17,''))
ON CONFLICT(provider_connection_id,provider_invoice_id) DO UPDATE SET
provider_customer_id=COALESCE(EXCLUDED.provider_customer_id,invoices.provider_customer_id),
provider_subscription_id=COALESCE(EXCLUDED.provider_subscription_id,invoices.provider_subscription_id),
billing_customer_id=COALESCE(EXCLUDED.billing_customer_id,invoices.billing_customer_id),
subscription_id=COALESCE(EXCLUDED.subscription_id,invoices.subscription_id),status=EXCLUDED.status,
amount_due_minor=EXCLUDED.amount_due_minor,amount_paid_minor=EXCLUDED.amount_paid_minor,tax_minor=EXCLUDED.tax_minor,
currency=EXCLUDED.currency,due_at=EXCLUDED.due_at,paid_at=EXCLUDED.paid_at,hosted_uri=EXCLUDED.hosted_uri,
external_reference=COALESCE(EXCLUDED.external_reference,invoices.external_reference),updated_at=now()
WHERE invoices.application_id=EXCLUDED.application_id RETURNING id`,
		kernel.NewID(), applicationID, connectionID, providerInvoiceID, providerCustomerID, providerSubscriptionID, customerID, subscriptionID, status,
		int64Number(object["amount_due"]), int64Number(object["amount_paid"]), stripeTaxAmount(object), normalizedCurrency(object["currency"]),
		unixTimeValue(object["due_date"]), unixTimeValue(nestedValue(object, "status_transitions", "paid_at")), stringValue(object["hosted_invoice_url"]), externalReference).Scan(&invoiceID)
	if err == nil {
		_, err = tx.Exec(ctx, `UPDATE payments p SET invoice_id=i.id,external_reference=COALESCE(p.external_reference,i.external_reference),updated_at=now() FROM invoices i
WHERE i.provider_connection_id=$1 AND i.provider_invoice_id=$2 AND p.provider_connection_id=i.provider_connection_id
AND p.provider_invoice_id=i.provider_invoice_id AND p.invoice_id IS NULL`, connectionID, providerInvoiceID)
	}
	parsedApplicationID, parseErr := uuid.Parse(applicationID)
	if err == nil && parseErr == nil {
		_, err = s.app.Emit(ctx, tx, &parsedApplicationID, "billing.invoice.updated", "invoice/"+invoiceID, map[string]any{"type": "provider"}, map[string]any{"invoice_id": invoiceID, "status": status, "external_reference": nullableString(externalReference)})
	}
	if err != nil {
		return err
	}
	if parseErr != nil {
		return parseErr
	}
	return nil
}

func (s *Server) normalizeStripePayment(ctx context.Context, applicationID, connectionID string, object map[string]any) error {
	return s.withChargeLookup(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return s.normalizeStripePaymentTx(ctx, tx, applicationID, connectionID, object)
	})
}

func (s *Server) normalizeStripePaymentTx(ctx context.Context, tx pgx.Tx, applicationID, connectionID string, object map[string]any) error {
	var err error
	providerPaymentID := stringValue(object["id"])
	if providerPaymentID == "" {
		return fmt.Errorf("Stripe payment intent is missing id")
	}
	if err = lockIntent(ctx, tx, connectionID, providerPaymentID); err != nil {
		return err
	}
	checkoutID, err := stripeRelatedID(ctx, tx, applicationID, connectionID, "checkout_sessions", "id", metadataString(object, "platform93_checkout_id"))
	if err != nil {
		return err
	}
	// Checkout completion may carry the only correlation for an intent.
	var winner string
	err = tx.QueryRow(ctx, `SELECT settled_attempt_id FROM billing_orders WHERE application_id=$1
 AND settled_connection_id=$2 AND provider_intent_id=$3
 UNION SELECT id FROM checkout_sessions WHERE application_id=$1 AND provider_connection_id=$2 AND (recharge_intent_id=$3 OR manual_intent_id=$3 OR saved_intent_id=$3)`, applicationID, connectionID, providerPaymentID).Scan(&winner)
	if err == nil {
		if checkoutID != nil && *checkoutID != winner {
			return errStripeAssociation
		}
		checkoutID = &winner
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	saved, skip, err := observeCatalog(ctx, tx, applicationID, connectionID, checkoutID, object)
	if err != nil || skip {
		return err
	}
	customCard, err := resolveCustomCard(ctx, tx, applicationID, connectionID, checkoutID, object)
	if err != nil {
		return err
	}
	if customCard != nil {
		checkoutID = customCard
	}
	authorization, stale, err := s.readAuthorization(ctx, tx, applicationID, connectionID, checkoutID, object)
	if err == nil && stale && (object["status"] == "requires_payment_method" || object["status"] == "requires_action") {
		return s.cardAttention(ctx, tx, applicationID, connectionID, object)
	}
	if err != nil || stale {
		return err
	}
	providerInvoiceID := stripeObjectID(object["invoice"])
	invoiceID, err := stripeRelatedID(ctx, tx, applicationID, connectionID, "invoices", "provider_invoice_id", providerInvoiceID)
	if err != nil {
		return err
	}
	providerCustomerID := stripeObjectID(object["customer"])
	billingCustomerID, err := stripeRelatedID(ctx, tx, applicationID, connectionID, "billing_customers", "provider_customer_id", providerCustomerID)
	if err != nil {
		return err
	}
	method := firstString(object["payment_method_types"])
	if method == "" {
		method = stringValue(nestedValue(object, "latest_charge", "payment_method_details", "type"))
	}
	failureCode := stringValue(nestedValue(object, "last_payment_error", "code"))
	failureMessage := stringValue(nestedValue(object, "last_payment_error", "message"))
	if metadataString(object, "platform93_custom_attempt") != "" {
		failureMessage = ""
	}
	externalReference := metadataString(object, "platform93_external_reference")
	if externalReference == "" && checkoutID != nil {
		_ = tx.QueryRow(ctx, `SELECT COALESCE(external_reference,'') FROM checkout_sessions WHERE id=$1`, *checkoutID).Scan(&externalReference)
	}
	if externalReference == "" && invoiceID != nil {
		_ = tx.QueryRow(ctx, `SELECT COALESCE(external_reference,'') FROM invoices WHERE id=$1`, *invoiceID).Scan(&externalReference)
	}
	if authorization != nil {
		method = "card"
		externalReference = ""
		if authorization.reference != nil {
			externalReference = *authorization.reference
		}
	}
	var paymentID string
	err = tx.QueryRow(ctx, `INSERT INTO payments
(id,application_id,provider_connection_id,provider_payment_id,provider_customer_id,provider_invoice_id,billing_customer_id,checkout_session_id,invoice_id,status,
amount_minor,amount_received_minor,currency,payment_method_type,failure_code,failure_message,external_reference)
VALUES($1,$2,$3,$4,NULLIF($5,''),NULLIF($6,''),$7,$8,$9,$10,$11,$12,upper($13),NULLIF($14,''),NULLIF($15,''),NULLIF($16,''),NULLIF($17,''))
ON CONFLICT(provider_connection_id,provider_payment_id) DO UPDATE SET
provider_customer_id=COALESCE(EXCLUDED.provider_customer_id,payments.provider_customer_id),
provider_invoice_id=COALESCE(EXCLUDED.provider_invoice_id,payments.provider_invoice_id),
billing_customer_id=COALESCE(EXCLUDED.billing_customer_id,payments.billing_customer_id),
checkout_session_id=COALESCE(EXCLUDED.checkout_session_id,payments.checkout_session_id),invoice_id=COALESCE(EXCLUDED.invoice_id,payments.invoice_id),
status=EXCLUDED.status,amount_minor=EXCLUDED.amount_minor,amount_received_minor=EXCLUDED.amount_received_minor,external_reference=COALESCE(EXCLUDED.external_reference,payments.external_reference),
currency=EXCLUDED.currency,payment_method_type=EXCLUDED.payment_method_type,failure_code=EXCLUDED.failure_code,
failure_message=EXCLUDED.failure_message,updated_at=now()
WHERE payments.application_id=EXCLUDED.application_id
AND (payments.checkout_session_id IS NULL OR EXCLUDED.checkout_session_id IS NULL OR payments.checkout_session_id=EXCLUDED.checkout_session_id)
AND NOT (payments.status='succeeded' AND EXCLUDED.status<>'succeeded' AND EXISTS (
 SELECT FROM checkout_sessions a WHERE a.id=coalesce(payments.checkout_session_id,EXCLUDED.checkout_session_id)
 AND a.application_id=payments.application_id AND a.order_id IS NOT NULL))
AND NOT (payments.status='succeeded' AND EXCLUDED.status<>'succeeded' AND EXISTS (
 SELECT FROM custom_checkouts x WHERE x.application_id=payments.application_id AND x.provider_connection_id=payments.provider_connection_id
 AND x.intent_id=payments.provider_payment_id))
RETURNING id,checkout_session_id`, kernel.NewID(), applicationID, connectionID, providerPaymentID,
		providerCustomerID, providerInvoiceID, billingCustomerID, checkoutID, invoiceID, stringValue(object["status"]),
		int64Number(object["amount"]), int64Number(object["amount_received"]), normalizedCurrency(object["currency"]), method, failureCode, failureMessage, externalReference).Scan(&paymentID, &checkoutID)
	if errors.Is(err, pgx.ErrNoRows) {
		var stale bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM payments WHERE application_id=$1 AND provider_connection_id=$2
 AND provider_payment_id=$3 AND status='succeeded' AND ($4::uuid IS NULL OR checkout_session_id IS NULL OR checkout_session_id=$4))`, applicationID, connectionID, providerPaymentID, checkoutID).Scan(&stale); err != nil {
			return err
		}
		if stale {
			return nil
		}
		return errStripeAssociation
	}
	if err == nil && authorization != nil {
		a := authorization
		_, err = tx.Exec(ctx, `UPDATE payments SET authorization_snapshot_id=$3,authorized_minor=$4,capturable_minor=$5,captured_minor=$6,
 capture_before=$7,external_reference=$8,authorization_observed_at=greatest(authorization_observed_at,$9)
 WHERE application_id=$1 AND id=$2`, applicationID, paymentID, a.snapshot, a.authorized, a.capturable, a.captured, a.deadline, a.reference, ctx.Value(stripeObservationTime{}))
		err = authorizationWriteError(err)
	}
	if err == nil && customCard != nil {
		err = recordCustomCard(ctx, tx, applicationID, *checkoutID, object)
	} else if err == nil && metadataString(object, "platform93_custom_attempt") != "" {
		if checkoutID != nil || invoiceID != nil {
			return errStripeAssociation
		}
		err = s.observeCustom(ctx, tx, applicationID, connectionID, object, false, false)
	}
	if err == nil && authorization != nil {
		err = completePaymentOperation(ctx, tx, applicationID, paymentID)
		if err == nil {
			err = s.observeCard(ctx, tx, applicationID, paymentID, authorization, object)
		}
	}
	if err == nil && checkoutID != nil && stringValue(object["status"]) == "succeeded" {
		err = s.settlePayment(ctx, tx, applicationID, connectionID, *checkoutID, paymentID, providerPaymentID, object)
		if err == nil && saved {
			err = s.fulfillCatalog(ctx, tx, applicationID, connectionID, *checkoutID, providerPaymentID)
		}
		if err == nil && authorization != nil && customCard == nil {
			err = s.fulfillCapturedCard(ctx, tx, applicationID, connectionID, *checkoutID, providerPaymentID)
		}
	}
	if err == nil {
		_, err = tx.Exec(ctx, `UPDATE refunds r SET payment_id=p.id,updated_at=now() FROM payments p
WHERE p.provider_connection_id=$1 AND p.provider_payment_id=$2 AND r.provider_connection_id=p.provider_connection_id
AND r.provider_payment_id=p.provider_payment_id AND r.payment_id IS NULL`, connectionID, providerPaymentID)
	}
	if err == nil {
		_, err = tx.Exec(ctx, `UPDATE disputes d SET payment_id=p.id,updated_at=now() FROM payments p
WHERE p.provider_connection_id=$1 AND p.provider_payment_id=$2 AND d.provider_connection_id=p.provider_connection_id
AND d.provider_payment_id=p.provider_payment_id AND d.payment_id IS NULL`, connectionID, providerPaymentID)
	}
	parsedApplicationID, parseErr := uuid.Parse(applicationID)
	if err == nil && parseErr == nil {
		_, err = s.app.Emit(ctx, tx, &parsedApplicationID, "billing.payment.updated", "payment/"+paymentID, map[string]any{"type": "provider"}, map[string]any{"payment_id": paymentID, "status": stringValue(object["status"]), "external_reference": nullableString(externalReference)})
	}
	if err != nil {
		return err
	}
	if parseErr != nil {
		return parseErr
	}
	return nil
}

func (s *Server) normalizeStripeRefund(ctx context.Context, applicationID, connectionID string, object map[string]any) error {
	return s.withStripeTransaction(ctx, func(tx pgx.Tx) error { return s.normalizeStripeRefundTx(ctx, tx, applicationID, connectionID, object) })
}

func (s *Server) normalizeStripeRefundTx(ctx context.Context, tx pgx.Tx, applicationID, connectionID string, object map[string]any) error {
	var err error
	providerRefundID := stringValue(object["id"])
	if providerRefundID == "" {
		return fmt.Errorf("Stripe refund is missing id")
	}
	providerPaymentID, skip, err := s.observeReturn(ctx, tx, applicationID, connectionID, "refund", object)
	if err != nil || skip {
		return err
	}
	paymentID, err := stripeRelatedID(ctx, tx, applicationID, connectionID, "payments", "provider_payment_id", providerPaymentID)
	if err != nil {
		return err
	}
	var refundID string
	err = tx.QueryRow(ctx, `INSERT INTO refunds
(id,application_id,provider_connection_id,provider_payment_id,payment_id,provider_refund_id,status,amount_minor,currency,reason)
VALUES($1,$2,$3,NULLIF($4,''),$5,$6,$7,$8,upper($9),NULLIF($10,'')) ON CONFLICT(provider_connection_id,provider_refund_id) DO UPDATE SET
provider_payment_id=COALESCE(EXCLUDED.provider_payment_id,refunds.provider_payment_id),
payment_id=COALESCE(EXCLUDED.payment_id,refunds.payment_id),status=EXCLUDED.status,amount_minor=EXCLUDED.amount_minor,
currency=EXCLUDED.currency,reason=EXCLUDED.reason,updated_at=now()
WHERE refunds.application_id=EXCLUDED.application_id RETURNING id`, kernel.NewID(), applicationID, connectionID, providerPaymentID, paymentID,
		providerRefundID, stringValue(object["status"]), int64Number(object["amount"]), normalizedCurrency(object["currency"]), stringValue(object["reason"])).Scan(&refundID)
	var externalReference string
	if err == nil && paymentID != nil {
		_ = tx.QueryRow(ctx, `SELECT COALESCE(external_reference,'') FROM payments WHERE id=$1`, *paymentID).Scan(&externalReference)
	}
	parsedApplicationID, parseErr := uuid.Parse(applicationID)
	if err == nil && parseErr == nil {
		_, err = s.app.Emit(ctx, tx, &parsedApplicationID, "billing.refund.updated", "refund/"+refundID, map[string]any{"type": "provider"}, map[string]any{"refund_id": refundID, "status": stringValue(object["status"]), "external_reference": nullableString(externalReference)})
	}
	if err != nil {
		return err
	}
	if parseErr != nil {
		return parseErr
	}
	return nil
}

func (s *Server) normalizeStripeDispute(ctx context.Context, applicationID, connectionID string, object map[string]any) error {
	return s.withStripeTransaction(ctx, func(tx pgx.Tx) error { return s.normalizeStripeDisputeTx(ctx, tx, applicationID, connectionID, object) })
}

func (s *Server) normalizeStripeDisputeTx(ctx context.Context, tx pgx.Tx, applicationID, connectionID string, object map[string]any) error {
	var err error
	providerDisputeID := stringValue(object["id"])
	if providerDisputeID == "" {
		return fmt.Errorf("Stripe dispute is missing id")
	}
	providerPaymentID, skip, err := s.observeReturn(ctx, tx, applicationID, connectionID, "chargeback", object)
	if err != nil || skip {
		return err
	}
	paymentID, err := stripeRelatedID(ctx, tx, applicationID, connectionID, "payments", "provider_payment_id", providerPaymentID)
	if err != nil {
		return err
	}
	var disputeID string
	err = tx.QueryRow(ctx, `INSERT INTO disputes
(id,application_id,provider_connection_id,provider_payment_id,payment_id,provider_dispute_id,status,amount_minor,currency,reason,evidence_due_at)
VALUES($1,$2,$3,NULLIF($4,''),$5,$6,$7,$8,upper($9),NULLIF($10,''),$11) ON CONFLICT(provider_connection_id,provider_dispute_id) DO UPDATE SET
provider_payment_id=COALESCE(EXCLUDED.provider_payment_id,disputes.provider_payment_id),
payment_id=COALESCE(EXCLUDED.payment_id,disputes.payment_id),status=EXCLUDED.status,amount_minor=EXCLUDED.amount_minor,
currency=EXCLUDED.currency,reason=EXCLUDED.reason,evidence_due_at=EXCLUDED.evidence_due_at,updated_at=now()
WHERE disputes.application_id=EXCLUDED.application_id RETURNING id`, kernel.NewID(), applicationID,
		connectionID, providerPaymentID, paymentID, providerDisputeID, stringValue(object["status"]),
		int64Number(object["amount"]), normalizedCurrency(object["currency"]), stringValue(object["reason"]), unixTimeValue(nestedValue(object, "evidence_details", "due_by"))).Scan(&disputeID)
	var externalReference string
	if err == nil && paymentID != nil {
		_ = tx.QueryRow(ctx, `SELECT COALESCE(external_reference,'') FROM payments WHERE id=$1`, *paymentID).Scan(&externalReference)
	}
	parsedApplicationID, parseErr := uuid.Parse(applicationID)
	if err == nil && parseErr == nil {
		_, err = s.app.Emit(ctx, tx, &parsedApplicationID, "billing.dispute.updated", "dispute/"+disputeID, map[string]any{"type": "provider"}, map[string]any{"dispute_id": disputeID, "status": stringValue(object["status"]), "external_reference": nullableString(externalReference)})
	}
	if err != nil {
		return err
	}
	if parseErr != nil {
		return parseErr
	}
	return nil
}

func nestedValue(value any, path ...string) any {
	current := value
	for _, key := range path {
		object, ok := current.(map[string]any)
		if !ok {
			return nil
		}
		current = object[key]
	}
	return current
}

func mapValue(value any) map[string]any {
	result, _ := value.(map[string]any)
	if result == nil {
		return map[string]any{}
	}
	return result
}

func firstStripeListObject(value any) map[string]any {
	data, _ := nestedValue(value, "data").([]any)
	if len(data) == 0 {
		return map[string]any{}
	}
	return mapValue(data[0])
}

func firstString(value any) string {
	values, _ := value.([]any)
	if len(values) == 0 {
		return ""
	}
	return stringValue(values[0])
}

func stripeObjectID(value any) string {
	if id, ok := value.(string); ok {
		return id
	}
	return stringValue(nestedValue(value, "id"))
}

func normalizedCurrency(value any) string {
	currency := strings.ToUpper(stringValue(value))
	if len(currency) == 3 {
		return currency
	}
	return "XXX"
}

func unixTimeValue(value any) *time.Time {
	seconds := int64Number(value)
	if seconds == 0 {
		return nil
	}
	result := time.Unix(seconds, 0).UTC()
	return &result
}

func stripeTaxAmount(object map[string]any) int64 {
	for _, key := range []string{"total_taxes", "total_tax_amounts"} {
		values, _ := object[key].([]any)
		var total int64
		for _, value := range values {
			total += int64Number(nestedValue(value, "amount"))
		}
		if total != 0 {
			return total
		}
	}
	return int64Number(object["tax"])
}
