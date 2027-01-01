package httpapi

import (
	"context"
	"net/url"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/billingorder"
)

func stripeCustomFailed(s *Server, ctx context.Context, tx pgx.Tx, app, connection string, obj map[string]any) error {
	if metadataString(obj, "platform93_custom_attempt") == "" {
		return nil
	}
	return s.observeCustom(ctx, tx, app, connection, obj, true, true)
}

// A signed session binds the intent to this checkout. Neither the browser
// return nor a completed but unpaid session proves collection.
func (s *Server) observeCustom(ctx context.Context, tx pgx.Tx, app, connection string, obj map[string]any, session, failed bool) error {
	attempt, err := uuid.Parse(metadataString(obj, "platform93_custom_attempt"))
	if err != nil || metadataString(obj, "platform93_application_id") != app || metadataString(obj, "platform93_checkout_id") != "" ||
		metadataString(obj, "platform93_saved_attempt") != "" {
		return errStripeAssociation
	}
	var order uuid.UUID
	var providerSession, calculation, currency, sealed, intent string
	var total int64
	var paid, recorded, manual bool
	var c customStripe
	err = tx.QueryRow(ctx, `SELECT x.order_id,x.session_id,x.calculation_id,coalesce(x.intent_id,''),x.paid,x.tax_transaction_id IS NOT NULL,
 s.total_minor,s.currency,pc.secret_ciphertext,pc.api_version,o.policy_snapshot @> '{"capture_method":"manual"}'
 FROM custom_checkouts x
 JOIN billing_orders o ON o.application_id=x.application_id AND o.id=x.order_id
 JOIN billing_snapshots s ON s.application_id=o.application_id AND s.id=o.snapshot_id
 JOIN provider_connections pc ON pc.id=x.provider_connection_id
 WHERE x.application_id=$1 AND x.attempt_id=$2 AND x.provider_connection_id=$3 AND x.session_id IS NOT NULL
 FOR UPDATE OF x`, app, attempt, connection).Scan(&order, &providerSession, &calculation, &intent, &paid, &recorded, &total, &currency, &sealed, &c.version, &manual)
	if err != nil {
		return err
	}
	if normalizedCurrency(obj["currency"]) != currency {
		return errStripeAssociation
	}
	id := stringValue(obj["id"])
	if session {
		if id != providerSession || stringValue(obj["mode"]) != "payment" || obj["amount_total"] != float64(total) {
			return errStripeAssociation
		}
		if manual {
			return customCardSession(ctx, tx, app, order, attempt, obj, failed)
		}
		if failed {
			if paid || recorded {
				return nil
			}
			return billingorder.RecordDirectTx(ctx, tx, uuid.MustParse(app), order, attempt, "denied", true)
		}
		id = stripeObjectID(obj["payment_intent"])
		paid = paid || stringValue(obj["payment_status"]) == "paid"
	} else {
		if manual || obj["amount"] != float64(total) || (obj["status"] == "succeeded" && obj["amount_received"] != float64(total)) {
			return errStripeAssociation
		}
	}
	if !strings.HasPrefix(id, "pi_") || (intent != "" && intent != id) {
		return errStripeAssociation
	}
	if recorded {
		return nil
	}
	_, err = tx.Exec(ctx, `UPDATE custom_checkouts SET intent_id=$3,paid=$4 WHERE application_id=$1 AND attempt_id=$2`, app, attempt, id, paid)
	if err != nil || !paid {
		return err
	}
	var succeeded bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM payments WHERE application_id=$1 AND provider_connection_id=$2 AND provider_payment_id=$3
 AND status='succeeded' AND currency=$4 AND amount_minor=$5 AND amount_received_minor=$5 AND checkout_session_id IS NULL AND invoice_id IS NULL)`, app, connection, id, currency, total).Scan(&succeeded)
	if err != nil || !succeeded {
		return err
	}
	if err = billingorder.RecordDirectTx(ctx, tx, uuid.MustParse(app), order, attempt, "charged", true); err != nil {
		return err
	}
	secret, err := s.app.Vault.Decrypt(sealed, "billing-provider:"+connection+":secret")
	if err != nil {
		return err
	}
	c.secret, c.key = string(secret), "custom:"+attempt.String()
	var transaction struct{ ID string }
	err = c.post(ctx, "tax/transactions/create_from_calculation", url.Values{"calculation": {calculation}, "reference": {order.String()}}, &transaction)
	if err != nil || transaction.ID == "" {
		return errCustomProvider
	}
	_, err = tx.Exec(ctx, `UPDATE custom_checkouts SET tax_transaction_id=$3 WHERE application_id=$1 AND attempt_id=$2`, app, attempt, transaction.ID)
	return err
}
