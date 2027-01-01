package billingorder

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// Observe runs inside provider normalization. A paid checkout and its intent
// can arrive in either order. Only the same attempt and intent may win again.
// A missing association denotes a historical checkout, not a new order.
func Observe(ctx context.Context, tx pgx.Tx, app, connection, checkout string, paid bool, intent, fulfillment string) (bool, error) {
	if checkout == "" {
		return true, nil
	}
	var id string
	var settled, provider, source *string
	err := tx.QueryRow(ctx, `SELECT o.id,o.settled_attempt_id,o.provider_intent_id,o.fulfillment_source_id
 FROM checkout_sessions a JOIN billing_orders o ON o.application_id=a.application_id AND o.id=a.order_id
 WHERE a.application_id=$1 AND a.provider_connection_id=$2 AND a.id=$3 FOR UPDATE OF o`, app, connection, checkout).Scan(&id, &settled, &provider, &source)
	if errors.Is(err, pgx.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if (settled != nil && *settled != checkout) || (provider != nil && intent != "" && *provider != intent) ||
		(source != nil && fulfillment != "" && *source != fulfillment) {
		return false, ErrConflict
	}
	if !paid {
		intent = ""
	}
	if intent != "" {
		var conflict bool
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM payments WHERE application_id=$1
 AND provider_connection_id=$2 AND provider_payment_id=$3 AND checkout_session_id<>$4)`, app, connection, intent, checkout).Scan(&conflict)
		if err != nil {
			return false, err
		}
		if conflict {
			return false, ErrConflict
		}
	}
	_, err = tx.Exec(ctx, `UPDATE billing_orders SET
 settled_attempt_id=CASE WHEN $3 THEN $4::uuid ELSE settled_attempt_id END,
 settled_connection_id=CASE WHEN $3 THEN $7::uuid ELSE settled_connection_id END,
 provider_intent_id=coalesce(provider_intent_id,nullif($5,'')),
 fulfillment_source_id=coalesce(fulfillment_source_id,nullif($6,'')::uuid)
 WHERE application_id=$1 AND id=$2`, app, id, paid, checkout, intent, fulfillment, connection)
	return source == nil, err
}
