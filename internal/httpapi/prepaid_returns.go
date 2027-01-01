package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/kernel"
	"github.com/supaapps/platform93/internal/ledger"
)

// A payment may not have a row yet when the first refund arrives.
func lockIntent(ctx context.Context, tx pgx.Tx, connection, intent string) error {
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", "stripe-intent:"+connection+":"+intent)
	return err
}

// Resolve only provider identifiers. Local payment metadata, amounts and
// customer IDs cannot establish the original payment.
func (s *Server) observeReturn(ctx context.Context, tx pgx.Tx, app, connection, kind string, obj map[string]any) (string, bool, error) {
	intent := stripeObjectID(obj["payment_intent"])
	charge := stripeObjectID(obj["charge"])
	nested := stripeObjectID(nestedValue(obj, "charge", "payment_intent"))
	if intent == "" {
		intent = nested
	}
	if nested != "" && intent != nested {
		return "", false, errStripeAssociation
	}
	id := stringValue(obj["id"])
	var known, knownCharge string
	err := tx.QueryRow(ctx, `SELECT coalesce((SELECT provider_payment_id FROM payments WHERE application_id=$1 AND provider_connection_id=$2 AND funding_charge_id=$3),''),
 coalesce((SELECT provider_payment_id FROM billing_prepaid_returns WHERE application_id=$1 AND provider_connection_id=$2 AND provider_id=$4 AND kind=$5),
 (SELECT provider_payment_id FROM refunds WHERE application_id=$1 AND provider_connection_id=$2 AND provider_refund_id=$4 AND $5='refund'),
 (SELECT provider_payment_id FROM disputes WHERE application_id=$1 AND provider_connection_id=$2 AND provider_dispute_id=$4 AND $5='chargeback'),'')`, app, connection, charge, id, kind).Scan(&knownCharge, &known)
	if err != nil {
		return "", false, err
	}
	for _, candidate := range []string{knownCharge, known} {
		if intent == "" {
			intent = candidate
		}
		if candidate != "" && candidate != intent {
			return "", false, errStripeAssociation
		}
	}
	if intent == "" {
		return "", false, nil
	}
	if err = lockIntent(ctx, tx, connection, intent); err != nil {
		return "", false, err
	}
	var conflicting bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM payments WHERE application_id=$1 AND provider_connection_id=$2
 AND provider_payment_id=$3 AND funding_charge_id<>nullif($4,''))`, app, connection, intent, charge).Scan(&conflicting)
	if err != nil {
		return "", false, err
	}
	if conflicting {
		return "", false, errStripeAssociation
	}
	r := ledger.Return{Application: app, Connection: connection, Intent: intent, Kind: kind, ProviderID: id,
		Amount: int64Number(obj["amount"]), Currency: strings.ToUpper(stringValue(obj["currency"])), Status: stringValue(obj["status"])}
	if kind == "refund" {
		r.RequestKey = metadataString(obj, "platform93_return_key")
	}
	out, err := (ledger.Service{App: s.app}).ReturnTx(ctx, tx, r)
	if errors.Is(err, ledger.ErrInvalid) || errors.Is(err, ledger.ErrConflict) || out.Funding && (r.Status == "" || obj["amount"] != float64(r.Amount) || r.Amount > 1<<53-1) {
		return "", false, errStripeAssociation
	}
	return intent, out.Stale, err
}

// Restore any earlier observations in the funding transaction, before the
// purchased lot becomes visible. The payment advisory lock covers both paths.
func (s *Server) priorReturns(ctx context.Context, tx pgx.Tx, app, connection, intent string) error {
	rows, err := tx.Query(ctx, `SELECT 'refund',provider_refund_id,status,amount_minor,currency FROM refunds
 WHERE application_id=$1 AND provider_connection_id=$2 AND provider_payment_id=$3
 UNION ALL SELECT 'chargeback',provider_dispute_id,status,amount_minor,currency FROM disputes
 WHERE application_id=$1 AND provider_connection_id=$2 AND provider_payment_id=$3 ORDER BY 1,2`, app, connection, intent)
	if err != nil {
		return err
	}
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (ledger.Return, error) {
		r := ledger.Return{Application: app, Connection: connection, Intent: intent}
		err := row.Scan(&r.Kind, &r.ProviderID, &r.Status, &r.Amount, &r.Currency)
		return r, err
	})
	if err != nil {
		return err
	}
	for _, item := range items {
		if _, err = (ledger.Service{App: s.app}).ReturnTx(ctx, tx, item); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) refundFunding(w http.ResponseWriter, r *http.Request, app, payment, connection, intent, currency, secret, version, reason string, amount *int64) {
	ctx := r.Context()
	key := providerIdempotencyKey(r, "refund")
	request := ledger.Return{Application: app, Connection: connection, Intent: intent, Kind: "refund", RequestKey: key, Currency: currency, Status: "requested"}
	if amount != nil {
		request.Amount = *amount
	}
	if request.Amount < 0 || (amount != nil && *amount == 0) {
		kernel.WriteProblem(w, r, 422, "refund_unavailable", "Provide a positive original-payment amount.")
		return
	}
	var result ledger.ReturnResult
	err := pgx.BeginFunc(ctx, s.app.DB, func(tx pgx.Tx) error {
		if err := lockIntent(ctx, tx, connection, intent); err != nil {
			return err
		}
		var err error
		result, err = (ledger.Service{App: s.app}).ReturnTx(ctx, tx, request)
		return err
	})
	if err != nil && !errors.Is(err, ledger.ErrCapacity) && !errors.Is(err, ledger.ErrConflict) && !errors.Is(err, ledger.ErrInvalid) {
		billingUnavailable(w, r)
		return
	}
	if err != nil || !result.Funding {
		kernel.WriteProblem(w, r, 422, "refund_unavailable", "The original payment or unspent credit is unavailable.")
		return
	}
	var obj map[string]any
	if result.ReconcileOnly {
		obj = lookupFundingRefund(ctx, secret, version, payment, intent, currency, key, result.Amount)
	} else {
		// Keep the reservation on ambiguous errors. A retry reuses both keys.
		form := url.Values{"payment_intent": {intent}, "amount": {strconv.FormatInt(result.Amount, 10)}, "metadata[platform93_payment_id]": {payment}, "metadata[platform93_return_key]": {key}}
		if reason != "" {
			form.Set("reason", reason)
		}
		body, err := stripeRequest(ctx, http.MethodPost, "https://api.stripe.com/v1/refunds", secret, version, key, form)
		var rejected stripeHTTPError
		if errors.As(err, &rejected) && (rejected.StatusCode == 400 || rejected.StatusCode == 402 || rejected.StatusCode == 422) {
			// A definitive rejection has no refund object. Never release a
			// reservation already claimed by a concurrent provider callback.
			_, releaseErr := s.app.DB.Exec(ctx, `UPDATE billing_prepaid_returns SET state='released',status='rejected',updated_at=clock_timestamp()
 WHERE application_id=$1 AND request_key=$2 AND provider_id IS NULL AND state='held'`, app, key)
			if releaseErr != nil {
				billingUnavailable(w, r)
				return
			}
			kernel.WriteProblem(w, r, 422, "refund_unavailable", "The provider rejected the refund.")
			return
		}
		if err != nil || json.Unmarshal(body, &obj) != nil {
			obj = nil
		}
	}
	if stripeObjectID(obj["payment_intent"]) != intent || obj["amount"] != float64(result.Amount) || stringValue(obj["id"]) == "" {
		kernel.WriteProblem(w, r, 502, "refund_failed", "The provider refund requires reconciliation.")
		return
	}
	obj["metadata"] = map[string]any{"platform93_return_key": key}
	if err = s.normalizeStripeRefund(ctx, app, connection, obj); err != nil {
		billingUnavailable(w, r)
		return
	}
	var id, status string
	err = s.app.DB.QueryRow(ctx, `SELECT id,status FROM refunds WHERE application_id=$1 AND provider_connection_id=$2 AND payment_id=$3 AND provider_refund_id=$4`, app, connection, payment, obj["id"]).Scan(&id, &status)
	if err != nil {
		billingUnavailable(w, r)
		return
	}
	kernel.WriteJSON(w, 201, map[string]any{"id": id, "provider_refund_id": obj["id"], "status": status, "amount_minor": result.Amount, "currency": currency})
}

// Never infer rejection from absence. Even a matching first page isn't proof
// of uniqueness until the provider confirms the end of the list.
func lookupFundingRefund(ctx context.Context, secret, version, payment, intent, currency, key string, amount int64) map[string]any {
	form := url.Values{"payment_intent": {intent}, "limit": {"100"}}
	seen := make(map[string]bool)
	var match map[string]any
	for range 10 {
		body, err := stripeRequest(ctx, http.MethodGet, "https://api.stripe.com/v1/refunds", secret, version, "", form)
		var page struct {
			Data []map[string]any
			More *bool `json:"has_more"`
		}
		if err != nil || json.Unmarshal(body, &page) != nil || page.More == nil || page.Data == nil {
			return nil
		}
		var cursor string
		for _, refund := range page.Data {
			cursor = stringValue(refund["id"])
			metadata, ok := refund["metadata"].(map[string]any)
			if !ok || strings.TrimSpace(cursor) == "" || seen[cursor] || stripeObjectID(refund["payment_intent"]) != intent {
				return nil
			}
			seen[cursor] = true
			requestKey, present := metadata["platform93_return_key"]
			if present && stringValue(requestKey) == "" {
				return nil
			}
			if requestKey != key {
				continue
			}
			if match != nil || metadataString(refund, "platform93_payment_id") != payment ||
				refund["amount"] != float64(amount) || !strings.EqualFold(stringValue(refund["currency"]), currency) {
				return nil
			}
			switch refund["status"] {
			case "pending", "requires_action", "succeeded", "failed", "canceled":
				match = refund
			default:
				return nil
			}
		}
		if !*page.More {
			return match
		}
		if cursor == "" {
			return nil
		}
		form.Set("starting_after", cursor)
	}
	return nil
}
