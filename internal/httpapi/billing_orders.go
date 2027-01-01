package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/billingorder"
	"github.com/supaapps/platform93/internal/billingsnapshot"
	"github.com/supaapps/platform93/internal/generated"
	"github.com/supaapps/platform93/internal/kernel"
	"github.com/supaapps/platform93/internal/ledger"
	"github.com/supaapps/platform93/internal/postpaid"
)

var orderCurrency = regexp.MustCompile("^[A-Z]{3}$")

func (s *Server) orderRouter() billingorder.Router {
	return billingorder.Router{Book: ledger.Service{App: s.app}, Check: postpaid.InvoiceReady}
}

func paymentDenied(w http.ResponseWriter, r *http.Request, err error) bool {
	switch {
	case errors.Is(err, billingorder.ErrReview):
		customerReviewRequired(w, r)
	case errors.Is(err, billingorder.ErrChoice):
		kernel.WriteProblem(w, r, 403, "payment_strategy_forbidden", "This payment strategy is not selectable.")
	case errors.Is(err, ledger.ErrCapacity):
		kernel.WriteProblem(w, r, 409, "insufficient_balance", "Prepaid funds must cover the entire order. Recharge separately.")
	case errors.Is(err, postpaid.ErrLimit):
		kernel.WriteProblem(w, r, 409, "credit_limit_exceeded", "The order exceeds the remaining credit limit.")
	case errors.Is(err, postpaid.ErrApproval):
		kernel.WriteProblem(w, r, 403, "postpaid_approval_required", "An active business approval is required.")
	case errors.Is(err, billingorder.ErrUnavailable), errors.Is(err, ledger.ErrPrepaidAccount), errors.Is(err, postpaid.ErrEligibility), errors.Is(err, postpaid.ErrCurrency):
		kernel.WriteProblem(w, r, 409, "order_routing_required", "This payment route is unavailable for the order.")
	default:
		return false
	}
	return true
}

func orderTerms(app string, in generated.BillingOrderCreate) (billingsnapshot.Obligation, error) {
	o := billingsnapshot.Obligation{ApplicationID: app, SubjectType: string(in.SubjectType), SubjectID: in.SubjectId.String(), SourceType: "order",
		Currency: in.Currency, TotalMinor: in.TotalMinor, ExternalReference: in.ExternalReference}
	if in.MerchantId == uuid.Nil || in.SubjectId == uuid.Nil || (o.SubjectType != "user" && o.SubjectType != "workspace") ||
		!orderCurrency.MatchString(in.Currency) || in.TotalMinor < 0 || (in.ExternalReference != nil && (strings.TrimSpace(*in.ExternalReference) == "" || len(*in.ExternalReference) > 255)) {
		return o, billingsnapshot.ErrInvalid
	}
	for _, item := range in.Lines {
		line := billingsnapshot.Line{Unit: item.Unit, Quantity: item.Quantity, Reference: item.Reference, ServiceStart: item.ServiceStart, ServiceEnd: item.ServiceEnd}
		if item.InvoiceLineReference != nil {
			if strings.TrimSpace(*item.InvoiceLineReference) == "" {
				return o, billingsnapshot.ErrInvalid
			}
			line.InvoiceLineReference = *item.InvoiceLineReference
		}
		if item.ProductId != nil || item.PriceId != nil {
			if item.ProductId == nil || item.PriceId == nil || item.UnitAmountMinor != nil || item.Description != nil || item.CurrencyExponent != nil || item.TaxBehavior != nil {
				return o, billingsnapshot.ErrInvalid
			}
			line.ProductID = item.ProductId.String()
			line.PriceID = item.PriceId.String()
		} else {
			if item.Description == nil || item.UnitAmountMinor == nil || item.CurrencyExponent == nil || item.TaxBehavior == nil {
				return o, billingsnapshot.ErrInvalid
			}
			line.Description = *item.Description
			line.Currency = in.Currency
			line.CurrencyExponent = *item.CurrencyExponent
			line.UnitAmountMinor = *item.UnitAmountMinor
			line.TaxBehavior = string(*item.TaxBehavior)
		}
		o.Lines = append(o.Lines, line)
	}
	return o, nil
}

func (s *Server) postpaidOrder(w http.ResponseWriter, r *http.Request) {
	if !requireApplicationPermission(w, r, "billing/write") {
		return
	}
	var in generated.PostpaidOperation
	if !kernel.DecodeJSON(w, r, &in) {
		return
	}
	app, err := applicationID(r)
	order, parseErr := uuid.Parse(chi.URLParam(r, "order_id"))
	if err != nil || parseErr != nil || (in.PreviousId != nil && *in.PreviousId == uuid.Nil) {
		kernel.WriteProblem(w, r, 422, "invalid_postpaid_operation", "Provide valid identifiers.")
		return
	}
	a := billingorder.Approval{ApplicationID: app, OrderID: order, ID: in.AttemptId, Strategy: ledger.Postpaid, ActorType: actor(r).Type, ActorID: actor(r).ID}
	if in.PreviousId != nil {
		a.PreviousID = *in.PreviousId
	}
	var receipt billingorder.Receipt
	err = pgx.BeginFunc(r.Context(), s.app.DB, func(tx pgx.Tx) error {
		var e error
		receipt, e = s.orderRouter().PostpaidTx(r.Context(), tx, billingorder.PostpaidCommand{Approval: a, Action: string(in.Action), AmountMinor: in.AmountMinor})
		return e
	})
	if err == nil && receipt.Status == "credit_limit_exceeded" {
		err = postpaid.ErrLimit
	}
	switch {
	case paymentDenied(w, r, err):
		return
	case errors.Is(err, billingorder.ErrOperation):
		kernel.WriteProblem(w, r, 422, "invalid_postpaid_operation", "Check action, attempt, amount and service terms.")
	case errors.Is(err, pgx.ErrNoRows):
		kernel.WriteProblem(w, r, 404, "order_not_found", "Order or reservation not found.")
	case errors.Is(err, billingorder.ErrConflict), errors.Is(err, ledger.ErrExpired), errors.Is(err, ledger.ErrConflict), errors.Is(err, ledger.ErrClosed):
		kernel.WriteProblem(w, r, 409, "order_conflict", "This attempt cannot be used for that operation.")
	case err != nil:
		kernel.WriteProblem(w, r, 503, "order_unavailable", "The operation could not be completed.")
	default:
		kernel.WriteJSON(w, 200, receipt)
	}
}

func (s *Server) createBillingOrder(w http.ResponseWriter, r *http.Request) {
	if actor(r).Type != "control_user" && !requireApplicationPermission(w, r, "billing/write") {
		return
	}
	key := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if len(key) < 8 || len(key) > 255 {
		kernel.WriteProblem(w, r, 400, "invalid_idempotency_key", "Provide an Idempotency-Key of 8 to 255 characters.")
		return
	}
	r.Header.Set("Idempotency-Key", key)
	input := generated.BillingOrderCreate{TotalMinor: -1}
	if !kernel.DecodeJSON(w, r, &input) {
		return
	}
	app := chi.URLParam(r, "application_id")
	terms, err := orderTerms(app, input)
	var requested ledger.Strategy
	if input.Strategy != nil {
		requested = ledger.Strategy(*input.Strategy)
		if requested == "" {
			err = billingsnapshot.ErrInvalid
		}
	}
	var body json.RawMessage
	if err == nil {
		raw, _ := json.Marshal(input)
		err = pgx.BeginFunc(r.Context(), s.app.DB, func(tx pgx.Tx) error {
			order, err := billingorder.Create(r.Context(), tx, billingorder.Command{Terms: terms, MerchantID: input.MerchantId.String(), Key: checkoutRequestKey(r),
				Router: s.orderRouter(), Requested: requested,
				Hash: kernel.RequestHash(r, raw), Policy: json.RawMessage(`{"source":"backend"}`)})
			if err != nil {
				return err
			}
			return tx.QueryRow(r.Context(), orderSelect+" AND o.id=$2", app, order.ID).Scan(&body)
		})
	}
	switch {
	case paymentDenied(w, r, err):
		return
	case errors.Is(err, billingorder.ErrConflict):
		kernel.WriteProblem(w, r, 409, "order_conflict", "The key is already associated with a different order.")
	case errors.Is(err, billingsnapshot.ErrInvalid), errors.Is(err, pgx.ErrNoRows):
		kernel.WriteProblem(w, r, 422, "invalid_order", "Check the bound seller, subject, lines, currency and total.")
	case err != nil:
		kernel.WriteProblem(w, r, 503, "order_unavailable", "The order could not be recorded.")
	default:
		kernel.WriteJSON(w, 201, body)
	}
}

// Project commercial data explicitly. Never expose the private snapshot,
// idempotency material, or the provider's raw request/response.
const orderSelect = `SELECT jsonb_strip_nulls(jsonb_build_object(
 'id',o.id,'created_at',o.created_at,'snapshot_id',o.snapshot_id,'merchant_id',s.seller->>'merchant_id',
 'subject_type',s.subject_type,'subject_id',s.subject_id,'strategy',coalesce(route.strategy,o.strategy),'purpose',o.purpose,
 'currency',s.currency,'total_minor',s.total_minor,'lines',s.lines,'external_reference',s.external_reference,
 'captured_minor',custom_card.captured_minor,'tax_recording',custom_card.tax_recording,
 'status',CASE WHEN (o.settled_attempt_id IS NOT NULL OR route.status='charged') AND (o.fulfillment_source_id IS NOT NULL OR decision.collection_only) THEN 'completed' ELSE 'open' END,
 'settlement_status',CASE WHEN o.settled_attempt_id IS NOT NULL OR route.status='charged' THEN 'settled' ELSE 'pending' END,
 'fulfillment_status',CASE WHEN o.fulfillment_source_id IS NOT NULL THEN 'fulfilled' WHEN decision.collection_only THEN 'not_required' ELSE 'pending' END,
 'settled_attempt_id',coalesce(o.settled_attempt_id,CASE WHEN route.status='charged' THEN route.id END),'fulfillment_source_id',o.fulfillment_source_id,
 'attempts',coalesce((SELECT jsonb_agg(jsonb_build_object('id',a.id,'status',a.status,'strategy','direct',
 'payment_ids',ARRAY(SELECT p.id FROM payments p WHERE p.application_id=a.application_id
 AND p.provider_connection_id=a.provider_connection_id AND (p.checkout_session_id=a.id OR
 (p.checkout_session_id IS NULL AND a.id=o.settled_attempt_id AND p.provider_payment_id=o.provider_intent_id)) ORDER BY p.id))
 ORDER BY a.id) FROM checkout_sessions a WHERE a.application_id=o.application_id AND a.order_id=o.id),
 (SELECT jsonb_agg(jsonb_build_object('id',a.id,'strategy',a.strategy,'status',a.status,'previous_id',a.previous_id,'denial_code',a.denial_code,
 'payment_ids',ARRAY(SELECT p.id FROM custom_checkouts x JOIN payments p ON p.application_id=x.application_id
 AND p.provider_connection_id=x.provider_connection_id AND p.provider_payment_id=x.intent_id
 WHERE x.application_id=o.application_id AND x.order_id=o.id AND a.strategy='direct' AND x.attempt_id=a.id))
 ORDER BY a.created_at,a.id) FROM (
   SELECT id,strategy,status,previous_id,denial_code,created_at FROM billing_route_attempts
   WHERE application_id=o.application_id AND order_id=o.id
   UNION ALL
   -- Capture atomically replaces this projection with the charged route
   -- attempt of the same ID. Reads never create a second collection path.
   SELECT e.attempt_id,'prepaid',CASE h.status WHEN 'held' THEN 'pending' ELSE h.status END,
          NULL,NULL,e.created_at
   FROM billing_ledger_entries e JOIN billing_holds h ON h.application_id=e.application_id AND h.entry_id=e.id
   WHERE e.application_id=o.application_id AND e.order_id=o.id AND e.attempt_id IS NOT NULL
     AND e.kind='reservation' AND e.from_account='customer' AND h.status<>'captured'
 ) a),'[]')))
 FROM billing_orders o JOIN billing_snapshots s ON s.application_id=o.application_id AND s.id=o.snapshot_id
 LEFT JOIN LATERAL (
   SELECT p.captured_minor,CASE WHEN p.status='succeeded' THEN CASE
     WHEN x.tax_transaction_id IS NOT NULL THEN 'recorded'
     WHEN p.captured_minor<>p.authorized_minor OR l.created_at<=clock_timestamp()-interval '20 hours' THEN 'review_required'
     ELSE 'pending' END END tax_recording
   FROM custom_checkouts x JOIN payments p ON p.application_id=x.application_id AND p.checkout_session_id=x.attempt_id
    AND p.provider_connection_id=x.provider_connection_id AND p.provider_payment_id=x.intent_id
   LEFT JOIN payment_lifecycle l ON l.application_id=p.application_id AND l.payment_id=p.id AND l.event_type='payment.captured'
   WHERE x.application_id=o.application_id AND x.order_id=o.id AND p.authorization_snapshot_id=s.id
 ) custom_card ON true
 CROSS JOIN LATERAL (SELECT
   o.policy_snapshot->>'source'='custom_checkout'
   OR NOT EXISTS(SELECT FROM jsonb_array_elements(s.lines) item WHERE item->>'fulfillment_mode' IS DISTINCT FROM 'payment_only')
   OR (o.policy_snapshot->>'capture_method'='manual' AND o.settled_attempt_id IS NOT NULL AND NOT EXISTS(
     SELECT FROM payment_operations d WHERE d.application_id=o.application_id AND d.snapshot_id=s.id
       AND d.fulfill_entitlement AND d.completed_at IS NOT NULL)) AS collection_only) decision
 LEFT JOIN billing_route_attempts route ON route.application_id=o.application_id AND route.order_id=o.id
 AND NOT EXISTS(SELECT FROM billing_route_attempts n WHERE n.application_id=o.application_id AND n.order_id=o.id AND n.previous_id=route.id)
 WHERE o.application_id=$1`

func (s *Server) readBillingOrders(w http.ResponseWriter, r *http.Request) {
	if actor(r).Type != "control_user" && !requireApplicationPermission(w, r, "billing/read") {
		return
	}
	ctx := r.Context()
	app := chi.URLParam(r, "application_id")
	w.Header().Set("Cache-Control", "no-store")
	unavailable := func() { kernel.WriteProblem(w, r, 503, "order_unavailable", "Orders could not be read.") }
	if id := chi.URLParam(r, "order_id"); id != "" {
		var body json.RawMessage
		_, err := uuid.Parse(id)
		if err == nil {
			err = s.app.DB.QueryRow(ctx, orderSelect+" AND o.id=$2", app, id).Scan(&body)
		} else {
			err = pgx.ErrNoRows
		}
		if errors.Is(err, pgx.ErrNoRows) {
			kernel.WriteProblem(w, r, 404, "order_not_found", "Order not found.")
			return
		}
		if err != nil {
			unavailable()
			return
		}
		kernel.WriteJSON(w, 200, body)
		return
	}
	limit := 50
	params := r.URL.Query()
	if params.Has("limit") {
		limit, _ = strconv.Atoi(params.Get("limit"))
	}
	cursor := params.Get("cursor")
	if _, err := uuid.Parse(cursor); (cursor != "" && err != nil) || limit < 1 || limit > 100 {
		kernel.WriteProblem(w, r, 422, "invalid_order_page", "Provide a valid cursor and a limit between 1 and 100.")
		return
	}
	rows, err := s.app.DB.Query(ctx, orderSelect+" AND ($2='' OR o.id<nullif($2,'')::uuid) ORDER BY o.id DESC LIMIT $3", app, cursor, limit+1)
	if err != nil {
		unavailable()
		return
	}
	defer rows.Close()
	items := []json.RawMessage{}
	var next *string
	for rows.Next() {
		var body json.RawMessage
		if err = rows.Scan(&body); err != nil {
			unavailable()
			return
		}
		if len(items) == limit {
			var last struct{ ID string }
			if json.Unmarshal(items[limit-1], &last) != nil {
				unavailable()
				return
			}
			next = &last.ID
			break
		}
		items = append(items, body)
	}
	if rows.Err() != nil {
		unavailable()
		return
	}
	kernel.WriteJSON(w, 200, map[string]any{"items": items, "next_cursor": next})
}
