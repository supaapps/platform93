package httpapi

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/kernel"
)

// Search only inside the routed application. The machine projection is an
// allowlist, not a filtered copy of a provider record or the admin audit.
func (s *Server) readPayments(w http.ResponseWriter, r *http.Request, control bool) {
	w.Header().Set("Cache-Control", "no-store")
	id := chi.URLParam(r, "payment_id")
	query := r.URL.Query()
	before, subject, kind := query.Get("before"), query.Get("subject_id"), query.Get("subject_type")
	search, ref, status := strings.TrimSpace(query.Get("q")), query.Get("external_reference"), query.Get("status")
	limit := 50
	// Preserve unpaged control lists unless the caller requests pagination.
	if control && !query.Has("limit") && before == "" {
		limit = 0
	}
	if query.Has("limit") {
		limit, _ = strconv.Atoi(query.Get("limit"))
	}
	if id != "" {
		before, subject, kind, search, ref, status, limit = "", "", "", "", "", "", 1
		if control {
			parsed, err := uuid.Parse(id)
			if err != nil {
				kernel.WriteProblem(w, r, 404, "billing_resource_not_found", "The billing resource was not found.")
				return
			}
			id = parsed.String()
		}
	}
	if (id != "" && uuid.Validate(id) != nil) || (before != "" && uuid.Validate(before) != nil) {
		kernel.WriteProblem(w, r, 400, "invalid_payment_id", "Use a Platform93 payment ID.")
		return
	}
	if (subject != "" && uuid.Validate(subject) != nil) ||
		(kind != "" && kind != "workspace" && kind != "user") || utf8.RuneCountInString(search) > 256 || utf8.RuneCountInString(ref) > 255 || len(status) > 64 ||
		limit > 100 || limit < 0 || limit == 0 && (!control || query.Has("limit")) {
		kernel.WriteProblem(w, r, 400, "invalid_payment_search", "Check the payment UUID, subject, search filters and page size.")
		return
	}
	admin := control && r.Context().Value(applicationAdminKey{}) == true
	recent := admin && id != "" && s.paymentAuthority(r, "capture", false)
	owner := recent && r.Context().Value(paymentOwnerKey{}) == true
	args := pgx.NamedArgs{"app": chi.URLParam(r, "application_id"), "id": nullableString(id), "before": nullableString(before),
		"subject": nullableString(subject), "kind": kind, "search": search, "ref": ref, "status": status, "control": control,
		"admin": admin, "detail": id != "", "recent": recent, "owner": owner, "take": limit + 1, "paged": limit > 0}
	rows, err := s.app.DB.Query(r.Context(), paymentHistorySQL, args)
	if err != nil {
		billingUnavailable(w, r)
		return
	}
	records, err := pgx.CollectRows(rows, pgx.RowTo[json.RawMessage])
	if err != nil {
		billingUnavailable(w, r)
		return
	}
	if id != "" {
		if len(records) == 0 {
			if control {
				kernel.WriteProblem(w, r, 404, "billing_resource_not_found", "The billing resource was not found.")
				return
			}
			kernel.WriteProblem(w, r, 404, "payment_not_found", "Payment not found.")
			return
		}
		kernel.WriteJSON(w, 200, records[0])
		return
	}
	var cursor *string
	if limit > 0 && len(records) > limit {
		records = records[:limit]
		var last struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(records[limit-1], &last) != nil {
			billingUnavailable(w, r)
			return
		}
		cursor = &last.ID
	}
	kernel.WriteJSON(w, 200, map[string]any{"items": records, "next_cursor": cursor})
}

const paymentHistorySQL = `SELECT jsonb_build_object(
 'id',p.id,'subject_type',customer.kind,'subject_id',customer.id,'currency',p.currency,
 'status',p.status,'external_reference',p.external_reference,'created_at',p.created_at)
 -- Control detail historically included these columns even without a hold.
 || CASE WHEN s.id IS NOT NULL OR (@control AND @detail) THEN jsonb_build_object(
 'authorized_minor',p.authorized_minor,'captured_minor',p.captured_minor,'capturable_minor',p.capturable_minor,
 'capture_before',p.capture_before) ELSE '{}'::jsonb END
 || CASE WHEN s.id IS NULL THEN '{}'::jsonb ELSE jsonb_build_object(
 'authorization_status',hold.state,
 'released_minor',CASE WHEN p.status IN ('succeeded','canceled') THEN p.authorized_minor-p.captured_minor ELSE 0 END,
 'operation_id',d.id,'action',d.action,'fulfillEntitlement',d.fulfill_entitlement,'completed_at',d.completed_at,
 'allow_partial_capture',coalesce(o.policy_snapshot @> '{"allow_partial_capture":true}',false),
 'expiry_action',CASE WHEN o.policy_snapshot->>'expiry_action'='capture' THEN
 CASE WHEN c.expiry_capture_actor IS NOT NULL AND o.policy_snapshot @> '{"expiry_capture_agreed":true}' THEN 'capture' ELSE 'review' END
 WHEN coalesce(o.policy_snapshot->>'expiry_action','release')='release' THEN 'release' ELSE 'review' END,
 'fulfillment_mode',hold.mode,'fulfillment_eligible',hold.eligible,
 'price_id',s.lines#>>'{0,price_id}','product_name',s.lines#>>'{0,product_name}')
 END
 || CASE WHEN @control AND @detail AND c.saved_method_id IS NULL THEN jsonb_build_object(
 'application_id',p.application_id,'provider_connection_id',p.provider_connection_id,
 'provider_customer_id',p.provider_customer_id,'provider_invoice_id',p.provider_invoice_id,
 'billing_customer_id',p.billing_customer_id,'funding_charge_id',p.funding_charge_id,
 'authorization_observed_at',p.authorization_observed_at) ELSE '{}'::jsonb END
 || CASE WHEN @control AND c.saved_method_id IS NOT NULL THEN jsonb_build_object(
 'amount_minor',p.amount_minor,'amount_received_minor',p.amount_received_minor,'checkout_session_id',p.checkout_session_id,
 'payment_method_type',p.payment_method_type,'updated_at',p.updated_at,
 'customer_name',coalesce(nullif(profile.legal_name,''),nullif(profile.name,''),customer.id::text))
 WHEN @control THEN jsonb_build_object(
 'amount_minor',p.amount_minor,'amount_received_minor',p.amount_received_minor,'provider_id',p.provider_connection_id,
 'provider_payment_id',p.provider_payment_id,'invoice_id',p.invoice_id,'checkout_session_id',p.checkout_session_id,
 'payment_method_type',p.payment_method_type,'failure_code',p.failure_code,'failure_message',p.failure_message,
 'updated_at',p.updated_at,'decision_action',d.action,
 'customer_name',coalesce(nullif(profile.legal_name,''),nullif(profile.name,''),customer.id::text),
 'stripe_url',CASE WHEN p.provider_payment_id ~ '^pi_[A-Za-z0-9_]+$' THEN
 'https://dashboard.stripe.com/' || CASE WHEN c.provider_session_id ~ '^cs_test_' THEN 'test/' ELSE '' END || 'payments/' || p.provider_payment_id END)
 ELSE '{}'::jsonb END
 || CASE WHEN @control AND (@detail OR s.id IS NOT NULL) THEN jsonb_build_object('authorization_snapshot_id',p.authorization_snapshot_id) ELSE '{}'::jsonb END
 || CASE WHEN @control AND @detail THEN jsonb_build_object(
 'can_capture',@recent AND hold.ready AND hold.collectible,
 'can_capture_and_fulfill',@owner AND hold.ready AND hold.collectible AND hold.eligible,
 'can_release',@recent AND hold.ready,
 'audit_history',CASE WHEN @admin THEN (SELECT coalesce(jsonb_agg(a.item ORDER BY a.at,a.label),'[]'::jsonb) FROM (
 SELECT l.created_at AS at,l.event_type AS label,jsonb_build_object('at',l.created_at,'event',l.event_type) AS item
 FROM payment_lifecycle l WHERE l.application_id=p.application_id AND l.payment_id=p.id
 UNION ALL SELECT d.created_at,d.action,jsonb_build_object('at',d.created_at,'event',d.action||'_requested',
 'actor_type',d.actor_type,'actor_id',d.actor_id,'reason',d.reason,'amount_minor',d.amount_minor,
 'fulfillEntitlement',d.fulfill_entitlement) WHERE d.id IS NOT NULL
 ) a) ELSE '[]'::jsonb END)
 ELSE '{}'::jsonb END
 FROM payments p
 LEFT JOIN billing_snapshots s ON s.application_id=p.application_id AND s.id=p.authorization_snapshot_id
 LEFT JOIN billing_orders o ON o.application_id=p.application_id AND o.snapshot_id=s.id
 LEFT JOIN checkout_sessions c ON c.application_id=p.application_id AND c.id=p.checkout_session_id AND c.provider_connection_id=p.provider_connection_id
 LEFT JOIN prices price ON price.application_id=c.application_id AND price.id=c.price_id AND price.capture_method='manual'
 LEFT JOIN payment_operations d ON d.application_id=p.application_id AND d.payment_id=p.id
 LEFT JOIN billing_customers bc ON bc.application_id=p.application_id AND bc.id=p.billing_customer_id
 CROSS JOIN LATERAL (SELECT coalesce(s.subject_type,bc.subject_type,c.subject_type) AS kind,coalesce(s.subject_id,bc.subject_id,c.subject_id) AS id) customer
 LEFT JOIN billing_profiles profile ON @admin AND profile.application_id=p.application_id AND profile.subject_type=customer.kind AND profile.subject_id=customer.id
 CROSS JOIN LATERAL (SELECT CASE WHEN p.status='succeeded' THEN 'captured'
 WHEN p.status='canceled' THEN CASE WHEN EXISTS(SELECT FROM payment_lifecycle l WHERE l.application_id=p.application_id
 AND l.payment_id=p.id AND l.event_type='payment.authorization_expired') THEN 'expired' ELSE 'released' END
 WHEN p.status='requires_capture' THEN 'authorized' ELSE p.status END AS state,
 coalesce(s.lines#>>'{0,fulfillment_mode}',CASE WHEN s.lines->0 ? 'credit_balance' THEN 'credit_balance'
 WHEN s.lines#>>'{0,price_id}' IS NULL THEN 'payment_only' ELSE 'entitlement' END) AS mode,
 coalesce(price.id IS NOT NULL AND c.status IN ('open','completed') AND public.eligible_entitlement_line(s.lines,c.price_id)
 AND s.lines#>>'{0,product_id}'=price.product_id::text,false) AS eligible,
 coalesce(c.status IN ('open','completed') AND o.settled_attempt_id IS NULL
 AND EXISTS(SELECT FROM billing_profiles seller WHERE seller.application_id=s.application_id
 AND seller.id=s.profile_id AND seller.merchant_id=(s.seller->>'merchant_id')::uuid)
 AND NOT EXISTS(SELECT FROM jsonb_array_elements(s.lines) item WHERE item ? 'credit_balance' OR item->>'fulfillment_mode'='credit_balance')
 AND (p.capturable_minor=p.authorized_minor OR o.policy_snapshot @> '{"allow_partial_capture":true}'),false) AS collectible,
 coalesce(p.status='requires_capture' AND p.capturable_minor BETWEEN 1 AND p.authorized_minor AND p.capture_before>now() AND d.id IS NULL
 AND p.captured_minor=0 AND p.amount_received_minor=0 AND p.payment_method_type='card' AND p.amount_minor=p.authorized_minor
 AND s.currency=p.currency AND s.total_minor=p.authorized_minor AND (s.subject_type,s.subject_id)=(c.subject_type,c.subject_id)
 AND c.manual_intent_id=p.provider_payment_id AND c.order_id=o.id
 AND o.purpose='purchase' AND o.strategy='direct' AND o.policy_snapshot->>'capture_method'='manual'
 AND ((s.source_type='checkout' AND price.id IS NOT NULL) OR
 (s.source_type='order' AND c.custom_attempt_id IS NOT NULL AND c.custom_customer_id=p.provider_customer_id
 AND c.status='completed' AND o.policy_snapshot->>'source'='custom_checkout'))
 AND NOT (s.lines->0 ? 'credit_balance')
 AND p.provider_customer_id=bc.provider_customer_id AND bc.provider_connection_id=p.provider_connection_id
 AND (bc.subject_type,bc.subject_id)=(s.subject_type,s.subject_id)
 AND EXISTS(SELECT FROM provider_connections pc JOIN applications app ON app.id=p.application_id
 WHERE pc.id=p.provider_connection_id AND pc.status='active' AND pc.provider='stripe' AND app.deleted_at IS NULL
 AND (pc.application_id=app.id OR (pc.application_id IS NULL AND pc.inheritable
 AND (pc.organization_id IS NULL OR pc.organization_id=app.organization_id))))
 AND ((c.subject_type='user' AND EXISTS(SELECT FROM users WHERE application_id=p.application_id AND id=c.subject_id AND status='active'))
 OR (c.subject_type='workspace' AND EXISTS(SELECT FROM workspaces WHERE application_id=p.application_id AND id=c.subject_id
 AND deleted_at IS NULL AND NOT billing_review_required))),false) AS ready) hold
 WHERE p.application_id=@app AND (@control OR s.id IS NOT NULL)
 AND (@id::uuid IS NULL OR p.id=@id) AND (@before::uuid IS NULL OR p.id<@before)
 AND (@subject::uuid IS NULL OR customer.id=@subject) AND (@kind='' OR customer.kind=@kind)
 AND (@status='' OR p.status=@status OR (s.id IS NOT NULL AND hold.state=@status))
 AND (@ref='' OR p.external_reference=@ref)
 AND (@search='' OR p.id::text=@search OR customer.id::text=@search OR strpos(lower(p.external_reference),lower(@search))>0
 OR (@control AND strpos(lower(concat_ws(' ',profile.name,profile.legal_name)),lower(@search))>0))
 ORDER BY CASE WHEN NOT @paged THEN p.created_at END DESC,p.id DESC LIMIT CASE WHEN @paged THEN @take::int END`
