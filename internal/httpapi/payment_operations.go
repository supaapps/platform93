package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/kernel"
)

type paymentOwnerKey struct{}

func (s *Server) servicePayments(w http.ResponseWriter, r *http.Request) {
	if !requireApplicationPermission(w, r, "billing/read") {
		return
	}
	id := chi.URLParam(r, "payment_id")
	before := r.URL.Query().Get("before")
	if (id != "" && uuid.Validate(id) != nil) || (before != "" && uuid.Validate(before) != nil) {
		kernel.WriteProblem(w, r, 400, "invalid_payment_id", "Use a Platform93 payment ID.")
		return
	}
	rows, err := s.app.DB.Query(r.Context(), `SELECT jsonb_build_object(
 'id',p.id,'subject_type',b.subject_type,'subject_id',b.subject_id,'currency',p.currency,
 'status',p.status,'authorized_minor',p.authorized_minor,'captured_minor',p.captured_minor,
 'capturable_minor',p.capturable_minor,'capture_before',p.capture_before,'external_reference',p.external_reference,
 'released_minor',CASE WHEN p.status IN ('succeeded','canceled') THEN p.authorized_minor-p.captured_minor ELSE 0 END,
 'operation_id',op.id,'action',op.action,'fulfillEntitlement',op.fulfill_entitlement,'completed_at',op.completed_at)
 FROM payments p JOIN billing_snapshots b ON b.application_id=p.application_id AND b.id=p.authorization_snapshot_id
 LEFT JOIN payment_operations op ON op.application_id=p.application_id AND op.payment_id=p.id
 WHERE p.application_id=$1 AND ($2::uuid IS NULL OR p.id=$2) AND ($3::uuid IS NULL OR p.id<$3)
 ORDER BY p.id DESC LIMIT 50`, chi.URLParam(r, "application_id"), nullableString(id), nullableString(before))
	if err != nil {
		billingUnavailable(w, r)
		return
	}
	records, err := pgx.CollectRows(rows, pgx.RowTo[json.RawMessage])
	if err != nil {
		billingUnavailable(w, r)
		return
	}
	if id == "" {
		kernel.WriteJSON(w, 200, map[string]any{"items": records})
		return
	}
	if len(records) == 0 {
		kernel.WriteProblem(w, r, 404, "payment_not_found", "Payment not found.")
		return
	}
	kernel.WriteJSON(w, 200, records[0])
}

// Omission requests a full capture. Explicit null or zero must not do so.
type captureAmount int64

func (amount *captureAmount) UnmarshalJSON(raw []byte) error {
	var n int64
	if json.Unmarshal(raw, &n) != nil || n <= 0 {
		return errors.New("positive capture amount required")
	}
	*amount = captureAmount(n)
	return nil
}

type paymentDecision struct {
	Reason   string        `json:"reason"`
	Amount   captureAmount `json:"amount_minor,omitempty"`
	Currency *string       `json:"currency,omitempty"`
	Fulfill  bool          `json:"fulfillEntitlement"`
}

func (s *Server) capturePayment(w http.ResponseWriter, r *http.Request) {
	var in paymentDecision
	if kernel.DecodeJSON(w, r, &in) {
		s.decidePayment(w, r, "capture", in)
	}
}

func (s *Server) releasePayment(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Reason string `json:"reason"`
	}
	if kernel.DecodeJSON(w, r, &in) {
		s.decidePayment(w, r, "release", paymentDecision{Reason: in.Reason})
	}
}

func (s *Server) paymentAuthority(r *http.Request, action string, fulfill bool) bool {
	a := actor(r)
	if a.DelegatedBy != "" {
		return false
	}
	if a.Type == "client" {
		return slices.Contains(a.Permissions, applicationPermission(r, "billing/payments/"+action)) &&
			(!fulfill || slices.Contains(a.Permissions, applicationPermission(r, "billing/payments/fulfill")))
	}
	if a.Type != "control_user" || r.Context().Value(applicationAdminKey{}) != true || fulfill && r.Context().Value(paymentOwnerKey{}) != true {
		return false
	}
	var recent bool
	return s.app.DB.QueryRow(r.Context(), `SELECT EXISTS(SELECT FROM control_user_sessions
 WHERE id=$1 AND control_user_id=$2 AND kind='control' AND revoked_at IS NULL AND expires_at>now()
 AND authenticated_at BETWEEN now()-interval '10 minutes' AND now())`, a.SessionID, a.ID).Scan(&recent) == nil && recent
}

var errDecisionConflict = errors.New("incompatible payment decision")
var errHoldMissing = errors.New("authorization not found")

type paymentOperation struct {
	app, payment, action, id                                   string
	connection, intent, customer, snapshot, checkout, currency string
	subjectType, subjectID, productID, priceID                 string
	cipher, version                                            string
	initial, amount, available                                 int64
	lease                                                      time.Time
	dispatched, complete, fulfill                              bool
}

func (s *Server) decidePayment(w http.ResponseWriter, r *http.Request, action string, in paymentDecision) {
	if !s.paymentAuthority(r, action, in.Fulfill) {
		kernel.WriteProblem(w, r, 403, "payment_authority_required", "Dedicated payment authority or recent administrator authentication required.")
		return
	}
	op := paymentOperation{app: chi.URLParam(r, "application_id"), payment: chi.URLParam(r, "payment_id"), action: action, fulfill: in.Fulfill}
	key := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	in.Reason = strings.TrimSpace(in.Reason)
	if uuid.Validate(op.payment) != nil || len(key) < 8 || len(key) > 255 || in.Reason == "" || utf8.RuneCountInString(in.Reason) > 500 {
		kernel.WriteProblem(w, r, 400, "invalid_payment_request", "Provide a payment UUID, reason, idempotency key and valid amount.")
		return
	}
	body, _ := json.Marshal(in)
	err := s.withStripeTransaction(r.Context(), func(tx pgx.Tx) error {
		return op.reserve(r.Context(), tx, actor(r), key, kernel.RequestHash(r, body), in)
	})
	switch {
	case errors.Is(err, errHoldMissing):
		kernel.WriteProblem(w, r, 404, "payment_not_found", "Payment authorization not found.")
		return
	case errors.Is(err, errDecisionConflict):
		kernel.WriteProblem(w, r, 409, "payment_conflict", "Authorization unavailable or conflicting payment decision.")
		return
	case err != nil:
		billingUnavailable(w, r)
		return
	case op.complete:
		w.Header().Set("Idempotent-Replayed", "true")
	default:
		if err = s.executePayment(r.Context(), op); err != nil {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Second)
			defer cancel()
			result := "unconfirmed"
			var provider stripeHTTPError
			if action == "capture" && errors.As(err, &provider) && provider.StatusCode == 402 {
				result = "capture_failed"
			}
			_ = s.recordCardCheck(ctx, cardPoll{paymentOperation: op}, result, true)
			_, _ = s.app.DB.Exec(ctx, `UPDATE payment_operations SET lease_until=now()
 WHERE application_id=$1 AND id=$2 AND lease_until=$3 AND completed_at IS NULL`, op.app, op.id, op.lease)
			kernel.WriteProblem(w, r, 503, "payment_unconfirmed", "Retry the same request and key to reconcile the provider outcome.")
			return
		}
	}
	kernel.WriteJSON(w, 200, map[string]any{"operation_id": op.id, "payment_id": op.payment, "action": action, "status": "succeeded", "currency": op.currency, "captured_minor": op.amount, "released_minor": op.initial - op.amount, "fulfillEntitlement": op.fulfill})
}
