package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/billingorder"
	"github.com/supaapps/platform93/internal/billingsnapshot"
	"github.com/supaapps/platform93/internal/generated"
	"github.com/supaapps/platform93/internal/kernel"
)

const customCharge = "billing/payments/charge_custom_amount"

var (
	taxCode           = regexp.MustCompile("^txcd_[0-9]{8}$")
	errCustomDenied   = errors.New("custom checkout not permitted")
	errCustomProvider = errors.New("custom checkout provider unavailable")
	errCustomTax      = errors.New("approved tax or location changed")
)

func customManual(in generated.CustomCheckoutCreate) bool {
	return in.CaptureMethod != nil && *in.CaptureMethod == "manual"
}

func customTerms(app string, in generated.CustomCheckoutCreate) (billingsnapshot.Obligation, error) {
	o := billingsnapshot.Obligation{ApplicationID: app, SourceType: "order", SubjectType: string(in.SubjectType), SubjectID: in.SubjectId.String(), Currency: string(in.Currency), TotalMinor: in.TotalMinor, ExternalReference: &in.ExternalReference}
	if customManual(in) && in.PaymentMethod != "card" || !customManual(in) &&
		(in.CaptureMethod != nil && *in.CaptureMethod != "automatic" || in.AllowPartialCapture != nil && *in.AllowPartialCapture || in.AgreeToExpiryCapture != nil && *in.AgreeToExpiryCapture) {
		return o, billingsnapshot.ErrInvalid
	}
	if in.SubjectId == uuid.Nil || in.MerchantId == uuid.Nil || in.AddressId == uuid.Nil || in.AddressVersion < 1 ||
		(in.SubjectType != "user" && in.SubjectType != "workspace") || (in.PaymentMethod != "card" && !(in.PaymentMethod == "sepa_debit" && in.Currency == "EUR")) ||
		strings.TrimSpace(in.Reason) == "" || len(in.Reason) > 500 || strings.TrimSpace(in.ExternalReference) != in.ExternalReference || in.ExternalReference == "" || len(in.ExternalReference) > 255 ||
		len(in.Lines) == 0 || len(in.Lines) > 99 || in.TotalMinor < 1 || in.TotalMinor > 99999999 {
		return o, billingsnapshot.ErrInvalid
	}
	for _, l := range in.Lines {
		if strings.TrimSpace(l.Description) == "" || len(l.Description) > 250 || l.Quantity <= 0 || l.UnitAmountMinor <= 0 ||
			string(l.Currency) != o.Currency || l.TaxMinor == nil || !taxCode.MatchString(l.TaxCode) || (l.TaxBehavior != "inclusive" && l.TaxBehavior != "exclusive") ||
			(l.Reference != nil && (strings.TrimSpace(*l.Reference) == "" || len(*l.Reference) > 255)) {
			return o, billingsnapshot.ErrInvalid
		}
		o.Lines = append(o.Lines, billingsnapshot.Line{
			Description: l.Description, Quantity: l.Quantity, Unit: "item", UnitAmountMinor: l.UnitAmountMinor,
			Currency: o.Currency, CurrencyExponent: 2, TaxBehavior: string(l.TaxBehavior),
			TaxCode: l.TaxCode, TaxMinor: l.TaxMinor, Reference: l.Reference,
		})
	}
	return o, nil
}

// Require both an exact token grant and a live, explicit grant. Wildcards and
// ordinary billing administration never authorize arbitrary charges.
func customPolicy(ctx context.Context, tx pgx.Tx, a kernel.Actor, terms billingsnapshot.Obligation, in generated.CustomCheckoutCreate) (string, json.RawMessage, error) {
	var provider string
	var minimum int64
	partial := in.AllowPartialCapture != nil && *in.AllowPartialCapture
	if customManual(in) && a.DelegatedBy != "" {
		return "", nil, errCustomDenied
	}
	err := tx.QueryRow(ctx, `SELECT p.provider_connection_id,p.minimum_minor FROM custom_checkout_policies p
 JOIN provider_connections c ON c.application_id=p.application_id AND c.id=p.provider_connection_id
 WHERE p.application_id=$1 AND p.currency=$2 AND $3 BETWEEN p.minimum_minor AND p.maximum_minor
 AND c.provider='stripe' AND c.status='active'
 AND (NOT $7 OR (p.allow_manual_capture AND c.webhook_secret_ciphertext IS NOT NULL))
 AND (NOT $8 OR p.allow_partial_capture)
 AND (($4='control_user' AND p.control_user_id=$5) OR ($4='client' AND EXISTS(
 SELECT FROM clients cl JOIN role_assignments ra ON ra.application_id=cl.application_id AND ra.client_id=cl.id
 JOIN roles ro ON ro.application_id=ra.application_id AND ro.id=ra.role_id
 WHERE cl.application_id=$1 AND cl.id=$5 AND cl.disabled_at IS NULL AND ro.scope='application' AND ra.workspace_id IS NULL
 AND 'billing:payments:charge_custom_amount'=ANY(ro.permissions)
 AND 'client_credentials'=ANY(cl.allowed_grants) AND $6=ANY(cl.allowed_scopes) FOR SHARE OF cl,ra,ro)))
 FOR SHARE OF p,c`, terms.ApplicationID, terms.Currency, terms.TotalMinor, a.Type, a.ID, "/applications/"+terms.ApplicationID+"/"+customCharge,
		customManual(in), partial).Scan(&provider, &minimum)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil, errCustomDenied
	}
	if err != nil || !customManual(in) {
		return provider, json.RawMessage(`{"source":"custom_checkout"}`), err
	}
	// A catalog default must never supply agreement for an approved quote.
	action := "release"
	if in.AgreeToExpiryCapture != nil && *in.AgreeToExpiryCapture {
		action = "capture"
	}
	decision, err := billingorder.ResolveCaptureTx(ctx, tx, terms.ApplicationID, billingorder.CaptureTerms{
		Mode: "one_time", AmountMinor: terms.TotalMinor, PaymentMethods: []string{string(in.PaymentMethod)},
		Policy: billingorder.CapturePolicy{CaptureMethod: "manual", AllowPartialCapture: partial, ExpiryAction: action},
	})
	if errors.Is(err, billingorder.ErrCapturePolicy) {
		return "", nil, errCustomDenied
	}
	if err != nil {
		return "", nil, err
	}
	raw, err := json.Marshal(struct {
		billingorder.CaptureDecision
		Source  string `json:"source"`
		Minimum int64  `json:"minimum_capture_minor"`
		Agreed  bool   `json:"expiry_capture_agreed"`
	}{decision, "custom_checkout", minimum, decision.ExpiryAction == "capture"})
	return provider, raw, err
}

func (s *Server) createCustomCheckout(w http.ResponseWriter, r *http.Request) {
	s.customOrder(w, r, false)
}

func (s *Server) chargeCustom(w http.ResponseWriter, r *http.Request) {
	if s.catalogAuthority(w, r) {
		s.customOrder(w, r, true)
	}
}

func (s *Server) customOrder(w http.ResponseWriter, r *http.Request, saved bool) {
	w.Header().Set("Cache-Control", "no-store")
	app, a, ctx := chi.URLParam(r, "application_id"), actor(r), r.Context()
	if a.Type != "control_user" && (a.Type != "client" || saved && !a.CustomSavedRequested || !slices.Contains(a.Permissions, applicationPermission(r, customCharge))) {
		kernel.WriteProblem(w, r, 403, "custom_checkout_forbidden", "An explicit custom charge grant is required.")
		return
	}
	key := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if len(key) < 8 || len(key) > 255 || len(r.Header.Values("Idempotency-Key")) != 1 {
		kernel.WriteProblem(w, r, 400, "invalid_idempotency_key", "Provide a single key of 8 to 255 characters.")
		return
	}
	r.Header.Set("Idempotency-Key", key)
	var request generated.CustomChargeRequest
	if saved {
		if !kernel.DecodeJSON(w, r, &request) {
			return
		}
	} else if !kernel.DecodeJSON(w, r, &request.Order) {
		return
	}
	in := request.Order
	terms, err := customTerms(app, in)
	if err != nil || saved && (request.PaymentMethodId == uuid.Nil || customManual(in)) || !s.billingRedirectAllowed(r, in.SuccessUri) || !s.billingRedirectAllowed(r, in.CancelUri) {
		kernel.WriteProblem(w, r, 422, "invalid_custom_checkout", "Check the approved lines, amount, payment method and redirects.")
		return
	}
	order, err := s.reserveCustomOrder(r, terms, request, saved)
	var result generated.CustomCheckout
	if err == nil && saved {
		s.syncCustomCharge(w, r, terms, request, order)
		return
	}
	if err == nil {
		result, err = s.dispatchCustom(ctx, a, terms, in, order.ID)
	}
	switch {
	case err == nil:
		kernel.WriteJSON(w, 201, result)
	case paymentDenied(w, r, err):
		return
	case errors.Is(err, errCustomDenied):
		kernel.WriteProblem(w, r, 403, "custom_checkout_forbidden", "Custom checkout is disabled or outside the approved policy.")
	case errors.Is(err, errCustomTax):
		kernel.WriteProblem(w, r, 409, "custom_approval_changed", "Approve the current location, taxes and total as a new order.")
	case errors.Is(err, billingorder.ErrConflict):
		kernel.WriteProblem(w, r, 409, "custom_checkout_conflict", "Check the key, external reference and order status.")
	case errors.Is(err, billingsnapshot.ErrInvalid), errors.Is(err, pgx.ErrNoRows):
		kernel.WriteProblem(w, r, 422, "invalid_custom_checkout", "Check the active subject, seller, address and exact total.")
	case errors.Is(err, errCustomProvider):
		kernel.WriteProblem(w, r, 502, "custom_provider_unavailable", "Retry only with the same key and terms.")
	default:
		kernel.WriteProblem(w, r, 503, "custom_checkout_unavailable", "Checkout is unavailable.")
	}
}

func (s *Server) reserveCustomOrder(r *http.Request, terms billingsnapshot.Obligation, request generated.CustomChargeRequest, saved bool) (billingorder.Result, error) {
	app, a, ctx := terms.ApplicationID, actor(r), r.Context()
	in := request.Order
	raw, _ := json.Marshal(in)
	prefix := "custom:"
	if saved {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, customChargeLockBudget)
		defer cancel()
		r = r.WithContext(ctx)
		raw, _ = json.Marshal(request)
		prefix = "custom-saved:"
	}
	var order billingorder.Result
	err := pgx.BeginFunc(ctx, s.app.DB, func(tx pgx.Tx) error {
		provider, policy, e := customPolicy(ctx, tx, a, terms, in)
		if e != nil {
			return e
		}
		if saved && !liveCatalogGrant(r, tx) {
			return errCustomDenied
		}
		order, e = billingorder.Create(ctx, tx, billingorder.Command{Terms: terms, MerchantID: in.MerchantId.String(), Key: prefix + checkoutRequestKey(r), Hash: kernel.RequestHash(r, raw), Router: s.orderRouter(), Policy: policy})
		if e != nil || order.Replay {
			return e
		}
		attempt := kernel.NewID()
		_, _, e = s.orderRouter().CollectTx(ctx, tx, billingorder.Approval{ApplicationID: uuid.MustParse(app), OrderID: uuid.MustParse(order.ID), ID: attempt, Strategy: billingorder.Direct, ActorType: a.Type, ActorID: a.ID})
		if e != nil {
			return e
		}
		var calculation, state, method any
		action := "billing.custom_checkout.approved"
		if saved {
			calculation, e = s.prepareCustomCharge(ctx, tx, app, provider, request, order, attempt)
			if e != nil {
				return e
			}
			state, method, action = "pending", request.PaymentMethodId, "billing.custom_charge.approved"
		}
		tag, e := tx.Exec(ctx, `INSERT INTO custom_checkouts(application_id,order_id,attempt_id,provider_connection_id,external_reference,calculation_id,saved_method_id,saved_status)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING`, app, order.ID, attempt, provider, in.ExternalReference, calculation, method, state)
		if e != nil {
			return e
		}
		if tag.RowsAffected() != 1 {
			return billingorder.ErrConflict
		}
		credential := a.ID
		if a.Type == "control_user" {
			credential = a.SessionID
		}
		changes, _ := json.Marshal(map[string]any{"credential_id": credential, "currency": in.Currency, "total_minor": in.TotalMinor, "attempt_id": attempt})
		_, e = tx.Exec(ctx, `INSERT INTO audit_records(application_id,actor_type,actor_id,action,target_type,target_id,reason,changes)
 VALUES($1,$2,$3,$7,'billing_order',$4,$5,$6)`, app, a.Type, a.ID, order.ID, in.Reason, changes, action)
		return e
	})
	return order, err
}
