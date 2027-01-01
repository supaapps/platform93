package httpapi

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/billingorder"
	"github.com/supaapps/platform93/internal/billingsnapshot"
	"github.com/supaapps/platform93/internal/kernel"
	"github.com/supaapps/platform93/internal/ledger"
)

const stripeAPIVersion = "2026-04-22.dahlia"

func (s *Server) createBillingProvider(w http.ResponseWriter, r *http.Request) {
	s.storeBillingProvider(w, r, applicationProviderScope(chi.URLParam(r, "application_id")))
}

func (s *Server) createInstallationBillingProvider(w http.ResponseWriter, r *http.Request) {
	s.storeBillingProvider(w, r, installationProviderScope())
}

func (s *Server) createOrganizationBillingProvider(w http.ResponseWriter, r *http.Request) {
	s.storeBillingProvider(w, r, organizationProviderScope(chi.URLParam(r, "organization_id")))
}

func (s *Server) storeBillingProvider(w http.ResponseWriter, r *http.Request, scope providerScope) {
	if !s.authorizeProviderScope(w, r, scope, true) {
		return
	}
	var request struct {
		Provider      string `json:"provider"`
		Secret        string `json:"secret"`
		WebhookSecret string `json:"webhook_secret,omitempty"`
		APIVersion    string `json:"api_version,omitempty"`
		Inheritable   bool   `json:"inheritable,omitempty"`
	}
	if !kernel.DecodeJSON(w, r, &request) {
		return
	}
	if request.Provider != "stripe" || !strings.HasPrefix(request.Secret, "sk_") {
		kernel.WriteProblem(w, r, 422, "invalid_provider", "A valid Stripe secret is required.")
		return
	}
	if request.APIVersion == "" {
		request.APIVersion = stripeAPIVersion
	}
	if request.APIVersion != stripeAPIVersion {
		kernel.WriteProblem(w, r, 422, "unsupported_stripe_version", "Platform93 1.0 supports Stripe API 2026-04-22.dahlia.")
		return
	}
	id := kernel.NewID()
	publicID := "stripe_" + strings.ReplaceAll(id.String(), "-", "")[:20]
	secret, err := s.app.Vault.Encrypt([]byte(request.Secret), "billing-provider:"+id.String()+":secret")
	if err != nil {
		kernel.WriteProblem(w, r, 500, "secret_encryption_failed", "The provider secret could not be stored.")
		return
	}
	var webhook any
	if request.WebhookSecret != "" {
		encrypted, encryptErr := s.app.Vault.Encrypt([]byte(request.WebhookSecret), "billing-provider:"+id.String()+":webhook")
		if encryptErr != nil {
			kernel.WriteProblem(w, r, 500, "secret_encryption_failed", "The webhook secret could not be stored.")
			return
		}
		webhook = encrypted
	}
	_, err = s.app.DB.Exec(r.Context(), `INSERT INTO provider_connections (id,application_id,organization_id,provider,public_id,api_version,secret_ciphertext,webhook_secret_ciphertext,inheritable) VALUES ($1,$2,$3,'stripe',$4,$5,$6,$7,$8)`, id, scope.ApplicationID, scope.OrganizationID, publicID, request.APIVersion, secret, webhook, scope.inheritable(request.Inheritable))
	if err != nil {
		kernel.WriteProblem(w, r, 409, "provider_creation_failed", "The billing provider could not be created.")
		return
	}
	kernel.WriteJSON(w, 201, map[string]any{"id": id, "provider": "stripe", "public_id": publicID, "api_version": request.APIVersion, "status": "active", "scope": scope.name(), "inheritable": scope.inheritable(request.Inheritable), "webhook_uri": s.app.PublicURL + "/provider-webhooks/stripe/" + publicID})
}

func (s *Server) listBillingProviders(w http.ResponseWriter, r *http.Request) {
	applicationID := chi.URLParam(r, "application_id")
	rows, err := s.app.DB.Query(r.Context(), `SELECT pc.id,pc.provider,pc.public_id,pc.api_version,pc.status,pc.webhook_secret_ciphertext IS NOT NULL,pc.metadata,pc.created_at,pc.updated_at,pc.inheritable,
CASE WHEN pc.application_id IS NOT NULL THEN 'application' WHEN pc.organization_id IS NOT NULL THEN 'organization' ELSE 'installation' END
FROM provider_connections pc JOIN applications a ON a.id=$1
WHERE pc.application_id=$1 OR (pc.application_id IS NULL AND pc.organization_id=a.organization_id AND pc.inheritable) OR
(pc.application_id IS NULL AND pc.organization_id IS NULL AND pc.inheritable)
ORDER BY CASE WHEN pc.application_id IS NOT NULL THEN 0 WHEN pc.organization_id IS NOT NULL THEN 1 ELSE 2 END,pc.created_at DESC`, applicationID)
	s.writeBillingProviderPage(w, r, rows, err)
}

func (s *Server) listInstallationBillingProviders(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeProviderScope(w, r, installationProviderScope(), false) {
		return
	}
	rows, err := s.app.DB.Query(r.Context(), `SELECT id,provider,public_id,api_version,status,webhook_secret_ciphertext IS NOT NULL,metadata,created_at,updated_at,inheritable,'installation'
FROM provider_connections WHERE application_id IS NULL AND organization_id IS NULL ORDER BY created_at DESC`)
	s.writeBillingProviderPage(w, r, rows, err)
}

func (s *Server) listOrganizationBillingProviders(w http.ResponseWriter, r *http.Request) {
	scope := organizationProviderScope(chi.URLParam(r, "organization_id"))
	if !s.authorizeProviderScope(w, r, scope, false) {
		return
	}
	rows, err := s.app.DB.Query(r.Context(), `SELECT id,provider,public_id,api_version,status,webhook_secret_ciphertext IS NOT NULL,metadata,created_at,updated_at,inheritable,
CASE WHEN organization_id IS NOT NULL THEN 'organization' ELSE 'installation' END
FROM provider_connections WHERE organization_id=$1 OR (application_id IS NULL AND organization_id IS NULL AND inheritable)
ORDER BY organization_id NULLS LAST,created_at DESC`, *scope.OrganizationID)
	s.writeBillingProviderPage(w, r, rows, err)
}

type billingProviderRows interface {
	Next() bool
	Scan(dest ...any) error
	Close()
}

func (s *Server) writeBillingProviderPage(w http.ResponseWriter, r *http.Request, rows billingProviderRows, err error) {
	if err != nil {
		kernel.WriteProblem(w, r, 500, "database_error", "Billing providers could not be loaded.")
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, provider, publicID, version, status string
		var created, updated time.Time
		var webhookConfigured bool
		var metadata []byte
		var inheritable bool
		var scope string
		if rows.Scan(&id, &provider, &publicID, &version, &status, &webhookConfigured, &metadata, &created, &updated, &inheritable, &scope) == nil {
			items = append(items, map[string]any{"id": id, "provider": provider, "public_id": publicID, "api_version": version, "status": status, "webhook_configured": webhookConfigured, "metadata": decodeMap(metadata), "webhook_uri": s.app.PublicURL + "/provider-webhooks/" + provider + "/" + publicID, "created_at": created, "updated_at": updated, "scope": scope, "inheritable": inheritable, "effective": true})
		}
	}
	kernel.WriteJSON(w, 200, map[string]any{"items": items, "next_cursor": nil})
}

func (s *Server) createCheckoutSession(w http.ResponseWriter, r *http.Request) {
	s.startCheckout(w, r, false)
}

func (s *Server) createRecharge(w http.ResponseWriter, r *http.Request) {
	if actor(r).Type != "user" {
		kernel.WriteProblem(w, r, 403, "customer_required", "A customer must initiate a recharge.")
		return
	}
	if strings.TrimSpace(r.Header.Get("Idempotency-Key")) == "" {
		kernel.WriteProblem(w, r, 400, "invalid_idempotency_key", "A recharge requires an Idempotency-Key.")
		return
	}
	s.startCheckout(w, r, true)
}

func (s *Server) startCheckout(w http.ResponseWriter, r *http.Request, recharge bool) {
	rawRequest, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		kernel.WriteProblem(w, r, 400, "invalid_request_body", "The request body could not be read.")
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(rawRequest))
	requestHash := kernel.RequestHash(r, rawRequest)
	requestKey := checkoutRequestKey(r)
	var request struct {
		PriceID              string   `json:"price_id"`
		SubjectType          string   `json:"subject_type"`
		SubjectID            string   `json:"subject_id"`
		ProviderID           string   `json:"provider_id"`
		PaymentMethods       []string `json:"payment_methods,omitempty"`
		AgreeToExpiryCapture bool     `json:"agree_to_expiry_capture,omitempty"`
		SuccessURI           string   `json:"success_uri"`
		CancelURI            string   `json:"cancel_uri"`
		ExternalReference    *string  `json:"external_reference,omitempty"`
	}
	if !kernel.DecodeJSON(w, r, &request) {
		return
	}
	if request.SubjectType == "" {
		request.SubjectType = "user"
		request.SubjectID = actor(r).ID
	}
	if request.SubjectType == "user" && request.SubjectID != actor(r).ID {
		kernel.WriteProblem(w, r, 403, "subject_forbidden", "Users can checkout only for themselves.")
		return
	}
	if request.SubjectType == "workspace" {
		if !s.canManageWorkspaceBillingFor(r, request.SubjectID) {
			kernel.WriteProblem(w, r, http.StatusForbidden, "workspace_billing_required", "Workspace billing permission is required.")
			return
		}
		if !s.workspacePaymentOpen(w, r, request.SubjectID, nil) {
			return
		}
	}
	if request.SubjectType != "user" && request.SubjectType != "workspace" {
		kernel.WriteProblem(w, r, http.StatusUnprocessableEntity, "invalid_subject", "Subject type must be user or workspace.")
		return
	}
	if request.ExternalReference != nil && (len(*request.ExternalReference) > 255 || strings.TrimSpace(*request.ExternalReference) == "") {
		kernel.WriteProblem(w, r, http.StatusUnprocessableEntity, "invalid_external_reference", "External reference must contain between 1 and 255 characters.")
		return
	}
	if recharge && request.ExternalReference == nil {
		kernel.WriteProblem(w, r, 422, "invalid_external_reference", "Provide a reference unique to this funding order.")
		return
	}
	// Check before recovery can contact the provider. The reservation
	// transaction repeats this check under lock.
	if !recharge {
		err = pgx.BeginFunc(r.Context(), s.app.DB, func(tx pgx.Tx) error {
			return s.orderRouter().CheckLegacy(r.Context(), tx, chi.URLParam(r, "application_id"), request.SubjectType, request.SubjectID, request.PriceID)
		})
		if err != nil {
			if !paymentDenied(w, r, err) {
				billingUnavailable(w, r)
			}
			return
		}
	}
	if !s.billingRedirectAllowed(r, request.SuccessURI) || !s.billingRedirectAllowed(r, request.CancelURI) {
		kernel.WriteProblem(w, r, 422, "redirect_not_allowed", "Checkout redirects must exactly match an enabled client redirect URI.")
		return
	}
	var mode, currency, secretCipher, apiVersion, providerConnectionID, productID string
	var checkoutConfig []byte
	var capture billingorder.CapturePolicy
	var amount int64
	err = s.app.DB.QueryRow(r.Context(), `SELECT pr.mode,pr.currency,pr.checkout_config,pc.secret_ciphertext,pc.api_version,pc.id,pr.amount_minor,pr.product_id,pr.capture_method,pr.allow_partial_capture,coalesce(pr.expiry_action,'')
FROM prices pr JOIN products p ON p.id=pr.product_id JOIN applications a ON a.id=pr.application_id
JOIN LATERAL (SELECT candidate.* FROM provider_connections candidate WHERE candidate.provider='stripe' AND candidate.status='active'
AND ($2='' OR candidate.id::text=$2) AND (candidate.application_id=pr.application_id OR
(candidate.application_id IS NULL AND candidate.organization_id=a.organization_id AND candidate.inheritable) OR
(candidate.application_id IS NULL AND candidate.organization_id IS NULL AND candidate.inheritable))
ORDER BY CASE WHEN candidate.application_id IS NOT NULL THEN 0 WHEN candidate.organization_id IS NOT NULL THEN 1 ELSE 2 END,candidate.created_at DESC LIMIT 1) pc ON true
WHERE pr.id=$1 AND pr.application_id=$3 AND pr.mode IN ('recurring','one_time') AND pr.active=true AND p.status='active'
AND (p.credit_balance IS NOT NULL)=$4 AND (NOT $4 OR (pr.mode='one_time' AND pr.amount_minor>0 AND pr.capture_method='automatic'))`, request.PriceID, request.ProviderID, chi.URLParam(r, "application_id"), recharge).Scan(&mode, &currency, &checkoutConfig, &secretCipher, &apiVersion, &providerConnectionID, &amount, &productID, &capture.CaptureMethod, &capture.AllowPartialCapture, &capture.ExpiryAction)
	if err != nil {
		kernel.WriteProblem(w, r, 422, "checkout_unavailable", "The selected price or provider is unavailable.")
		return
	}
	config := decodeMap(checkoutConfig)
	if recharge && boolValue(config["promotion_codes"]) {
		kernel.WriteProblem(w, r, 422, "invalid_funding_price", "Recharge requires a fixed price without promotion codes.")
		return
	}
	if len(request.PaymentMethods) == 0 {
		request.PaymentMethods = stringSlice(config["payment_methods"])
	}
	if err := validatePaymentMethods(mode, currency, request.PaymentMethods); err != nil {
		kernel.WriteProblem(w, r, 422, "invalid_payment_methods", err.Error())
		return
	}
	request.PaymentMethods, err = capture.Methods(request.PaymentMethods)
	if err != nil {
		kernel.WriteProblem(w, r, 422, "invalid_payment_methods", "Manual checkout requires card only.")
		return
	}
	request.PaymentMethods = stringsOrEmpty(request.PaymentMethods)
	policy := cloneMap(config)
	delete(policy, "expiry_capture_agreed")
	delete(policy, "expiry_capture_actor")
	var expiryPayer *string
	policy["payment_methods"] = request.PaymentMethods
	resume, err := s.recoverCheckoutAttempts(r.Context(), chi.URLParam(r, "application_id"), request.SubjectType, request.SubjectID, productID, requestKey, requestHash, mode == "recurring" && (boolValue(policy["single_subscription"]) || boolValue(policy["trial_once_per_subject"])))
	if err != nil {
		kernel.WriteProblem(w, r, 503, "checkout_reconciliation_pending", "An earlier checkout needs reconciliation. Retry with the same idempotency key.")
		return
	}
	if resume != nil {
		kernel.WriteJSON(w, 200, resume)
		return
	}
	tx, ok := s.guardCheckout(w, r, request.SubjectType, request.SubjectID, productID, policy, recharge)
	if !ok {
		return
	}
	defer tx.Rollback(context.Background())
	if request.SubjectType == "workspace" && !s.workspacePaymentOpen(w, r, request.SubjectID, tx) {
		return
	}
	if capture.CaptureMethod == "manual" {
		resolved, err := billingorder.ResolveCaptureTx(r.Context(), tx, chi.URLParam(r, "application_id"), billingorder.CaptureTerms{Mode: mode, AmountMinor: amount, PaymentMethods: request.PaymentMethods, Policy: capture})
		if err != nil {
			if errors.Is(err, billingorder.ErrCapturePolicy) {
				kernel.WriteProblem(w, r, 422, "invalid_checkout_policy", err.Error())
			} else {
				billingUnavailable(w, r)
			}
			return
		}
		policy["capture_method"] = resolved.CaptureMethod
		policy["allow_partial_capture"] = resolved.AllowPartialCapture
		policy["expiry_action"] = resolved.ExpiryAction
		// Merchant policy permits collection; it does not prove payer agreement.
		if request.AgreeToExpiryCapture && resolved.ExpiryAction == "capture" {
			current := actor(r)
			if current.Type != "user" || current.SessionID == "" || current.DelegatedBy != "" {
				kernel.WriteProblem(w, r, 403, "direct_authentication_required", "A direct payer session is required to agree to scheduled capture.")
				return
			}
			policy["expiry_capture_agreed"] = true
			expiryPayer = &current.ID
		}
	}
	policyJSON, _ := json.Marshal(policy)
	sessionID := kernel.NewID()
	appID := chi.URLParam(r, "application_id")
	_, err = s.ensureBillingProfile(r.Context(), tx, appID, request.SubjectType, request.SubjectID)
	var order billingorder.Result
	if err == nil {
		order, err = billingorder.Create(r.Context(), tx, billingorder.Command{
			Router:   s.orderRouter(),
			Recharge: recharge,
			Key:      requestKey, Hash: requestHash, Policy: policyJSON,
			Terms: billingsnapshot.Obligation{
				ApplicationID: appID, SubjectType: request.SubjectType, SubjectID: request.SubjectID,
				SourceType: "checkout", SourceID: sessionID.String(), ExternalReference: request.ExternalReference,
				Currency: currency, TotalMinor: amount,
				Lines: []billingsnapshot.Line{{ProductID: productID, PriceID: request.PriceID, Quantity: 1, Unit: "item", Reference: request.ExternalReference}},
			},
		})
	}
	snapshot := order.Snapshot
	if paymentDenied(w, r, err) {
		return
	}
	if err == billingorder.ErrConflict || uniqueConstraint(err, "recharge_reference") {
		kernel.WriteProblem(w, r, 409, "order_conflict", "The existing order cannot start a new checkout.")
		return
	}
	if err == nil && snapshot.Lines[0].Mode != mode {
		err = fmt.Errorf("checkout mode changed")
	}
	if err == nil && capture.CaptureMethod == "manual" {
		// A later capture must be postable against this immutable seller.
		var bound bool
		err = tx.QueryRow(r.Context(), `SELECT seller->>'merchant_id' IS NOT NULL FROM billing_snapshots
 WHERE application_id=$1 AND id=$2`, appID, snapshot.ID).Scan(&bound)
		if err == nil && !bound {
			kernel.WriteProblem(w, r, 409, "seller_required", "Bind a billing merchant before authorizing a manual card payment.")
			return
		}
	}
	if err == nil && recharge {
		err = s.prepareRecharge(r.Context(), tx, appID, order.ID)
		switch {
		case errors.Is(err, pgx.ErrNoRows), errors.Is(err, ledger.ErrInvalid), errors.Is(err, ledger.ErrUnbound), errors.Is(err, ledger.ErrPrepaidAccount):
			kernel.WriteProblem(w, r, 409, "recharge_unavailable", "Check prepaid access, seller and credit unit precision.")
			return
		case err != nil:
			billingUnavailable(w, r)
			return
		}
	}
	if err == nil {
		_, err = tx.Exec(r.Context(), `INSERT INTO checkout_sessions (id,application_id,subject_type,subject_id,price_id,provider_connection_id,payment_methods,policy_snapshot,success_uri,cancel_uri,external_reference,request_key,request_hash,order_id,expiry_capture_actor) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,NULLIF($12,''),$13,$14,$15)`, sessionID, appID, request.SubjectType, request.SubjectID, request.PriceID, providerConnectionID, request.PaymentMethods, policyJSON, request.SuccessURI, request.CancelURI, request.ExternalReference, requestKey, requestHash, order.ID, expiryPayer)
	}
	if err == nil {
		err = tx.Commit(r.Context())
	}
	if err != nil {
		writeCreationProblem(w, r, err, "", "", "checkout_creation_failed")
		return
	}
	secret, err := s.app.Vault.Decrypt(secretCipher, "billing-provider:"+providerConnectionID+":secret")
	if err != nil {
		_, _ = s.app.DB.Exec(r.Context(), "UPDATE checkout_sessions SET status='failed',updated_at=now() WHERE id=$1", sessionID)
		kernel.WriteProblem(w, r, 500, "provider_secret_unavailable", "The billing provider cannot be used.")
		return
	}
	providerPriceID, err := s.stripePriceForLine(r.Context(), appID, providerConnectionID, string(secret), apiVersion, snapshot.Lines[0])
	if err != nil {
		_, _ = s.app.DB.Exec(r.Context(), "UPDATE checkout_sessions SET status='failed',updated_at=now() WHERE id=$1", sessionID)
		kernel.WriteProblem(w, r, http.StatusBadGateway, "provider_catalog_failed", "The provider product and price could not be prepared.")
		return
	}
	customerID, err := s.stripeCustomer(r.Context(), appID, providerConnectionID, request.SubjectType, request.SubjectID, string(secret), apiVersion, &snapshot.Customer)
	if err != nil {
		_, _ = s.app.DB.Exec(r.Context(), "UPDATE checkout_sessions SET status='failed',updated_at=now() WHERE id=$1", sessionID)
		kernel.WriteProblem(w, r, http.StatusBadGateway, "provider_customer_failed", "The billing customer could not be prepared.")
		return
	}
	form := url.Values{}
	if mode == "recurring" {
		form.Set("mode", "subscription")
		form.Set("payment_method_collection", "always")
	} else {
		form.Set("mode", "payment")
		if capture.CaptureMethod == "manual" {
			form.Set("payment_intent_data[capture_method]", "manual")
		}
	}
	form.Set("success_url", request.SuccessURI)
	form.Set("cancel_url", request.CancelURI)
	form.Set("client_reference_id", sessionID.String())
	form.Set("metadata[platform93_checkout_id]", sessionID.String())
	form.Set("metadata[platform93_application_id]", chi.URLParam(r, "application_id"))
	form.Set("metadata[platform93_product_id]", productID)
	form.Set("metadata[platform93_price_id]", request.PriceID)
	form.Set("metadata[platform93_subject_type]", request.SubjectType)
	form.Set("metadata[platform93_subject_id]", request.SubjectID)
	if request.ExternalReference != nil {
		form.Set("metadata[platform93_external_reference]", *request.ExternalReference)
	}
	form.Set("customer", customerID)
	form.Set("line_items[0][quantity]", "1")
	form.Set("line_items[0][price]", providerPriceID)
	if mode == "recurring" {
		form.Set("subscription_data[metadata][platform93_checkout_id]", sessionID.String())
		form.Set("subscription_data[metadata][platform93_application_id]", chi.URLParam(r, "application_id"))
		form.Set("subscription_data[metadata][platform93_product_id]", productID)
		form.Set("subscription_data[metadata][platform93_price_id]", request.PriceID)
		form.Set("subscription_data[metadata][platform93_subject_type]", request.SubjectType)
		form.Set("subscription_data[metadata][platform93_subject_id]", request.SubjectID)
		if request.ExternalReference != nil {
			form.Set("subscription_data[metadata][platform93_external_reference]", *request.ExternalReference)
		}
		applyStripeTrialPolicy(form, policy)
	}
	if mode == "one_time" {
		form.Set("payment_intent_data[metadata][platform93_checkout_id]", sessionID.String())
		form.Set("payment_intent_data[metadata][platform93_application_id]", chi.URLParam(r, "application_id"))
		form.Set("payment_intent_data[metadata][platform93_product_id]", productID)
		form.Set("payment_intent_data[metadata][platform93_price_id]", request.PriceID)
		form.Set("payment_intent_data[metadata][platform93_subject_type]", request.SubjectType)
		form.Set("payment_intent_data[metadata][platform93_subject_id]", request.SubjectID)
		if request.ExternalReference != nil {
			form.Set("payment_intent_data[metadata][platform93_external_reference]", *request.ExternalReference)
		}
	}
	for index, method := range request.PaymentMethods {
		form.Set(fmt.Sprintf("payment_method_types[%d]", index), method)
	}
	applyStripeCheckoutPolicy(form, policy)
	if err = s.persistCheckoutRequest(r.Context(), chi.URLParam(r, "application_id"), request.SubjectType, request.SubjectID, sessionID.String(), form); err != nil {
		kernel.WriteProblem(w, r, 409, "checkout_interrupted", "Checkout was interrupted by another billing operation. Retry shortly.")
		return
	}
	// Provider keys are installation-wide: never trust a caller's key to be
	// globally unique across applications sharing a Stripe connection.
	idempotencyKey := "platform93-checkout-" + chi.URLParam(r, "application_id") + "-" + sessionID.String()
	response, err := stripeRequest(r.Context(), "POST", "https://api.stripe.com/v1/checkout/sessions", string(secret), apiVersion, idempotencyKey, form)
	if err != nil {
		// A timeout may occur after Stripe created the session. Keep pending
		// rather than authorizing another trial or duplicate purchase.
		s.markRejectedCheckout(r.Context(), sessionID.String(), err)
		kernel.WriteProblem(w, r, 502, "provider_checkout_failed", fmt.Sprintf("Checkout %s: provider result could not be confirmed. Retry with the same idempotency key.", sessionID))
		return
	}
	var stripeSession struct {
		ID     string `json:"id"`
		URL    string `json:"url"`
		Status string `json:"status"`
	}
	if json.Unmarshal(response, &stripeSession) != nil || stripeSession.ID == "" || stripeSession.URL == "" {
		kernel.WriteProblem(w, r, 502, "invalid_provider_response", "Stripe returned an invalid checkout session.")
		return
	}
	result, err := s.app.DB.Exec(r.Context(), `UPDATE checkout_sessions SET provider_session_id=$1,checkout_uri=$2,status='open',updated_at=now() WHERE id=$3 AND status IN('pending','open')`, stripeSession.ID, stripeSession.URL, sessionID)
	if err != nil {
		kernel.WriteProblem(w, r, 500, "checkout_update_failed", "The provider checkout could not be saved.")
		return
	}
	if result.RowsAffected() != 1 {
		kernel.WriteProblem(w, r, 409, "checkout_already_settled", "Checkout completed or was expired concurrently. Inspect its current status before retrying.")
		return
	}
	kernel.WriteJSON(w, 201, map[string]any{"id": sessionID, "status": "open", "checkout_uri": stripeSession.URL, "provider_session_id": stripeSession.ID, "external_reference": request.ExternalReference})
}

func stripeEventApplicationID(object map[string]any) string {
	var find func(map[string]any, int) string
	find = func(current map[string]any, depth int) string {
		if depth > 4 {
			return ""
		}
		if metadata, ok := current["metadata"].(map[string]any); ok {
			if value, ok := metadata["platform93_application_id"].(string); ok {
				return value
			}
		}
		for _, key := range []string{"subscription_details", "payment_intent", "invoice", "subscription", "customer"} {
			if nested, ok := current[key].(map[string]any); ok {
				if value := find(nested, depth+1); value != "" {
					return value
				}
			}
		}
		return ""
	}
	return find(object, 0)
}

func (s *Server) stripeEventApplicationFromRecords(ctx context.Context, connectionID, eventType string, object map[string]any) (string, error) {
	applications, err := s.stripeEventApplicationsFromRecords(ctx, connectionID, eventType, object)
	if err != nil {
		return "", err
	}
	if len(applications) == 0 {
		return "", pgx.ErrNoRows
	}
	if len(applications) != 1 {
		return "", errStripeAssociation
	}
	return applications[0], nil
}

func (s *Server) stripeEventApplicationsFromRecords(ctx context.Context, connectionID, eventType string, object map[string]any) ([]string, error) {
	objectID := stringValue(object["id"])
	customerID := stripeObjectID(object["customer"])
	subscriptionID := stripeObjectID(object["subscription"])
	invoiceID := stripeObjectID(object["invoice"])
	paymentID := stripeObjectID(object["payment_intent"])
	if paymentID == "" {
		paymentID = stripeObjectID(nestedValue(object, "charge", "payment_intent"))
	}
	if customerID == "" {
		customerID = stripeObjectID(nestedValue(object, "charge", "customer"))
	}
	refundID, disputeID := "", ""
	checkoutID := ""
	clientReference := ""
	methodID := ""
	switch {
	case strings.HasPrefix(eventType, "payment_method."):
		methodID = objectID
	case strings.HasPrefix(eventType, "checkout.session."):
		checkoutID = objectID
		clientReference = stringValue(object["client_reference_id"])
	case strings.HasPrefix(eventType, "customer.subscription."):
		subscriptionID = objectID
	case strings.HasPrefix(eventType, "invoice."):
		invoiceID = objectID
	case strings.HasPrefix(eventType, "payment_intent."):
		paymentID = objectID
	case strings.HasPrefix(eventType, "refund."):
		refundID = objectID
	case strings.HasPrefix(eventType, "charge.dispute."):
		disputeID = objectID
	}
	if parent, ok := object["parent"].(map[string]any); ok {
		if details, ok := parent["subscription_details"].(map[string]any); ok && subscriptionID == "" {
			subscriptionID = stripeObjectID(details["subscription"])
		}
	}
	rows, err := s.app.DB.Query(ctx, `SELECT DISTINCT application_id FROM (
SELECT application_id,1 AS priority FROM checkout_sessions WHERE provider_connection_id=$1 AND provider_session_id=NULLIF($2,'')
UNION ALL SELECT application_id,2 FROM subscriptions WHERE provider_connection_id=$1 AND provider_subscription_id=NULLIF($3,'')
UNION ALL SELECT application_id,3 FROM invoices WHERE provider_connection_id=$1 AND provider_invoice_id=NULLIF($4,'')
UNION ALL SELECT application_id,4 FROM payments WHERE provider_connection_id=$1 AND provider_payment_id=NULLIF($5,'')
UNION ALL SELECT application_id,4 FROM checkout_sessions WHERE provider_connection_id=$1 AND manual_intent_id=NULLIF($5,'')
UNION ALL SELECT application_id,5 FROM billing_customers WHERE provider_connection_id=$1 AND provider_customer_id=NULLIF($6,'')
UNION ALL SELECT application_id,6 FROM refunds WHERE provider_connection_id=$1 AND provider_refund_id=NULLIF($7,'')
UNION ALL SELECT application_id,7 FROM disputes WHERE provider_connection_id=$1 AND provider_dispute_id=NULLIF($8,'')
UNION ALL SELECT application_id,8 FROM checkout_sessions WHERE provider_connection_id=$1 AND id::text=NULLIF($9,'')
UNION ALL SELECT application_id,9 FROM checkout_sessions WHERE provider_connection_id=$1 AND recharge_intent_id=NULLIF($5,'')
UNION ALL SELECT application_id,10 FROM payment_method_consents WHERE provider_connection_id=$1 AND payment_method_id=NULLIF($10,'')
UNION ALL SELECT application_id,11 FROM payments WHERE provider_connection_id=$1 AND funding_charge_id=NULLIF($11,'')
) candidates`, connectionID, checkoutID, subscriptionID, invoiceID, paymentID, customerID, refundID, disputeID, clientReference, methodID, stripeObjectID(object["charge"]))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	applications := []string{}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			return nil, err
		}
		applications = append(applications, id)
	}
	return applications, rows.Err()
}

func (s *Server) ensureStripeCustomer(ctx context.Context, applicationID, providerConnectionID, subjectType, subjectID, secret, apiVersion string) (string, error) {
	return s.stripeCustomer(ctx, applicationID, providerConnectionID, subjectType, subjectID, secret, apiVersion, nil)
}

func (s *Server) stripeCustomer(ctx context.Context, applicationID, providerConnectionID, subjectType, subjectID, secret, apiVersion string, customerData *billingsnapshot.Customer) (string, error) {
	var providerCustomerID *string
	err := s.app.DB.QueryRow(ctx, `SELECT provider_customer_id FROM billing_customers
WHERE provider_connection_id=$1 AND subject_type=$2 AND subject_id=$3 AND application_id=$4`, providerConnectionID, subjectType, subjectID, applicationID).Scan(&providerCustomerID)
	if err == nil && providerCustomerID != nil && *providerCustomerID != "" {
		return *providerCustomerID, nil
	}
	form := url.Values{}
	form.Set("metadata[platform93_application_id]", applicationID)
	form.Set("metadata[platform93_subject_type]", subjectType)
	form.Set("metadata[platform93_subject_id]", subjectID)
	if customerData == nil {
		profileID, err := s.ensureBillingProfile(ctx, s.app.DB, applicationID, subjectType, subjectID)
		if err != nil {
			return "", err
		}
		customerData = &billingsnapshot.Customer{}
		err = s.app.DB.QueryRow(ctx, `SELECT COALESCE(b.legal_name,b.name),COALESCE(b.billing_email,b.email,''),to_jsonb(a)
FROM billing_profiles b LEFT JOIN addresses a ON a.application_id=b.application_id AND a.billing_profile_id=b.id AND a.is_active
WHERE b.id=$1 AND b.application_id=$2`, profileID, applicationID).Scan(&customerData.Name, &customerData.Email, &customerData.Address)
		if err != nil {
			return "", err
		}
	}
	name, email, addressSnapshot := customerData.Name, customerData.Email, customerData.Address
	if email != "" {
		form.Set("email", email)
	}
	if name != "" {
		form.Set("name", name)
	}
	if len(addressSnapshot) > 0 {
		address := decodeMap(addressSnapshot)
		for field, key := range map[string]string{"line1": "line1", "line2": "line2", "city": "city", "state": "region", "postal_code": "postal_code", "country": "country_code"} {
			value, _ := address[key].(string)
			form.Set("address["+field+"]", value)
		}
	}
	response, err := stripeRequest(ctx, "POST", "https://api.stripe.com/v1/customers", secret, apiVersion, "platform93-customer-"+providerConnectionID+"-"+subjectType+"-"+subjectID, form)
	if err != nil {
		return "", err
	}
	var customer struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(response, &customer) != nil || customer.ID == "" {
		return "", fmt.Errorf("Stripe returned an invalid customer")
	}
	_, err = s.app.DB.Exec(ctx, `INSERT INTO billing_customers
(id,application_id,subject_type,subject_id,provider_connection_id,provider_customer_id,name,email,address_snapshot)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
ON CONFLICT (provider_connection_id,subject_type,subject_id) DO UPDATE SET
provider_customer_id=EXCLUDED.provider_customer_id,name=EXCLUDED.name,email=EXCLUDED.email,address_snapshot=EXCLUDED.address_snapshot,updated_at=now()`,
		kernel.NewID(), applicationID, subjectType, subjectID, providerConnectionID, customer.ID, name, email, nullableBytes(addressSnapshot))
	if err != nil {
		return "", err
	}
	return customer.ID, nil
}

func (s *Server) userBelongsToWorkspace(ctx context.Context, applicationID, userID, workspaceID string) bool {
	var belongs bool
	_ = s.app.DB.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM workspaces w
WHERE w.application_id=$1 AND w.id=$3 AND w.deleted_at IS NULL AND
(w.owner_user_id=$2 OR EXISTS(SELECT 1 FROM workspace_memberships m WHERE m.workspace_id=w.id AND m.user_id=$2)))`, applicationID, userID, workspaceID).Scan(&belongs)
	return belongs
}

func stripeRequest(ctx context.Context, method, uri, secret, version, idempotencyKey string, form url.Values) ([]byte, error) {
	return stripeResponse(ctx, method, uri, secret, version, idempotencyKey, form, false)
}

func stripeResponse(ctx context.Context, method, uri, secret, version, idempotencyKey string, form url.Values, includeDecline bool) ([]byte, error) {
	var requestBody io.Reader
	if method == http.MethodGet {
		if encoded := form.Encode(); encoded != "" {
			uri += "?" + encoded
		}
	} else {
		requestBody = strings.NewReader(form.Encode())
	}
	request, err := http.NewRequestWithContext(ctx, method, uri, requestBody)
	if err != nil {
		return nil, err
	}
	request.SetBasicAuth(secret, "")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Stripe-Version", version)
	if idempotencyKey != "" {
		request.Header.Set("Idempotency-Key", idempotencyKey)
	}
	client := &http.Client{Timeout: 20 * time.Second}
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("Stripe request failed")
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if includeDecline && response.StatusCode == http.StatusPaymentRequired {
		var declined struct {
			Error struct {
				Intent json.RawMessage `json:"payment_intent"`
			}
		}
		if json.Unmarshal(body, &declined) == nil && len(declined.Error.Intent) > 0 {
			return declined.Error.Intent, nil
		}
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, stripeHTTPError{StatusCode: response.StatusCode}
	}
	return body, nil
}

func (s *Server) upsertProviderGrant(ctx context.Context, tx pgx.Tx, applicationID, subjectType, subjectID, productID, priceID, sourceType, sourceID string, externalReference *string, expiresAt *time.Time, revoke bool) error {
	var grantID string
	lookupErr := tx.QueryRow(ctx, `SELECT id FROM entitlement_grants
WHERE application_id=$1 AND source_type=$2 AND source_id=$3 AND product_id=$4`, applicationID, sourceType, sourceID, productID).Scan(&grantID)
	if revoke {
		if lookupErr == pgx.ErrNoRows {
			return nil
		}
		if lookupErr != nil {
			return lookupErr
		}
		var graceSeconds int64
		if err := tx.QueryRow(ctx, "SELECT grace_seconds FROM prices WHERE id=$1 AND application_id=$2", priceID, applicationID).Scan(&graceSeconds); err != nil {
			return err
		}
		marker := "none"
		if expiresAt != nil {
			marker = expiresAt.UTC().Format(time.RFC3339Nano)
		}
		if graceSeconds > 0 {
			base := s.app.Now()
			if expiresAt != nil {
				base = *expiresAt
			}
			expires := base.Add(time.Duration(graceSeconds) * time.Second)
			result, err := tx.Exec(ctx, `INSERT INTO entitlement_grant_actions
(id,grant_id,action,action_key,expires_at,reason,actor_type) VALUES($1,$2,'adjusted',$3,$4,'provider_access_ended','provider')
ON CONFLICT(grant_id,action_key) DO NOTHING`, kernel.NewID(), grantID, "provider_ended_grace:"+marker, expires)
			if err == nil && result.RowsAffected() == 1 {
				err = s.emitProviderGrantEvents(ctx, tx, applicationID, "entitlement.adjusted", grantID, subjectType, subjectID, externalReference)
			}
			return err
		}
		result, err := tx.Exec(ctx, `INSERT INTO entitlement_grant_actions
(id,grant_id,action,action_key,reason,actor_type) VALUES($1,$2,'revoked',$3,'provider_access_ended','provider')
ON CONFLICT(grant_id,action_key) DO NOTHING`, kernel.NewID(), grantID, "provider_ended:"+marker)
		if err == nil && result.RowsAffected() == 1 {
			err = s.emitProviderGrantEvents(ctx, tx, applicationID, "entitlement.revoked", grantID, subjectType, subjectID, externalReference)
		}
		return err
	}
	if lookupErr != nil && lookupErr != pgx.ErrNoRows {
		return lookupErr
	}
	if lookupErr == nil {
		marker := "none"
		if expiresAt != nil {
			marker = expiresAt.UTC().Format(time.RFC3339Nano)
		}
		var latestAction string
		_ = tx.QueryRow(ctx, `SELECT action FROM entitlement_grant_actions WHERE grant_id=$1 ORDER BY created_at DESC,id DESC LIMIT 1`, grantID).Scan(&latestAction)
		action := "adjusted"
		if latestAction == "revoked" {
			action = "restored"
		}
		result, err := tx.Exec(ctx, `INSERT INTO entitlement_grant_actions
(id,grant_id,action,action_key,expires_at,reason,actor_type) VALUES($1,$2,$3,$4,$5,'provider_access_active','provider')
ON CONFLICT(grant_id,action_key) DO NOTHING`, kernel.NewID(), grantID, action, "provider_active:"+marker, expiresAt)
		if err == nil && result.RowsAffected() == 1 {
			err = s.emitProviderGrantEvents(ctx, tx, applicationID, "entitlement."+action, grantID, subjectType, subjectID, externalReference)
		}
		return err
	}
	var frozen json.RawMessage
	var err error
	if sourceType == "one_time" {
		var legacy bool
		err = tx.QueryRow(ctx, `SELECT s.entitlement_terms, c.order_id IS NULL OR NOT (s.lines->0 ? 'fulfillment_mode')
 FROM checkout_sessions c LEFT JOIN billing_orders o ON o.application_id=c.application_id AND o.id=c.order_id
 LEFT JOIN billing_snapshots s ON s.application_id=c.application_id AND s.id=o.snapshot_id
 WHERE c.application_id=$1 AND c.id=$2 AND c.price_id=$3`, applicationID, sourceID, priceID).Scan(&frozen, &legacy)
		if err != nil {
			return err
		}
		if !legacy && frozen == nil {
			return errStripeAssociation
		}
	}
	if frozen == nil {
		frozen, err = billingsnapshot.GrantTerms(ctx, tx, applicationID, priceID)
		if err != nil {
			return err
		}
	}
	var terms struct {
		Features      json.RawMessage `json:"feature_values"`
		Configuration json.RawMessage `json:"configuration"`
	}
	if json.Unmarshal(frozen, &terms) != nil || terms.Features == nil || terms.Configuration == nil {
		return errStripeAssociation
	}
	featuresJSON, configuration := terms.Features, terms.Configuration
	newGrantID := kernel.NewID()
	var persistedGrantID string
	var created bool
	err = tx.QueryRow(ctx, `INSERT INTO entitlement_grants
(id,application_id,subject_type,subject_id,product_id,price_id,source_type,source_id,feature_values,configuration,starts_at,expires_at,external_reference)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,now(),$11,$12)
	ON CONFLICT (application_id,source_type,source_id,product_id) WHERE source_id IS NOT NULL DO UPDATE SET external_reference=COALESCE(EXCLUDED.external_reference,entitlement_grants.external_reference)
RETURNING id,(xmax=0)`, newGrantID, applicationID, subjectType, subjectID, productID, priceID, sourceType, sourceID, featuresJSON, configuration, expiresAt, externalReference).Scan(&persistedGrantID, &created)
	if err == nil && created {
		err = s.emitProviderGrantEvents(ctx, tx, applicationID, "entitlement.granted", persistedGrantID, subjectType, subjectID, externalReference)
	}
	return err
}

func (s *Server) emitProviderGrantEvents(ctx context.Context, tx pgx.Tx, applicationID, eventType, grantID, subjectType, subjectID string, externalReference *string) error {
	parsed, err := uuid.Parse(applicationID)
	if err != nil {
		return err
	}
	providerActor := map[string]any{"type": "provider"}
	status := "active"
	if eventType == "entitlement.revoked" {
		status = "revoked"
	}
	data := map[string]any{"grant_id": grantID, "subject_type": subjectType, "subject_id": subjectID, "external_reference": externalReference, "status": status}
	if eventType == "entitlement.granted" {
		data["reason"] = "provider"
	}
	if _, err = s.app.Emit(ctx, tx, &parsed, eventType, "entitlement/"+grantID, providerActor, data); err != nil {
		return err
	}
	_, err = s.app.Emit(ctx, tx, &parsed, "entitlement.effective_changed", subjectType+"/"+subjectID, providerActor, map[string]any{"grant_id": grantID, "subject_type": subjectType, "subject_id": subjectID, "external_reference": externalReference})
	return err
}
func applyStripeCheckoutPolicy(form url.Values, policy map[string]any) {
	if boolValue(policy["billing_address_required"]) {
		form.Set("billing_address_collection", "required")
	}
	if boolValue(policy["customer_update_address"]) {
		form.Set("customer_update[address]", "auto")
	}
	if boolValue(policy["customer_update_name"]) {
		form.Set("customer_update[name]", "auto")
	}
	if boolValue(policy["automatic_tax"]) {
		form.Set("automatic_tax[enabled]", "true")
	}
	if boolValue(policy["tax_id_collection"]) {
		form.Set("tax_id_collection[enabled]", "true")
	}
	if boolValue(policy["promotion_codes"]) {
		form.Set("allow_promotion_codes", "true")
	}
}
func validatePaymentMethods(mode, currency string, methods []string) error {
	for _, method := range methods {
		switch method {
		case "card":
		case "twint":
			if mode != "one_time" || currency != "CHF" {
				return fmt.Errorf("TWINT is available only for CHF one-time checkout")
			}
		default:
			return fmt.Errorf("payment method %q is not supported", method)
		}
	}
	return nil
}
func verifyStripeSignature(header string, body []byte, secret string, now time.Time) bool {
	var timestamp int64
	signatures := []string{}
	for _, part := range strings.Split(header, ",") {
		pair := strings.SplitN(part, "=", 2)
		if len(pair) != 2 {
			continue
		}
		if pair[0] == "t" {
			timestamp, _ = strconv.ParseInt(pair[1], 10, 64)
		}
		if pair[0] == "v1" {
			signatures = append(signatures, pair[1])
		}
	}
	if timestamp == 0 || now.Sub(time.Unix(timestamp, 0)) > 5*time.Minute || time.Unix(timestamp, 0).Sub(now) > time.Minute {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(strconv.FormatInt(timestamp, 10) + "."))
	_, _ = mac.Write(body)
	expected := hex.EncodeToString(mac.Sum(nil))
	for _, signature := range signatures {
		if hmac.Equal([]byte(expected), []byte(signature)) {
			return true
		}
	}
	return false
}
func safeRedirect(value string) bool {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" {
		return false
	}
	return parsed.Scheme == "https" || (parsed.Scheme == "http" && (parsed.Hostname() == "localhost" || parsed.Hostname() == "127.0.0.1"))
}

func (s *Server) billingRedirectAllowed(r *http.Request, value string) bool {
	return registeredBillingRedirect(r, s.app.DB, value)
}

func registeredBillingRedirect(r *http.Request, q tokenQueryer, value string) bool {
	if !safeRedirect(value) {
		return false
	}
	var allowed bool
	_ = q.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM clients
WHERE application_id=$1 AND disabled_at IS NULL AND NOT resource_only AND $2=ANY(redirect_uris))`, chi.URLParam(r, "application_id"), value).Scan(&allowed)
	return allowed
}
func stringSlice(value any) []string {
	raw, ok := value.([]any)
	if !ok {
		return nil
	}
	values := []string{}
	for _, entry := range raw {
		if text, ok := entry.(string); ok {
			values = append(values, text)
		}
	}
	return values
}
func cloneMap(value map[string]any) map[string]any {
	result := map[string]any{}
	for key, item := range value {
		result[key] = item
	}
	return result
}
func boolValue(value any) bool { result, _ := value.(bool); return result }
func metadataString(object map[string]any, key string) string {
	metadata, _ := object["metadata"].(map[string]any)
	value, _ := metadata[key].(string)
	return value
}
func unixTime(value any) any {
	seconds := int64Number(value)
	if seconds == 0 {
		return nil
	}
	return time.Unix(seconds, 0)
}
func int64Number(value any) int64 {
	switch typed := value.(type) {
	case float64:
		return int64(typed)
	case json.Number:
		number, _ := typed.Int64()
		return number
	}
	return 0
}
