package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/supaapps/platform93/internal/kernel"
	"github.com/supaapps/platform93/internal/platform"
)

type methodProvider struct {
	kind, mandate                              string
	secret, version, customer, session, method string
	closed, detached                           bool
}

func (s *Server) methodProvider(ctx context.Context, app, id, connection uuid.UUID) (methodProvider, error) {
	var p methodProvider
	var cipher string
	err := s.app.DB.QueryRow(ctx, `SELECT pc.secret_ciphertext,pc.api_version,coalesce(m.provider_customer_id,''),
 coalesce(m.provider_session_id,''),coalesce(m.payment_method_id,''),m.revoked_at IS NOT NULL,m.detached_at IS NOT NULL,
 coalesce(m.custom_method,'card'),coalesce(m.sepa_mandate,'')
 FROM payment_method_consents m JOIN applications a ON a.id=m.application_id
 JOIN provider_connections pc ON pc.id=m.provider_connection_id AND pc.method_generation=m.provider_generation
 WHERE a.id=$1 AND a.deleted_at IS NULL AND m.id=$2 AND pc.id=$3 AND pc.provider='stripe' AND pc.status='active'
 AND (pc.application_id=a.id OR (pc.application_id IS NULL AND pc.inheritable AND
 (pc.organization_id IS NULL OR pc.organization_id=a.organization_id)))`, app, id, connection).Scan(&cipher, &p.version, &p.customer, &p.session, &p.method, &p.closed, &p.detached, &p.kind, &p.mandate)
	if err != nil {
		return p, err
	}
	secret, err := s.app.Vault.Decrypt(cipher, "billing-provider:"+connection.String()+":secret")
	p.secret = string(secret)
	return p, err
}

var stripeReference = regexp.MustCompile("^[A-Za-z0-9_]{4,255}$")

func validMethodRef(id, prefix string) bool {
	return strings.HasPrefix(id, prefix+"_") && len(id) > len(prefix)+1 && stripeReference.MatchString(id) && !strings.Contains(id, "_secret_")
}

func (p methodProvider) request(ctx context.Context, verb, path, key string, form url.Values, out any) error {
	body, err := stripeRequest(ctx, verb, "https://api.stripe.com/v1/"+path, p.secret, p.version, key, form)
	if err != nil {
		return err
	}
	return json.Unmarshal(body, out)
}

func (s *Server) hostedMethodSetup(ctx context.Context, app, id uuid.UUID, in setupTerms) (string, error) {
	p, err := s.methodProvider(ctx, app, id, in.Provider)
	if err != nil || p.closed || p.method != "" {
		return "", platform.ErrPayerConsent
	}
	// Never attach a personal method to the account used by ordinary Checkout.
	metadata := url.Values{"metadata[platform93_application_id]": {app.String()}, "metadata[platform93_setup_id]": {id.String()}}
	var customer struct{ ID string }
	if err = p.request(ctx, "POST", "customers", "method-customer-"+id.String(), metadata, &customer); err != nil || !validMethodRef(customer.ID, "cus") {
		return "", errStripeAssociation
	}
	form := url.Values{
		"mode": {"setup"}, "customer": {customer.ID}, "currency": {strings.ToLower(in.Currency)},
		"payment_method_types[0]": {p.kind}, "success_url": {in.Success}, "cancel_url": {in.Cancel},
	}
	schedule := "each invoice on its due date"
	if in.Purpose == "subscription" {
		schedule = "each subscription renewal"
	} else if in.Price != nil {
		schedule = "one catalog purchase at price " + in.Price.String()
	}
	form.Set("custom_text[submit][message]", fmt.Sprintf("Save this card for off-session use for %s, up to %d minor units of %s per charge. No funds are reserved. You can remove this card to withdraw consent.", schedule, in.Maximum, in.Currency))
	if in.Order != nil {
		form.Set("custom_text[submit][message]", fmt.Sprintf("Approve one off-session payment of exactly %d minor units of %s for order %s. No funds are reserved. Remove this method to withdraw consent.", in.Maximum, in.Currency, in.Order.ExternalReference))
	}
	for k, v := range metadata {
		form[k] = v
		form["setup_intent_data[metadata]"+strings.TrimPrefix(k, "metadata")] = v
	}
	var session struct{ ID, URL, Customer, Mode string }
	err = p.request(ctx, "POST", "checkout/sessions", "method-session-"+id.String(), form, &session)
	if err != nil || session.Customer != customer.ID || session.Mode != "setup" || !validMethodRef(session.ID, "cs") || !strings.HasPrefix(session.URL, "https://checkout.stripe.com/") {
		return "", errStripeAssociation
	}
	err = s.withStripeTransaction(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE payment_method_consents SET provider_customer_id=$3,provider_session_id=$4
 WHERE application_id=$1 AND id=$2 AND revoked_at IS NULL AND activated_at IS NULL`, app, id, customer.ID, session.ID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return platform.ErrPayerConsent
		}
		return platform.CheckMethodConsent(ctx, tx, app, id)
	})
	return session.URL, err
}

type stripeCardMethod struct {
	SEPA     struct{ Last4 string } `json:"sepa_debit"`
	ID, Type string
	Customer *string
	Card     struct {
		Brand, Last4 string
		Month        int `json:"exp_month"`
		Year         int `json:"exp_year"`
	}
}

func (p methodProvider) activeMandate(ctx context.Context, id, method string) bool {
	var mandate map[string]any
	return validMethodRef(id, "mandate") && p.request(ctx, "GET", "mandates/"+id, "", nil, &mandate) == nil &&
		mandate["id"] == id && mandate["status"] == "active" && mandate["type"] == "multi_use" &&
		stripeObjectID(mandate["payment_method"]) == method && nestedValue(mandate, "payment_method_details", "type") == "sepa_debit"
}

var cardDigits = regexp.MustCompile("^[0-9]{4}$")
var cardBrand = regexp.MustCompile("^[a-z_]{2,32}$")

// Called only after signature verification and application resolution. Persist
// just the verified projection; the signed payload may contain a client secret.
func (s *Server) methodWebhook(w http.ResponseWriter, r *http.Request, application, provider string, event stripeEvent) {
	ctx := r.Context()
	obj := event.Data.Object
	invalid := func() {
		kernel.WriteProblem(w, r, 422, "invalid_setup_association", "The setup does not match an authorized billing account.")
	}
	if event.Type != "checkout.session.completed" {
		s.ignoreStripeEvent(w, r, provider, event, "unrelated_event")
		return
	}
	id, err := uuid.Parse(stringValue(nestedValue(obj, "metadata", "platform93_setup_id")))
	intentID := stripeObjectID(obj["setup_intent"])
	if err != nil || obj["mode"] != "setup" || obj["status"] != "complete" || nestedValue(obj, "metadata", "platform93_application_id") != application || !validMethodRef(intentID, "seti") {
		invalid()
		return
	}
	app := uuid.MustParse(application)
	p, err := s.methodProvider(ctx, app, id, uuid.MustParse(provider))
	if errors.Is(err, pgx.ErrNoRows) {
		invalid()
		return
	}
	if err != nil || p.session == "" {
		methodUnavailable(w, r)
		return
	}
	if p.session != obj["id"] || p.customer != stripeObjectID(obj["customer"]) {
		invalid()
		return
	}
	if p.detached || p.method != "" {
		kernel.WriteJSON(w, 200, stripeAcknowledgement{Received: true, Status: "duplicate"})
		return
	}
	var intent struct {
		Mandate                     string
		ID, Customer, Usage, Status string
		Metadata                    map[string]string
		Method                      stripeCardMethod `json:"payment_method"`
	}
	if p.request(ctx, "GET", "setup_intents/"+intentID, "", url.Values{"expand[]": {"payment_method"}}, &intent) != nil || intent.Status == "processing" {
		methodUnavailable(w, r)
		return
	}
	pm := intent.Method
	card := pm.Card
	var month, year *int
	var mandate *string
	valid := false
	if pm.Type == "card" {
		month, year = &card.Month, &card.Year
		valid = cardBrand.MatchString(card.Brand) && card.Month >= 1 && card.Month <= 12 && card.Year >= 2000 && card.Year <= 9999
	} else if pm.Type == "sepa_debit" && p.kind == pm.Type {
		card.Brand, card.Last4 = "sepa_debit", pm.SEPA.Last4
		mandate = &intent.Mandate
		valid = p.closed || p.activeMandate(ctx, intent.Mandate, pm.ID)
	}
	if intent.ID != intentID || intent.Customer != p.customer || intent.Status != "succeeded" || intent.Usage != "off_session" ||
		intent.Metadata["platform93_application_id"] != application || intent.Metadata["platform93_setup_id"] != id.String() ||
		pm.Type != p.kind || (pm.Customer == nil && !p.closed) || (pm.Customer != nil && *pm.Customer != p.customer) || !validMethodRef(pm.ID, "pm") ||
		!cardDigits.MatchString(card.Last4) || !valid {
		invalid()
		return
	}
	// Hosted setup can finish after withdrawal. Never activate that consent.
	if p.closed {
		p.method = pm.ID
		if !s.detachVerifiedMethod(ctx, app, id, p) {
			methodUnavailable(w, r)
			return
		}
		kernel.WriteJSON(w, 200, stripeAcknowledgement{Received: true, Status: "processed"})
		return
	}
	err = s.withStripeTransaction(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE payment_method_consents SET activated_at=now(),setup_intent_id=$6,
 payment_method_id=$7,brand=$8,last_four=$9,exp_month=$10,exp_year=$11,sepa_mandate=$12
 WHERE application_id=$1 AND id=$2 AND provider_connection_id=$3 AND provider_customer_id=$4 AND provider_session_id=$5
 AND revoked_at IS NULL AND activated_at IS NULL`, app, id, provider, p.customer, p.session, intentID, pm.ID, card.Brand, card.Last4, month, year, mandate)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			// A concurrent withdrawal or activation won. Retry with fresh state.
			return pgx.ErrNoRows
		}
		return platform.CheckMethodConsent(ctx, tx, app, id)
	})
	if errors.Is(err, platform.ErrPayerConsent) || errors.Is(err, platform.ErrCustomerReview) {
		invalid()
		return
	}
	if err != nil {
		methodUnavailable(w, r)
		return
	}
	kernel.WriteJSON(w, 200, stripeAcknowledgement{Received: true, Status: "processed"})
}

// Detached methods have no customer. Resolve the unique signed connection and
// method pair, never a caller-provided application or customer reference.
func detachedMethodAlert(s *Server, ctx context.Context, tx pgx.Tx, app, connection string, object map[string]any) error {
	customer := stripeObjectID(object["customer"])
	var savedCustomer string
	err := tx.QueryRow(ctx, `UPDATE payment_method_consents m SET revoked_at=coalesce(revoked_at,now()),
 detached_at=coalesce(detached_at,now()),is_default=false FROM provider_connections pc
 WHERE m.application_id=$1 AND m.payment_method_id=$3 AND pc.id=$2 AND m.provider_connection_id=pc.id
 AND m.provider_generation=pc.method_generation RETURNING m.provider_customer_id`, app, connection, object["id"]).Scan(&savedCustomer)
	if err == nil {
		if customer != "" && customer != savedCustomer {
			return errStripeAssociation
		}
		object["customer"] = savedCustomer
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	return paymentMethodAlert(s, ctx, tx, app, connection, object)
}

func (s *Server) detachMethod(ctx context.Context, app, id uuid.UUID) bool {
	var connection uuid.UUID
	if s.app.DB.QueryRow(ctx, `SELECT provider_connection_id FROM payment_method_consents
 WHERE application_id=$1 AND id=$2 AND revoked_at IS NOT NULL`, app, id).Scan(&connection) != nil {
		return false
	}
	p, err := s.methodProvider(ctx, app, id, connection)
	if err != nil || !p.closed || !validMethodRef(p.method, "pm") {
		return false
	}
	return s.detachVerifiedMethod(ctx, app, id, p)
}

func (s *Server) detachVerifiedMethod(ctx context.Context, app, id uuid.UUID, p methodProvider) bool {
	var method stripeCardMethod
	path := "payment_methods/" + p.method
	if p.request(ctx, "GET", path, "", nil, &method) != nil || method.ID != p.method {
		return false
	}
	if method.Customer != nil {
		if *method.Customer != p.customer || p.request(ctx, "POST", path+"/detach", "method-remove-"+id.String(), nil, &method) != nil || method.ID != p.method || method.Customer != nil {
			return false
		}
	}
	tag, err := s.app.DB.Exec(ctx, `UPDATE payment_method_consents SET detached_at=coalesce(detached_at,now()) WHERE application_id=$1 AND id=$2 AND revoked_at IS NOT NULL`, app, id)
	return err == nil && tag.RowsAffected() == 1
}
