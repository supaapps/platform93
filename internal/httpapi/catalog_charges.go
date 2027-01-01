package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/billingorder"
	"github.com/supaapps/platform93/internal/billingsnapshot"
	"github.com/supaapps/platform93/internal/kernel"
	"github.com/supaapps/platform93/internal/platform"
)

type catalogRequest struct {
	Kind      string    `json:"subject_type"`
	Subject   uuid.UUID `json:"subject_id"`
	Merchant  uuid.UUID `json:"merchant_id"`
	Method    uuid.UUID `json:"payment_method_id"`
	Price     uuid.UUID `json:"price_id"`
	Reference string    `json:"external_reference"`
	Reason    string    `json:"reason"`
}

type catalogAttempt struct {
	app, id, connection, method         uuid.UUID
	intent, status, reference, currency string
	amount                              int64
}

// A previously issued token may outlive the role assignment. Check again
// under share locks when committing the purchase.
func liveCatalogGrant(r *http.Request, q billingProfileQuerier) bool {
	a := actor(r)
	if a.Type != "client" {
		return a.Type == "control_user"
	}
	var ok bool
	err := q.QueryRow(r.Context(), `SELECT EXISTS(SELECT FROM clients c
 JOIN role_assignments ra ON ra.application_id=c.application_id AND ra.client_id=c.id AND ra.workspace_id IS NULL
 JOIN roles ro ON ro.application_id=ra.application_id AND ro.id=ra.role_id
 WHERE c.application_id=$1 AND c.id=$2 AND c.disabled_at IS NULL AND c.client_type='machine'
 AND 'client_credentials'=ANY(c.allowed_grants) AND $3=ANY(c.allowed_scopes)
 AND ro.scope='application' AND 'billing:payments:charge'=ANY(ro.permissions)
 FOR SHARE OF c,ra,ro)`, a.ApplicationID, a.ID, applicationPermission(r, "billing/payments/charge")).Scan(&ok)
	return err == nil && ok
}

func (s *Server) catalogAuthority(w http.ResponseWriter, r *http.Request) bool {
	w.Header().Set("Cache-Control", "no-store")
	if !s.paymentAuthority(r, "charge", false) || !liveCatalogGrant(r, s.app.DB) {
		kernel.WriteProblem(w, r, 403, "charge_authority_required", "Explicit charge authority or recent administrator authentication required.")
		return false
	}
	return true
}

func catalogConflict(w http.ResponseWriter, r *http.Request) {
	kernel.WriteProblem(w, r, 409, "charge_conflict", "Check the catalog price, payment consent, reference and idempotency key.")
}

func (s *Server) chargeCatalog(w http.ResponseWriter, r *http.Request) {
	if !s.catalogAuthority(w, r) {
		return
	}
	var in catalogRequest
	if !kernel.DecodeJSON(w, r, &in) {
		return
	}
	key := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	in.Reference = strings.TrimSpace(in.Reference)
	in.Reason = strings.TrimSpace(in.Reason)
	if len(r.Header.Values("Idempotency-Key")) != 1 || len(key) < 8 || len(key) > 255 ||
		in.Reference == "" || len(in.Reference) > 200 || in.Reason == "" || len(in.Reason) > 500 ||
		(in.Kind != "user" && in.Kind != "workspace") || in.Method == uuid.Nil || in.Subject == uuid.Nil || in.Price == uuid.Nil || in.Merchant == uuid.Nil {
		kernel.WriteProblem(w, r, 400, "invalid_catalog_charge", "A subject, seller, saved method, price, reference, reason and idempotency key are required.")
		return
	}
	ctx := r.Context()
	app, err := applicationID(r)
	if err != nil {
		methodDenied(w, r)
		return
	}
	raw, _ := json.Marshal(in)
	hash := kernel.RequestHash(r, raw)
	digest := "catalog:" + checkoutRequestKey(r)
	var attempt uuid.UUID
	var same bool
	err = s.app.DB.QueryRow(ctx, `SELECT id,request_hash=$3 FROM checkout_sessions WHERE application_id=$1 AND request_key=$2 AND saved_method_id IS NOT NULL`, app, digest, hash).Scan(&attempt, &same)
	if err == nil {
		if !same {
			catalogConflict(w, r)
			return
		}
		w.Header().Set("Idempotent-Replayed", "true")
		s.syncCatalog(ctx, app, attempt, false)
		s.catalogPage(w, r, app, &attempt, nil)
		return
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		billingUnavailable(w, r)
		return
	}
	if err = s.checkCatalogCard(ctx, app, in); err != nil {
		if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, platform.ErrPayerConsent) {
			catalogConflict(w, r)
		} else {
			billingUnavailable(w, r)
		}
		return
	}
	tx, ok := s.guardCheckout(w, r, in.Kind, in.Subject.String(), "", nil, false)
	if !ok {
		return
	}
	defer tx.Rollback(ctx)
	if !liveCatalogGrant(r, tx) {
		kernel.WriteProblem(w, r, 403, "charge_authority_required", "Charge permission was withdrawn.")
		return
	}
	attempt = kernel.NewID()
	err = s.reserveCatalog(r, tx, app, attempt, in, digest, hash)
	if paymentDenied(w, r, err) {
		return
	}
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, platform.ErrPayerConsent) || errors.Is(err, platform.ErrCustomerReview) || errors.Is(err, billingorder.ErrConflict) || uniqueConstraint(err, "saved_once") || uniqueConstraint(err, "saved_reference") {
		catalogConflict(w, r)
		return
	}
	if err != nil || tx.Commit(ctx) != nil {
		billingUnavailable(w, r)
		return
	}
	// Only the creator may dispatch. A crash or timeout leaves a durable
	// pending attempt: all replays are observations, never another POST.
	s.syncCatalog(ctx, app, attempt, true)
	s.catalogPage(w, r, app, &attempt, nil)
}

func (s *Server) reserveCatalog(r *http.Request, tx pgx.Tx, app, id uuid.UUID, in catalogRequest, key string, hash []byte) error {
	ctx := r.Context()
	u := platform.OffSessionUse{Application: app, Merchant: in.Merchant, Purpose: "catalog", Timing: "once", CatalogPrice: in.Price}
	var product string
	err := tx.QueryRow(ctx, `SELECT m.profile_id,m.provider_connection_id,m.payer_id,p.currency,p.amount_minor,p.product_id
 FROM payment_method_consents m JOIN prices p ON p.application_id=m.application_id AND p.id=m.catalog_price_id
 JOIN products b ON b.application_id=p.application_id AND b.id=p.product_id
 JOIN provider_connections pc ON pc.id=m.provider_connection_id AND pc.webhook_secret_ciphertext IS NOT NULL
 WHERE m.application_id=$1 AND m.id=$2 AND m.subject_type=$3 AND m.subject_id=$4 AND p.id=$5
 AND p.active AND p.mode='one_time' AND p.capture_method='automatic' AND b.status='active' AND b.credit_balance IS NULL
 AND p.amount_minor=m.max_amount_minor AND p.tax_behavior='inclusive'
 AND NOT coalesce((p.checkout_config->>'automatic_tax')::boolean,false)
 AND NOT coalesce((p.checkout_config->>'promotion_codes')::boolean,false)
 AND (coalesce(p.checkout_config->'payment_methods','[]') IN ('[]','null') OR p.checkout_config->'payment_methods' ? 'card')
 AND NOT EXISTS (SELECT FROM billing_snapshots s JOIN billing_orders o ON o.application_id=s.application_id AND o.snapshot_id=s.id
   WHERE s.application_id=m.application_id AND s.subject_type=m.subject_type AND s.subject_id=m.subject_id
   AND s.external_reference=$6)
 FOR SHARE OF p,b,m,pc`, app, in.Method, in.Kind, in.Subject, in.Price, in.Reference).Scan(&u.Profile, &u.Provider, &u.Payer, &u.Currency, &u.AmountMinor, &product)
	if err != nil {
		return err
	}
	if _, err = platform.LockOffSessionMethod(ctx, tx, in.Method, u); err != nil {
		return err
	}
	policy := json.RawMessage(`{"source":"saved_catalog","payment_methods":["card"],"capture_method":"automatic"}`)
	order, err := billingorder.Create(ctx, tx, billingorder.Command{Router: s.orderRouter(), Key: key, Hash: hash, Policy: policy, Terms: billingsnapshot.Obligation{
		ApplicationID: app.String(), SourceType: "checkout", SourceID: id.String(), SubjectType: in.Kind, SubjectID: in.Subject.String(),
		ExternalReference: &in.Reference, Currency: u.Currency, TotalMinor: u.AmountMinor,
		Lines: []billingsnapshot.Line{{ProductID: product, PriceID: in.Price.String(), Quantity: 1, Unit: "item", Reference: &in.Reference}},
	}})
	if err != nil {
		return err
	}
	if order.Replay {
		return billingorder.ErrConflict
	}
	_, err = tx.Exec(ctx, `INSERT INTO checkout_sessions(id,application_id,order_id,subject_type,subject_id,price_id,provider_connection_id,status,payment_methods,policy_snapshot,success_uri,cancel_uri,external_reference,request_key,request_hash,saved_method_id,saved_status)
 VALUES($1,$2,$3,$4,$5,$6,$7,'open',ARRAY['card'],$8,'','',$9,$10,$11,$12,'pending')`, id, app, order.ID, in.Kind, in.Subject, in.Price, u.Provider, policy, in.Reference, key, hash, in.Method)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO audit_records(id,organization_id,application_id,actor_type,actor_id,action,target_type,target_id,reason,request_id,changes)
 SELECT $1,organization_id,id,$3,$4,'billing.catalog.charge','checkout_session',$5,$6,$7,'{}' FROM applications WHERE id=$2`, kernel.NewID(), app, actor(r).Type, actor(r).ID, id.String(), in.Reason, kernel.RequestID(ctx))
	return err
}

func (s *Server) catalogHistory(w http.ResponseWriter, r *http.Request) {
	if !s.catalogAuthority(w, r) {
		return
	}
	app, err := applicationID(r)
	if err != nil {
		methodDenied(w, r)
		return
	}
	var cursor *uuid.UUID
	if v := r.URL.Query().Get("cursor"); v != "" {
		id, e := uuid.Parse(v)
		if e != nil {
			kernel.WriteProblem(w, r, 400, "invalid_cursor", "Invalid cursor.")
			return
		}
		cursor = &id
	}
	s.catalogPage(w, r, app, nil, cursor)
}

func (s *Server) catalogPage(w http.ResponseWriter, r *http.Request, app uuid.UUID, attempt, cursor *uuid.UUID) {
	var kind, subject string
	if attempt == nil {
		kind, subject = r.URL.Query().Get("subject_type"), r.URL.Query().Get("subject_id")
		if (kind != "" || subject != "") && ((kind != "user" && kind != "workspace") || uuid.Validate(subject) != nil) {
			kernel.WriteProblem(w, r, 400, "invalid_subject", "Provide both a subject type and UUID.")
			return
		}
	}
	var items []json.RawMessage
	err := s.app.DB.QueryRow(r.Context(), `SELECT coalesce(array_agg(row_to_json(q) ORDER BY attempt_id DESC),'{}') FROM (
 SELECT c.id attempt_id,c.order_id,c.subject_type,c.subject_id,c.price_id,c.saved_method_id payment_method_id,
 c.external_reference,c.saved_status status,s.total_minor amount_minor,s.currency,c.created_at,p.id payment_id
 FROM checkout_sessions c JOIN billing_orders o ON o.application_id=c.application_id AND o.id=c.order_id
 JOIN billing_snapshots s ON s.application_id=o.application_id AND s.id=o.snapshot_id
 LEFT JOIN payments p ON p.application_id=c.application_id AND p.checkout_session_id=c.id AND p.provider_payment_id=c.saved_intent_id
 WHERE c.application_id=$1 AND c.saved_method_id IS NOT NULL AND ($2::uuid IS NULL OR c.id=$2)
 AND ($3::uuid IS NULL OR c.id<$3) AND ($4='' OR (c.subject_type=$4 AND c.subject_id=nullif($5,'')::uuid))
 ORDER BY c.id DESC LIMIT 50) q`, app, attempt, cursor, kind, subject).Scan(&items)
	if err != nil {
		billingUnavailable(w, r)
		return
	}
	if attempt != nil {
		if len(items) != 1 {
			catalogConflict(w, r)
			return
		}
		kernel.WriteJSON(w, 200, items[0])
		return
	}
	kernel.WriteJSON(w, 200, map[string]any{"items": items})
}
