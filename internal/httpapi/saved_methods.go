package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"golang.org/x/text/currency"

	"github.com/supaapps/platform93/internal/generated"
	"github.com/supaapps/platform93/internal/kernel"
	"github.com/supaapps/platform93/internal/platform"
)

type methodScope struct {
	app, subject, payer, method uuid.UUID
	kind                        string
	generation                  int64
	tx                          pgx.Tx
}

func methodUnavailable(w http.ResponseWriter, r *http.Request) {
	kernel.WriteProblem(w, r, 503, "payment_method_unavailable", "Payment method management is temporarily unavailable.")
}
func methodDenied(w http.ResponseWriter, r *http.Request) {
	kernel.WriteProblem(w, r, 403, "payment_method_forbidden", "Payment method management requires the authorized payer.")
}

func (s *Server) methodAccess(w http.ResponseWriter, r *http.Request) *methodScope {
	w.Header().Set("Cache-Control", "no-store")
	a := actor(r)
	if a.Type != "user" || a.DelegatedBy != "" || !actorHasPermission(a, applicationPermission(r, "billing/payment_methods/manage")) {
		methodDenied(w, r)
		return nil
	}
	m := &methodScope{app: uuid.MustParse(a.ApplicationID), payer: uuid.MustParse(a.ID), kind: chi.URLParam(r, "subject_type")}
	a.Permissions = s.permissions(r, m.app, a.ID)
	if !actorHasPermission(a, applicationPermission(r, "billing/payment_methods/manage")) {
		methodDenied(w, r)
		return nil
	}
	var err error
	m.subject, err = uuid.Parse(chi.URLParam(r, "subject_id"))
	if err != nil || !(m.kind == "user" && m.subject == m.payer || m.kind == "workspace") {
		methodDenied(w, r)
		return nil
	}
	if id := chi.URLParam(r, "method_id"); id != "" {
		if m.method, err = uuid.Parse(id); err != nil {
			methodDenied(w, r)
			return nil
		}
	}
	ctx := r.Context()
	if m.kind == "workspace" && !routeAssured(ctx, s.app.DB, a.ApplicationID, a.ID, m.subject.String(), a.SessionID) {
		stepUp(w, r)
		return nil
	}
	m.tx, err = s.app.DB.Begin(ctx)
	if err != nil {
		methodUnavailable(w, r)
		return nil
	}
	if m.kind == "workspace" {
		err = m.tx.QueryRow(ctx, `SELECT payer_generation FROM workspaces WHERE application_id=$1 AND id=$2
 AND owner_user_id=$3 AND deleted_at IS NULL AND (NOT billing_review_required OR $4) FOR SHARE`, m.app, m.subject, m.payer, r.Method == "DELETE").Scan(&m.generation)
		if err != nil {
			_ = m.tx.Rollback(ctx)
			if errors.Is(err, pgx.ErrNoRows) {
				methodDenied(w, r)
			} else {
				methodUnavailable(w, r)
			}
			return nil
		}
	}
	return m
}

type setupTerms struct {
	Order    *generated.CustomCheckoutCreate `json:"custom_order,omitempty"`
	Price    *uuid.UUID                      `json:"catalog_price_id,omitempty"`
	Merchant uuid.UUID                       `json:"merchant_id"`
	Provider uuid.UUID                       `json:"provider_id"`
	Version  string                          `json:"agreement_version"`
	Agreed   bool                            `json:"agreed"`
	Purpose  string                          `json:"purpose"`
	Timing   string                          `json:"timing"`
	Currency string                          `json:"currency"`
	Maximum  int64                           `json:"max_amount_minor"`
	Success  string                          `json:"success_uri"`
	Cancel   string                          `json:"cancel_uri"`
}

func (in setupTerms) valid() bool {
	if in.Order != nil {
		o := in.Order
		if in.Purpose != "custom" || in.Timing != "once" || in.Price != nil || o.MerchantId != in.Merchant ||
			o.TotalMinor != in.Maximum || string(o.Currency) != in.Currency || o.SuccessUri != in.Success || o.CancelUri != in.Cancel {
			return false
		}
	}
	unit, err := currency.ParseISO(in.Currency)
	return err == nil && unit != currency.XXX && unit.String() == in.Currency && in.Agreed && in.Version == "off_session_v1" &&
		in.Merchant != uuid.Nil && in.Provider != uuid.Nil && in.Maximum > 0 && in.Maximum <= 9007199254740991 &&
		(in.Order != nil || (in.Price == nil && (in.Purpose == "invoice" && in.Timing == "on_due_date" || in.Purpose == "subscription" && in.Timing == "on_renewal")) || (in.Price != nil && in.Purpose == "catalog" && in.Timing == "once"))
}

func customDigest(order generated.CustomCheckoutCreate) []byte {
	raw, _ := json.Marshal(order)
	sum := sha256.Sum256(raw)
	return sum[:]
}

func (s *Server) setupPaymentMethod(w http.ResponseWriter, r *http.Request) {
	var in setupTerms
	if !kernel.DecodeJSON(w, r, &in) {
		return
	}
	m := s.methodAccess(w, r)
	if m == nil {
		return
	}
	ctx := r.Context()
	defer m.tx.Rollback(ctx)
	key := r.Header.Get("Idempotency-Key")
	if len(strings.TrimSpace(key)) < 8 || len(key) > 255 {
		kernel.WriteProblem(w, r, 400, "invalid_idempotency_key", "A setup idempotency key is required.")
		return
	}
	if !in.valid() || !registeredBillingRedirect(r, m.tx, in.Success) || !registeredBillingRedirect(r, m.tx, in.Cancel) {
		kernel.WriteProblem(w, r, 422, "invalid_setup_terms", "Explicit off-session agreement, valid terms and registered redirects are required.")
		return
	}
	var approval []byte
	var method string
	if o := in.Order; o != nil {
		terms, invalid := customTerms(m.app.String(), *o)
		var enabled bool
		if invalid != nil || customManual(*o) || terms.ValidateTotal() != nil || actor(r).SessionID == "" || o.SubjectId != m.subject || string(o.SubjectType) != m.kind ||
			m.tx.QueryRow(ctx, `SELECT saved_charges_enabled FROM custom_checkout_policies WHERE application_id=$1
 AND provider_connection_id=$2 AND currency=$3 AND $4 BETWEEN minimum_minor AND maximum_minor
 AND EXISTS(SELECT FROM provider_connections WHERE application_id=$1 AND id=$2 AND status='active' AND provider='stripe')
 AND EXISTS(SELECT FROM addresses a JOIN billing_profiles p ON p.application_id=a.application_id AND p.id=a.billing_profile_id
 WHERE a.application_id=$1 AND a.id=$5 AND a.version=$6 AND a.is_active AND p.subject_type=$7 AND p.subject_id=$8 AND p.merchant_id=$9)`,
				m.app, in.Provider, in.Currency, in.Maximum, o.AddressId, o.AddressVersion, m.kind, m.subject, in.Merchant).Scan(&enabled) != nil || !enabled {
			methodDenied(w, r)
			return
		}
		approval, method = customDigest(*o), string(o.PaymentMethod)
	}
	body, _ := json.Marshal(in)
	hash := kernel.RequestHash(r, body)
	digest := checkoutRequestKey(r)
	_, err := m.tx.Exec(ctx, `INSERT INTO payment_method_consents
 (id,application_id,profile_id,merchant_id,subject_type,subject_id,payer_id,payer_generation,provider_connection_id,provider_generation,
 request_key,request_hash,agreement_version,purpose,timing,currency,max_amount_minor,catalog_price_id,custom_digest,custom_method)
 SELECT $1,p.application_id,p.id,p.merchant_id,p.subject_type,p.subject_id,$6,$7,pc.id,pc.method_generation,$9,$10,$11,$12,$13,$14,$15,$16,$17,nullif($18,'')
 FROM billing_profiles p JOIN provider_connections pc ON pc.id=$8
 WHERE p.application_id=$2 AND p.subject_type=$3 AND p.subject_id=$4 AND p.merchant_id=$5 AND pc.webhook_secret_ciphertext IS NOT NULL
 ON CONFLICT(application_id,request_key) DO NOTHING`, kernel.NewID(), m.app, m.kind, m.subject, in.Merchant, m.payer, m.generation, in.Provider, digest, hash, in.Version, in.Purpose, in.Timing, in.Currency, in.Maximum, in.Price, approval, method)
	if err != nil {
		var dbErr *pgconn.PgError
		if in.Price != nil && errors.As(err, &dbErr) && dbErr.Code == "23514" {
			kernel.WriteProblem(w, r, 422, "invalid_catalog_price", "A matching active one-time price is required.")
			return
		}
		methodUnavailable(w, r)
		return
	}
	var id uuid.UUID
	var agreed time.Time
	err = m.tx.QueryRow(ctx, `SELECT id,agreed_at FROM payment_method_consents WHERE application_id=$1 AND request_key=$2 AND request_hash=$3
 AND subject_type=$4 AND subject_id=$5 AND payer_id=$6 AND payer_generation=$7 AND activated_at IS NULL AND revoked_at IS NULL
 AND agreed_at>now()-interval '23 hours'`, m.app, digest, hash, m.kind, m.subject, m.payer, m.generation).Scan(&id, &agreed)
	if err == nil {
		err = platform.CheckMethodConsent(ctx, m.tx, m.app, id)
	}
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, platform.ErrPayerConsent) || errors.Is(err, platform.ErrCustomerReview) {
		kernel.WriteProblem(w, r, 409, "setup_conflict", "Check the billing account, provider and setup idempotency key.")
		return
	}
	if err != nil || m.tx.Commit(ctx) != nil {
		methodUnavailable(w, r)
		return
	}
	uri, err := s.hostedMethodSetup(ctx, m.app, id, in)
	if err != nil {
		methodUnavailable(w, r)
		return
	}
	kernel.WriteJSON(w, 201, map[string]any{"id": id, "checkout_uri": uri, "agreed_at": agreed, "funds_reserved": false})
}

func (s *Server) listPaymentMethods(w http.ResponseWriter, r *http.Request) {
	m := s.methodAccess(w, r)
	if m == nil {
		return
	}
	ctx := r.Context()
	defer m.tx.Rollback(ctx)
	var items json.RawMessage
	err := m.tx.QueryRow(ctx, `SELECT coalesce(jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
 'id',m.id,'merchant_id',m.merchant_id,'provider_id',pc.id,'agreement_version',m.agreement_version,
 'agreed_at',m.agreed_at,'catalog_price_id',m.catalog_price_id,'purpose',m.purpose,'timing',m.timing,'currency',m.currency,'max_amount_minor',m.max_amount_minor,
 'brand',brand,'last_four',last_four,'exp_month',exp_month,'exp_year',exp_year,'is_default',is_default)) ORDER BY m.id),'[]')
 FROM payment_method_consents m JOIN applications a ON a.id=m.application_id
 JOIN billing_profiles p ON p.application_id=m.application_id AND p.id=m.profile_id AND p.merchant_id=m.merchant_id
 JOIN provider_connections pc ON pc.id=m.provider_connection_id AND pc.method_generation=m.provider_generation
 WHERE m.application_id=$1 AND m.subject_type=$2 AND m.subject_id=$3 AND m.payer_id=$4 AND m.payer_generation=$5
 AND activated_at IS NOT NULL AND revoked_at IS NULL AND (sepa_mandate IS NOT NULL OR make_date(exp_year,exp_month,1)+interval '1 month'>now() AT TIME ZONE 'UTC')
 AND pc.status='active' AND pc.provider='stripe' AND (pc.application_id=a.id OR
 (pc.application_id IS NULL AND pc.inheritable AND (pc.organization_id IS NULL OR pc.organization_id=a.organization_id)))`,
		m.app, m.kind, m.subject, m.payer, m.generation).Scan(&items)
	if err != nil {
		methodUnavailable(w, r)
		return
	}
	kernel.WriteJSON(w, 200, map[string]any{"items": items})
}

func (m *methodScope) lock(ctx context.Context) error {
	var id uuid.UUID
	return m.tx.QueryRow(ctx, `SELECT id FROM payment_method_consents
 WHERE application_id=$1 AND subject_type=$2 AND subject_id=$3 AND payer_id=$4 AND id=$5 FOR UPDATE`,
		m.app, m.kind, m.subject, m.payer, m.method).Scan(&id)
}

func (s *Server) defaultPaymentMethod(w http.ResponseWriter, r *http.Request) {
	m := s.methodAccess(w, r)
	if m == nil {
		return
	}
	ctx := r.Context()
	defer m.tx.Rollback(ctx)
	if m.lock(ctx) != nil || platform.CheckMethodConsent(ctx, m.tx, m.app, m.method) != nil {
		methodDenied(w, r)
		return
	}
	_, err := m.tx.Exec(ctx, `UPDATE payment_method_consents old SET is_default=false FROM payment_method_consents chosen
 WHERE chosen.id=$1 AND old.application_id=chosen.application_id AND old.profile_id=chosen.profile_id
 AND old.merchant_id=chosen.merchant_id AND old.payer_id=chosen.payer_id AND old.purpose=chosen.purpose
 AND old.currency=chosen.currency AND old.is_default`, m.method)
	if err != nil {
		methodUnavailable(w, r)
		return
	}
	tag, err := m.tx.Exec(ctx, `UPDATE payment_method_consents SET is_default=true WHERE id=$1 AND activated_at IS NOT NULL
 AND purpose<>'custom' AND make_date(exp_year,exp_month,1)+interval '1 month'>now() AT TIME ZONE 'UTC'`, m.method)
	if err != nil || tag.RowsAffected() != 1 || m.tx.Commit(ctx) != nil {
		kernel.WriteProblem(w, r, 409, "method_not_available", "An active payment method is required.")
		return
	}
	w.WriteHeader(204)
}

func (s *Server) removePaymentMethod(w http.ResponseWriter, r *http.Request) {
	m := s.methodAccess(w, r)
	if m == nil {
		return
	}
	ctx := r.Context()
	defer m.tx.Rollback(ctx)
	if m.lock(ctx) != nil {
		methodDenied(w, r)
		return
	}
	var pending bool
	err := m.tx.QueryRow(ctx, `UPDATE payment_method_consents SET revoked_at=coalesce(revoked_at,now()),is_default=false
 WHERE id=$1 RETURNING activated_at IS NOT NULL AND detached_at IS NULL`, m.method).Scan(&pending)
	if err != nil || m.tx.Commit(ctx) != nil {
		methodUnavailable(w, r)
		return
	}
	if pending && !s.detachMethod(ctx, m.app, m.method) {
		kernel.WriteJSON(w, 202, map[string]bool{"revoked": true, "detach_pending": true})
		return
	}
	w.WriteHeader(204)
}
