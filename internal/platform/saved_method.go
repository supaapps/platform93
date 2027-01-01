package platform

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// OffSessionUse must come from the obligation, not the selected method.
// The caller remains responsible for the due date and exactly-once reservation.
type OffSessionUse struct {
	CatalogPrice                                    uuid.UUID
	Application, Profile, Merchant, Provider, Payer uuid.UUID
	Purpose, Timing, Currency                       string
	AmountMinor                                     int64
}

type StripeMethod struct{ Customer, Method string }

// LockOffSessionMethod must run inside the transaction that reserves the
// charge, including for automatic retries. A default is not authorization.
func LockOffSessionMethod(ctx context.Context, tx pgx.Tx, id uuid.UUID, use OffSessionUse) (StripeMethod, error) {
	// A custom agreement also requires the exact order digest and a one-use reservation.
	if use.AmountMinor <= 0 || use.Purpose == "custom" {
		return StripeMethod{}, ErrPayerConsent
	}
	var method StripeMethod
	err := tx.QueryRow(ctx, `SELECT provider_customer_id,payment_method_id FROM payment_method_consents
 WHERE id=$1 AND application_id=$2 AND profile_id=$3 AND merchant_id=$4 AND provider_connection_id=$5 AND payer_id=$6
 AND purpose=$7 AND timing=$8 AND currency=$9 AND max_amount_minor>=$10
 AND catalog_price_id IS NOT DISTINCT FROM $11::uuid
 AND (catalog_price_id IS NULL OR (max_amount_minor=$10 AND NOT EXISTS (
   SELECT FROM checkout_sessions WHERE application_id=$2 AND saved_method_id=$1)))
 AND activated_at IS NOT NULL AND revoked_at IS NULL
 AND make_date(exp_year,exp_month,1)+interval '1 month'>now() AT TIME ZONE 'UTC' FOR SHARE`,
		id, use.Application, use.Profile, use.Merchant, use.Provider, use.Payer, use.Purpose, use.Timing, use.Currency, use.AmountMinor,
		uuid.NullUUID{UUID: use.CatalogPrice, Valid: use.CatalogPrice != uuid.Nil}).Scan(&method.Customer, &method.Method)
	if errors.Is(err, pgx.ErrNoRows) {
		return StripeMethod{}, ErrPayerConsent
	}
	if err != nil {
		return StripeMethod{}, err
	}
	if err = CheckMethodConsent(ctx, tx, use.Application, id); err != nil {
		return StripeMethod{}, err
	}
	return method, nil
}

// CheckMethodConsent also guards activation before a method has been saved.
// Lock the current provider, seller binding and payer until commit.
func CheckMethodConsent(ctx context.Context, tx pgx.Tx, app, id uuid.UUID) error {
	var c WorkspaceConsent
	var kind string
	var subject uuid.UUID
	c.Account.Application = app
	err := tx.QueryRow(ctx, `SELECT m.id,m.profile_id,m.payer_id,m.payer_generation,m.subject_type,m.subject_id
 FROM payment_method_consents m JOIN applications a ON a.id=m.application_id
 JOIN billing_profiles p ON p.application_id=m.application_id AND p.id=m.profile_id AND p.merchant_id=m.merchant_id
 AND p.subject_type=m.subject_type AND p.subject_id=m.subject_id
 JOIN users u ON u.application_id=m.application_id AND u.id=m.payer_id
 JOIN provider_connections pc ON pc.id=m.provider_connection_id AND pc.method_generation=m.provider_generation
 WHERE m.application_id=$1 AND m.id=$2 AND m.revoked_at IS NULL AND a.deleted_at IS NULL AND u.status='active'
 AND pc.provider='stripe' AND pc.status='active' AND (pc.application_id=a.id OR
 (pc.application_id IS NULL AND pc.inheritable AND (pc.organization_id IS NULL OR pc.organization_id=a.organization_id)))
 FOR SHARE OF m,a,p,u,pc`, app, id).Scan(&c.EvidenceID, &c.Account.Profile, &c.Payer, &c.Generation, &kind, &subject)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrPayerConsent
	}
	if err != nil {
		return err
	}
	if kind == "user" && c.Payer == subject {
		return nil
	}
	if kind != "workspace" {
		return ErrPayerConsent
	}
	c.Account.Workspace = subject
	c.Kind = "personal"
	c.Automatic = true
	return RecheckWorkspacePayment(ctx, tx, c.Account, c, nil)
}
