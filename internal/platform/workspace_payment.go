package platform

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var (
	ErrCustomerReview = errors.New("workspace billing customer requires review")
	ErrPayerConsent   = errors.New("current payment authority required")
)

// WorkspaceAccount identifies the legal account, not its current administrator.
type WorkspaceAccount struct {
	Application, Workspace, Profile uuid.UUID
}

// WorkspaceConsent is a projection of verified, active payer evidence. Never
// populate it from a checkout request or refresh its generation at charge time.
type WorkspaceConsent struct {
	Account    WorkspaceAccount
	EvidenceID uuid.UUID // immutable record of the explicit authorization
	Kind       string    // personal or company
	Payer      uuid.UUID // personal only
	Generation int64     // captured when the payer explicitly consented
	Automatic  bool      // explicit permission for unattended use
}

// LockWorkspaceAccount returns the generation to record at consent time.
// Both locks last until the caller commits or rolls back. An ownership
// change and a payment reservation therefore have a single serial order.
func LockWorkspaceAccount(ctx context.Context, tx pgx.Tx, account WorkspaceAccount) (int64, error) {
	var generation int64
	var held bool
	err := tx.QueryRow(ctx, `SELECT w.payer_generation,w.billing_review_required
 FROM workspaces w JOIN billing_profiles p ON p.application_id=w.application_id
 AND p.subject_type='workspace' AND p.subject_id=w.id
 WHERE w.application_id=$1 AND w.id=$2 AND p.id=$3 AND w.deleted_at IS NULL
 FOR SHARE OF w,p`, account.Application, account.Workspace, account.Profile).Scan(&generation, &held)
	if errors.Is(err, pgx.ErrNoRows) || held {
		return 0, ErrCustomerReview
	}
	if err != nil {
		return 0, err
	}
	return generation, nil
}

// RecheckWorkspacePayment must run in the same transaction as the durable
// charge reservation. The caller must lock and verify its mandate (including
// revocation) and independently authorize the initiating actor. A nil initiator
// denotes an automated charge, not permission to impersonate the payer.
func RecheckWorkspacePayment(ctx context.Context, tx pgx.Tx, account WorkspaceAccount, consent WorkspaceConsent, initiator *uuid.UUID) error {
	if consent.Account != account {
		return ErrCustomerReview
	}
	generation, err := LockWorkspaceAccount(ctx, tx, account)
	if err != nil {
		return err
	}
	if consent.EvidenceID == uuid.Nil || initiator == nil && !consent.Automatic || initiator != nil && *initiator == uuid.Nil {
		return ErrPayerConsent
	}
	switch consent.Kind {
	case "company":
		// A company mandate must not be a relabelled personal authorization.
		if consent.Payer != uuid.Nil || consent.Generation != 0 {
			return ErrPayerConsent
		}
		return nil
	case "personal":
		if consent.Generation != generation || consent.Payer == uuid.Nil || initiator != nil && *initiator != consent.Payer {
			return ErrPayerConsent
		}
		var active bool
		err = tx.QueryRow(ctx, `SELECT status='active' FROM users WHERE application_id=$1 AND id=$2 FOR SHARE`, account.Application, consent.Payer).Scan(&active)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && !active {
			return ErrPayerConsent
		}
		return err
	default:
		return ErrPayerConsent
	}
}
