package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/supaapps/platform93/internal/database"
)

// Only discover IDs installation-wide. Each transition runs in its own
// application context, locking the account before the change, like submission.
func (s *Server) sweepChanges(ctx context.Context) error {
	rows, err := s.app.DB.Query(ctx, `SELECT application_id,user_id,id FROM account_changes WHERE status='pending' AND apply_after<=now() ORDER BY apply_after,id LIMIT 100`)
	if err != nil {
		return err
	}
	type ref struct{ App, User, ID string }
	refs, err := pgx.CollectRows(rows, pgx.RowToStructByPos[ref])
	if err != nil {
		return err
	}
	var failures error
	for _, item := range refs {
		if err := s.applyChange(database.Application(ctx, item.App), item.App, item.User, item.ID); err != nil {
			failures = errors.Join(failures, err)
		}
	}
	return failures
}

func (s *Server) applyChange(ctx context.Context, app, user, id string) error {
	tx, err := s.app.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer rollback(tx, ctx)
	var version int64
	var active bool
	err = tx.QueryRow(ctx, `SELECT version,status='active' AND email_verified_at IS NOT NULL FROM users WHERE application_id=$1 AND id=$2 FOR UPDATE SKIP LOCKED`, app, user).Scan(&version, &active)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	c := changeStatus{ID: id, Status: "cancelled"}
	var original int64
	var cipher string
	var delivered *time.Time
	var now time.Time
	var initialDelay int
	err = tx.QueryRow(ctx, `SELECT c.action,c.user_version,c.evidence_ciphertext,c.delay_seconds,c.apply_after,n.delivered_at,now()
 FROM account_changes c LEFT JOIN notifications n ON n.application_id=c.application_id AND n.id=c.alert_id AND n.status='delivered'
 WHERE c.application_id=$1 AND c.user_id=$2 AND c.id=$3 AND c.status='pending' AND c.apply_after<=now() FOR UPDATE OF c SKIP LOCKED`, app, user, id).Scan(&c.Action, &original, &cipher, &initialDelay, &c.ApplyAfter, &delivered, &now)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	finish := func() error {
		if err := s.finishChange(ctx, tx, app, user, c, "system"); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	if !active || original != version || delivered == nil {
		return finish()
	}
	delay, err := changeDelay(ctx, tx, app, user, c.Action)
	if errors.Is(err, pgx.ErrNoRows) {
		return finish()
	}
	if err != nil {
		return err
	}
	// Preserve the full cancellation window even if SMTP was slow.
	deadline := delivered.Add(time.Duration(max(delay, initialDelay)) * time.Second)
	if deadline.After(now) {
		if _, err = tx.Exec(ctx, `UPDATE account_changes SET apply_after=$1 WHERE application_id=$2 AND id=$3`, deadline, app, id); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	raw, err := s.app.Vault.Decrypt(cipher, "account-change:"+app+":"+user+":"+id)
	if err != nil {
		return err
	}
	var e changeEvidence
	if err = json.Unmarshal(raw, &e); err != nil || c.Action != e.Action {
		return errors.New("invalid change evidence")
	}
	savepoint, err := tx.Begin(ctx)
	if err != nil {
		return err
	}
	defer rollback(savepoint, ctx)
	err = s.applyEvidence(ctx, savepoint, app, user, e)
	var constraint *pgconn.PgError
	if errors.Is(err, pgx.ErrNoRows) || errors.As(err, &constraint) && constraint.Code == "23505" && e.Action == "email" {
		if err = savepoint.Rollback(ctx); err != nil {
			return err
		}
		return finish()
	}
	if err != nil {
		return err
	}
	if err = savepoint.Commit(ctx); err != nil {
		return err
	}
	c.Status = "applied"
	return finish()
}

func (s *Server) applyEvidence(ctx context.Context, tx pgx.Tx, app, user string, e changeEvidence) error {
	var result pgconn.CommandTag
	var err error
	var event string
	switch e.Action {
	case "security_contact":
		return applySecurityContact(ctx, tx, app, user, e)
	case "email":
		result, err = tx.Exec(ctx, `UPDATE users SET email=$3,normalized_email=$3,email_verified_at=now(),version=version+1,updated_at=now()
 WHERE application_id=$1 AND id=$2 AND EXISTS(SELECT 1 FROM login_challenges WHERE application_id=$1 AND requested_by_user_id=$2 AND id=$4 AND normalized_email=$3 AND consumed_at IS NOT NULL AND intent='change_email')`, app, user, e.Target, e.ProofID)
		event = "user.email_changed"
	case "password", "recovery":
		result, err = tx.Exec(ctx, `UPDATE users SET password_hash=$3,version=version+1,updated_at=now()
 WHERE application_id=$1 AND id=$2 AND EXISTS(SELECT 1 FROM applications WHERE id=$1 AND internal_config->>'password_enabled'='true')`, app, user, e.Hash)
		if e.Action == "recovery" {
			event = "user.password_reset"
		}
	case "mfa_removal":
		if !CheckMFARemoval(ctx, tx, app, user, e.Target) {
			return pgx.ErrNoRows
		}
		result, err = tx.Exec(ctx, `UPDATE user_authentication_methods SET status='disabled',disabled_at=now() WHERE application_id=$1 AND user_id=$2 AND id=$3 AND status<>'disabled'`, app, user, e.Target)
		if err == nil {
			_, err = tx.Exec(ctx, `DELETE FROM user_recovery_codes WHERE application_id=$1 AND user_id=$2 AND NOT EXISTS(SELECT 1 FROM user_authentication_methods WHERE application_id=$1 AND user_id=$2 AND status='active')`, app, user)
		}
	case "unlink":
		if err = queueAppleRevocationsForIdentity(ctx, tx, user, app, &e.Target); err != nil {
			if err.Error() == "apple_reauthentication_required" {
				return pgx.ErrNoRows
			}
			return err
		}
		result, err = tx.Exec(ctx, `DELETE FROM user_identities WHERE application_id=$1 AND user_id=$2 AND id=$3 AND
 (EXISTS(SELECT 1 FROM user_identities WHERE application_id=$1 AND user_id=$2 AND id<>$3)
 OR EXISTS(SELECT 1 FROM users u JOIN applications a ON a.id=u.application_id WHERE u.application_id=$1 AND u.id=$2
 AND (a.internal_config->>'passwordless_enabled'='true' OR (a.internal_config->>'password_enabled'='true' AND u.password_hash IS NOT NULL))))`, app, user, e.Target)
	default:
		return errors.New("invalid account action")
	}
	if err != nil {
		return err
	}
	if result.RowsAffected() != 1 {
		return pgx.ErrNoRows
	}
	if e.Action == "email" || e.Action == "password" || e.Action == "recovery" {
		_, err = tx.Exec(ctx, `UPDATE user_sessions SET revoked_at=now() WHERE application_id=$1 AND user_id=$2 AND revoked_at IS NULL AND id IS DISTINCT FROM NULLIF($3,'')::uuid`, app, user, e.Session)
		if err != nil {
			return err
		}
	}
	if event != "" {
		aid := uuid.MustParse(app)
		_, err = s.app.Emit(ctx, tx, &aid, event, "user/"+user, map[string]string{"type": "system"}, map[string]string{"user_id": user})
	}
	return err
}
