package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/kernel"
	"github.com/supaapps/platform93/internal/secure"
)

type changeEvidence struct {
	Action  string
	Target  string
	Hash    string
	Session string
	ProofID string
}
type changeStatus struct {
	ID         string    `json:"id"`
	Action     string    `json:"action"`
	Status     string    `json:"status"`
	ApplyAfter time.Time `json:"apply_after"`
}

func parseChangeDelays(raw []byte) (map[string]int, bool) {
	var input map[string]*int
	if json.Unmarshal(raw, &input) != nil || input == nil {
		return nil, false
	}
	delays := map[string]int{}
	for key, value := range input {
		switch key {
		case "email", "password", "recovery", "unlink", "mfa_removal":
		default:
			return nil, false
		}
		if value == nil || *value < 0 || *value > 31536000 {
			return nil, false
		}
		if *value > 0 {
			delays[key] = *value
		}
	}
	return delays, true
}

func requireChangeChannel(ctx context.Context, tx pgx.Tx, app string) error {
	var verified bool
	err := tx.QueryRow(ctx, `SELECT verified_at IS NOT NULL FROM notification_providers
WHERE disabled_at IS NULL AND (application_id=$1 OR
(application_id IS NULL AND inheritable AND (organization_id IS NULL OR organization_id=(SELECT organization_id FROM applications WHERE id=$1))))
ORDER BY CASE WHEN application_id=$1 THEN 0 WHEN organization_id IS NOT NULL THEN 1 ELSE 2 END,created_at DESC LIMIT 1`, app).Scan(&verified)
	if err != nil {
		return err
	}
	if !verified {
		return errors.New("unverified provider")
	}
	return nil
}

func changeDelay(ctx context.Context, tx pgx.Tx, app string, action string) (int, error) {
	var cfg applicationInternalConfig
	if err := tx.QueryRow(ctx, `SELECT internal_config FROM applications WHERE id=$1 AND deleted_at IS NULL FOR SHARE`, app).Scan(&cfg); err != nil {
		return 0, err
	}
	delay := cfg.AccountChangeDelays[action]
	if action == "recovery" {
		delay = max(delay, cfg.AccountChangeDelays["password"])
	}
	return delay, nil
}

func (s *Server) recordChange(ctx context.Context, tx pgx.Tx, app, user string, c changeStatus, source string) error {
	data := map[string]string{"change_id": c.ID, "action": c.Action, "user_id": user}
	name := "account.change." + c.Status
	_, err := tx.Exec(ctx, `INSERT INTO audit_records(id,organization_id,application_id,actor_type,action,target_type,target_id,changes)
 SELECT $1,organization_id,id,$2,$3,'user',$4,$5 FROM applications WHERE id=$6`, kernel.NewID(), source, name, user, data, app)
	if err != nil {
		return err
	}
	aid := uuid.MustParse(app)
	_, err = s.app.Emit(ctx, tx, &aid, name, "user/"+user, map[string]string{"type": source}, data)
	return err
}

// Called only after proving the requested operation. The caller owns rollback.
// Even a zero policy must not supersede an earlier, longer hold.
func (s *Server) holdChange(w http.ResponseWriter, r *http.Request, tx pgx.Tx, user string, e changeEvidence) bool {
	ctx := r.Context()
	app := chi.URLParam(r, "application_id")
	delay, err := changeDelay(ctx, tx, app, e.Action)
	if err != nil {
		return changeFailure(w, r)
	}
	var version int64
	var email string
	var verified bool
	err = tx.QueryRow(ctx, `SELECT version,normalized_email,email_verified_at IS NOT NULL FROM users WHERE application_id=$1 AND id=$2 AND status='active' FOR UPDATE`, app, user).Scan(&version, &email, &verified)
	if err != nil {
		return changeFailure(w, r)
	}
	if e.Action != "recovery" {
		if err = s.lockCredentialMutation(r, tx, user); credentialSessionProblem(w, r, err) {
			return true
		}
		if err != nil {
			return changeFailure(w, r)
		}
		e.Session = actor(r).SessionID
	}
	c := changeStatus{ID: kernel.NewID().String(), Status: "pending", Action: e.Action}
	var previous []byte
	var previousVersion int64
	err = tx.QueryRow(ctx, `SELECT id,apply_after,request_digest,user_version FROM account_changes
 WHERE application_id=$1 AND user_id=$2 AND status='pending' AND
 (action=$3 OR (action IN ('password','recovery') AND $3 IN ('password','recovery'))) LIMIT 1`, app, user, e.Action).Scan(&c.ID, &c.ApplyAfter, &previous, &previousVersion)
	if errors.Is(err, pgx.ErrNoRows) && delay == 0 {
		return false
	}
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return changeFailure(w, r)
	}
	digest := s.app.Vault.Digest("account-change:" + e.Action + ":" + e.Target + ":" + e.ProofID + ":" + e.Session)
	if err == nil {
		if previousVersion != version || !equalBytes(digest, previous) {
			kernel.WriteProblem(w, r, 409, "account_change_pending", "Cancel the pending change before requesting another.")
			return true
		}
	} else {
		if !verified || requireChangeChannel(ctx, tx, app) != nil {
			kernel.WriteProblem(w, r, 409, "change_channel_required", "A verified existing email and a verified delivery channel are required.")
			return true
		}
		token, err := secure.RandomToken("p93_cancel_", 32)
		if err != nil {
			return changeFailure(w, r)
		}
		raw, err := json.Marshal(e)
		if err != nil {
			return changeFailure(w, r)
		}
		sealed, err := s.app.Vault.Encrypt(raw, "account-change:"+app+":"+user+":"+c.ID)
		if err != nil {
			return changeFailure(w, r)
		}
		alert := kernel.NewID().String()
		err = tx.QueryRow(ctx, `INSERT INTO account_changes(id,application_id,user_id,user_version,action,request_digest,evidence_ciphertext,cancel_digest,alert_id,delay_seconds,apply_after)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::int,now()+make_interval(secs=>$10::int)) RETURNING apply_after`, c.ID, app, user, version, e.Action, digest, sealed, s.app.Vault.Digest(token), alert, delay).Scan(&c.ApplyAfter)
		if err != nil {
			return changeFailure(w, r)
		}
		c.ApplyAfter = c.ApplyAfter.UTC()
		link := s.app.PublicURL + "/v1/applications/" + app + "/account-changes/" + c.ID + "/cancel"
		body := fmt.Sprintf("An account change (%s) was requested. It cannot take effect before %s. To cancel, open %s and confirm with this single-use cancellation code: %s. This code cannot sign you in.", c.Action, c.ApplyAfter.Format(time.RFC3339), link, token)
		payload, err := json.Marshal(map[string]string{"subject": "Security alert: pending account change", "text": body})
		if err != nil {
			return changeFailure(w, r)
		}
		ciphertext, err := s.app.Vault.Encrypt(payload, "notification:"+alert)
		if err != nil {
			return changeFailure(w, r)
		}
		_, err = tx.Exec(ctx, `INSERT INTO notifications(id,application_id,recipient,payload_ciphertext) VALUES($1,$2,$3,$4)`, alert, app, email, ciphertext)
		if err != nil || s.recordChange(ctx, tx, app, user, c, "user") != nil {
			return changeFailure(w, r)
		}
	}
	if tx.Commit(ctx) != nil {
		return changeFailure(w, r)
	}
	w.Header().Set("Cache-Control", "no-store")
	kernel.WriteJSON(w, http.StatusAccepted, c)
	return true
}

func changeFailure(w http.ResponseWriter, r *http.Request) bool {
	kernel.WriteProblem(w, r, 503, "account_change_unavailable", "The account change could not be completed.")
	return true
}
