package jobs

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/database"
	"github.com/supaapps/platform93/internal/platform"
)

var contactMessages = map[string]string{
	"verification":        "Security contact verification code (not a login code): ",
	"pending_change":      "A change to your account is pending. Review pending changes in your account.",
	"sign_in":             "A new session signed in to your account.",
	"passkey":             "A passkey on your account changed.",
	"payment_method":      "A payment method on your account changed.",
	"suspicious_activity": "Unusual activity was detected. Review your account security.",
}

func (r *Runner) sweepSecurity(ctx context.Context) error {
	results := make(chan error, 3)
	for _, channel := range []string{"email", "sms", "webhook"} {
		go func() {
			results <- sweepDeliveries(ctx, func(ctx context.Context) (bool, error) { return r.deliverSecurity(ctx, channel) })
		}()
	}
	return errors.Join(<-results, <-results, <-results)
}

func (r *Runner) deliverSecurity(ctx context.Context, channel string) (bool, error) {
	ctx = database.Installation(ctx)
	tx, err := r.app.DB.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	var id, app string
	err = tx.QueryRow(ctx, `SELECT d.id,d.application_id FROM security_deliveries d
 JOIN security_contacts c ON c.application_id=d.application_id AND c.id=d.contact_id
 WHERE c.channel=$1 AND d.status='queued' AND d.due_at<=now()
 ORDER BY d.due_at,d.id LIMIT 1 FOR UPDATE OF d SKIP LOCKED`, channel).Scan(&id, &app)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	ctx = database.Application(ctx, app)
	if err = database.Bind(ctx, tx); err != nil {
		return false, err
	}
	var contact, kind, cipher, proof string
	var eligible bool
	var attempts int
	err = tx.QueryRow(ctx, `SELECT c.id,d.kind,c.destination_ciphertext,COALESCE(d.proof_ciphertext,''),d.attempts,
 c.removed_at IS NULL AND u.status='active' AND a.deleted_at IS NULL AND
 CASE WHEN d.kind='verification' THEN c.verified_at IS NULL AND c.expires_at>now() AND c.attempts<8
 ELSE c.active_at IS NOT NULL AND c.verified_at IS NOT NULL END
 FROM security_deliveries d JOIN security_contacts c ON c.application_id=d.application_id AND c.id=d.contact_id
 JOIN users u ON u.application_id=c.application_id AND u.id=c.user_id JOIN applications a ON a.id=c.application_id
 WHERE d.application_id=$1 AND d.id=$2 FOR SHARE OF c`, app, id).Scan(&contact, &kind, &cipher, &proof, &attempts, &eligible)
	if err != nil {
		return false, err
	}
	status, result := "dead", "inactive"
	if eligible && channel == "sms" {
		// Count attempts, including provider errors, against a per-application cap.
		limit := 100
		if kind == "sign_in" {
			limit = 80
		}
		tag, err := tx.Exec(ctx, `INSERT INTO security_sms_limits(application_id) VALUES($1)
 ON CONFLICT(application_id) DO UPDATE SET
 attempts=CASE WHEN security_sms_limits.window_start<=now()-interval '1 day' THEN 1 ELSE security_sms_limits.attempts+1 END,
 window_start=CASE WHEN security_sms_limits.window_start<=now()-interval '1 day' THEN now() ELSE security_sms_limits.window_start END
 WHERE security_sms_limits.attempts<$2 OR security_sms_limits.window_start<=now()-interval '1 day'`, app, limit)
		if err != nil {
			return false, err
		}
		if tag.RowsAffected() == 0 {
			eligible = false
			result = "limited"
			if attempts < 2 && kind != "verification" {
				status = "queued"
			}
		}
	}
	if eligible {
		raw, err := r.app.Vault.Decrypt(cipher, "security-contact:"+app+":"+contact)
		var dest platform.ContactDestination
		valid := err == nil && json.Unmarshal(raw, &dest) == nil
		message := contactMessages[kind]
		if kind == "verification" {
			code, err := r.app.Vault.Decrypt(proof, "contact-proof:"+contact)
			valid = valid && err == nil
			message += string(code)
		}
		switch {
		case !valid:
			result = "invalid"
		case r.sendSecurity(ctx, tx, channel, app, id, kind, message, dest):
			status, result = "delivered", "delivered"
		default:
			result = "failed"
			if attempts < 2 {
				status = "queued"
			}
		}
	}
	_, err = tx.Exec(ctx, `UPDATE security_deliveries SET attempts=attempts+1,last_attempt_at=now(),results=array_append(results,$3),
 status=$2,due_at=CASE WHEN $3='limited' THEN (SELECT window_start+interval '1 day' FROM security_sms_limits WHERE application_id=security_deliveries.application_id)
 ELSE now()+(attempts+1)*interval '1 minute' END,proof_ciphertext=CASE WHEN $2='queued' THEN proof_ciphertext END
 WHERE id=$1`, id, status, result)
	if err != nil {
		return false, err
	}
	return true, tx.Commit(ctx)
}

func (r *Runner) sendSecurity(ctx context.Context, tx pgx.Tx, channel, app, id, kind, message string, d platform.ContactDestination) bool {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	if !r.app.ValidContact(ctx, channel, d) {
		return false
	}
	switch channel {
	case "sms":
		return r.app.SMS.Send(ctx, app, id, d.Address, message) == nil
	case "email":
		var provider, cipher, sender, name string
		err := tx.QueryRow(ctx, `SELECT id,config_ciphertext,sender_email,sender_name FROM notification_providers
 WHERE verified_at IS NOT NULL AND disabled_at IS NULL AND (application_id=$1 OR
 (application_id IS NULL AND inheritable AND (organization_id IS NULL OR organization_id=(SELECT organization_id FROM applications WHERE id=$1))))
 ORDER BY CASE WHEN application_id=$1 THEN 0 WHEN organization_id IS NOT NULL THEN 1 ELSE 2 END,created_at DESC LIMIT 1`, app).Scan(&provider, &cipher, &sender, &name)
		if err != nil {
			return false
		}
		raw, err := r.app.Vault.Decrypt(cipher, "notification-provider:"+provider)
		var config smtpConfig
		if err != nil || json.Unmarshal(raw, &config) != nil {
			return false
		}
		config.securityContact = true
		return sendSMTP(ctx, config, sender, name, d.Address, "Account security", message, "", nil) == nil
	case "webhook":
		body, _ := json.Marshal(map[string]string{"id": id, "type": kind, "message": message})
		req, err := http.NewRequestWithContext(ctx, "POST", d.Address, bytes.NewReader(body))
		if err != nil {
			return false
		}
		mac := hmac.New(sha256.New, []byte(d.SigningKey))
		stamp := r.app.Now().Unix()
		fmt.Fprintf(mac, "%d.", stamp)
		mac.Write(body)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Platform93-Signature", fmt.Sprintf("t=%d,v1=%x", stamp, mac.Sum(nil)))
		res, err := r.client.Do(req)
		if err != nil {
			return false
		}
		res.Body.Close()
		return res.StatusCode >= 200 && res.StatusCode < 300
	}
	return false
}
