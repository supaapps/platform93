package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/kernel"
	"github.com/supaapps/platform93/internal/platform"
)

type contactRequest struct {
	Channel     string `json:"channel"`
	Destination string `json:"destination"`
	SigningKey  string `json:"signing_key,omitempty"`
	Replaces    string `json:"replaces,omitempty"`
}

func (s *Server) securityContacts(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ctx, app, user := r.Context(), chi.URLParam(r, "application_id"), actor(r).ID
	id := chi.URLParam(r, "contact_id")
	if id != "" && uuid.Validate(id) != nil {
		contactUnavailable(w, r)
		return
	}
	if r.Method == "POST" && id == "" && !s.allowAuthAttempt(w, r, "contact_proof", app+":"+user, 5, 10*time.Minute) {
		return
	}
	tx, err := s.app.DB.Begin(ctx)
	if err != nil {
		changeFailure(w, r)
		return
	}
	defer rollback(tx, ctx)
	if r.Method != "GET" {
		if _, err = tx.Exec(ctx, "SELECT id FROM users WHERE application_id=$1 AND id=$2 FOR UPDATE", app, user); err != nil {
			changeFailure(w, r)
			return
		}
	}
	if err = s.lockCredentialMutation(r, tx, user); err != nil {
		if !credentialSessionProblem(w, r, err) {
			changeFailure(w, r)
		}
		return
	}
	switch {
	case r.Method == "GET":
		rows, err := tx.Query(ctx, `SELECT id::text,channel FROM security_contacts WHERE application_id=$1 AND user_id=$2 AND active_at IS NOT NULL AND removed_at IS NULL ORDER BY active_at,id`, app, user)
		if err != nil {
			changeFailure(w, r)
			return
		}
		items, err := pgx.CollectRows(rows, pgx.RowToMap)
		if err != nil {
			changeFailure(w, r)
			return
		}
		kernel.WriteJSON(w, 200, map[string]any{"items": items})
		return
	case id == "":
		s.startContact(w, r, tx, app, user)
		return
	case r.Method == "DELETE":
		if !activeContact(ctx, tx, app, user, id) {
			contactUnavailable(w, r)
			return
		}
		s.holdChange(w, r, tx, user, changeEvidence{Action: "security_contact", Target: id})
		return
	}
	var in struct {
		Code string `json:"code"`
	}
	if !kernel.DecodeJSON(w, r, &in) {
		return
	}
	var digest []byte
	var attempts int
	var prior string
	err = tx.QueryRow(ctx, `SELECT proof_digest,attempts,COALESCE(replaces::text,'') FROM security_contacts
 WHERE application_id=$1 AND user_id=$2 AND id=$3 AND session_id=$4 AND expires_at>now() AND verified_at IS NULL AND attempts<8 FOR UPDATE`, app, user, id, actor(r).SessionID).Scan(&digest, &attempts, &prior)
	if err != nil || !s.recipientCodeMatches(digest, in.Code, attempts) {
		if err == nil {
			if _, err = tx.Exec(ctx, "UPDATE security_contacts SET attempts=attempts+1 WHERE id=$1", id); err != nil || tx.Commit(ctx) != nil {
				changeFailure(w, r)
				return
			}
		}
		contactUnavailable(w, r)
		return
	}
	if _, err = tx.Exec(ctx, "UPDATE security_contacts SET verified_at=now(),proof_digest=NULL WHERE id=$1", id); err != nil {
		changeFailure(w, r)
		return
	}
	s.holdChange(w, r, tx, user, changeEvidence{Action: "security_contact", Target: prior, ProofID: id})
}

func contactUnavailable(w http.ResponseWriter, r *http.Request) {
	kernel.WriteProblem(w, r, 404, "contact_unavailable", "The contact or proof is unavailable.")
}

func activeContact(ctx context.Context, tx pgx.Tx, app, user, id string) bool {
	var ok bool
	return tx.QueryRow(ctx, `SELECT true FROM security_contacts WHERE application_id=$1 AND user_id=$2 AND id=$3 AND active_at IS NOT NULL AND removed_at IS NULL`, app, user, id).Scan(&ok) == nil && ok
}

func (s *Server) startContact(w http.ResponseWriter, r *http.Request, tx pgx.Tx, app, user string) {
	var in contactRequest
	if !kernel.DecodeJSON(w, r, &in) {
		return
	}
	ctx := r.Context()
	if in.Replaces != "" && (uuid.Validate(in.Replaces) != nil || !activeContact(ctx, tx, app, user, in.Replaces)) {
		contactUnavailable(w, r)
		return
	}
	if in.Channel == "email" {
		in.Destination = kernel.NormalizeEmail(in.Destination)
	}
	dest := platform.ContactDestination{Address: in.Destination, SigningKey: in.SigningKey}
	digest := s.app.Vault.Digest("contact:" + app + ":" + user + ":" + in.Channel + ":" + dest.Address)
	var allowed bool
	err := tx.QueryRow(ctx, `SELECT email_verified_at IS NOT NULL AND normalized_email<>$3
 AND NOT EXISTS(SELECT FROM security_contacts WHERE application_id=$1 AND user_id=$2 AND destination_digest=$4 AND active_at IS NOT NULL AND removed_at IS NULL)
 AND ($5::boolean OR (SELECT count(*) FROM security_contacts WHERE application_id=$1 AND user_id=$2 AND active_at IS NOT NULL AND removed_at IS NULL)<5)
 FROM users WHERE application_id=$1 AND id=$2`, app, user, dest.Address, digest, in.Replaces != "").Scan(&allowed)
	if err != nil || !allowed || requireChangeChannel(ctx, tx, app) != nil || !s.app.ValidContact(ctx, in.Channel, dest) {
		kernel.WriteProblem(w, r, 422, "invalid_contact", "Use a distinct supported destination and a verified primary delivery channel.")
		return
	}
	id, code := kernel.NewID().String(), randomCode(8)
	raw, _ := json.Marshal(dest)
	sealed, err := s.app.Vault.Encrypt(raw, "security-contact:"+app+":"+id)
	if err != nil {
		changeFailure(w, r)
		return
	}
	proof, err := s.app.Vault.Encrypt([]byte(code), "contact-proof:"+id)
	if err != nil {
		changeFailure(w, r)
		return
	}
	_, err = tx.Exec(ctx, `INSERT INTO security_contacts(id,application_id,user_id,channel,destination_ciphertext,destination_digest,replaces,session_id,proof_digest)
 VALUES($1,$2,$3,$4,$5,$6,NULLIF($7,'')::uuid,$8,$9)`, id, app, user, in.Channel, sealed, digest, in.Replaces, actor(r).SessionID, s.app.Vault.Digest(code))
	if err == nil {
		_, err = tx.Exec(ctx, `INSERT INTO security_deliveries(application_id,contact_id,kind,event_key,proof_ciphertext) VALUES($1,$2,'verification','proof',$3)`, app, id, proof)
	}
	if err != nil || tx.Commit(ctx) != nil {
		changeFailure(w, r)
		return
	}
	kernel.WriteJSON(w, 202, map[string]string{"contact_id": id})
}

// Executed only by the held-change worker inside its savepoint.
func applySecurityContact(ctx context.Context, tx pgx.Tx, app, user string, e changeEvidence) error {
	if e.Target != "" {
		tag, err := tx.Exec(ctx, `UPDATE security_contacts SET removed_at=now(),destination_ciphertext=''
 WHERE application_id=$1 AND user_id=$2 AND id=$3 AND active_at IS NOT NULL AND removed_at IS NULL`, app, user, e.Target)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return pgx.ErrNoRows
		}
	}
	if e.ProofID != "" {
		tag, err := tx.Exec(ctx, `UPDATE security_contacts SET active_at=now() WHERE application_id=$1 AND user_id=$2 AND id=$3 AND session_id=$4 AND COALESCE(replaces::text,'')=$5 AND verified_at IS NOT NULL AND active_at IS NULL AND removed_at IS NULL`, app, user, e.ProofID, e.Session, e.Target)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return pgx.ErrNoRows
		}
	}
	return nil
}
