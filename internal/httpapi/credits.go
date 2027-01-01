package httpapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/supaapps/platform93/internal/billingorder"
	"github.com/supaapps/platform93/internal/generated"
	"github.com/supaapps/platform93/internal/kernel"
	"github.com/supaapps/platform93/internal/ledger"
)

func (s *Server) creditOperation(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireApplicationPermission(w, r, "billing/write") {
			return
		}
		key := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
		if len(key) < 8 || len(key) > 255 {
			kernel.WriteProblem(w, r, 400, "invalid_idempotency_key", "Provide an Idempotency-Key of 8 to 255 characters.")
			return
		}
		var in generated.CreditOperation
		if !kernel.DecodeJSON(w, r, &in) {
			return
		}
		app, _ := uuid.Parse(chi.URLParam(r, "application_id"))
		client, _ := uuid.Parse(actor(r).ID)
		c := billingorder.CreditOperation{ApplicationID: app, ClientID: client, Action: action, Reason: in.Reason, Reference: in.ExternalReference}
		invalid := func() {
			kernel.WriteProblem(w, r, 422, "invalid_credit_operation", "Check the target, operation fields, reason and external reference.")
		}
		for _, v := range []string{in.Reason, in.ExternalReference} {
			if strings.TrimSpace(v) == "" || utf8.RuneCountInString(v) > 255 || strings.ContainsRune(v, 0) {
				invalid()
				return
			}
		}
		if (in.Service == nil) == (in.OrderId == nil) || (in.OrderId != nil && *in.OrderId == uuid.Nil) ||
			(action == "reserve") != (in.TtlSeconds != nil) || (action == "release" || action == "capture") != (in.HoldId != nil) ||
			(in.Service != nil && action != "release") != (in.Amount != nil) {
			invalid()
			return
		}
		if in.TtlSeconds != nil {
			if *in.TtlSeconds < 1 || *in.TtlSeconds > 86400 {
				invalid()
				return
			}
			c.TTL = time.Duration(*in.TtlSeconds) * time.Second
		}
		if in.HoldId != nil {
			c.HoldID = *in.HoldId
		}
		if in.Amount != nil {
			c.Amount = *in.Amount
		}
		if in.OrderId != nil {
			c.OrderID = *in.OrderId
		} else {
			v := in.Service
			c.Service = ledger.PrepaidAccount{Denomination: ledger.ServiceUnit, Precision: v.Precision, Partition: ledger.Partition{
				ApplicationID: app, MerchantID: v.MerchantId, SubjectType: string(v.SubjectType), SubjectID: v.SubjectId, Unit: v.Unit}}
		}
		ctx := r.Context()
		raw, _ := json.Marshal(in)
		hash := sha256.Sum256(append([]byte(action+":"), raw...))
		c.Key = fmt.Sprintf("%x", sha256.Sum256([]byte(app.String()+":"+client.String()+":"+key)))
		var receipt json.RawMessage
		err := pgx.BeginFunc(ctx, s.app.DB, func(tx pgx.Tx) error {
			// Serialize the key even when competing requests name unrelated profiles.
			if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", c.Key); err != nil {
				return err
			}
			var prior []byte
			err := tx.QueryRow(ctx, `SELECT request_hash,receipt FROM billing_credit_receipts
 WHERE application_id=$1 AND client_id=$2 AND request_key=$3`, app, client, c.Key).Scan(&prior, &receipt)
			if err == nil {
				if !bytes.Equal(prior, hash[:]) {
					return ledger.ErrConflict
				}
				return nil
			}
			if !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			result, err := s.orderRouter().CreditTx(ctx, tx, c)
			if err != nil {
				return err
			}
			return tx.QueryRow(ctx, `INSERT INTO billing_credit_receipts(application_id,client_id,request_key,request_hash,receipt)
 VALUES($1,$2,$3,$4,$5) RETURNING receipt`, app, client, c.Key, hash[:], result).Scan(&receipt)
		})
		switch {
		case err == nil:
			kernel.WriteJSON(w, 200, receipt)
		case errors.Is(err, ledger.ErrExpired):
			kernel.WriteProblem(w, r, 409, "hold_expired", "The reservation has expired.")
		case errors.Is(err, ledger.ErrConflict), errors.Is(err, billingorder.ErrConflict), errors.Is(err, ledger.ErrClosed), errors.Is(err, ledger.ErrOverCapture):
			kernel.WriteProblem(w, r, 409, "credit_conflict", "Check the request key, order and reservation state.")
		case errors.Is(err, ledger.ErrInvalid), errors.Is(err, ledger.ErrHold), errors.Is(err, ledger.ErrUnbound), errors.Is(err, pgx.ErrNoRows):
			invalid()
		case !paymentDenied(w, r, err):
			kernel.WriteProblem(w, r, 503, "credit_unavailable", "The operation could not be completed.")
		}
	}
}

func (s *Server) creditHistory(w http.ResponseWriter, r *http.Request) {
	kind, subject := chi.URLParam(r, "subject_type"), chi.URLParam(r, "subject_id")
	if kind == "" {
		var ok bool
		kind, subject, ok = s.addressSubject(w, r)
		if !ok {
			return
		}
	} else if actor(r).Type != "control_user" && !requireApplicationPermission(w, r, "billing/read") {
		return
	}
	cursor := r.URL.Query().Get("cursor")
	app, appErr := uuid.Parse(chi.URLParam(r, "application_id"))
	_, cursorErr := uuid.Parse(cursor)
	if _, err := uuid.Parse(subject); appErr != nil || err != nil || (kind != "workspace" && kind != "user") || (cursor != "" && cursorErr != nil) {
		kernel.WriteProblem(w, r, 422, "invalid_credit_query", "Check the subject and cursor.")
		return
	}
	var body json.RawMessage
	err := s.app.DB.QueryRow(r.Context(), creditHistorySQL, app, kind, subject, cursor).Scan(&body)
	if errors.Is(err, pgx.ErrNoRows) {
		kernel.WriteProblem(w, r, 422, "invalid_credit_query", "Check the subject and cursor.")
		return
	}
	if err != nil {
		kernel.WriteProblem(w, r, 503, "credit_unavailable", "Credit history could not be loaded.")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	kernel.WriteJSON(w, 200, body)
}

// Keep receipt keys, backend references, actor identity and reasons private.
// Read the page and current totals against the same snapshot.
const creditHistorySQL = `WITH accounts AS (
 SELECT a.*,u.precision_digits FROM billing_prepaid_accounts a
 JOIN billing_profiles p USING(application_id,merchant_id,subject_type,subject_id)
 JOIN billing_prepaid_units u USING(application_id,merchant_id,unit)
 WHERE a.application_id=$1 AND a.subject_type=$2 AND a.subject_id=$3
), totals AS (
 SELECT a.unit,a.merchant_id,a.precision_digits AS precision,
 (SELECT coalesce(sum(available),0)::text FROM prepaid_available(a.application_id,a.merchant_id,a.subject_type,a.subject_id,a.unit,statement_timestamp())) AS available,
 coalesce(max(b.balance) FILTER(WHERE b.account='reserved'),0)::text AS reserved,
 coalesce(max(b.balance) FILTER(WHERE b.account='revenue'),0)::text AS consumed
 FROM accounts a LEFT JOIN billing_ledger_balances b USING(application_id,merchant_id,subject_type,subject_id,unit)
 GROUP BY a.application_id,a.merchant_id,a.subject_type,a.subject_id,a.unit,a.precision_digits
), boundary AS (
 SELECT c.created_at,c.id FROM billing_ledger_entries c JOIN accounts
 USING(application_id,merchant_id,subject_type,subject_id,unit) WHERE c.id=nullif($4,'')::uuid
), page AS (
 SELECT e.id,e.created_at,e.unit,e.kind,e.amount::text,h.status AS hold_status,coalesce(e.prepaid_expires_at,h.expires_at) AS expires_at
 FROM accounts a JOIN billing_ledger_entries e USING(application_id,merchant_id,subject_type,subject_id,unit)
 LEFT JOIN billing_holds h ON h.application_id=e.application_id AND h.entry_id=e.id
 WHERE $4='' OR (e.created_at,e.id)<(SELECT created_at,id FROM boundary)
 ORDER BY e.created_at DESC,e.id DESC LIMIT 51
)
SELECT jsonb_strip_nulls(jsonb_build_object('totals',coalesce((SELECT jsonb_agg(t ORDER BY unit) FROM totals t),'[]'),
 'items',coalesce((SELECT jsonb_agg(i ORDER BY created_at DESC,id DESC) FROM (SELECT * FROM page ORDER BY created_at DESC,id DESC LIMIT 50)i),'[]'),
 'next_cursor',CASE WHEN (SELECT count(*) FROM page)>50 THEN (SELECT id FROM page ORDER BY created_at DESC,id DESC OFFSET 49 LIMIT 1) END))
 WHERE $4='' OR EXISTS(SELECT FROM boundary)`
