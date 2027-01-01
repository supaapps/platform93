package httpapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/pressly/goose/v3"
	"github.com/supaapps/platform93/internal/database"
	"github.com/supaapps/platform93/internal/kernel"
	"github.com/supaapps/platform93/internal/ledger"
)

type returnFixture struct {
	*billingReviewFixture
	hook    *stripeWebhookFixture
	ctx     context.Context
	account ledger.PrepaidAccount
	book    ledger.Service
	path    string
}

func returnedLot(t *testing.T, early bool) *returnFixture {
	t.Helper()
	b, a := fundingAccount(t)
	b.exec(`UPDATE products SET credit_balance='{"denomination":"service","unit":"CALLS","precision":2,"amount":"12.50"}' WHERE id=$1`, b.product)
	b.exec(`UPDATE prices SET mode='one_time',interval_count=NULL,interval_unit=NULL,checkout_config='{}' WHERE id=$1`, b.price)
	f := &stripeWebhookFixture{workspaceHTTPFixture: b.workspaceHTTPFixture, connection: b.provider, publicID: b.provider, secret: "fixture-webhook"}
	cipher, err := b.app.Vault.Encrypt([]byte(f.secret), "billing-provider:"+b.provider+":webhook")
	if err != nil {
		t.Fatal(err)
	}
	b.exec("UPDATE provider_connections SET webhook_secret_ciphertext=$2 WHERE id=$1", b.provider, cipher)
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/v1/checkout/sessions" {
			t.Errorf("unexpected provider request %s", r.URL.Path)
		}
		return billingProviderJSON(map[string]string{"id": "cs_paid", "url": "https://checkout.stripe.com/test", "status": "open"}, 200), nil
	})
	body := b.checkoutBody(false)
	body["external_reference"] = "purchase"
	w := b.jsonCall("/billing/recharges", body, b.accessToken(false), "paid-order")
	var checkout struct{ ID string }
	if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &checkout) != nil {
		t.Fatal(w.Code, w.Body)
	}
	meta := map[string]any{"platform93_application_id": b.application, "platform93_checkout_id": checkout.ID, "platform93_external_reference": "purchase"}
	if early {
		w = f.deliver("evt_early", "refund.created", map[string]any{"metadata": meta, "id": "re_early", "payment_intent": "pi_paid", "currency": "eur", "amount": 200, "status": "succeeded"})
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body)
		}
	}
	w = f.deliver("evt_paid", "payment_intent.succeeded", map[string]any{"id": "pi_paid", "latest_charge": "ch_paid", "customer": "cus_user", "metadata": meta, "currency": "eur", "capture_method": "automatic", "amount": 1000, "amount_received": 1000, "status": "succeeded"})
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	var id string
	if err = b.app.DB.QueryRow(t.Context(), "SELECT id FROM payments WHERE provider_payment_id='pi_paid'").Scan(&id); err != nil {
		t.Fatal(err)
	}
	return &returnFixture{b, f, database.Application(t.Context(), b.application), a, ledger.Service{App: b.httpApp}, "/billing/payments/" + id + "/refunds"}
}

func (f *returnFixture) balance(t *testing.T, want int64) {
	t.Helper()
	b, err := f.book.PrepaidBalance(f.ctx, f.account)
	if err != nil || b.Available != want {
		t.Fatalf("expected %d, got %+v %v", want, b, err)
	}
}

func (f *returnFixture) observe(t *testing.T, event, id, status string, amount int) {
	t.Helper()
	w := f.hook.deliver("evt_"+uuid.NewString(), event, map[string]any{"id": id, "charge": "ch_paid", "currency": "eur", "amount": amount, "status": status})
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
}

func (f *returnFixture) move(action ledger.PrepaidAction, quantity string) error {
	_, err := f.book.ApplyPrepaid(f.ctx, ledger.PrepaidCommand{Account: f.account, Action: action, Amount: quantity, ActorType: "client", ActorID: f.client, Reason: "Usage", ExternalReference: "activity", IdempotencyKey: uuid.NewString()})
	return err
}

func TestPrepaidReturnAccounting(t *testing.T) {
	f := returnedLot(t, true)
	f.balance(t, 1000)
	f.observe(t, "refund.updated", "re_early", "pending", 200)
	f.observe(t, "refund.updated", "re_early", "succeeded", 200)
	f.balance(t, 1000)
	f.observe(t, "charge.dispute.created", "dp_partial", "needs_response", 400)
	f.balance(t, 500)
	f.observe(t, "charge.dispute.closed", "dp_partial", "lost", 400)
	f.observe(t, "charge.dispute.closed", "dp_partial", "lost", 400)
	f.balance(t, 500)
	f.observe(t, "charge.dispute.closed", "dp_partial", "won", 400)
	f.observe(t, "charge.dispute.updated", "dp_partial", "lost", 400)
	f.balance(t, 1000)
	if err := f.move(ledger.Spend, "1"); err != nil {
		t.Fatal(err)
	}
	if err := f.move(ledger.Adjusted, "2"); err != nil {
		t.Fatal(err)
	}
	f.balance(t, 1100)
	var valid bool
	err := f.app.DB.QueryRow(f.ctx, `SELECT count(*)=6 AND sum(atoms)=1100 AND sum(cash_minor)=800
 AND count(distinct category)=6 AND count(distinct lot_id) FILTER (WHERE category<>'adjustment')=1
 AND count(*) FILTER(WHERE category='original_payment_refund' AND provider_id='re_early' AND provider_payment_id='pi_paid' AND cash_minor=-200)=1
 AND count(*) FILTER(WHERE category IN ('adjustment','consumption') AND cash_minor IS NULL)=2 FROM prepaid_accounting`).Scan(&valid)
	if err != nil || !valid {
		t.Fatal("incorrect export", valid, err)
	}
	if err = f.book.Reconcile(f.ctx, f.account.ApplicationID, func(d ledger.Difference) error { t.Error(d); return nil }); err != nil {
		t.Fatal(err)
	}
	w := f.hook.deliver("evt_wrong", "refund.updated", map[string]any{"id": "re_early", "payment_intent": "pi_other", "currency": "eur", "amount": 200, "status": "failed"})
	if w.Code != 422 {
		t.Fatal(w.Code, w.Body)
	}
	f.balance(t, 1100)
}

func TestPrepaidReturnReview(t *testing.T) {
	f := returnedLot(t, false)
	h := ledger.PrepaidHoldCommand{Account: f.account, Action: ledger.Reserve, Amount: "10", TTL: time.Minute, ActorType: "client", ActorID: f.client, IdempotencyKey: "reservation", Reason: "Usage", ExternalReference: "held"}
	res, err := f.book.ApplyPrepaidHold(f.ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	f.observe(t, "charge.dispute.created", "dp_reserved", "under_review", 300)
	f.balance(t, 0)
	h.HoldID, h.TTL, h.Action, h.IdempotencyKey = res.HoldID, 0, ledger.Capture, "capture"
	if _, err = f.book.ApplyPrepaidHold(f.ctx, h); !errors.Is(err, ledger.ErrCapacity) {
		t.Fatal(err)
	}
	h.Action, h.Amount, h.IdempotencyKey = ledger.Release, "", "release"
	if _, err = f.book.ApplyPrepaidHold(f.ctx, h); err != nil {
		t.Fatal(err)
	}
	f.balance(t, 0)
	f.observe(t, "charge.dispute.closed", "dp_reserved", "won", 300)
	if err = f.move(ledger.Spend, "10"); err != nil {
		t.Fatal(err)
	}
	f.observe(t, "charge.dispute.closed", "dp_spent", "lost", 400)
	if err = f.move(ledger.Adjusted, "5"); err != nil {
		t.Fatal(err)
	}
	if err = f.move(ledger.Spend, "1"); !errors.Is(err, ledger.ErrCapacity) {
		t.Fatal(err)
	}
	f.balance(t, 0)
	var review bool
	if err = f.app.DB.QueryRow(f.ctx, "SELECT state='review' FROM billing_prepaid_returns WHERE provider_id='dp_spent'").Scan(&review); err != nil || !review {
		t.Fatal(review, err)
	}
}

func TestPrepaidReturnRace(t *testing.T) {
	f := returnedLot(t, false)
	start := make(chan struct{})
	spent := make(chan error, 1)
	go func() { <-start; spent <- f.move(ledger.Spend, "8") }()
	results := make(chan int, 8)
	for range cap(results) {
		go func() {
			<-start
			results <- f.hook.deliver("evt_"+uuid.NewString(), "charge.dispute.closed", map[string]any{
				"id": "dp_race", "payment_intent": "pi_paid", "currency": "eur", "amount": 600, "status": "lost",
			}).Code
		}()
	}
	close(start)
	for range cap(results) {
		if code := <-results; code != 200 {
			t.Error(code)
		}
	}
	err := <-spent
	var state string
	var postings int
	if e := f.app.DB.QueryRow(f.ctx, `SELECT state,(SELECT count(*) FROM billing_ledger_entries WHERE return_id=r.id)
 FROM billing_prepaid_returns r WHERE provider_id='dp_race'`).Scan(&state, &postings); e != nil {
		t.Fatal(e)
	}
	switch {
	case err == nil && state == "review" && postings == 0:
		f.balance(t, 0)
	case errors.Is(err, ledger.ErrCapacity) && state == "posted" && postings == 1:
		f.balance(t, 500)
	default:
		t.Fatal(err, state, postings)
	}
	f.observe(t, "charge.dispute.closed", "dp_race", "won", 600)
	if err == nil {
		f.balance(t, 450)
	} else {
		f.balance(t, 1250)
	}
}

func TestPrepaidReturnDenials(t *testing.T) {
	f := returnedLot(t, false)
	var calls atomic.Int32
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		return billingProviderJSON(map[string]string{"error": "rejected"}, 400), nil
	})
	input := map[string]any{"amount_minor": 100}
	if w := fundingAdmin(f.billingReviewFixture, f.path, input, "provider-reject"); w.Code != 422 || calls.Load() != 1 {
		t.Fatal(w.Code, w.Body)
	}
	f.balance(t, 1250)
	f.observe(t, "refund.created", "re_external", "succeeded", 800)
	f.balance(t, 250)
	if w := fundingAdmin(f.billingReviewFixture, f.path, map[string]any{"amount_minor": 201}, "over-limit"); w.Code != 422 || calls.Load() != 1 {
		t.Fatal(w.Code, w.Body)
	}
	f.exec("UPDATE organization_memberships SET role='auditor' WHERE control_user_id=$1", f.controlUser)
	if w := fundingAdmin(f.billingReviewFixture, f.path, input, "no-authority"); w.Code != 403 || calls.Load() != 1 {
		t.Fatal(w.Code, w.Body)
	}
	foreign := database.Application(t.Context(), uuid.NewString())
	var count int
	if err := f.httpApp.DB.QueryRow(foreign, `SELECT (SELECT count(*) FROM billing_prepaid_returns)+(SELECT count(*) FROM prepaid_accounting)`).Scan(&count); err != nil || count != 0 {
		t.Fatal(count, err)
	}
	if _, err := f.app.DB.Exec(f.ctx, `UPDATE billing_prepaid_returns SET application_id=$1`, uuid.New()); err == nil {
		t.Fatal("tenant changed")
	}
}

func TestPrepaidReturnExpiredRequest(t *testing.T) {
	f := returnedLot(t, false)
	f.exec("ALTER TABLE billing_prepaid_returns ALTER COLUMN created_at SET DEFAULT clock_timestamp()-interval '25 hours'")
	var key, payment, scenario string
	posts, reads := 0, 0
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodPost {
			posts++
			key, payment = r.FormValue("metadata[platform93_return_key]"), r.FormValue("metadata[platform93_payment_id]")
			return nil, context.DeadlineExceeded
		}
		reads++
		if r.Method != http.MethodGet || r.URL.Path != "/v1/refunds" || r.URL.Query().Get("payment_intent") != "pi_paid" ||
			r.Header.Get("Idempotency-Key") != "" || key == "" || payment == "" {
			t.Error("unexpected reconciliation request")
		}
		meta := map[string]any{"platform93_return_key": key, "platform93_payment_id": payment}
		obj := map[string]any{"id": "re_found", "payment_intent": "pi_paid", "currency": "eur", "amount": 400, "status": "succeeded", "metadata": meta}
		page := map[string]any{"data": []any{obj}, "has_more": false}
		switch scenario {
		case "error":
			return billingProviderJSON(nil, 400), nil
		case "missing":
			page["data"] = []any{}
		case "unknown end":
			delete(page, "has_more")
		case "incomplete":
			page["data"] = []any{obj, map[string]any{"id": "re_incomplete", "payment_intent": "pi_paid"}}
		case "partial":
			if r.URL.Query().Has("starting_after") {
				return nil, context.DeadlineExceeded
			}
			page["has_more"] = true
		case "duplicate":
			if r.URL.Query().Get("starting_after") == "re_found" {
				obj["id"] = "re_second"
			} else {
				page["has_more"] = true
			}
		case "intent":
			obj["payment_intent"] = "pi_other"
		case "key":
			meta["platform93_return_key"] = "unrelated"
		case "payment":
			meta["platform93_payment_id"] = uuid.NewString()
		case "amount":
			obj["amount"] = 401
		case "currency":
			obj["currency"] = "usd"
		case "status":
			delete(obj, "status")
		case "match":
			if r.URL.Query().Get("starting_after") != "re_other" {
				page["data"] = []any{map[string]any{"id": "re_other", "payment_intent": "pi_paid", "metadata": map[string]any{}}}
				page["has_more"] = true
			}
		}
		return billingProviderJSON(page, 200), nil
	})
	retry := func(want int) {
		t.Helper()
		w := fundingAdmin(f.billingReviewFixture, f.path, map[string]any{"amount_minor": 400}, "expired-request")
		if w.Code != want || posts != 1 {
			t.Fatalf("%s: status=%d posts=%d", scenario, w.Code, posts)
		}
		f.balance(t, 750)
	}
	retry(502)
	for _, scenario = range []string{"error", "missing", "unknown end", "incomplete", "partial", "duplicate", "intent", "key", "payment", "amount", "currency", "status"} {
		before := reads
		retry(502)
		if reads == before {
			t.Fatal("no lookup", scenario)
		}
		var held bool
		if err := f.app.DB.QueryRow(f.ctx, "SELECT state='held' AND provider_id IS NULL FROM billing_prepaid_returns").Scan(&held); err != nil || !held {
			t.Fatal(scenario, held, err)
		}
	}
	scenario = "match"
	retry(201)
	before := reads
	retry(201)
	if reads != before {
		t.Fatal("unexpected reconciliation reads", reads)
	}
	f.observe(t, "refund.updated", "re_found", "succeeded", 400)
	f.balance(t, 750)
	f.observe(t, "refund.failed", "re_found", "failed", 400)
	f.balance(t, 1250)
	var restored bool
	err := f.app.DB.QueryRow(f.ctx, `SELECT l.available=e.amount FROM billing_ledger_entries e
 CROSS JOIN LATERAL prepaid_available(e.application_id,e.merchant_id,e.subject_type,e.subject_id,e.unit,clock_timestamp()) l
 WHERE l.lot_id=e.id AND e.from_account='purchased'`).Scan(&restored)
	if err != nil || !restored {
		t.Fatal(restored, err)
	}
}

func TestPrepaidReturnUpgrade(t *testing.T) {
	for _, allocated := range []bool{false, true} {
		t.Run(map[bool]string{false: "cash only", true: "allocated"}[allocated], func(t *testing.T) {
			f := returnedLot(t, false)
			db, err := sql.Open("pgx", f.app.DB.Config().ConnString())
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if err = goose.DownTo(db, ".", 33); err != nil {
				t.Fatal(err)
			}
			f.exec(`INSERT INTO refunds(application_id,provider_connection_id,payment_id,provider_refund_id,status,amount_minor,currency)
 SELECT application_id,provider_connection_id,id,'re_history','succeeded',200,currency FROM payments WHERE provider_payment_id='pi_paid'`)
			p, err := f.account.LedgerPartition()
			if err != nil {
				t.Fatal(err)
			}
			c := ledger.Command{Partition: p, ActorType: "provider", ActorID: f.provider, Reason: "Imported payment", Kind: ledger.Payment, Amount: 250, From: "refund", To: "customer", ExternalReference: "pi_paid", IdempotencyKey: "legacy-payment"}
			var lot uuid.UUID
			if err = db.QueryRow("SELECT id,order_id,attempt_id FROM billing_ledger_entries WHERE from_account='purchased'").Scan(&lot, &c.OrderID, &c.AttemptID); err != nil {
				t.Fatal(err)
			}
			// Stock v33 cannot post generic payments on a prepaid partition.
			// Simulate an import, keeping the journal and projection guards active.
			f.exec("ALTER TABLE billing_ledger_entries DISABLE TRIGGER prepaid_allocate")
			original, err := f.book.Post(f.ctx, c)
			if err != nil {
				t.Fatal(err)
			}
			// Seed a v33 compensation, not the current settlement-aware command:
			// billing_settlements does not exist until v42.
			debit := kernel.NewID()
			err = pgx.BeginFunc(f.ctx, f.app.DB, func(tx pgx.Tx) error {
				event, err := f.app.Emit(f.ctx, tx, &p.ApplicationID, "billing.ledger.posted", "ledger/"+debit.String(),
					map[string]string{"type": "provider", "id": f.provider}, map[string]string{"entry_id": debit.String()})
				if err != nil {
					return err
				}
				return tx.QueryRow(f.ctx, `INSERT INTO billing_ledger_entries
 (id,application_id,merchant_id,subject_type,subject_id,unit,kind,from_account,to_account,amount,
 original_id,order_id,attempt_id,actor_type,actor_id,reason,external_reference,idempotency_key,event_id)
 SELECT $1,application_id,merchant_id,subject_type,subject_id,unit,'original_payment_refund',to_account,from_account,amount,
 id,order_id,attempt_id,actor_type,actor_id,'Imported refund','re_history','legacy-refund',$2
 FROM billing_ledger_entries WHERE application_id=$3 AND id=$4 AND kind='payment' RETURNING id`,
					debit, event, p.ApplicationID, original).Scan(&debit)
			})
			if err != nil {
				t.Fatal(err)
			}
			f.exec("ALTER TABLE billing_ledger_entries ENABLE TRIGGER prepaid_allocate")
			if allocated {
				f.exec("ALTER TABLE billing_prepaid_allocations DISABLE TRIGGER prepaid_derived")
				f.exec("INSERT INTO billing_prepaid_allocations(application_id,entry_id,lot_id,position,amount) VALUES($1,$2,$3,1,250)", p.ApplicationID, debit, lot)
				f.exec("ALTER TABLE billing_prepaid_allocations ENABLE TRIGGER prepaid_derived")
			}
			if err = goose.Up(db, "."); err != nil {
				t.Fatal(err)
			}
			if err = database.GrantRuntime(t.Context(), f.app.DB.Config().ConnString(), f.httpApp.DB.Config().ConnConfig.User); err != nil {
				t.Fatal(err)
			}
			observe := func(status string) {
				t.Helper()
				w := f.hook.deliver("evt_"+uuid.NewString(), "refund.updated", map[string]any{"id": "re_history", "payment_intent": "pi_paid", "currency": "eur", "amount": 200, "status": status})
				if w.Code != 200 {
					t.Fatal(w.Code, w.Body)
				}
			}
			observe("succeeded")
			if !allocated {
				f.balance(t, 0)
				observe("failed")
				f.balance(t, 1250)
				return
			}
			f.balance(t, 1000)
			if err = f.move(ledger.Spend, "1"); err != nil {
				t.Fatal(err)
			}
			observe("failed")
			observe("failed")
			f.balance(t, 1150)
			var exact bool
			err = db.QueryRow(`SELECT count(*)=2 AND sum(atoms)=0 AND sum(cash_minor)=0 AND
 count(*) FILTER(WHERE entry_id=$1 AND category='original_payment_refund')=1
 FROM prepaid_accounting WHERE provider_id='re_history'`, debit).Scan(&exact)
			if err != nil || !exact {
				t.Fatal(exact, err)
			}
		})
	}
}

func TestPrepaidReturnTimeout(t *testing.T) {
	f := returnedLot(t, false)
	var first string
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		key := r.Header.Get("Idempotency-Key")
		if first == "" {
			first = key
			return nil, context.DeadlineExceeded
		}
		if key != first || r.FormValue("amount") != "400" {
			t.Error("changed provider request")
		}
		return billingProviderJSON(map[string]any{"id": "re_retry", "payment_intent": "pi_paid", "currency": "eur", "amount": 400, "status": "succeeded"}, 200), nil
	})
	input := map[string]any{"amount_minor": 400}
	if w := fundingAdmin(f.billingReviewFixture, f.path, input, "return-timeout"); w.Code != 502 {
		t.Fatal(w.Code, w.Body)
	}
	f.balance(t, 750)
	if w := fundingAdmin(f.billingReviewFixture, f.path, input, "return-timeout"); w.Code != 201 {
		t.Fatal(w.Code, w.Body)
	}
	f.balance(t, 750)
	// A failed local journal commit must leave the provider receipt retryable.
	f.exec("ALTER TABLE billing_ledger_entries ADD CONSTRAINT fail_reinstate CHECK(kind<>'reversal')")
	obj := map[string]any{"id": "re_retry", "payment_intent": "pi_paid", "currency": "eur", "amount": 400, "status": "failed"}
	if w := f.hook.deliver("evt_retry", "refund.failed", obj); w.Code != 500 {
		t.Fatal(w.Code, w.Body)
	}
	f.balance(t, 750)
	f.exec("ALTER TABLE billing_ledger_entries DROP CONSTRAINT fail_reinstate")
	if w := f.hook.deliver("evt_retry", "refund.failed", obj); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	f.balance(t, 1250)
}

func TestPrepaidReturnCallbackFirst(t *testing.T) {
	f := returnedLot(t, false)
	f.observe(t, "refund.created", "re_first", "succeeded", 200)
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		key := r.FormValue("metadata[platform93_return_key]")
		if r.FormValue("amount") != "800" || key == "" || r.FormValue("payment_intent") != "pi_paid" {
			t.Error("wrong remaining refund")
		}
		obj := map[string]any{"id": "re_remaining", "payment_intent": "pi_paid", "currency": "eur", "amount": 800, "status": "succeeded", "metadata": map[string]any{"platform93_return_key": key}}
		if w := f.hook.deliver("evt_first", "refund.updated", obj); w.Code != 200 {
			t.Error(w.Code, w.Body)
		}
		obj["status"] = "pending"
		return billingProviderJSON(obj, 200), nil
	})
	w := fundingAdmin(f.billingReviewFixture, f.path, map[string]any{}, "return-remaining")
	var receipt struct{ Status string }
	if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &receipt) != nil || receipt.Status != "succeeded" {
		t.Fatal(w.Code, w.Body)
	}
	f.balance(t, 0)
	var correct bool
	if err := f.app.DB.QueryRow(f.ctx, `SELECT count(*)=2 AND sum(atoms)=1250 AND sum(amount_minor)=1000 FROM billing_prepaid_returns WHERE state='posted'`).Scan(&correct); err != nil || !correct {
		t.Fatal(correct, err)
	}
}

func TestPrepaidReturnRequest(t *testing.T) {
	f := returnedLot(t, false)
	var calls atomic.Int32
	started, finish := make(chan struct{}), make(chan struct{})
	http.DefaultTransport = optionalCheckoutTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/v1/refunds" || r.FormValue("payment_intent") != "pi_paid" || r.FormValue("amount") != "600" || r.FormValue("metadata[platform93_return_key]") == "" {
			t.Error("wrong original payment")
		}
		if calls.Add(1) == 1 {
			close(started)
			<-finish
		}
		return billingProviderJSON(map[string]any{"id": "re_paid", "payment_intent": "pi_paid", "status": "pending", "currency": "eur", "amount": 600}, 200), nil
	})
	input := map[string]any{"amount_minor": 600}
	result := make(chan int, 1)
	go func() { result <- fundingAdmin(f.billingReviewFixture, f.path, input, "first-return").Code }()
	select {
	case <-started:
	case code := <-result:
		t.Fatal(code)
	case <-time.After(5 * time.Second):
		t.Fatal("no request")
	}
	f.balance(t, 500)
	if err := f.move(ledger.Spend, "6"); !errors.Is(err, ledger.ErrCapacity) {
		t.Error(err)
	}
	if w := fundingAdmin(f.billingReviewFixture, f.path, input, "second-return"); w.Code != 422 {
		t.Error(w.Code, w.Body)
	}
	close(finish)
	if code := <-result; code != 201 {
		t.Fatal(code)
	}
	if w := fundingAdmin(f.billingReviewFixture, f.path, input, "first-return"); w.Code != 201 || calls.Load() != 1 {
		t.Fatal(w.Code, w.Body)
	}
	f.observe(t, "refund.updated", "re_paid", "succeeded", 600)
	f.balance(t, 500)
	f.observe(t, "refund.failed", "re_paid", "failed", 600)
	f.observe(t, "refund.updated", "re_paid", "succeeded", 600)
	f.balance(t, 1250)
}
