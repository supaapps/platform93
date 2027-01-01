package ledger

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/supaapps/platform93/internal/database"
)

func (f fixture) fund(t *testing.T, account string, amount int64) {
	t.Helper()
	c := f.cmd
	c.To, c.Amount, c.IdempotencyKey = account, amount, "fund:"+account
	f.post(t, c)
}

func (f fixture) hold(amount int64) HoldCommand {
	return HoldCommand{Partition: f.cmd.Partition, Action: Reserve, Strategy: Prepaid, Amount: amount, TTL: time.Minute,
		IdempotencyKey: "reserve", ActorType: "client", ActorID: "orders", Reason: "Order pending", ExternalReference: "order-ref",
		OrderID: uuid.New(), AttemptID: uuid.New()}
}

func settle(h HoldCommand, r HoldResult, amount int64) HoldCommand {
	h.HoldID, h.Amount, h.TTL = r.HoldID, amount, 0
	h.OrderID, h.AttemptID = uuid.Nil, uuid.Nil
	h.Action, h.IdempotencyKey = Capture, "capture:"+r.HoldID.String()
	if amount == 0 {
		h.Action, h.IdempotencyKey = Release, "release:"+r.HoldID.String()
	}
	return h
}

func (f fixture) apply(t *testing.T, h HoldCommand) HoldResult {
	t.Helper()
	r, err := f.ApplyHold(f.ctx, h)
	must(t, err)
	return r
}

func (f fixture) reject(t *testing.T, h HoldCommand, want error) {
	t.Helper()
	if r, err := f.ApplyHold(f.ctx, h); !errors.Is(err, want) || r != (HoldResult{}) {
		t.Fatalf("expected %v, got %+v %v", want, r, err)
	}
}

func (f fixture) balances(t *testing.T, want map[string]int64) {
	t.Helper()
	for account, value := range want {
		var got int64
		must(t, f.owner.QueryRow(f.ctx, `SELECT COALESCE(sum(balance),0)::bigint FROM billing_ledger_balances
 WHERE application_id=$1 AND merchant_id=$2 AND subject_id=$3 AND subject_type=$4 AND unit=$5 AND account=$6`,
			f.cmd.ApplicationID, f.cmd.MerchantID, f.cmd.SubjectID, f.cmd.SubjectType, f.cmd.Unit, account).Scan(&got))
		if got != value {
			t.Fatalf("%s=%d, want %d", account, got, value)
		}
	}
}

func TestHoldPartialCapture(t *testing.T) {
	f := setup(t)
	f.fund(t, "customer", 100)
	h := f.hold(80)
	r := f.apply(t, h)
	if r.Status != "held" || r.Reserved != 80 || r.Captured != 0 || r.ExpiresAt.Location() != time.UTC {
		t.Fatal(r)
	}
	f.balances(t, map[string]int64{"customer": 20, "reserved": 80, "revenue": 0})
	f.reject(t, settle(h, r, 81), ErrOverCapture)
	changed := h
	changed.TTL += time.Second
	f.reject(t, changed, ErrConflict)
	changed = h
	changed.Amount++
	f.reject(t, changed, ErrConflict)
	f.verify(t, 2)
	// A generic ledger command must not release managed capacity.
	if _, err := f.Post(f.ctx, compensation(f.cmd, r.HoldID, Reversal)); err == nil {
		t.Fatal("bypassed hold state")
	}
	capture := settle(h, r, 35)
	paid := f.apply(t, capture)
	if paid.Status != "captured" || paid.Captured != 35 || paid.ChargeID == uuid.Nil {
		t.Fatal(paid)
	}
	if f.apply(t, h) != r || f.apply(t, capture) != paid {
		t.Fatal("receipt changed on replay")
	}
	var correlated bool
	must(t, f.owner.QueryRow(f.ctx, `SELECT kind='charge' AND amount=35 AND order_id=$2 AND attempt_id=$3 FROM billing_ledger_entries WHERE id=$1`, paid.ChargeID, h.OrderID, h.AttemptID).Scan(&correlated))
	if !correlated {
		t.Fatal("missing order correlation")
	}
	capture.Amount++
	f.reject(t, capture, ErrConflict)
	capture.IdempotencyKey = "second"
	f.reject(t, capture, ErrClosed)
	f.reject(t, settle(h, r, 0), ErrClosed)
	f.balances(t, map[string]int64{"customer": 65, "reserved": 0, "revenue": 35})
	f.verify(t, 4)
}

func TestHoldStrategyIsolation(t *testing.T) {
	f := setup(t)
	f.fund(t, "customer", 30)
	h := f.hold(1)
	h.Strategy = Postpaid
	f.reject(t, h, ErrCapacity)
	f.fund(t, "postpaid_available", 40)
	h.Amount = 50
	f.reject(t, h, ErrCapacity)
	h.Strategy = Prepaid
	f.reject(t, h, ErrCapacity)
	h.Strategy = "other"
	f.reject(t, h, ErrInvalid)
	f.balances(t, map[string]int64{"customer": 30, "postpaid_available": 40, "reserved": 0, "postpaid_reserved": 0})
	f.verify(t, 2)
	h.Strategy, h.Amount = Postpaid, 40
	r := f.apply(t, h)
	f.balances(t, map[string]int64{"customer": 30, "postpaid_available": 0, "postpaid_reserved": 40, "postpaid_receivable": 0})
	capture := settle(h, r, 40)
	wrong := capture
	wrong.Strategy = Prepaid
	f.reject(t, wrong, ErrHold)
	wrong = capture
	wrong.Unit = "USD"
	f.reject(t, wrong, ErrHold)
	wrong = capture
	wrong.Partition = f.tenant(t, h.ApplicationID)
	f.reject(t, wrong, ErrHold)
	foreign := f.tenant(t, uuid.New())
	wrong.Partition = foreign
	foreignCtx := database.Application(t.Context(), foreign.ApplicationID.String())
	if _, err := f.ApplyHold(foreignCtx, wrong); !errors.Is(err, ErrHold) {
		t.Fatal(err)
	}
	if os.Getenv("PLATFORM93_TEST_RUNTIME_URL") != "" {
		if _, err := f.ApplyHold(foreignCtx, capture); !errors.Is(err, ErrUnbound) {
			t.Fatal(err)
		}
		var count int
		must(t, f.App.DB.QueryRow(foreignCtx, "SELECT count(*) FROM billing_holds").Scan(&count))
		if count != 0 {
			t.Fatal("foreign holds visible")
		}
	}
	if _, err := f.App.DB.Exec(database.Installation(f.ctx), "UPDATE billing_holds SET application_id=$1", foreign.ApplicationID); err == nil {
		t.Fatal("moved tenant")
	}
	f.apply(t, capture)
	f.balances(t, map[string]int64{"customer": 30, "reserved": 0, "postpaid_available": 0, "postpaid_reserved": 0, "postpaid_receivable": 40})
	f.verify(t, 5)
}

func TestHoldConcurrentCapacityAndRelease(t *testing.T) {
	f := setup(t)
	f.fund(t, "customer", 100)
	h := f.hold(70)
	type outcome struct {
		r   HoldResult
		err error
	}
	run := func(command HoldCommand, unique bool) []outcome {
		const n = 12
		ch := make(chan outcome, n)
		start := make(chan struct{})
		for i := range n {
			c := command
			if unique {
				c.IdempotencyKey = fmt.Sprintf("hold-%d", i)
			}
			go func() { <-start; r, err := f.ApplyHold(f.ctx, c); ch <- outcome{r, err} }()
		}
		close(start)
		out := make([]outcome, n)
		for i := range out {
			out[i] = <-ch
		}
		return out
	}
	var winner HoldResult
	for _, o := range run(h, true) {
		if errors.Is(o.err, ErrCapacity) {
			continue
		}
		must(t, o.err)
		if winner.HoldID != uuid.Nil {
			t.Fatal("oversubscribed")
		}
		winner = o.r
	}
	if winner.HoldID == uuid.Nil {
		t.Fatal("no winner")
	}
	f.balances(t, map[string]int64{"customer": 30, "reserved": 70})
	release := settle(h, winner, 0)
	var receipt HoldResult
	for _, o := range run(release, false) {
		must(t, o.err)
		if o.r.Status != "released" || receipt.HoldID != uuid.Nil && receipt != o.r {
			t.Fatal(o.r)
		}
		receipt = o.r
	}
	release.IdempotencyKey = "release-again"
	f.reject(t, release, ErrClosed)
	f.balances(t, map[string]int64{"customer": 100, "reserved": 0})
	f.verify(t, 3)
}

func waitDue(t *testing.T, ctx context.Context, f fixture, r HoldResult) {
	t.Helper()
	_, err := f.owner.Exec(ctx, `SELECT pg_sleep(GREATEST(0,extract(epoch FROM ($1::timestamptz-clock_timestamp()))))`, r.ExpiresAt)
	must(t, err)
}

func TestHoldExpiryRace(t *testing.T) {
	f := setup(t)
	f.fund(t, "customer", 100)
	h := f.hold(60)
	h.TTL = 250 * time.Millisecond
	r := f.apply(t, h)
	capture := settle(h, r, 60)
	lock, err := f.App.DB.Begin(f.ctx)
	must(t, err)
	defer lock.Rollback(context.Background())
	_, err = lock.Exec(f.ctx, "SELECT id FROM billing_profiles WHERE application_id=$1 FOR UPDATE", h.ApplicationID)
	must(t, err)
	// A transaction begun before expiry is not entitled to settle after waiting.
	tx, err := f.App.DB.Begin(f.ctx)
	must(t, err)
	defer tx.Rollback(context.Background())
	var early bool
	must(t, tx.QueryRow(f.ctx, "SELECT now()<$1", r.ExpiresAt).Scan(&early))
	if !early {
		t.Fatal("test missed live hold")
	}
	done := make(chan error, 1)
	go func() { _, e := f.ApplyHoldTx(f.ctx, tx, capture); done <- e }()
	waitDue(t, f.ctx, f, r)
	must(t, lock.Commit(f.ctx))
	if err := <-done; !errors.Is(err, ErrExpired) {
		t.Fatalf("late settlement: %v", err)
	}
	must(t, tx.Commit(f.ctx))
	f.balances(t, map[string]int64{"customer": 40, "reserved": 60})
	// No cleanup yet. Race competing workers and a fresh capture.
	start := make(chan struct{})
	type sweep struct {
		n   int
		err error
	}
	results := make(chan sweep, 6)
	for range cap(results) {
		go func() { <-start; n, e := f.ExpireDue(database.Installation(f.ctx), 5); results <- sweep{n, e} }()
	}
	go func() { <-start; _, e := f.ApplyHold(f.ctx, capture); done <- e }()
	close(start)
	total := 0
	for range cap(results) {
		o := <-results
		must(t, o.err)
		total += o.n
	}
	if err := <-done; !errors.Is(err, ErrExpired) {
		t.Fatal(err)
	}
	if total != 1 {
		t.Fatalf("expired %d holds", total)
	}
	n, err := f.ExpireDue(f.ctx, 10)
	must(t, err)
	if n != 0 || f.apply(t, h) != r {
		t.Fatal("expiry replay changed state")
	}
	f.reject(t, settle(h, r, 0), ErrExpired)
	f.balances(t, map[string]int64{"customer": 100, "reserved": 0, "revenue": 0})
	f.verify(t, 3)
}

func TestHoldCaptureWinsBeforeExpiry(t *testing.T) {
	f := setup(t)
	f.fund(t, "customer", 50)
	h := f.hold(50)
	h.TTL = 500 * time.Millisecond
	r := f.apply(t, h)
	tx, err := f.App.DB.Begin(f.ctx)
	must(t, err)
	defer tx.Rollback(context.Background())
	c := settle(h, r, 50)
	receipt, err := f.ApplyHoldTx(f.ctx, tx, c)
	must(t, err)
	waitDue(t, f.ctx, f, r)
	// The capture already transitioned, but its transaction still holds the lock.
	ctx, cancel := context.WithTimeout(database.Installation(f.ctx), 2*time.Second)
	defer cancel()
	n, err := f.ExpireDue(ctx, 1)
	must(t, err)
	if n != 0 {
		t.Fatal("expired a busy profile")
	}
	must(t, tx.Commit(f.ctx))
	n, err = f.ExpireDue(ctx, 1)
	must(t, err)
	if n != 0 || f.apply(t, c) != receipt || receipt.Status != "captured" {
		t.Fatal("lost capture after deadline")
	}
	f.balances(t, map[string]int64{"customer": 0, "reserved": 0, "revenue": 50})
	f.verify(t, 4)
}

func TestHoldFailedChargeRestoresReservation(t *testing.T) {
	f := setup(t)
	f.fund(t, "customer", 10)
	seed := f.cmd
	seed.From, seed.To, seed.Amount = "clearing", "revenue", math.MaxInt64
	f.post(t, seed)
	h := f.hold(10)
	r := f.apply(t, h)
	var pgErr *pgconn.PgError
	if _, err := f.ApplyHold(f.ctx, settle(h, r, 5)); !errors.As(err, &pgErr) || pgErr.Code != "22003" {
		t.Fatalf("expected charge overflow, got %v", err)
	}
	f.balances(t, map[string]int64{"customer": 0, "reserved": 10, "revenue": math.MaxInt64})
	f.verify(t, 3)
	const retire = "DELETE FROM billing_profiles WHERE application_id=$1"
	if _, err := f.owner.Exec(t.Context(), retire, h.ApplicationID); err == nil {
		t.Fatal("orphaned an open hold")
	}
	f.apply(t, settle(h, r, 0))
	f.balances(t, map[string]int64{"customer": 10, "reserved": 0})
	f.verify(t, 4)
	_, err := f.owner.Exec(t.Context(), retire, h.ApplicationID)
	must(t, err)
}

func TestHoldOrderRollback(t *testing.T) {
	f := setup(t)
	f.fund(t, "customer", 50)
	h := f.hold(50)
	tx, err := f.App.DB.Begin(f.ctx)
	must(t, err)
	defer tx.Rollback(context.Background())
	r, err := f.ApplyHoldTx(f.ctx, tx, h)
	must(t, err)
	_, err = f.ApplyHoldTx(f.ctx, tx, settle(h, r, 25))
	must(t, err)
	must(t, tx.Rollback(f.ctx))
	f.verify(t, 1)
	f.balances(t, map[string]int64{"customer": 50, "reserved": 0, "revenue": 0})
	if f.apply(t, h).HoldID == r.HoldID {
		t.Fatal("rolled back receipt persisted")
	}
}
