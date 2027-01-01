package ledger

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/pressly/goose/v3"
	"github.com/supaapps/platform93/internal/database"
)

func prepaid(p Partition) PrepaidAccount { return PrepaidAccount{p, Currency, 2} }
func movement(a PrepaidAccount, action PrepaidAction, amount, key string) PrepaidCommand {
	return PrepaidCommand{Account: a, Action: action, Amount: amount, IdempotencyKey: key,
		ActorType: "client", ActorID: "orders", Reason: "Approved movement", ExternalReference: key}
}
func (f fixture) move(t *testing.T, c PrepaidCommand) uuid.UUID {
	t.Helper()
	id, err := f.ApplyPrepaid(f.ctx, c)
	must(t, err)
	if id == uuid.Nil {
		t.Fatal("missing entry")
	}
	return id
}
func (f fixture) available(t *testing.T, a PrepaidAccount, want int64) {
	t.Helper()
	b, err := f.PrepaidBalance(f.ctx, a)
	must(t, err)
	if b.Available != want {
		t.Fatalf("available %d want %d, lots %v", b.Available, want, b.Lots)
	}
}
func (f fixture) allocations(t *testing.T, a PrepaidAccount, id uuid.UUID, want ...Allocation) {
	t.Helper()
	tx, err := f.App.DB.Begin(f.ctx)
	must(t, err)
	defer tx.Rollback(context.Background())
	got, err := f.PrepaidAllocationsTx(f.ctx, tx, a, id)
	must(t, err)
	if !slices.Equal(got, want) {
		t.Fatalf("allocations %v want %v", got, want)
	}
}

func TestPrepaidPrecision(t *testing.T) {
	a := prepaid(Partition{uuid.New(), uuid.New(), "user", uuid.New(), "EUR"})
	for _, bad := range []string{"0", "-1", "1.000", "1.234", "+1", ".1", "1.", "1e5", "1,5", " 1", "92233720368547758.08"} {
		if _, err := a.Atoms(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("accepted %q", bad)
		}
	}
	for amount, want := range map[string]int64{"0.01": 1, "1.2": 120, "90071992547409.93": 9007199254740993, "92233720368547758.07": math.MaxInt64} {
		if n, err := a.Atoms(amount); err != nil || n != want {
			t.Fatal(amount, n, err)
		}
	}
	a.Denomination, a.Precision, a.Unit = ServiceUnit, 18, "COMPUTE"
	if n, err := a.Atoms("0.000000000000000001"); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	a.Precision = 0
	if _, err := a.Atoms("1.0"); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	for _, bad := range []PrepaidAccount{{a.Partition, ServiceUnit, 19}, {a.Partition, ServiceUnit, -1}, {a.Partition, Currency, 2}, {a.Partition, "other", 1}} {
		if _, err := bad.LedgerPartition(); !errors.Is(err, ErrInvalid) {
			t.Fatal(bad)
		}
	}
}

func TestPrepaidSpendOrder(t *testing.T) {
	f := setup(t)
	a := prepaid(f.cmd.Partition)
	for range 2 {
		must(t, f.ConfigurePrepaid(f.ctx, a))
	}
	f.available(t, a, 0)
	adjustment := f.move(t, movement(a, Adjusted, "2", "correction"))
	purchase := f.move(t, movement(a, Purchased, "1", "payment"))
	open := f.move(t, movement(a, Promotional, "1", "open"))
	promo := movement(a, Promotional, "1", "later")
	promo.ExpiresAt = time.Now().Add(time.Hour)
	later := f.move(t, promo)
	if later != f.move(t, promo) {
		t.Fatal("duplicate issue")
	}
	promo.ExpiresAt = promo.ExpiresAt.Add(-time.Minute)
	if _, err := f.ApplyPrepaid(f.ctx, promo); !errors.Is(err, ErrConflict) {
		t.Fatal("changed expiry", err)
	}
	promo.IdempotencyKey = "first"
	first := f.move(t, promo)
	promo.IdempotencyKey = "second"
	second := f.move(t, promo)
	f.available(t, a, 700)
	debit := movement(a, Spend, "5.25", "order")
	id := f.move(t, debit)
	f.allocations(t, a, id, Allocation{first, 100}, Allocation{second, 100}, Allocation{later, 100}, Allocation{open, 100}, Allocation{purchase, 100}, Allocation{adjustment, 25})
	debit.Amount = "05.25"
	if id != f.move(t, debit) {
		t.Fatal("replayed spend")
	}
	debit.Amount = "5.26"
	if _, err := f.ApplyPrepaid(f.ctx, debit); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	f.available(t, a, 175)
	if _, err := f.ApplyPrepaid(f.ctx, movement(a, Spend, "1.76", "short")); !errors.Is(err, ErrCapacity) {
		t.Fatal(err)
	}
	f.available(t, a, 175)
	f.verify(t, 7)
}

func TestPrepaidExpiry(t *testing.T) {
	f := setup(t)
	a := prepaid(f.cmd.Partition)
	must(t, f.ConfigurePrepaid(f.ctx, a))
	c := movement(a, Promotional, "5", "promo")
	c.ExpiresAt = time.Now().Add(-time.Hour)
	if _, err := f.ApplyPrepaid(f.ctx, c); err == nil {
		t.Fatal("accepted expired promotion")
	}
	c.ExpiresAt = time.Now().Add(time.Second)
	id := f.move(t, c)
	hold := f.hold(100)
	hold.Partition, _ = a.LedgerPartition()
	r := f.apply(t, hold)
	hold.IdempotencyKey = "another-reservation"
	toRelease := f.apply(t, hold)
	f.available(t, a, 300)
	_, err := f.owner.Exec(t.Context(), `SELECT pg_sleep(GREATEST(0,extract(epoch FROM $1::timestamptz-clock_timestamp())))`, c.ExpiresAt)
	must(t, err)
	f.available(t, a, 0)
	if id != f.move(t, c) {
		t.Fatal("expiry changed original receipt")
	}
	if _, err := f.ApplyPrepaid(f.ctx, movement(a, Spend, "1", "too-late")); !errors.Is(err, ErrCapacity) {
		t.Fatal(err)
	}
	capture := settle(hold, r, 60)
	result := f.apply(t, capture)
	f.allocations(t, a, result.ChargeID, Allocation{id, 60})
	f.apply(t, settle(hold, toRelease, 0))
	f.available(t, a, 0)
	for range 2 {
		must(t, f.NotifyExpiredCredits(f.ctx, 10))
	}
	var count int
	must(t, f.owner.QueryRow(t.Context(), "SELECT count(*) FROM billing_credit_notices").Scan(&count))
	if count != 2 {
		t.Fatal(count)
	}
	f.verify(t, 6)
}

func TestPrepaidServiceHold(t *testing.T) {
	f := setup(t)
	a := PrepaidAccount{f.cmd.Partition, ServiceUnit, 4}
	a.Unit = "COMPUTE"
	must(t, f.ConfigurePrepaid(f.ctx, a))
	f.move(t, movement(a, Purchased, "0.0025", "initial"))
	h := PrepaidHoldCommand{Account: a, Action: Reserve, Amount: "0.0015", TTL: time.Minute,
		IdempotencyKey: "hold", ActorType: "client", ActorID: "orders", Reason: "Process job", ExternalReference: "job"}
	r, err := f.ApplyPrepaidHold(f.ctx, h)
	must(t, err)
	if r.Reserved != 15 {
		t.Fatal(r)
	}
	f.available(t, a, 10)
	h.Action, h.Amount, h.TTL, h.HoldID, h.IdempotencyKey = Capture, "0.0007", 0, r.HoldID, "settle"
	h.Account.Precision = 5
	if _, err = f.ApplyPrepaidHold(f.ctx, h); !errors.Is(err, ErrPrepaidAccount) {
		t.Fatal(err)
	}
	h.Account = a
	tx, err := f.App.DB.Begin(f.ctx)
	must(t, err)
	defer tx.Rollback(context.Background())
	r, err = f.ApplyPrepaidHoldTx(f.ctx, tx, h)
	must(t, err)
	if r.Captured != 7 {
		t.Fatal(r)
	}
	must(t, tx.Commit(f.ctx))
	f.available(t, a, 18)
	f.verify(t, 4)
}

func TestPrepaidReservation(t *testing.T) {
	f := setup(t)
	a := prepaid(f.cmd.Partition)
	must(t, f.ConfigurePrepaid(f.ctx, a))
	payment := f.move(t, movement(a, Purchased, "10", "payment"))
	bonus := f.move(t, movement(a, Promotional, "1", "promotion"))
	h := f.hold(800)
	h.Partition, _ = a.LedgerPartition()
	r := f.apply(t, h)
	f.allocations(t, a, r.HoldID, Allocation{bonus, 100}, Allocation{payment, 700})
	f.available(t, a, 300)
	if _, err := f.ApplyPrepaid(f.ctx, movement(a, Spend, "4", "short")); !errors.Is(err, ErrCapacity) {
		t.Fatal(err)
	}
	newer := movement(a, Promotional, "1", "newer")
	newer.ExpiresAt = time.Now().Add(time.Hour)
	f.move(t, newer)
	capture := settle(h, r, 350)
	result := f.apply(t, capture)
	f.allocations(t, a, result.ChargeID, Allocation{bonus, 100}, Allocation{payment, 250})
	if result != f.apply(t, capture) {
		t.Fatal("capture replay")
	}
	f.available(t, a, 850)
	h.IdempotencyKey = "next"
	r = f.apply(t, h)
	f.apply(t, settle(h, r, 0))
	f.available(t, a, 850)
	f.verify(t, 8)
}

func TestPrepaidIsolation(t *testing.T) {
	f := setup(t)
	a := prepaid(f.cmd.Partition)
	must(t, f.ConfigurePrepaid(f.ctx, a))
	id := f.move(t, movement(a, Purchased, "1", "same"))
	service := a
	service.Denomination, service.Precision = ServiceUnit, 3
	usd := a
	usd.Unit = "USD"
	other := prepaid(f.tenant(t, a.ApplicationID))
	workspace := a
	workspace.SubjectType = "workspace"
	_, err := f.owner.Exec(t.Context(), `INSERT INTO workspaces(id,application_id,owner_user_id,key,name) VALUES($1,$2,$1,'demo','Demo')`, a.SubjectID, a.ApplicationID)
	must(t, err)
	_, err = f.owner.Exec(t.Context(), `INSERT INTO billing_profiles(application_id,subject_type,subject_id,merchant_id) VALUES($1,'workspace',$2,$3)`, a.ApplicationID, a.SubjectID, a.MerchantID)
	must(t, err)
	for _, isolated := range []PrepaidAccount{service, usd, other, workspace} {
		must(t, f.ConfigurePrepaid(f.ctx, isolated))
		if _, err := f.ApplyPrepaid(f.ctx, movement(isolated, Spend, "1", "order")); !errors.Is(err, ErrCapacity) {
			t.Fatal("cross-account spend", err)
		}
		if id == f.move(t, movement(isolated, Purchased, "0.1", "same")) {
			t.Fatal("cross-account replay")
		}
	}
	f.available(t, a, 100)
	f.available(t, service, 100)
	f.available(t, workspace, 10)
	wrong := a
	wrong.Precision = 3
	if err := f.ConfigurePrepaid(f.ctx, wrong); !errors.Is(err, ErrPrepaidAccount) {
		t.Fatal("precision change", err)
	}
	if _, err := f.ApplyPrepaid(f.ctx, movement(wrong, Spend, "0.001", "spend")); !errors.Is(err, ErrPrepaidAccount) {
		t.Fatal(err)
	}
	wrong = a
	wrong.MerchantID = other.MerchantID
	if err := f.ConfigurePrepaid(f.ctx, wrong); !errors.Is(err, ErrUnbound) {
		t.Fatal("cross seller", err)
	}
	foreign := prepaid(f.tenant(t, uuid.New()))
	wrong = a
	wrong.ApplicationID = foreign.ApplicationID
	if err := f.ConfigurePrepaid(f.ctx, wrong); !errors.Is(err, ErrUnbound) {
		t.Fatal("cross application", err)
	}
	if os.Getenv("PLATFORM93_TEST_RUNTIME_URL") != "" {
		ctx := database.Application(t.Context(), foreign.ApplicationID.String())
		if _, err := f.ApplyPrepaid(ctx, movement(a, Spend, "1", "foreign")); !errors.Is(err, ErrUnbound) {
			t.Fatal("RLS", err)
		}
		for _, table := range []string{"billing_prepaid_units", "billing_prepaid_accounts", "billing_prepaid_allocations"} {
			var visible int
			must(t, f.App.DB.QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&visible))
			if visible != 0 {
				t.Fatal("tenant leak", table)
			}
		}
	}
}

func TestPrepaidForbidden(t *testing.T) {
	f := setup(t)
	a := prepaid(f.cmd.Partition)
	must(t, f.ConfigurePrepaid(f.ctx, a))
	id := f.move(t, movement(a, Purchased, "2", "credit"))
	for _, action := range []PrepaidAction{"transfer", "cash_out", "convert", "refund", ""} {
		if _, err := f.ApplyPrepaid(f.ctx, movement(a, action, "1", "bad")); !errors.Is(err, ErrInvalid) {
			t.Fatal(action, err)
		}
	}
	for _, action := range []PrepaidAction{Adjusted, Purchased, Spend} {
		c := movement(a, action, "1", "invalid-expiry")
		c.ExpiresAt = time.Now().Add(time.Hour)
		if _, err := f.ApplyPrepaid(f.ctx, c); !errors.Is(err, ErrInvalid) {
			t.Fatal(action, err)
		}
	}
	raw := f.cmd
	raw.Partition, _ = a.LedgerPartition()
	for _, target := range []string{"cash", "other_customer", "conversion"} {
		raw.Kind, raw.From, raw.To, raw.Amount = Charge, "customer", target, 100
		if _, err := f.Post(f.ctx, raw); err == nil {
			t.Fatal(target)
		}
	}
	raw.Kind, raw.To = Reservation, "reserved"
	if _, err := f.Post(f.ctx, raw); err == nil {
		t.Fatal("unmanaged reservation consumed funds")
	}
	if _, err := f.Post(f.ctx, compensation(raw, id, Reversal)); err == nil {
		t.Fatal("generic reversal accepted")
	}
	f.available(t, a, 200)
	f.verify(t, 1)
}

func TestPrepaidSharedConnection(t *testing.T) {
	f := setup(t)
	a := prepaid(f.cmd.Partition)
	b := prepaid(f.tenant(t, uuid.New()))
	provider := uuid.New()
	_, err := f.owner.Exec(t.Context(), `INSERT INTO provider_connections(id,organization_id,provider,public_id,api_version,secret_ciphertext,inheritable)
 SELECT $1,organization_id,'stripe',$1::uuid::text,'test','fixture',true FROM applications WHERE id=$2`, provider, a.ApplicationID)
	must(t, err)
	for _, account := range []PrepaidAccount{a, b} {
		ctx := database.Application(t.Context(), account.ApplicationID.String())
		var connection uuid.UUID
		must(t, f.App.DB.QueryRow(ctx, `SELECT id FROM provider_connections WHERE provider='stripe' AND inheritable`).Scan(&connection))
		if connection != provider {
			t.Fatal("different provider")
		}
		must(t, f.ConfigurePrepaid(ctx, account))
	}
	f.move(t, movement(a, Purchased, "12", "fund"))
	f.move(t, movement(a, Spend, "2", "spend"))
	ctx := database.Application(t.Context(), b.ApplicationID.String())
	if _, err = f.ApplyPrepaid(ctx, movement(b, Spend, "2", "spend")); !errors.Is(err, ErrCapacity) {
		t.Fatal("shared provider spent another seller's credit", err)
	}
	f.available(t, a, 1000)
	if os.Getenv("PLATFORM93_TEST_RUNTIME_URL") != "" {
		for _, table := range []string{"billing_prepaid_units", "billing_prepaid_accounts", "billing_prepaid_allocations"} {
			var count int
			must(t, f.App.DB.QueryRow(ctx, "SELECT count(*) FROM "+table+" WHERE application_id=$1", a.ApplicationID).Scan(&count))
			if count != 0 {
				t.Fatal("cross-tenant visibility", table)
			}
			if _, err = f.App.DB.Exec(f.ctx, "UPDATE "+table+" SET application_id=$1 WHERE application_id=$2", b.ApplicationID, a.ApplicationID); err == nil {
				t.Fatal("tenant changed", table)
			}
		}
	}
}

func TestPrepaidReleaseCapacity(t *testing.T) {
	f := setup(t)
	a := prepaid(f.cmd.Partition)
	must(t, f.ConfigurePrepaid(f.ctx, a))
	f.move(t, movement(a, Purchased, "92233720368547758.07", "principal"))
	h := f.hold(100)
	h.Partition, _ = a.LedgerPartition()
	r := f.apply(t, h)
	if _, err := f.ApplyPrepaid(f.ctx, movement(a, Adjusted, "0.01", "overflow")); err == nil {
		t.Fatal("accepted unreturnable principal")
	}
	f.apply(t, settle(h, r, 0))
	f.available(t, a, math.MaxInt64)
	f.verify(t, 3)
}

func TestPrepaidConcurrentSpend(t *testing.T) {
	f := setup(t)
	a := prepaid(f.cmd.Partition)
	must(t, f.ConfigurePrepaid(f.ctx, a))
	f.move(t, movement(a, Purchased, "1", "credit"))
	results := make(chan error, 8)
	for i := range 8 {
		go func() {
			_, err := f.ApplyPrepaid(f.ctx, movement(a, Spend, "0.6", fmt.Sprint(i)))
			results <- err
		}()
	}
	success := 0
	for range 8 {
		if err := <-results; err == nil {
			success++
		} else if !errors.Is(err, ErrCapacity) {
			t.Fatal(err)
		}
	}
	if success != 1 {
		t.Fatal(success)
	}
	f.available(t, a, 40)
	f.verify(t, 2)
}

func TestPrepaidTx(t *testing.T) {
	f := setup(t)
	a := prepaid(f.cmd.Partition)
	tx, err := f.App.DB.Begin(f.ctx)
	must(t, err)
	defer tx.Rollback(context.Background())
	must(t, f.ConfigurePrepaidTx(f.ctx, tx, a))
	_, err = f.ApplyPrepaidTx(f.ctx, tx, movement(a, Purchased, "1", "credit"))
	must(t, err)
	_, err = f.ApplyPrepaidTx(f.ctx, tx, movement(a, Spend, "2", "short"))
	if !errors.Is(err, ErrCapacity) {
		t.Fatal(err)
	}
	balance, err := f.PrepaidBalanceTx(f.ctx, tx, a)
	must(t, err)
	if balance.Available != 100 {
		t.Fatal(balance)
	}
	must(t, tx.Rollback(f.ctx))
	f.verify(t, 0)
	if _, err = f.PrepaidBalance(f.ctx, a); !errors.Is(err, ErrPrepaidAccount) {
		t.Fatal(err)
	}
}

func TestPrepaidUpgrade(t *testing.T) {
	f := setup(t)
	f.post(t, f.cmd)
	db, err := sql.Open("pgx", f.owner.Config().ConnString())
	must(t, err)
	defer db.Close()
	must(t, goose.DownTo(db, ".", 22))
	must(t, goose.Up(db, "."))
	if f.App.DB.Pool != f.owner {
		must(t, database.GrantRuntime(t.Context(), f.owner.Config().ConnString(), f.App.DB.Config().ConnConfig.User))
	}
	f.verify(t, 1)
	a := prepaid(f.cmd.Partition)
	must(t, f.ConfigurePrepaid(f.ctx, a))
	f.available(t, a, 0)
	if err := goose.DownTo(db, ".", 22); err == nil {
		t.Fatal("unsafe downgrade")
	}
	f.move(t, movement(a, Purchased, "1", "new"))
	f.verify(t, 2)
}
