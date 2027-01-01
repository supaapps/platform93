package ledger

import (
	"context"
	"errors"
	"math"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/supaapps/platform93/internal/database"
	"github.com/supaapps/platform93/internal/platform"
	"github.com/supaapps/platform93/internal/testdb"
)

type fixture struct {
	Service
	owner *pgxpool.Pool
	ctx   context.Context
	cmd   Command
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func setup(t *testing.T) fixture {
	t.Helper()
	dsn := os.Getenv("PLATFORM93_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	ctx := t.Context()
	admin, err := pgxpool.New(ctx, dsn)
	must(t, err)
	t.Cleanup(admin.Close)
	name := "ledger_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	_, err = admin.Exec(ctx, "CREATE DATABASE "+name)
	must(t, err)
	t.Cleanup(func() {
		_, e := admin.Exec(context.Background(), "DROP DATABASE "+name+" WITH (FORCE)")
		if e != nil {
			t.Error(e)
		}
	})
	u, err := url.Parse(dsn)
	must(t, err)
	u.Path = "/" + name
	must(t, database.Migrate(u.String()))
	owner, err := database.Open(ctx, u.String())
	must(t, err)
	t.Cleanup(owner.Close)
	service := Service{App: &platform.App{DB: &database.Pool{Pool: testdb.Runtime(t, owner)}}}
	org := uuid.New()
	_, err = owner.Exec(ctx, `INSERT INTO organizations(id,name,slug) VALUES($1,'Example','example')`, org)
	must(t, err)
	f := fixture{Service: service, owner: owner}
	p := f.tenant(t, uuid.New())
	f.ctx = database.Application(ctx, p.ApplicationID.String())
	f.cmd = Command{Partition: p, Kind: Payment, Amount: 9007199254740993, From: "cash", To: "customer", IdempotencyKey: "key", ActorType: "client", ActorID: "fixture", Reason: "settlement", ExternalReference: "ref"}
	return f
}

func (f fixture) tenant(t *testing.T, app uuid.UUID) Partition {
	t.Helper()
	p := Partition{ApplicationID: app, MerchantID: uuid.New(), SubjectType: "user", SubjectID: uuid.New(), Unit: "EUR"}
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO applications(id,organization_id,name,slug) SELECT $1,id,'Example',$1::uuid::text FROM organizations LIMIT 1 ON CONFLICT (id) DO NOTHING`, []any{app}},
		{`INSERT INTO users(id,application_id,email,normalized_email) VALUES($1,$2,$1::uuid::text,$1::uuid::text)`, []any{p.SubjectID, app}},
		{`INSERT INTO billing_merchants(id,application_id,legal_name) VALUES($1,$2,'Seller')`, []any{p.MerchantID, app}},
		{`INSERT INTO billing_profiles(id,application_id,subject_type,subject_id,merchant_id) VALUES($1,$2,'user',$3,$4)`, []any{uuid.New(), app, p.SubjectID, p.MerchantID}},
	} {
		_, err := f.owner.Exec(t.Context(), q.sql, q.args...)
		must(t, err)
	}
	return p
}

func (f fixture) post(t *testing.T, c Command) uuid.UUID {
	t.Helper()
	id, err := f.Post(f.ctx, c)
	must(t, err)
	if id == uuid.Nil {
		t.Fatal("empty entry ID")
	}
	return id
}

func (f fixture) verify(t *testing.T, want int) {
	t.Helper()
	var entries, events, outbox, different int
	must(t, f.owner.QueryRow(t.Context(), `WITH rebuilt AS (
 SELECT application_id,merchant_id,subject_type,subject_id,unit,account,sum(delta) balance
 FROM billing_ledger_entries e CROSS JOIN LATERAL
 (VALUES(e.from_account,-e.amount),(e.to_account,e.amount)) legs(account,delta)
 GROUP BY application_id,merchant_id,subject_type,subject_id,unit,account)
 SELECT (SELECT count(*) FROM billing_ledger_entries),
 (SELECT count(*) FROM domain_events WHERE event_type='billing.ledger.posted'),
 (SELECT count(*) FROM billing_ledger_entries e JOIN outbox o ON e.event_id=o.event_id),
 (SELECT count(*) FROM rebuilt r FULL JOIN billing_ledger_balances b
 USING(application_id,merchant_id,subject_type,subject_id,unit,account)
 WHERE r.balance IS DISTINCT FROM b.balance)`).Scan(&entries, &events, &outbox, &different))
	if entries != want || events != want || outbox != want || different != 0 {
		t.Fatalf("entries=%d events=%d outbox=%d projection differences=%d; want %d postings", entries, events, outbox, different, want)
	}
}

func compensation(c Command, id uuid.UUID, k Kind) Command {
	return Command{Partition: c.Partition, OriginalID: id, Kind: k, IdempotencyKey: "undo-" + c.IdempotencyKey, Reason: "correction", ActorType: "client", ActorID: "reviewer", ExternalReference: "undo-ref"}
}

func TestInvoiceTransferValidation(t *testing.T) {
	c := Command{
		Partition: Partition{ApplicationID: uuid.New(), MerchantID: uuid.New(), SubjectType: "user", SubjectID: uuid.New(), Unit: "EUR"},
		Kind:      invoiceTransfer, OrderID: uuid.New(), Amount: 100, IdempotencyKey: "invoice:line",
		ActorType: "client", ActorID: "fixture", Reason: "Classify service", ExternalReference: "line",
		From: "postpaid_receivable", To: "postpaid_invoiced",
	}
	for _, direction := range []string{"invoice", "correction"} {
		if !c.valid() {
			t.Fatalf("rejected valid %s", direction)
		}
		for name, change := range map[string]func(*Command){
			"wrong source":      func(x *Command) { x.From = "cash" },
			"wrong destination": func(x *Command) { x.To = "revenue" },
			"same account":      func(x *Command) { x.To = x.From },
			"missing order":     func(x *Command) { x.OrderID = uuid.Nil },
			"missing prefix":    func(x *Command) { x.IdempotencyKey = "other:line" },
			"original entry":    func(x *Command) { x.OriginalID = uuid.New() },
			"zero amount":       func(x *Command) { x.Amount = 0 },
			"negative amount":   func(x *Command) { x.Amount = -1 },
		} {
			bad := c
			change(&bad)
			if bad.valid() {
				t.Errorf("%s accepted %s", direction, name)
			}
		}
		c.From, c.To = c.To, c.From
	}
}

func TestInvoiceTransferHistory(t *testing.T) {
	f := setup(t)
	c := f.cmd
	c.OrderID = uuid.New()
	c.Kind, c.From, c.To, c.Amount = Charge, "postpaid_available", "postpaid_receivable", 5000
	charge := f.post(t, c)
	c.Kind, c.From, c.To, c.Amount = invoiceTransfer, "postpaid_receivable", "postpaid_invoiced", 2000
	c.IdempotencyKey = "invoice:line"
	transfer := f.post(t, c)
	if f.post(t, c) != transfer {
		t.Fatal("duplicate invoice transfer")
	}
	for _, kind := range []Kind{Reversal, PostpaidWaiver, OriginalPaymentRefund} {
		if _, err := f.Post(f.ctx, compensation(c, transfer, kind)); !errors.Is(err, ErrOriginal) {
			t.Fatalf("%s of invoice transfer: %v", kind, err)
		}
	}
	f.verify(t, 2)
	var redacted bool
	must(t, f.owner.QueryRow(f.ctx, `SELECT d.event_type='billing.ledger.posted' AND d.schema_version='1.0'
 AND d.data=jsonb_build_object('entry_id',e.id)
 FROM billing_ledger_entries e JOIN domain_events d ON d.id=e.event_id AND d.application_id=e.application_id
 WHERE e.id=$1`, transfer).Scan(&redacted))
	if !redacted {
		t.Fatal("transfer event changed its public contract")
	}

	q := HistoryQuery{Partition: c.Partition, Limit: 1}
	page, err := f.History(f.ctx, q)
	must(t, err)
	if len(page.Items) != 1 || page.Items[0].ID != charge || page.Items[0].Amount != "5000" ||
		page.Items[0].To != "postpaid_receivable" || page.NextCursor != nil {
		t.Fatal("expected only the original charge", page)
	}
	if len(page.Totals) != 1 || page.Totals[0].Accounts["postpaid_receivable"] != "3000" ||
		page.Totals[0].Accounts["postpaid_invoiced"] != "2000" {
		t.Fatal("transfer missing from projected balances", page.Totals)
	}
	q.EntryID = &transfer
	filtered, err := f.History(f.ctx, q)
	must(t, err)
	if len(filtered.Items) != 0 || filtered.NextCursor != nil {
		t.Fatal("internal transfer exposed by entry ID lookup", filtered)
	}
	must(t, f.Reconcile(f.ctx, c.ApplicationID, func(d Difference) error {
		t.Errorf("internal transfer caused drift: %+v", d)
		return nil
	}))
}

func TestCompensations(t *testing.T) {
	f := setup(t)
	for i, pair := range [][2]Kind{{Payment, OriginalPaymentRefund}, {Charge, PostpaidWaiver}, {Reservation, Reversal}} {
		c := f.cmd
		c.Kind = pair[0]
		c.IdempotencyKey = string(c.Kind)
		c.OrderID, c.AttemptID = uuid.New(), uuid.New()
		id := f.post(t, c)
		f.verify(t, 2*i+1)
		undo := compensation(c, id, pair[1])
		wrong := undo
		wrong.Kind = OriginalPaymentRefund
		if c.Kind == Payment {
			wrong.Kind = PostpaidWaiver
		}
		if _, err := f.Post(f.ctx, wrong); !errors.Is(err, ErrOriginal) {
			t.Fatal(err)
		}
		reversed := f.post(t, undo)
		if f.post(t, undo) != reversed {
			t.Fatal("compensation was duplicated")
		}
		undo.IdempotencyKey = "another"
		if _, err := f.Post(f.ctx, undo); !errors.Is(err, ErrOriginal) {
			t.Fatal(err)
		}
		var correct bool
		must(t, f.owner.QueryRow(f.ctx, `SELECT original_id=$2 AND kind=$3 AND order_id=$4 AND attempt_id=$5 AND amount=$6
 AND from_account='customer' AND to_account='cash' AND actor_type='client' AND actor_id='reviewer'
 AND reason='correction' AND external_reference='undo-ref'
 AND NOT EXISTS(SELECT FROM billing_ledger_balances WHERE balance<>0)
 FROM billing_ledger_entries WHERE id=$1`, reversed, id, undo.Kind, c.OrderID, c.AttemptID, c.Amount).Scan(&correct))
		if !correct {
			t.Fatal("incorrect compensation")
		}
	}
	f.verify(t, 6)
}

func TestConcurrentRetries(t *testing.T) {
	f := setup(t)
	type result struct {
		id  uuid.UUID
		err error
	}
	results := make(chan result, 16)
	start := make(chan struct{})
	for range cap(results) {
		go func() { <-start; id, err := f.Post(f.ctx, f.cmd); results <- result{id, err} }()
	}
	close(start)
	var id uuid.UUID
	for range cap(results) {
		r := <-results
		must(t, r.err)
		if id != uuid.Nil && id != r.id {
			t.Fatal("duplicate posting")
		}
		id = r.id
	}
	for _, change := range []func(*Command){
		func(c *Command) { c.Amount++ }, func(c *Command) { c.OrderID = uuid.New() }, func(c *Command) { c.ActorID = "different" }, func(c *Command) { c.Reason = "different" },
	} {
		c := f.cmd
		change(&c)
		if _, err := f.Post(f.ctx, c); !errors.Is(err, ErrConflict) {
			t.Fatal(err)
		}
	}
	var exact bool
	must(t, f.owner.QueryRow(f.ctx, `SELECT balance=$1 AND EXISTS(SELECT FROM billing_ledger_entries WHERE id=$2 AND order_id IS NULL AND attempt_id IS NULL) FROM billing_ledger_balances WHERE account='customer'`, f.cmd.Amount, id).Scan(&exact))
	if !exact {
		t.Fatal("inexact amount or fabricated correlation")
	}
	f.verify(t, 1)
}

func TestRollbackAndImmutability(t *testing.T) {
	f := setup(t)
	tx, err := f.App.DB.Begin(f.ctx)
	must(t, err)
	defer tx.Rollback(context.Background())
	_, err = f.PostTx(f.ctx, tx, f.cmd)
	must(t, err)
	must(t, tx.Rollback(f.ctx))
	f.verify(t, 0)
	c := f.cmd
	c.Amount = math.MaxInt64
	f.post(t, c)
	c.IdempotencyKey = "overflow"
	c.Amount = 1
	if _, err = f.Post(f.ctx, c); err == nil {
		t.Fatal("accepted balance overflow")
	}
	f.verify(t, 1)
	for _, q := range []string{
		"UPDATE billing_ledger_entries SET amount=1", "DELETE FROM billing_ledger_entries",
		"UPDATE billing_ledger_balances SET balance=0", "DELETE FROM billing_ledger_balances",
		"INSERT INTO billing_ledger_balances SELECT application_id,merchant_id,subject_type,subject_id,unit,'fake',1 FROM billing_ledger_balances LIMIT 1",
	} {
		if _, err := f.App.DB.Exec(f.ctx, q); err == nil {
			t.Fatal("accepted " + q)
		}
	}
	f.verify(t, 1)
}

func TestPartitionIsolation(t *testing.T) {
	f := setup(t)
	id := f.post(t, f.cmd)
	c := f.cmd
	c.Unit = "CREDITS"
	f.post(t, c)
	credits := c.Partition
	workspace := f.cmd.Partition
	workspace.SubjectType, workspace.SubjectID = "workspace", uuid.New()
	_, err := f.owner.Exec(t.Context(), `INSERT INTO workspaces(id,application_id,owner_user_id,key,name) VALUES($1,$2,$3,'shared','Shared')`, workspace.SubjectID, workspace.ApplicationID, f.cmd.SubjectID)
	must(t, err)
	_, err = f.owner.Exec(t.Context(), `INSERT INTO billing_profiles(application_id,subject_type,subject_id,merchant_id) VALUES($1,'workspace',$2,$3)`, workspace.ApplicationID, workspace.SubjectID, workspace.MerchantID)
	must(t, err)
	c.Partition = workspace
	f.post(t, c)
	other := f.tenant(t, c.ApplicationID)
	c.Partition = other
	f.post(t, c)
	for _, p := range []Partition{other, credits, workspace} {
		c.Partition = p
		if _, err := f.Post(f.ctx, compensation(c, id, Reversal)); !errors.Is(err, ErrOriginal) {
			t.Fatal(err)
		}
	}
	c.Partition = other
	c.MerchantID = f.cmd.MerchantID
	if _, err := f.Post(f.ctx, c); !errors.Is(err, ErrUnbound) {
		t.Fatal(err)
	}
	c.Partition = f.tenant(t, uuid.New())
	foreignCtx := database.Application(t.Context(), c.ApplicationID.String())
	_, err = f.Post(foreignCtx, c)
	must(t, err)
	f.verify(t, 5)
	t.Run("runtime policies", func(t *testing.T) {
		if os.Getenv("PLATFORM93_TEST_RUNTIME_URL") == "" {
			t.Skip("requires runtime role")
		}
		if _, err := f.Post(f.ctx, c); !errors.Is(err, ErrUnbound) {
			t.Fatal(err)
		}
		for _, table := range []string{"billing_ledger_entries", "billing_ledger_balances"} {
			var visible int
			must(t, f.App.DB.QueryRow(f.ctx, "SELECT count(*) FROM "+table+" WHERE application_id=$1", c.ApplicationID).Scan(&visible))
			if visible != 0 {
				t.Fatal("foreign rows visible")
			}
			if _, err := f.App.DB.Exec(database.Installation(f.ctx), "UPDATE "+table+" SET application_id=$1", uuid.New()); err == nil {
				t.Fatal("tenant changed")
			}
		}
	})
}

func TestRejectInvalidCommands(t *testing.T) {
	for _, c := range []Command{
		{Kind: Payment, Amount: 0, From: "a", To: "b"},
		{Kind: Charge, Amount: 1, From: "a", To: "a"},
		{Kind: Reservation, Amount: -1, From: "a", To: "b"},
		{Kind: Reversal, OriginalID: uuid.New(), Amount: 1},
		{Kind: PostpaidWaiver},
	} {
		c.Partition = Partition{uuid.New(), uuid.New(), "workspace", uuid.New(), "USD"}
		c.ActorType, c.ActorID, c.IdempotencyKey, c.Reason, c.ExternalReference = "system", "worker", "key", "reason", "ref"
		if c.valid() {
			t.Fatal(c)
		}
	}
}
