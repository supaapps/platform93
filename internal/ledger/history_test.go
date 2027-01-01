package ledger

import (
	"errors"
	"os"
	"reflect"
	"testing"

	"github.com/google/uuid"
	"github.com/supaapps/platform93/internal/database"
)

func TestLedgerHistory(t *testing.T) {
	f := setup(t)
	payment := f.cmd
	id := f.post(t, payment)
	if f.post(t, payment) != id {
		t.Fatal("duplicate payment")
	}
	hold := payment
	hold.Kind, hold.From, hold.To, hold.Amount = Reservation, "customer", "reserved", 100
	hold.IdempotencyKey, hold.ExternalReference = "hold", "hold-ref"
	hold.OrderID, hold.AttemptID = uuid.New(), uuid.New()
	held := f.post(t, hold)
	other := payment
	other.Unit, other.Amount = "CALLS", 2
	newest := f.post(t, other)
	f.verify(t, 3)
	var redacted bool
	must(t, f.owner.QueryRow(f.ctx, `SELECT bool_and(d.schema_version='1.0' AND d.data=jsonb_build_object('entry_id',e.id))
 FROM billing_ledger_entries e JOIN domain_events d ON d.id=e.event_id`).Scan(&redacted))
	if !redacted {
		t.Fatal("posting event includes non-public fields or wrong schema version")
	}
	q := HistoryQuery{Partition: payment.Partition, Limit: 1}
	q.Unit = ""
	for i, want := range []uuid.UUID{newest, held, id} {
		page, err := f.History(f.ctx, q)
		must(t, err)
		if len(page.Items) != 1 || page.Items[0].ID != want || (page.NextCursor == nil) != (i == 2) {
			t.Fatalf("page %d: %+v", i, page)
		}
		if len(page.Totals) != 2 || page.Totals[0].Unit != "CALLS" || page.Totals[0].Posted != "2" ||
			page.Totals[1].Unit != "EUR" || page.Totals[1].Posted != "9007199254740993" || page.Totals[1].Reserved != "100" || page.Totals[1].Available != "9007199254740893" {
			t.Fatal(page.Totals)
		}
		if want == id && (page.Items[0].OrderID != nil || page.Items[0].AttemptID != nil || page.Items[0].Amount != "9007199254740993") {
			t.Fatal("historical payment changed")
		}
		q.Cursor = page.NextCursor
	}
	q = HistoryQuery{Partition: payment.Partition, Limit: 10, Reference: hold.ExternalReference, Kind: Reservation, OrderID: &hold.OrderID, AttemptID: &hold.AttemptID, EntryID: &held}
	page, err := f.History(f.ctx, q)
	must(t, err)
	if len(page.Items) != 1 || *page.Items[0].OrderID != hold.OrderID || *page.Items[0].AttemptID != hold.AttemptID || len(page.Totals) != 1 {
		t.Fatal(page)
	}
	for _, change := range []func(*HistoryQuery){
		func(q *HistoryQuery) { q.Reference = "missing" }, func(q *HistoryQuery) { q.Kind = Payment },
		func(q *HistoryQuery) { q.OrderID = &id }, func(q *HistoryQuery) { q.AttemptID = &id }, func(q *HistoryQuery) { q.EntryID = &id },
	} {
		filter := q
		change(&filter)
		page, err := f.History(f.ctx, filter)
		must(t, err)
		if len(page.Items) != 0 || len(page.Totals) != 1 {
			t.Fatal("filter ignored or changed totals")
		}
	}
	q.SubjectID = uuid.New()
	q.Cursor = &id
	if _, err = f.History(f.ctx, q); !errors.Is(err, ErrInvalid) {
		t.Fatal("cursor escaped subject")
	}
	if os.Getenv("PLATFORM93_TEST_RUNTIME_URL") != "" {
		foreign := f.tenant(t, uuid.New())
		ctx := database.Application(t.Context(), foreign.ApplicationID.String())
		page, err = f.History(ctx, HistoryQuery{Partition: payment.Partition, Limit: 10})
		must(t, err)
		if len(page.Items)+len(page.Totals) != 0 {
			t.Fatal("cross-tenant history")
		}
		if err = f.Reconcile(ctx, payment.ApplicationID, func(Difference) error { return nil }); !errors.Is(err, ErrInvalid) {
			t.Fatal("cross-tenant check reported success")
		}
	}
}

func TestLedgerReconciliation(t *testing.T) {
	f := setup(t)
	c := f.cmd
	c.Amount = 100
	payment := f.post(t, c)
	f.post(t, compensation(c, payment, OriginalPaymentRefund))
	c.Kind, c.From, c.To, c.IdempotencyKey = Reservation, "customer", "reserved", "prepaid"
	hold := f.post(t, c)
	f.post(t, compensation(c, hold, Reversal))
	c.From, c.To, c.IdempotencyKey = "postpaid_available", "postpaid_reserved", "credit"
	f.post(t, c)
	c.Kind, c.To, c.IdempotencyKey = Charge, "postpaid_receivable", "charge"
	charge := f.post(t, c)
	f.post(t, compensation(c, charge, PostpaidWaiver))
	f.verify(t, 7)
	page, err := f.History(f.ctx, HistoryQuery{Partition: c.Partition, Limit: 10})
	must(t, err)
	if len(page.Totals) != 1 || page.Totals[0].Posted != "0" || page.Totals[0].PostpaidPosted != "0" ||
		page.Totals[0].PostpaidReserved != "100" || page.Totals[0].PostpaidAvailable != "-100" {
		t.Fatal(page.Totals)
	}
	check := func() map[string]Difference {
		got := map[string]Difference{}
		must(t, f.Reconcile(f.ctx, c.ApplicationID, func(d Difference) error {
			got[d.Account] = d
			return nil
		}))
		return got
	}
	if got := check(); len(got) != 0 {
		t.Fatal(got)
	}
	// Simulate damaged projection storage as the owner of the disposable fixture.
	_, err = f.owner.Exec(t.Context(), `ALTER TABLE billing_ledger_balances DISABLE TRIGGER ledger_derived;
 UPDATE billing_ledger_balances SET balance=99 WHERE account IN ('reserved','postpaid_receivable');
 DELETE FROM billing_ledger_balances WHERE account='cash';
 INSERT INTO billing_ledger_balances SELECT application_id,merchant_id,subject_type,subject_id,unit,'extra',0 FROM billing_ledger_balances LIMIT 1;
 ALTER TABLE billing_ledger_balances ENABLE TRIGGER ledger_derived`)
	must(t, err)
	got := check()
	if len(got) != 4 || !reflect.DeepEqual(got, check()) {
		t.Fatal("check missed drift or silently repaired it", got)
	}
	if got["cash"].Projected != nil || *got["cash"].Replayed != "0" || got["extra"].Replayed != nil ||
		got["cash"].Activity["payment"] != "-100" || got["cash"].Activity["original_payment_refund"] != "100" ||
		got["postpaid_receivable"].Activity["charge"] != "100" || got["postpaid_receivable"].Activity["postpaid_waiver"] != "-100" ||
		*got["reserved"].Holds != "0" || *got["reserved"].Projected != "99" || got["reserved"].Activity["release"] != "-100" {
		t.Fatal(got)
	}
}

func TestSettlementCannotMasqueradeAsHold(t *testing.T) {
	f := setup(t)
	c := f.cmd
	c.To = "reserved"
	f.post(t, c)
	f.verify(t, 1)
	var problems []Difference
	must(t, f.Reconcile(f.ctx, c.ApplicationID, func(d Difference) error { problems = append(problems, d); return nil }))
	if len(problems) != 1 || problems[0].Account != "reserved" || *problems[0].Holds != "0" {
		t.Fatal(problems)
	}
}
