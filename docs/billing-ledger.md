# Internal billing ledger

Migration 00019 adds a journal and a balance projection. It does not enroll
existing customers, change payment strategy, or add API routes. Sign-in, checkout
and historical provider records require no ledger backfill. The internal service
requires a [seller-bound profile](billing-profiles.md) only when posting.

For optional seller-bound money and service balances, use the
[prepaid lot service](prepaid-lots.md). It distinguishes spendable value from
the journal projection, which includes expired credits. For spendable balances
and customer-safe history use [credit operations](credit-operations.md).

## Posting

Authorize the actor before calling the service. Use the existing application
scope on the runtime database; the service never grants itself a broader scope.
For example, given an authorized application user and a settled payment:

```go
book := ledger.Service{App: app}
scope := ledger.Partition{
    ApplicationID: applicationID, MerchantID: sellerID,
    SubjectType: "user", SubjectID: userID, Unit: "EUR",
}
payment := ledger.Command{
    Partition: scope, Kind: ledger.Payment, IdempotencyKey: paymentKey,
    From: "clearing", To: "customer", Amount: 1299,
    ActorType: "client", ActorID: clientID.String(),
    Reason: "Payment settled", ExternalReference: settlementID,
    OrderID: orderID, AttemptID: attemptID,
}
entryID, err := book.Post(ctx, payment)
```

Each entry subtracts a positive integer from one account and adds exactly the
same integer to another account. Use currency minor units (1299 means EUR 12.99)
or one fixed smallest quantity per named unit, such as `API_CALLS`. Never mix
scales under a unit. Accounts are lowercase identifiers within the partition;
unit identifiers are uppercase. Both amounts and balances must fit signed
64-bit integers. Overflow aborts the transaction. A negative accounting balance
is not authorization to extend credit.

`Post` owns its transaction. `PostTx(ctx, tx, command)` takes an already scoped
pgx transaction and uses a savepoint. Commit the parent only after all related
work succeeds. Entries, balances, actor, reason, references and the
`billing.ledger.posted` v1.0 event and outbox record commit together. Event
data contains only the entry ID. Do not put credentials or personal data in
account names, reasons or references.

The billing profile row serializes postings for that subject. At the default
read-committed isolation level, repeating the same command returns the same
entry ID without emitting again. Reusing the key with other data returns
`ledger.ErrConflict`. Keys are scoped by application, seller, subject type,
subject ID and unit. Use distinct keys for distinct economic events. If a
transaction touches several profiles, lock them in consistent order.

## Corrections and correlation

| Kind | Meaning |
| --- | --- |
| `Reservation` | Transfer into a hold account, not an actual charge. |
| `Charge` | Record an actual charge independently of any hold. |
| `Payment` | Record a received payment. |
| `prepaid_credit` | Internal purchased, promotional or adjusted lot issuance, not proof of provider payment. |
| `OriginalPaymentRefund` | Compensate a payment, not a charge or account credit. |
| `PostpaidWaiver` | Compensate a charge without claiming a cash refund. |
| `Reversal` | Undo an entry, for example to release a reservation. |

For a compensation supply the same partition, the target entry's ID as
`OriginalID`, a new idempotency key, kind, actor, reason and external reference.
Leave amount, accounts and correlation IDs unset. The service copies the exact
amount, swaps the accounts and inherits the order and attempt IDs. Only one
full compensation per original is permitted. An incompatible, already
compensated or out-of-partition original returns `ledger.ErrOriginal`.
No provider call is made; payment execution and policy remain the caller's
responsibility.

`OrderID` and `AttemptID` are optional correlation UUIDs, not foreign keys.
Callers must validate ownership when supplying them. Missing values are SQL
NULL and never block reads or corrections of uncorrelated postings. The journal
retains its partition even if the live billing profile is later removed.

## Reconciliation

Reconstruct balances from the journal in a single snapshot. Compare these rows
to `billing_ledger_balances` by all six grouping columns, including zero balances.
Runtime row policies apply to both tables; direct mutations are rejected.

```sql
SELECT application_id, merchant_id, subject_type, subject_id, unit,
       leg.account, sum(leg.delta) AS balance
FROM billing_ledger_entries e
CROSS JOIN LATERAL (VALUES (e.from_account, -e.amount),
                           (e.to_account, e.amount)) leg(account, delta)
GROUP BY application_id, merchant_id, subject_type, subject_id, unit, leg.account;
```

Run `go test -race ./internal/ledger -count=1` with a disposable
`PLATFORM93_DATABASE_URL` and a non-owner `PLATFORM93_TEST_RUNTIME_URL`.
See [billing profiles](billing-profiles.md#released-client-regression) for the
unchanged released-client flow and separate opt-in policy regression.
