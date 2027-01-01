# Local balance holds

Use `ledger.Service.ApplyHold` for one committed operation or
`ApplyHoldTx(ctx, tx, command)` inside an order transaction. These operations
only move local [ledger](billing-ledger.md) balances. They never authorize,
capture or cancel a Stripe payment, select a fallback strategy, or change
sign-in or checkout defaults. There are no new public endpoints.

## Capacity

The caller must authorize the actor, select an allowed strategy, validate
order and attempt ownership, and provide a scoped transaction. One command
covers exactly one application, legal seller, user or workspace, and unit.
Amounts are positive integers in the smallest unit. A missing, negative or
insufficient available balance returns `ErrCapacity` without any posting.

| Strategy | Available | Held | Charged |
| --- | --- | --- | --- |
| `Prepaid` | `customer` | `reserved` | `revenue` |
| `Postpaid` | `postpaid_available` | `postpaid_reserved` | `postpaid_receivable` |

Only capacity already posted to `postpaid_available` by a trusted approval
workflow can fund a postpaid hold. No credit is created here. Do not populate
this bucket from identity type, credentials, a requested amount, or a missing
limit. Neither strategy uses the other strategy's buckets. A hold transfers
availability, not revenue or a receivable.

## Order transaction

```go
book := ledger.Service{App: app}
request := ledger.HoldCommand{
    Partition: partition, Strategy: ledger.Prepaid, Action: ledger.Reserve,
    Amount: 1200, TTL: 15 * time.Minute, OrderID: orderID, AttemptID: attemptID,
    ActorType: "client", ActorID: clientID.String(), Reason: "Order pending",
    ExternalReference: orderRef, IdempotencyKey: reserveKey,
}
receipt, err := book.ApplyHoldTx(ctx, tx, request)
```

Check the error, persist the hold ID and expiry with the order and commit the
parent transaction. A failure rolls back the operation's savepoint. Reuse an
identical successful command to recover its original receipt, not the current
state. Use a distinct key for each operation within the partition. Conflicting
retries return `ErrConflict`. The ledger key prefixes `hold:`, `hold-charge:`
and `hold-expiry:` are internal. Caller keys have at most 250 bytes.

To settle, send the same partition and strategy, the hold ID, new operation key,
actor, reason and external reference. Omit TTL and correlation IDs. The original
order and attempt are inherited. Use `Capture` with a positive amount no larger
than the hold, or `Release` with zero for cancellation. A successful capture
returns the charge entry ID. Settlement reverses the full reservation and posts
only the captured amount in one transaction. Any remainder immediately becomes
available. Partial capture is final, not an installment.

## Deadline and recovery

Provide a positive whole-millisecond duration, not a client timestamp.
PostgreSQL computes the deadline from its wall clock and returns a UTC instant.
The service locks the bound profile before the hold. A conditional transition
must win strictly before expiry, even for a transaction started earlier. A
capture that wins may commit after the deadline. Later capture or cancellation
returns `ErrExpired` for an expired hold or `ErrClosed` for another terminal
outcome. An active hold keeps its billing profile from being deleted until
settlement or expiry cleanup.

The River worker runs at startup and every ten seconds. It processes up to 100
expired holds per run, skipping busy profiles. Capacity remains held until the
expiry reversal commits. A late worker never extends settlement eligibility,
and retries cannot restore funds twice. Run `go test -race ./internal/ledger`
with a disposable database and non-owner runtime role for concurrency tests.
See the [released SDK regression](billing-profiles.md#released-client-regression)
for the unchanged checkout and opt-in policy tests.
