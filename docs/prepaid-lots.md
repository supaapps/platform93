# Internal prepaid lots

Migration 00028 adds an opt-in service to `internal/ledger`. Migration 00034
adds [credit operations](credit-operations.md) without changing customer defaults.
The internal service does not collect
payments, change commercial policy or route orders. Callers must authorize the
actor, check the permitted strategy and order ownership, and establish the
funding event before issuing purchased value. A ledger entry is not provider
settlement evidence.

## Account identity

Use the application's scoped runtime connection. The subject needs a
[billing profile bound to the legal seller](billing-profiles.md). A provider
connection, inherited credentials and provider customer IDs are not account
keys. A balance belongs to one application, seller, subject type, subject ID
and denomination. Configure each account explicitly. Repeating configuration
is safe; changing precision under a seller's existing denomination is rejected.

| Denomination | Business name | Precision | Journal unit |
| --- | --- | --- | --- |
| `ledger.Currency` | Three uppercase letters | 0-6, matching the catalog exponent | `MONEY_EUR` |
| `ledger.ServiceUnit` | Uppercase letter then up to 26 uppercase letters, digits or underscores | 0-18 | `UNIT_COMPUTE` |

Currency codes and precision come from trusted configuration, not a currency
registry or the provider. A service called EUR remains separate from money.
The namespaced journal partition must be empty when opened. Existing ledger
partitions are not imported. Use `LedgerPartition()` to correlate entries.

## Posting within an existing transaction

```go
book := ledger.Service{App: app}
account := ledger.PrepaidAccount{
    Partition: ledger.Partition{
        ApplicationID: applicationID, MerchantID: sellerID,
        SubjectType: "workspace", SubjectID: workspaceID, Unit: "COMPUTE",
    },
    Denomination: ledger.ServiceUnit, Precision: 3,
}
if err := book.ConfigurePrepaidTx(ctx, tx, account); err != nil {
    return err
}
lotID, err := book.ApplyPrepaidTx(ctx, tx, ledger.PrepaidCommand{
    Account: account, Action: ledger.Promotional, Amount: "1.250",
    ExpiresAt: campaignDeadline, IdempotencyKey: awardKey,
    ActorType: "client", ActorID: clientID.String(),
    Reason: "Campaign award", ExternalReference: awardID,
})
if err != nil {
    return err
}
// Store lotID with the award and commit both, or roll back both.
```

For a direct debit use `ledger.Spend`, a new operation key, a positive
decimal quantity, and no expiry. Supply validated order and attempt UUIDs
when available. Do not send floats, exponents, signs or excess digits.
`Atoms` parses the quantity exactly; balances, allocations and hold results
use signed 64-bit counts of the smallest unit. A value of 1250 at precision
3 means 1.250. Overflows and insufficient funds abort the operation rather
than rounding or partially charging.

The methods without `Tx` own their transactions. Transactional mutations
use savepoints and share the profile lock with ordinary ledger postings.
Use read committed, lock multiple profiles in a consistent order, and
commit the parent only after all related writes succeed. Preserve the same
idempotency key and operation data across retries, including an absolute
expiry (normalized to PostgreSQL microseconds). Equivalent decimal strings
identify the same amount. The key is scoped to the full account; do not
reuse it for another economic event. Conflicting retries return
`ledger.ErrConflict`.

## Spend and reservation semantics

- `Promotional` lots spend first. Earliest expiry wins; no expiry sorts last.
  `Purchased` comes next, then positive `Adjusted` credits. Neither expires.
  Ties use creation time then lot UUID. Adjustments are not cash refunds.
- `PrepaidBalanceTx` returns spendable, unreserved lots. Expiry is evaluated
  against database time after locking, not a background sweep. The journal
  keeps expired credits for audit, so the raw customer projection is **not**
  spend authorization.
- `ApplyPrepaidHoldTx` accepts a `PrepaidHoldCommand` with that account and
  the existing reserve, release or capture action. Reserve and capture accept
  decimal amounts; release has no amount. Supply TTL and optional order and
  attempt only at reserve. Starting with migration 00034, a valid hold pins
  promotional lots past their expiry. Capture consumes the reserved prefix even if a newer
  promotion arrives. Release and hold expiry undo the reservation, not the
  credit's original expiry. Never submit both a capture and a direct spend
  for the same charge.
- `PrepaidAllocationsTx` reads the ordered source lot IDs and quantities for
  the returned spend entry, hold ID or capture charge ID. Entries, lot
  allocations, projection, ledger event and outbox commit together.
- The service takes one account, not a destination or exchange rate.
  It cannot cash out, convert, transfer, pool accounts, go negative or
  fall back to another unit. Do not use generic journal postings to
  manipulate managed balances.

## Deployment and verification

Reapply runtime grants after migration. Downgrade before enrolling accounts
is supported. Once configured, rollback is deliberately blocked: dropping
allocations could expose expired or already spent value. Retain the schema
and stop new callers, or restore a consistent pre-enrollment backup.

Run `go test -race ./internal/ledger -count=1` with disposable owner and
restricted runtime URLs. The [released SDK regression](billing-profiles.md#released-client-regression)
covers unchanged profile update and checkout after upgrade and separately
checks explicit opt-in denials.
