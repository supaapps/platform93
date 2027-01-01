# Prepaid credit operations

Use the Go, TypeScript, PHP or Python machine client with application `billing/write`.
Authorize the business operation in your backend. Neither an application user
token nor a Platform administrator credential can perform these debits.

POST to `/v1/applications/{application_id}/billing/credits/{operation}` with
a reason, external_reference and an Idempotency-Key (8-255 characters).
Use a distinct key per operation. Successful receipts are scoped to application
and client. Retry with identical fields, including decimal spelling; conflicting
reuse returns 409. The receipt is historical, not a live reservation check.
Only the reserving machine client can settle its hold.

| Operation | Go | TypeScript / PHP | Python | Extra fields |
| --- | --- | --- | --- | --- |
| consume | ConsumeCredits | consumeCredits | consume_credits | none |
| reserve | ReserveCredits | reserveCredits | reserve_credits | ttl_seconds (1-86400) |
| capture | CaptureCredits | captureCredits | capture_credits | hold_id |
| release | ReleaseCredits | releaseCredits | release_credits | hold_id |

Choose one target:

- **Money:** supply only an `order_id` for a backend-created [prepaid order](billing-orders.md).
  The router reads seller, subject, amount and precision from the immutable
  order. Active holds block competing collection. Capture settles the full
  total, never part of it. Order reads show a held attempt as `pending`,
  then `charged`, `released` or `expired` under the same attempt ID.
  Only capture settles a reservation. The endpoint
  cannot change strategy or replace a denied attempt.
- **Service:** supply a `service` account and a positive decimal string
  `amount` except on release. The account must already be configured with
  the named precision. Prepaid must be the current default or an allowed
  choice for the subject and application. Capture up to the held amount once.
  A partial capture releases the rest. Never use service credits to settle
  a monetary order.

```ts
const service = { merchant_id, subject_type: "workspace" as const,
  subject_id, unit: "COMPUTE", precision: 0 };
const common = { service, external_reference: jobID, reason: "Compute job" };
const hold = await client.reserveCredits(
  { ...common, amount: "500", ttl_seconds: 300 }, jobID + ":reserve");
const receipt = await client.captureCredits(
  { ...common, amount: "320", hold_id: hold.hold_id }, jobID + ":capture");
// consumed = "320", released = "180"
```

```go
receipt, err := machine.ConsumeCredits(ctx, client.CreditOperation{
    OrderID: order.ID, Reason: "Order settlement", ExternalReference: invoiceRef,
}, operationKey)
```

Insufficient available funds return 409 `insufficient_balance`. For example,
50 against 30 moves nothing, creates no hold or successful receipt, and
does not contact a payment provider. Recharge separately before retrying.
There is no automatic top-up. A reservation is not fulfillment.

[Lot allocation](prepaid-lots.md) spends promotions first, earliest expiry
first. Capture spends the pinned prefix even if a promotion expired during
the hold. Released amounts are unreserved, **not necessarily spendable**:
expired promotional value cannot be reused. A hold cannot be captured after
its own deadline. The existing expiry worker closes due holds; until then
they remain reserved. Policy changes may prevent capture; release is still
allowed while the hold is live.

## History and events

In the admin console, open Billing > Customers > Manage > Prepaid credit history.
Use **Older movements** to page back or **Refresh credits** to reload the latest
balances and first page. For machine access use Go `GetCreditHistory`,
TypeScript or PHP `getCreditHistory`, or Python `get_credit_history` with `billing/read`.
GET these suffixes under `/v1/applications/{application_id}`:

- `/subjects/{subject_type}/{subject_id}/billing/credits` for machines.
- `/me/billing/credits` for the current user.
- `/workspaces/{workspace_id}/billing/credits` for workspace billing managers.

Administrators use
`/v1/control/applications/{application_id}/billing/customers/{subject_type}/{subject_id}/credits`.
Each page includes current seller totals by namespaced unit (available,
reserved, consumed), and up to 50 journal movements. Pass `next_cursor` as
`cursor` for older entries. A capture reverses the full hold before recording
the charge; do not sum movements as consumption. Output amounts are integer
strings in atoms; divide by ten to the indicated precision. Backend audit
fields are excluded. The generic ledger remains a raw accounting projection.

- `billing.credit.low_balance`: at most once per funding cycle when a debit,
  reservation or lot expiry leaves at most one whole unit available. Each
  new credit starts another cycle.
- `billing.credit.expired`: once per promotional lot reaching its deadline
  on a bound account, including held lots. Not a forfeiture amount.

Both event contracts are version 1.0. Payloads identify the entry, merchant,
subject, unit and available atoms. Delivery uses the existing outbox; consumers
should deduplicate retries by event ID. Run the hold expiry worker for expiry
notifications. Reapply runtime grants after migration 00034. Downgrade refuses
to discard receipts, notifications or incompatible active reservations.
