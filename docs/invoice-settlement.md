# Invoice settlement

Settlement reconciles [externally issued invoices](external-invoices.md).
It does not initiate a payment, issue a document, determine tax, or change
the customer's payment strategy. Submit only confirmed payments, not pending
bank transactions or authorizations.

## Control and accounting APIs

Use GET for current status and POST for a movement at either endpoint:

- `/v1/control/applications/{application_id}/billing/external-invoices/{invoice_id}/settlements`
  requires billing administrator access. Every manual movement needs a reason.
- `/v1/applications/{application_id}/billing/external-invoices/{invoice_id}/settlements`
  requires a machine token with `billing:settlements:sync` for the application.
  It permits payments and reversal of that client's own payments, never waivers.
  Ordinary billing read/write scopes are insufficient.

Use the local invoice UUID. A manual payment example:

```json
{
  "kind": "payment",
  "source": "accounting",
  "reference": "bank-record-17",
  "currency": "EUR",
  "amount_minor": 1100,
  "reason": "Matched to the bank statement"
}
```

Source and currency must match the invoice. The reference identifies one
movement per application, merchant and accounting source, not a delivery
attempt. A successful POST returns the settlement ID and the **current**
invoice status. Retry unchanged after lost responses; even after reversal,
a retry cannot restore the old payment. Use a new reference for the replacement.

An unknown invoice returns 404. A missing original settlement, stale or
conflicting allocation, duplicate reference with different terms, or excess
amount returns 409. Retry out-of-order records after their prerequisite is
committed. Invalid currency, missing reason or invalid amount returns 422.
No failed request reserves a reference or posts a movement.

For a full or partial waiver use `kind: waiver` and `confirm_waiver: true`.
For a correction use `kind: reversal`, a fresh reference, `reverses_id` set to
the prior settlement ID, and its exact original amount. Reverse the whole
payment or waiver and submit a replacement if needed. A waiver already
documented by a credit note cannot be reversed this way. The journal stores
the actor, time, encrypted reason and reference, original link and exact line
allocations. No customer data or free-form reason is copied to ledger history.

## Accounting corrections

Import credit notes through the existing control invoice import. Supply the
same source, seller, profile and currency, negative line and header amounts,
a new accounting ID and number, and the original invoice's ID in `corrects_id`.

- On the original positive run, a standalone credit reduces only the open
  gross amount on the named invoice lines. A note documenting a prior
  settlement waiver must include `waiver_id` (the waiver settlement ID) and
  match its exact gross line split. It records evidence, not another release.
  The note appears as `credited` in history but adds no settlement parts or
  ledger posting. A fully waived invoice stays `waived`; the amount remains
  in `waived_minor`, not both columns.
- A negative service correction run has already released exposure via the
  original ledger correction. Importing its note is evidence only. A service
  waiver counts as waived; a reversed service counts as credited. Reverse
  conflicting invoice settlements before correcting the underlying service.

The profile lock serializes postings and corrections. Gross payments and
waivers consume open lines in order-line UUID order. Each allocation releases
a proportional share of the remaining service exposure, rounded down in minor
units. The final allocation consumes the remainder. For example, a gross
2,200 invoice backed by 2,000 of service exposure releases 1,000 on a payment
of 1,100. Reversal restores the exact original split, including zero-exposure
rounding portions. A waiver posts a compensating entry, not a payment.

## Status contract

The security-invoker SQL view `invoice_settlement_status` has exactly one row
per external invoice (credit-note documents are not invoices):

```sql
SELECT application_id, invoice_id, status, open_minor, paid_minor,
       credited_minor, waived_minor
FROM invoice_settlement_status
WHERE application_id = $1 AND invoice_id = $2;
```

IDs are UUIDs, status is text and the four amount columns are bigint in the
invoice currency. The API also returns `currency` and, on POST, `settlement_id`.
For a reconciled invoice the four nonnegative amounts sum to the original
gross. Review rows have no allocatable amount. For older encrypted documents
without projection data, the first authorized settlement GET or POST or
[history page](invoice-history.md) containing the invoice restores gross
amounts and due dates. Settlement GET takes the same exclusive profile lock
as POST, even when no restoration is needed. Use a writable database and
avoid tight polling: reads can delay other settlements for that profile.
Until restoration the SQL row reports
`review` with zero amounts, not an estimated balance.

Status precedence: `review` for unmatched or uninitialized records; at zero
open, `waived` if any waiver, otherwise `credited` if any credit, otherwise
`paid`. For positive open amounts, `overdue` applies after the due date ends
in UTC, followed by `partially_paid` for a positive payment, otherwise `open`.
A missing due date never ages into overdue.

The signed outbox event `billing.invoice.status_changed` carries only
`invoice_id` and `status` in its data. It is a snapshot, not a transition:
two distinct payments may both emit `partially_paid`. Replaying an accepted
payment or restoring lines on GET emits nothing. Read the projection for
current amounts or date-driven changes.

the overdue worker publishes the first date-driven overdue status if not
already announced. Read the projection for current amounts and access.

On startup and every minute the worker checks up to 100 pending invoices.
The signed `billing.invoice.overdue` event (1.0) carries only `invoice_id`
and `stage`. Route `reminder` to the appropriate notification channel; it
is emitted once per overdue invoice even when suspension is disabled.
`restricted` and `restored` describe observed changes for this invoice,
not the whole account. Changes between sweeps can coalesce. Workers never
collect funds or mutate grants. Deduplicate deliveries by event ID; never
use event arrival order as a ledger. See [overdue access](postpaid-policy.md#overdue-access).

Migration 00042 refuses to roll back a nonempty settlement journal. Otherwise
downgrade removes the projection and platform event definition, not previously
queued events. Account for pending deliveries before downgrading.
