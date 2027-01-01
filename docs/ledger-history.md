# Ledger history and reconciliation

## Read a statement

Use an application machine token with the existing `billing/read` permission.
This read does not create profiles or require the live profile to still exist.

```http
GET /v1/applications/{application_id}/subjects/{subject_type}/{subject_id}/billing/ledger?merchant_id={merchant_id}&unit=EUR&limit=50
```

The seller and subject (`user` or `workspace`) are mandatory. Optional filters
are exact and cumulative: `unit`, `kind`, `entry_id`, `order_id`, `attempt_id`
and `external_reference`. Use the latter for a payment processor reference
recorded by the caller. An attempt is a correlation ID, not necessarily a
provider payment. Never infer payment links from similar amounts or timestamps.
Entries predating orders omit unknown IDs. Follow `original_id` using
`entry_id` to inspect a compensated posting.

Read `items` newest first. Repeat the same query with `cursor` set to the last
response's `next_cursor` until it is null. The default limit is 50 (1–100).
Each request reads a consistent snapshot; subsequent requests can see newer
balances. A cursor is a position, not authorization.

`totals` contains current balances by unit, independent of entry filters and
page boundaries. All amounts are exact integer strings in the [ledger's
smallest units](billing-ledger.md). Do not combine units or convert to floating
point. For prepaid, `available` is the customer account, `reserved` is held,
and `posted` is their sum: a hold does not settle a charge. The three
`postpaid_*` fields use the separate postpaid accounts and are signed balances,
not a credit authorization. `accounts` exposes each individual projection,
including revenue and receivables. Empty history returns empty arrays.

Internal `invoice_transfer` entries move amounts between `postpaid_receivable`
and `postpaid_invoiced`. They affect account totals and reconciliation but are
omitted from `items`, so summing visible entries cannot reconstruct that split.
They still emit `billing.ledger.posted` with only `entry_id` in the event data.
Looking up that ID in history returns no item, not a second charge.

## Check projections

Run this one-shot job with the restricted runtime database URL in
`PLATFORM93_DATABASE_URL`, once per application, manually or from a scheduler:

```sh
platform93 ledger-check "$APPLICATION_ID"
```

The job reads one repeatable-read, read-only snapshot. For each seller,
subject, unit and account it compares both legs of every entry with the
projection, including missing or unexpected zero rows. It separately checks
reserved accounts against reservations net of releases. Activity on a
discrepancy is signed by account and split by posting kind, including charges,
payments, original payment refunds and postpaid waivers. A reversal of a
reservation is labeled `release`. This checks the journal, not provider state
or expiration scheduling.

A clean check exits zero with empty stdout. Each discrepancy produces one
JSON line on stdout; a null projected or replayed amount denotes a missing
row. The command exits nonzero on drift or execution failure. Keep the report
restricted to authorized administrators. Investigate before taking corrective
action: the job never writes balances, events or compensations.
