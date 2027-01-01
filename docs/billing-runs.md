# Billing runs

A billing run is a **NOT AN INVOICE** report for a downstream billing system.
It does not issue documents or invoice numbers, calculate final taxes, move
balances, change payment readiness, or collect money. Finalization means the
included entries have been allocated for export, not that an invoice was issued.

## Control API

Use an organization or installation administrator authorized for the
application. Ordinary application users and machine clients cannot export
reports. All paths below are under
`/v1/control/applications/{application_id}/billing`.

1. Read `merchant_id` and `profile_id` from `GET /customers/{subject_type}/{subject_id}`.
2. Send the filter below to `POST /runs/preview`. The response contains an
   `items` array of reports. Each distinct historical seller/customer snapshot
   and currency precision gets a separate report. Empty means nothing is due.
3. Review each report and send its returned `filter` to
   `POST /runs/{run_id}/finalize`. Success and identical retries return 204.
   A 409 means the group changed or an overlapping run claimed its entries.
   Preview again; do not silently approve the replacement group.
4. Save the ID. Download `GET /runs/{run_id}?format=json` (default) or
   `?format=csv`. These return the original bytes, not a new calculation.
   Restrict copies of these files as billing data.

```json
{
  "merchant_id": "01900000-0000-7000-8000-000000000001",
  "profile_id": "01900000-0000-7000-8000-000000000002",
  "currency": "EUR",
  "start": "2026-03-01",
  "end": "2026-04-01",
  "timezone": "Europe/Berlin"
}
```

Dates are local calendar boundaries in the supplied IANA timezone (UTC by
default). The start is included and the end excluded. The report records both
the timezone and resolved UTC instants; daylight saving changes are not fixed
24-hour increments. An entry belongs to the period of its ledger posting.
Service start/end dates describe the work and do not determine inclusion.

## Reconciliation

Only fulfilled postpaid services, including unlimited accounts and custom
orders, enter the selection. Direct payments, prepaid funding or consumption,
holds and free grants are not sources. A waiver before allocation cancels the
service. A later waiver or reversal reports the difference from the last
exported state, with a new entry ID and a link to the previous run. A service
posted late belongs to its posting period. For delayed commits, preview the
original period again to obtain only remaining entries.

The run ID identifies the reviewed content and filter. A line ID combines
ledger entry ID and immutable order line ID. A single ledger entry allocates
all its lines together. Finalization locks the profile, rechecks the preview,
stores encrypted files, claims entries and queues one `billing.run.ready`
event in the same transaction. The standard signed webhook includes only
`run_id` in the event data. Verify the signature and deduplicate deliveries;
the ID is not a download credential. Profile erasure removes both file bodies
while retaining allocation records.

Amounts are integers in minor units. The signed `amount_minor` is authoritative;
`total_minor` is a decimal integer string so totals cannot overflow. The order
line records original quantity, unit price, currency exponent, tax behavior
and any service dates and references. Current order snapshots price lines
net of discounts and do not itemize separate discounts, so `discount_minor`
is zero. A partial capture is an adjustment, not a discount. Cumulative
proportional shares are rounded half up in snapshot order, then differenced;
zero allocations are omitted. For a negative correction the whole signed
amount is an adjustment; original line details are for tracing only.

Customer tax identifiers are masked. CSV prefixes potentially executable text
with an apostrophe. Use JSON for exact references and descriptions; use a
lossless integer parser for values outside the safe JavaScript integer range.
