# External invoice originals and credit notes

Accounting issues the documents and remains the archive. Platform93 attaches an
original or a protected reference to a [finalized billing run](billing-runs.md).
It does not issue invoice numbers, calculate tax, determine document compliance,
take payments or change payment terms.

## Import

An authorized control administrator can POST to
`/v1/control/applications/{application_id}/billing/external-invoices`. Use the
run's merchant, profile and line IDs, not customer details from the current
workspace owner. Example for one tax-exclusive service:

```json
{
  "run_id": "01900000-0000-7000-8000-000000000001",
  "profile_id": "01900000-0000-7000-8000-000000000002",
  "merchant_id": "01900000-0000-7000-8000-000000000003",
  "source": "accounting",
  "external_id": "record-42",
  "number": "INV-42",
  "kind": "invoice",
  "issued_on": "2026-03-01",
  "due_on": "2026-03-31",
  "currency": "EUR",
  "net_minor": 2000,
  "tax_minor": 200,
  "gross_minor": 2200,
  "lines": [{
    "line_id": "01900000-0000-7000-8000-000000000004:01900000-0000-7000-8000-000000000005",
    "external_line_id": "item-1",
    "net_minor": 2000,
    "tax_minor": 200,
    "gross_minor": 2200
  }],
  "format": "reference",
  "reference": "https://archive.example.test/records/42"
}
```

For `pdf`, `zugferd` (PDF container) or `xrechnung` (UTF-8 XML) replace
`reference` with `content_base64` holding the exact original bytes. Maximum
8 MiB decoded, 12 MiB JSON request. Container checks are not authenticity,
schema or malware checks. Do not treat files as trusted content. No object
storage is needed. A reference must use HTTPS without user information.
Use a stable access-controlled location, not a public URL. Platform93 does not
contact the archive, follow a redirect or verify the remote contents.

## Reconciliation

- A document covers 1 to 1,000 whole lines from one run. Multiple documents
  can cover separate lines of one order. Partial amounts on one line are not
  automatically allocated. Each external line ID must be unique in its document.
- Both header and line amounts are signed integers in currency minor units.
  The importer checks sums, currency and reported amounts against the frozen
  run. Exclusive lines match net; inclusive lines match gross. Unspecified
  tax behavior with nonzero tax requires review.
- HTTP 200 returns the local ID, status, discrepancies and original order,
  order line, charge and snapshot links. Check the status: `review` retains
  evidence but claims **no** lines. Resolve differences in accounting. A
  replacement invoice can link a reviewed invoice on that run via `corrects_id`
  using a new external ID and number. The reviewed invoice retains its number:
  reusing it returns 409 even with `corrects_id`. Existing documents are never edited.
- `matched` moves only the matched service amounts from uninvoiced to invoiced.
  No external tax amount increases exposure. A prior waiver or insufficient
  remaining balance prevents automatic classification. A subsequent waiver
  reclassifies the invoiced portion as part of the ledger correction.
- For a credit note, use `kind: credit_note`, a new external ID and number,
  negative totals and `corrects_id` set to the matched local invoice ID.
  Use original run lines for invoice adjustments or negative lines from a
  later correction run for an already corrected service. To document an
  invoice waiver, supply its `waiver_id` so it is not deducted twice. See
  [invoice settlement](invoice-settlement.md) for allocation and reversal rules.
- Retry the same import to retrieve the same result. IDs are unique per
  application, merchant and source. Numbers are unique per document kind in
  that scope. Conflicting reuse or overlapping matched lines returns 409.
  Unavailable or unrelated records return 404.

## Retrieve

For application users use [customer invoice history](invoice-history.md)
and private, short-lived download grants. The following routes are for
control administrators only.

GET `/{invoice_id}` relative to the import endpoint returns the record without
the attachment. GET `/{invoice_id}/original` returns the private attachment or
a JSON object with `reference`. SHA-256 covers the uploaded bytes or the UTF-8
reference itself. Access requires the same administrator authorization as
import. Keep downloads private and do not log document bodies or references.

The database holds encrypted copies. Erasing a profile removes the readable
copies and run exports but retains the allocation and deduplication records.
Retrying against the erased profile or run returns 404, not the original
result. On another valid run in the same scope, reusing the erased document's
external ID or its number for the same kind returns 409.
Workspace ownership changes do not replace the historical billing snapshot.
