# Business postpaid approval

Migration 00026 grants no credit and changes no checkout defaults. Apply the
normal runtime grants after migration. An installation or organization owner
or administrator can manage **Postpaid billing** for an existing business
customer bound to a legal seller. Neither customer identity, a payment method,
a provider connection, nor a ledger balance constitutes approval.

## Admin workflow

Use the customer editor or the generated control operations
`getPostpaidPolicy` and `updatePostpaidPolicy` (GET and PUT) at:

```text
/v1/control/applications/{application_id}/billing/customers/{subject_type}/{subject_id}/postpaid
```

A profile without policy returns `{"version":0,"approved":false}`. A missing
profile returns 404. The policy version is independent of the customer version.
Read it before each write. Approval or replacement requires complete terms:

```json
{
  "version": 0,
  "approved": true,
  "reason": "Business account reviewed",
  "terms": {
    "currency": "EUR",
    "limit_mode": "limited",
    "credit_limit_minor": 250000,
    "invoice_cycle": "monthly",
    "payment_terms_days": 30
  }
}
```

- Supply an uppercase ISO currency, weekly or monthly invoice cycle, and
  explicit payment terms in days (0 to 365). Zero days means due immediately.
- A limited approval requires a nonnegative integer ceiling in minor units.
  Zero blocks all new spending. Unlimited requires `"limit_mode":"unlimited"`
  and no amount. It is an audited decision, never a default.
- Suspension defaults to disabled. To enable it, supply
  `"suspension_enabled":true` and `grace_period_days` (0 to 365). Zero means
  no grace. Omit grace when disabled. The policy does not issue invoices,
  provide consumer financing, or apply fees or interest.
- Revoke with the current version, for example
  `{"version":1,"approved":false,"reason":"Review ended"}`. Last terms remain
  visible but inactive. Revoke before changing a business to an individual.

Successful writes return 204 and commit a `billing.postpaid.updated` audit
record with the administrator, profile, reason and before/after snapshots.
A stale or repeated write returns 409 without a second change. Reload to
resolve a conflict. Do not put sensitive data in reasons.

Approval does not select a strategy. Separately permit postpaid in the
[account's payment options](billing-profiles.md#payment-options). A postpaid
default blocks legacy direct checkout; neither revocation nor a limit reduction
silently switches it back. Postpaid choice requires an explicit application
allowlist, account permission, approval and invoice readiness.

## Order integration contract

Existing local holds do not create or enforce approval, and a successful
policy check is not a reservation. The order service must:

1. Authorize the caller and resolve the selected strategy and any existing
   idempotent result. Begin a scoped READ COMMITTED transaction.
2. Call `postpaid.CheckSpendTx(ctx, tx, partition, amount, billingCheck)`.
   It locks the billing profile, checks active subject, business identity,
   seller, permitted strategy, approval and currency. A required trusted
   `BillingCheck` must verify invoicing readiness, current suspension including
   the configured grace period, and other eligibility in the same transaction.
   Return an error if eligibility cannot be established. A nil check fails closed.
3. On success, snapshot the returned policy version and terms with the order
   and reserve the full amount **in that transaction** before releasing the
   lock. Roll back on failure. Never split strategies, infer a credit grant,
   or treat `postpaid_available` as proof of approval.

Exposure sums the positive balances of `postpaid_reserved` (excluding expired
managed holds), `postpaid_receivable` (uninvoiced) and `postpaid_invoiced`
(unpaid invoices) for the application, merchant, subject and currency.
With a 5000 limit and 250 held, 750 uninvoiced and 1200 unpaid, 2800 remains.
New finite spend must fit including all three buckets. An administrator
can lower the ceiling below exposure; existing holds and debt remain intact.
Outstanding exposure blocks moving to another currency. Unlimited skips only
the ceiling comparison. No policy change posts a ledger entry.

## Settlement and billing runs

Apply migration 00033 and refresh runtime grants. The invoicing adapter calls
`postpaid.SetReadinessTx(ctx, tx, partition, ready, oldestUnpaidDueAt)` in a
scoped transaction. Supply nil when no invoice is unpaid. Publish changes
under the profile lock with invoice issuance and payment allocation. Move
invoiced principal from receivable to invoiced, never add it to both; reduce
invoiced as payments clear. Disable readiness when invoicing cannot be
confirmed. Missing readiness fails closed. When suspension is enabled, new
spend and capture stop at the earliest unpaid due time plus grace.
For an inclusive calendar due date, pass midnight UTC at the start of
the following day, not the start of the due date. Revoking approval
blocks new spending independently of the adapter timestamp; it does not
clear restrictions attached to existing unpaid invoice lines.

### Overdue access

Apply migration 00045 and refresh runtime grants. Matched invoices with
settlement lines contribute directly to the check. For older encrypted
imports, load their settlement status to initialize those lines before
enabling enforcement. Use the adapter timestamp for obligations outside
this projection; a stale adapter timestamp can independently block spending.

An open invoice becomes overdue at midnight UTC after its inclusive due date.
Grace is measured in 24-hour days from that instant, not from a reminder,
payment or retry. Missing due dates, review documents and closed lines do
not restrict access. With suspension enabled, both limited and unlimited
accounts stop new postpaid spend and capture at the cutoff. No card or
alternate strategy is tried. The check is per seller, profile and currency.

User and service entitlement reads omit only system grants sourced from
the affected outstanding order lines. Manual grants, independent purchases
and the admin grant journal are unchanged. Settlement, credit or waiver
restores each cleared line immediately, subject to normal expiry and
revocation. Other overdue invoices can still block new spend. A reversal
reopens the original deadline.

The policy GET includes `exposure` when terms exist. Amounts are decimal
strings in minor units of the policy currency. Total is reserved (excluding
expired holds), uninvoiced and invoiced principal. Remaining capacity is
clamped to zero and omitted for unlimited credit; it is not authorization.
Gross overdue is shown separately, not added to principal. `restricted`
reports overdue enforcement, not approval or adapter readiness.

### Order operations

Machine clients with `billing/write` call
`POST /v1/applications/{application_id}/billing/orders/{order_id}/postpaid`
with `{"action":"reserve","attempt_id":"<uuid>"}`. Use a fresh attempt ID
per approval and the same ID and client for retries and closure.

- Use `purchase` instead to charge and fulfill immediately.
- A reservation holds the entire order for 15 minutes. Use `capture` once
  for the full amount, or supply a smaller positive `amount_minor` for one
  custom service line only. The remainder is released, not collectible.
  Catalog lines require full capture. A recurring grant covers one interval,
  not automatic renewal. A failed grant rolls back settlement.
- Use `release` to cancel, including after revocation. Changed approval terms
  require release and fresh approval. Run the normal hold expiry worker.
  An operation replay returns its original receipt, not a renewed hold.
  Only after terminal denial, release or expiry may a new approved attempt
  explicitly name the old `previous_id`. No automatic fallback occurs.

Read the tenant-scoped `billing_postpaid_services` view for fulfilled charges.
Use `charge_id` as the unique invoice allocation key, `amount_minor` as the
actual delivered amount, `approval` for terms and `snapshot_id` to resolve
immutable lines and identity. The view is historical, not an uninvoiced
queue: exclude already allocated or compensated charges in the billing run.
This operation does not issue invoices or contact a card provider.

Run the [published SDK regression](billing-profiles.md#released-client-regression)
and `go test ./internal/httpapi -run 'TestPostpaid|TestBillingCustomerPublishedSDKDenial' -count=1`
against disposable PostgreSQL with the non-owner runtime role.
