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
  no grace. Omit grace when disabled. This policy does not execute suspensions,
  issue invoices, provide consumer financing, or apply fees or interest.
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
silently switches it back. The application choice allowlist does not expose
postpaid routing.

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

Exposure is the positive part of each of `postpaid_reserved` and
`postpaid_receivable` summed for the application, merchant, subject and
currency. New finite spend must fit including both buckets. An administrator
can lower the ceiling below exposure; existing holds and debt remain intact.
Outstanding exposure blocks moving to another currency. Unlimited skips only
the ceiling comparison. No policy change posts a ledger entry.

Run the [published SDK regression](billing-profiles.md#released-client-regression)
and `go test ./internal/httpapi -run 'TestPostpaid|TestBillingCustomerPublishedSDKDenial' -count=1`
against disposable PostgreSQL with the non-owner runtime role.
