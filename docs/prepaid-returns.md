# Prepaid refunds and disputes

Only a settled [recharge](prepaid-funding.md) can return purchased credit.
Use the existing control administrator endpoint
`POST /v1/control/applications/{application_id}/billing/payments/{payment_id}/refunds`.
Use the payment ID on the settled attempt, not a consumption payment, an
order reference, an account number or a checkout session ID. Send an
`Idempotency-Key` for retries. For example, `{"amount_minor":200}` returns
200 minor units of the original payment currency. Omitting the amount
requests the remaining refundable payment. There is no payout destination.

The server checks the original PaymentIntent, seller-bound lot and payment
currency. It subtracts open claims and completed returns from the amount
received. A partial return holds the proportional lot quantity, rounding
fractional atoms up and limiting the last return to the remaining atoms.
For example, 200 of 1,000 minor units returns 250 of 1,250 atoms. If the
original lot cannot cover the request, the provider is not called. Neither
other purchases nor promotional or adjusted lots can make up a shortfall.

## Recovery and review

The payment and billing profile are locked while reserving credit. The
reservation commits before provider I/O. Signed callbacks, synchronous
responses and provider reconciliation share the same transition logic.
The provider connection scopes every intent, charge, refund and dispute ID.
Metadata correlates a pending request, never selects a payment.

Inspect `billing_prepaid_returns` under the application's database scope:

- `held`: unavailable to spend. A pending refund or open dispute is not a
  posted refund. After a timeout retry as the same administrator on the same
  payment path with the original key and payload. Within 23 hours of the
  reservation this can repeat the provider POST with its original key.
  After that an unacknowledged request only lists refunds for the original
  PaymentIntent on its provider connection. Never switch keys to recover
  a timeout: that would request a new refund.
- `posted`: a successful refund or lost dispute allocated its debit only to
  the original lot. Its journal entry links to the case via `return_id`
  (or the case points to an imported debit via `legacy_entry_id`).
- `released`: a failed or canceled refund or won dispute releases the hold.
  If already posted, an exact reversal links to the debit via `original_id`.
  Delayed nonterminal updates cannot reopen it.
- `review`: an external claim exceeds available principal, overlaps spent
  or reserved credit, or requires historical investigation. This blocks
  spending and capture for the same seller, subject and unit, including
  new credits. Releasing a reservation does not clear review. Inspect the
  original order, provider status and lot allocations. Do not retry the
  refund, grant replacement credit or edit the ledger. A confirmed provider
  reversal clears the affected claim. Unresolved losses stay under review;
  there is no automatic debt collection or manual override.

The read-only retry requires a complete list (at most ten pages of 100),
one matching request key, matching local payment metadata, amount, currency
and a recognized status. No match, ambiguous results, incomplete pagination
or a provider error leave the reservation in place. A lookup failure returns
502; retry later or investigate with the provider. Neither elapsed time nor
absence from a list proves rejection. There is no expiry job.

For a known provider object, verify its status and replay the signed event
or run `POST /v1/control/applications/{application_id}/billing/providers/{provider_id}/reconciliation-runs`.
Only a failed or canceled refund or a dispute reported as `won`,
`warning_closed` or `prevented` clears review. If the provider confirms a
final loss, escalate for accounting investigation; this API cannot write it
off. Adding credit or rerunning reconciliation cannot override that decision.

Migration 00034 quarantines active historical returns rather than inventing
debits. Stock prepaid accounts rejected generic payment compensations.
For imported successful refunds or lost disputes the upgrade recognizes
only a unique, unreversed debit with the exact provider reference, partition,
order, attempt and proportional atoms already allocated to the purchased lot.
A cash entry alone is not proof of credit removal. Reconcile existing records
before enabling refunds. Downgrade refuses to discard return history.

## Accounting export

Use a scoped, read-only transaction. Export the security-invoker view
`prepaid_accounting` in posting order, filtered by `application_id`.
Use `entry_id` as the export key. The view excludes holds and releases of
unposted claims. It emits one row per economic ledger movement, even when
a spend consumes several lots. Follow `billing_prepaid_allocations` separately
for consumption detail. Do not join allocations into cash totals.

```sql
SELECT merchant_id, unit, currency, category, sum(atoms), sum(cash_minor)
FROM prepaid_accounting
WHERE application_id = $1
GROUP BY merchant_id, unit, currency, category;
```

Funding is positive cash. Consumption and adjustments affect atoms only.
Original-payment refunds and chargebacks are negative cash; their reversals
are positive. Do not add these amounts to the same provider transactions
again. Compare open review cases to the provider separately: disputed cash
that could not be posted against the lot is not a settled ledger movement.
The [projection check](ledger-history.md) uses the same categories. Journal
balances report posted principal; use credit history for spendable amounts
after expiry, pending returns and review holds.
