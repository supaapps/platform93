# Prepaid funding

Migration 00032 leaves existing products and checkout requests unchanged.
To sell credit, create a **new** product with a `credit_balance` object:

```json
{"key":"call-pack","name":"Call pack","status":"active",
 "credit_balance":{"denomination":"service","unit":"CALLS","precision":2,"amount":"12.50"}}
```

The positive decimal string is the lot quantity (1,250 atoms here), not
the Stripe charge. Use a positive one-time price without promotion codes.
For money, use `currency` and a three-letter currency unit. Precision must
match the ledger unit. Issue another product to change funding terms.

## Customer checkout

Use an application user token and POST to
`/v1/applications/{application_id}/billing/recharges` with an
`Idempotency-Key`, the usual checkout fields (price ID, success and cancel
URIs, optionally a workspace subject) and an `external_reference` unique
to this subject's recharge. The buyer needs a seller-bound billing profile
permitting prepaid use and the usual workspace billing authority if applicable.
Retry the same request with the same key after a transport failure.

This is a distinct, customer-initiated Stripe order. Never route a declined
purchase here, split a payment, or resume a purchase after funding. The
customer must explicitly start a new purchase attempt. Ordinary checkout
and backend order creation cannot sell funding products.

## Reconciliation

Checkout completion can identify the PaymentIntent but cannot grant credit,
even when the session says paid. A signed successful PaymentIntent or
authenticated provider reconciliation must confirm automatic capture,
the customer, currency, full payment and original external reference.
The checkout metadata or previously linked intent identifies the attempt.
Failed, pending and manually captured payments do not fund the account.

The order snapshot freezes the line's `credit_balance`. Payment normalization,
the purchased lot and order fulfillment commit together. Retry failed
processing with the same provider event, not an adjustment. Duplicate
deliveries cannot create another lot. [Refunds and disputes](prepaid-returns.md)
reconcile against the original lot, never by creating a second purchase.

For [order reads](billing-orders.md), separate `purpose: recharge` from
`purchase`. Match the external reference, settled attempt's payment IDs and
`fulfillment_source_id` (the purchased lot's journal entry). A later spend
allocates existing credit to a different order; do not treat it as another
collection of the recharge price. No catalog entitlement is issued.

## Audited credits

POST to `/v1/applications/{application_id}/billing/balance-adjustments`
with an application machine token scoped to `billing/adjust`, or use
`/v1/control/applications/{application_id}/billing/balance-adjustments`
as an authorized Platform billing administrator. Application users cannot
self-credit. Send an `Idempotency-Key` and these fields:

- `merchant_id`, `subject_type` and `subject_id` matching the billing profile.
- `credit_balance` in the same format as above.
- `source`: `adjusted` or `promotional`. Only promotional lots accept a future `expires_at`.
- A nonblank `reason` and `external_reference`.

The returned `entry_id` identifies both the journal entry and its audit
record. Adjustments cannot impersonate a purchased lot.
