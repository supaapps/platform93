# Billing orders

Orders record approved terms. Creating an order does **not** create a
checkout, reserve funds, charge a provider, issue an invoice or grant access.
Only the direct strategy is recorded. Strategy selection and initiating
collection against a backend-created order are not available.

## Backend API

Use an application machine token with `billing/write` to create orders or
`billing/read` to read them under `/v1/applications/{application_id}/billing/orders`.
The corresponding `/v1/control/applications/{application_id}/billing/orders`
routes use existing Platform application permissions. Creation requires an
owner or administrator. Application users cannot supply order prices; they
continue to initiate allowed purchases through the existing checkout endpoint.

POST requires an `Idempotency-Key` (8–255 characters) and a subject with a
[bound seller](billing-profiles.md). For example:

```json
{
  "merchant_id": "018fc001-1111-7000-8000-000000000001",
  "subject_type": "workspace",
  "subject_id": "018fc001-1111-7000-8000-000000000002",
  "currency": "EUR",
  "total_minor": 2500,
  "external_reference": "purchase-A",
  "lines": [
    {
      "description": "Support",
      "quantity": 2,
      "unit": "hour",
      "unit_amount_minor": 1250,
      "currency_exponent": 2,
      "tax_behavior": "inclusive",
      "invoice_line_reference": "invoice-A-line-1"
    }
  ]
}
```

For catalog lines, send both `product_id` and `price_id` instead of description,
unit amount, exponent and tax behavior. The server resolves active catalog
terms within the application. Provide quantity and unit on every line. Up to
100 lines can share one currency and exponent. The submitted total must match
the sum of quantity times unit amount, before any provider-calculated tax.
Use the returned order and line IDs for correlation. An optional invoice line
reference is an opaque backend reference, not evidence of settlement.

Retries with the same application, caller, key and payload return the existing
order. Conflicting reuse returns 409. GET by appending `/{order_id}`, or GET
the collection in descending ID order with `limit` (1–100, default 50) and
the previous page's `next_cursor` as `cursor`. The read model excludes private
customer data, request keys and provider payloads.

| Machine client | Create | Get | List |
| --- | --- | --- | --- |
| Go | `CreateBillingOrder(ctx, input, key)` | `GetBillingOrder(ctx, id)` | `ListBillingOrders(ctx, cursor, limit)` |
| TypeScript | `createBillingOrder(input, key)` | `getBillingOrder(id)` | `listBillingOrders({ cursor, limit })` |

## Checkout and outcomes

Migration 00025 leaves older sessions unlinked. New sessions and their
orders commit together before provider calls. No additional checkout fields,
permissions, provider metadata or webhook contracts are required. Unbound
profiles retain the organization and application seller snapshot; no merchant
is invented. A definitive failure can be retried under the same key with the
original terms and unchanged policy. Ambiguous attempts use existing checkout
recovery. Without a key, separate checkout requests remain separate purchases.

Checkout session IDs are attempt IDs. A paid checkout or successful intent
can establish settlement. The first successful attempt wins; a different
intent cannot replace it. A one-time grant's source is the checkout ID; a
subscription grant's source is the subscription ID. Fulfillment and settlement
are independent, and the order is completed only when both are recorded.
Subscription renewals remain governed by the subscription lifecycle.

For order-related [journal entries](billing-ledger.md) use
`billingorder.Post` in the caller's scoped transaction. It validates the
partition and optional attempt before invoking the ledger. A reservation is
not settlement. Legacy journal references remain valid without an order.
No historical records are backfilled.
