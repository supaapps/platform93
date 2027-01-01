# Billing orders

Orders record approved terms. Creating an order does **not** create a
checkout, reserve funds, charge a provider, issue an invoice or grant access.
Each new order records one strategy. Existing backend-created orders support
machine-only [prepaid credit operations](credit-operations.md) and
[postpaid operations](postpaid-policy.md). For an approved one-time
payment, [custom Checkout](custom-checkout.md) creates a separate direct
order and a single payment attempt together.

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

Checkout session IDs are attempt IDs. For ordinary automatic purchases, a paid checkout or successful intent
can establish settlement. The first successful attempt wins; a different
intent cannot replace it. A one-time grant's source is the checkout ID; a
subscription grant's source is the subscription ID. Fulfillment and settlement
are independent. A settled collection-only order is completed with
`fulfillment_status: not_required`, not a synthetic entitlement grant.
Subscription renewals remain governed by the subscription lifecycle.

For [journal entries](billing-ledger.md) a reservation is not settlement.
Legacy journal references remain valid without an order. No historical
records are backfilled.

## Saved card setup retries

Retry a pending setup with the same request and idempotency key within
23 hours. The provider customer and hosted session use separate stable
keys derived from the same consent ID. After activation or revocation,
the setup URL is not reissued: a retry returns `409 setup_conflict`.
Read the current payment methods instead of opening a second setup.

## Product fulfillment

Choose **Entitlement** or **Payment only** when creating a product in Catalog.
The optional `fulfillment_mode` field defaults to `entitlement`, including for
existing products. The choice is permanent. Use `payment_only` for services
that collect money without conferring access. Those products cannot define
grant defaults or local access prices. Non-catalog lines are payment-only.
Products with `credit_balance` use the existing automatic recharge flow,
not entitlement fulfillment or manual top-ups.

Migration 00044 freezes the fulfillment mode on each new order line and
stores one-time access terms separately from the public line data. Later
catalog changes cannot alter the purchased feature values, configuration or
validity. Historical catalog checkouts without those terms retain the original
price-based behavior. Automatic one-time checkout grants eligible access
on paid completion. Recurring entitlements still follow subscription and
trial state. Payment collection does not replace or revoke independent grants.

## Manual card authorization

Create a new immutable one-time price in Catalog. The capture settings
are top-level price fields, not free-form checkout configuration or
customer checkout arguments. For example:

```json
{
  "key": "equipment-hold",
  "mode": "one_time",
  "currency": "EUR",
  "amount_minor": 12500,
  "capture_method": "manual",
  "allow_partial_capture": false,
  "expiry_action": "release"
}
```

Migration 00035 defaults all existing prices to automatic capture without
partial capture. It never interprets historical JSON as authorization to
change collection. Existing clients continue to call checkout with a price ID
and return URLs. A manual price must have a positive amount. Manual checkout
requires a merchant on the billing profile so the immutable seller can be
used for the ledger posting. Automatic checkout is unchanged. Omitted payment
methods select card only; other methods, including mixed lists, are rejected
before contacting Stripe. Recurring and local prices cannot opt in.

Application payment choices set `default_expiry_action` (initially `release`)
and `allow_capture_on_expiry` (initially false). Write the pair together;
omitting both preserves them. Automatic prices skip this lookup. Manual
prices are validated at creation and again at checkout. Without an explicit
price action, even an existing price uses the current application default
for each new order. An explicit action replaces the default but must still
be permitted: disabling capture on expiry denies new checkouts that require it.
Existing orders keep the effective action and partial-capture flag in their
immutable policy snapshot. The worker reconciles manual authorizations
against Stripe. A policy alone never authorizes scheduled collection.

For an already approved direct order, call `billingorder.ResolveCaptureTx`
inside the application-scoped transaction with its approved mode, amount,
payment methods and policy. No catalog ID is required. Only a trusted backend
authorization decision can set `OverrideAuthorized` for `ExpiryOverride`.
The override takes precedence but cannot exceed the application bound.
Persist the returned policy with the approved terms before provider I/O.
Use [custom Checkout](custom-checkout.md#manual-card-authorization) for
approved custom-priced lines. Its payment-only flow never accepts a grant.

Subscribe to `payment_intent.amount_capturable_updated`, success, cancellation
and Checkout completion. A signed hold updates the provider payment, not
revenue, prepaid balance or access. The payment's `authorization_snapshot_id`
identifies the frozen seller and customer. Read `authorized_minor`,
`capturable_minor`, `captured_minor`, `currency`, `external_reference` and
`capture_before` from the payment list. Stripe supplies the deadline in
[`payment_method_details.card.capture_before`](https://docs.stripe.com/payments/place-a-hold-on-a-payment-method)
on the latest Charge. An unexpanded Charge requires read access on the same
connection. The first lookup runs outside the receipt transaction; processing
then rechecks the receipt and payment under lock. Later unexpanded events
reuse the stored deadline. Missing deadlines leave the receipt retryable
rather than assuming a fixed validity period. A manual grant requires both a completed
session and a successful, permitted capture for the same intent.

A cancellation received before any authorization binds the intent to the
checkout but records no inferred hold or deadline. A different live intent
for the same order conflicts with the existing authorization (HTTP 422).
The receipt remains available for reconciliation. This response does not
cancel a provider hold or prevent redelivery; review both intents at the
provider before resolving any extra hold.

Downgrade refuses to discard manual prices, authorization records or enabled
capture-on-expiry policy. To exercise published-client compatibility, install
`@supaapps/platform93-sdk@0.9.1` outside the SDK workspace, set
`PLATFORM93_PUBLISHED_SDK_DIR` to that installation's project directory,
and run `go test ./internal/httpapi -run 'TestPublishedSDK(CheckoutSnapshot|OneTimeCapture)'`
against disposable PostgreSQL. These tests substitute the provider transport.

### Finalize a card hold

After migration 00038, reapply runtime grants. Machines with `billing:read`
can list manual authorizations at `GET /v1/applications/{application_id}/billing/payments`
(default 50, `limit` 1-100; pass `next_cursor` as `before`) or append `/{payment_id}` to read one.
Filter by `subject_type` and `subject_id`, exact `external_reference`, or
`status` (provider status or `authorized`, `captured`, `released`, `expired`).
`q` matches a payment or subject ID, or part of the external reference.
The admin search also matches billing profile names. Both lists validate
supplied filters and return HTTP 400 for invalid values, including a non-integer
`limit` or one outside 1-100. Omit `limit` and `before` for the unpaged admin
list. Paged results use descending payment UUIDs.

A missing catalog reference does not prevent inspection. Read `expiry_action` from the hold:
`review` means no automatic collection. Never infer the deadline from creation time.
Use only Platform93 UUIDs. Append `/{payment_id}/capture` or
`/{payment_id}/release` to the collection and POST JSON with a nonblank reason
and an `Idempotency-Key` (8 to 255 characters). For example:

```json
{"reason":"Shipment confirmed","amount_minor":75,"currency":"EUR","fulfillEntitlement":false}
```

Omit the amount for full capture. Currency, if supplied, must match the hold.
For an authorization of 100 minor units the example captures 75 and
[releases the remaining 25](https://docs.stripe.com/api/payment_intents/capture).
This requires partial capture in the frozen policy. No second capture is
possible. Release takes only the reason and cancels the entire open hold.
Confirmed captures post Stripe payments, not unpaid charges. Releases
do not post payments, and neither operation consumes local reservations.

Assign and request the exact machine permission `billing:payments:capture`
or `billing:payments:release` (OAuth path `/applications/{application_id}/billing/payments/{action}`).
Neither wildcards nor `billing:write` suffice. Application users cannot
operate holds. Platform administrators use the equivalent
`/v1/control/applications/...` routes within ten minutes of authentication.
Opting into fulfillment additionally requires `billing:payments:fulfill` or
owner authority and one eligible one-time catalog line. In Commerce > Billing >
Payments, review the final amount and select **Capture payment** or
**Capture payment and grant entitlement**. Both full and partial captures default to collection only.
The decision may precede the Checkout completion receipt. Granting waits
for both that receipt and a matching confirmed capture, in either order.
The grant covers all frozen benefits once, never a fraction. A hold, release,
expiry, failed or pending capture cannot grant access. Stripe collections
are not unpaid postpaid charges.

One immutable payment decision records actor, reason, amounts, request and
fulfillment choice before provider I/O. Concurrent or conflicting decisions
return 409. On 503 or a lost response, retry as the same actor with the same
key and payload; allow an interrupted worker's one-minute lease to expire.
The API retrieves the intent before retrying and only reuses the same
[provider key](https://docs.stripe.com/api/idempotent_requests) within
23 hours of dispatch and before the hold expires. Later retries can still
confirm terminal outcomes. Unmatched outcomes stay unresolved for review.
Signed receipts and synchronous results share the same confirmation check.
Settlement consumers should use the payment and operation IDs, not issue a
second mutation. Release is not a refund, order cancellation or access
revocation. Downgrade refuses to discard recorded decisions.

### Server SDKs

Use the authenticated application machine client. For example, with TypeScript:

```ts
const page = await client.listPayments({ external_reference: reference, status: "authorized" });
const hold = await client.getPayment(paymentId);
// Only after checking the subject, amount, expiry and policy and approving collection:
await client.capturePayment(hold.id, { amount_minor: 7500, currency: "EUR", reason: "Shipped" }, captureKey);
// Alternative for a DIFFERENT authorized payment:
await client.releasePayment(otherPaymentId, { reason: "Canceled before shipment" }, releaseKey);
```

PHP uses the same method names with associative arrays. Python uses
`list_payments`, `get_payment`, `capture_payment` and `release_payment` with
typed dictionaries. Go uses `ListPayments(ctx, client.PaymentSearch{...})`,
`GetPayment(ctx, id)`, `CapturePayment(ctx, id, client.CapturePaymentRequest{...}, key)`
and `ReleasePayment(ctx, id, client.ReleasePaymentRequest{...}, key)`.
Use a distinct durable key per decision. Never use a search result alone to authorize collection.

### Opt-in Stripe sandbox acceptance

Run only with explicit administrator approval, using a disposable application, isolated
worker, synthetic customer and [Stripe testing](https://docs.stripe.com/testing)
credentials and cards. Stop if the Dashboard, Checkout or webhook destination
is live. Configure signed test webhooks and the reconciliation worker below.
Use a one-time EUR 100.00 catalog card price with manual capture, partial
capture enabled and release on expiry. Use a fresh Checkout and unique
external reference for each case. After authorization, check the Dashboard
link, customer history and SDK detail for 10000 authorized and capturable,
zero captured and released, and the [provider cutoff](https://docs.stripe.com/payments/place-a-hold-on-a-payment-method)
on the latest charge. Expect no revenue or access yet.

1. Capture 7500 with a reason via the SDK. Replay the identical request with the same key. Verify one capture, 2500 released, zero capturable and no second collection with a new key.
2. Capture the full 10000 in admin. Confirm the amount and effect. Verify 10000 collected once and zero released. On a separate eligible entitlement purchase, repeat with owner approval for a full grant; payment-only products must have no grant action.
3. Release an authorized payment with a reason. Verify cancellation of the PaymentIntent, 10000 released, no capture, posting or grant. Expiring an uncompleted Checkout is not this test.
4. For natural expiry, isolate this case and pause only its disposable reconciliation worker before scheduled release. Wait for actual provider expiry and confirmed cancellation. Resume reconciliation. Expect expired status, 10000 released and no sale. Do not edit timestamps or treat elapsed time as confirmation.

For each case, compare the payment and customer views, administrator audit,
provider balance and ledger after reconciliation. Redeliver the signed test
event and allow another worker pass. Check one authorization and one matching
terminal event per payment, no duplicate sale or grant, and no administrator
reason, customer data, provider IDs or secrets in lifecycle payloads.
Check that an observer cannot mutate, and that collection permission alone
cannot grant. Keep only redacted results. Release any remaining test holds.

### Reconcile manual cards

Apply migration 00041, reapply runtime grants and run the River worker.
The periodic job claims up to 50 due checkouts every 30 seconds. Each claim
delays another poll for two minutes; interrupted checks become eligible
again. The worker uses the application scope for provider credentials, order
terms and payment operations. It checks the Checkout Session's own
`expires_at` before expiring an unbound open session. Once bound, a card
authorization uses the PaymentIntent and the latest Charge's
`payment_method_details.card.capture_before`, not the Checkout expiry.

Release is the default. For scheduled full capture on a catalog order, allow it in application
policy, resolve the order's expiry action to `capture`, and obtain affirmative
agreement from the payer. Only then include `"agree_to_expiry_capture": true`
in the existing checkout request, from a direct user session. The parameter
is optional and defaults to false. The payer and decision are frozen at
checkout. Older holds, price configuration alone, delegated sessions and
later changes to defaults cannot supply missing consent. Scheduled collection
never opts into fulfillment.

Within the last ten minutes and with more than 30 seconds remaining, the
worker may finalize a completed checkout's authorization. It reads Stripe
again before dispatch and compares the bound customer, card, amount, currency
and exact cutoff. A manual decision wins if already recorded. Scheduled
retries use one operation ID and provider key. A missing agreement, stale
or elapsed deadline, unexpected balance or uncertain provider response
requires review. Inspect the payment and Stripe status before acting.
Do not treat a timeout as a decline or start a replacement sale. Observation
continues after the cutoff; elapsed time alone is not proof of cancellation.
If polling recovers a confirmed hold without a usable cutoff, the authorized
amount is visible but locally capturable value stays zero until the provider
supplies the deadline. The worker emits an action-required event and checks
again before considering any scheduled decision.

Subscribe to these platform events (schema version 1.0, subject
`payment/{payment_id}`, [data schema](../schemas/events/payment-lifecycle-1.0.schema.json)):

- `payment.authorized` records a confirmed hold, not revenue.
- `payment.authorization_expiring` warns when a verified hold is within a day of its cutoff.
- `payment.authorization_expired` and `payment.authorization_released` report confirmed cancellations, without posting a sale.
- `payment.captured` records actual collection, including final partial captures.
- `payment.capture_failed` reports a provider failure; `payment.action_required` asks the merchant to review an uncertain or blocked payment.

The lifecycle record deduplicates each type per application and payment.
Only a confirmed manual capture posts a payment from `stripe_clearing` to
`revenue` for the captured minor units, under the snapshotted seller,
subject and currency. Posting, payment state, lifecycle event and outbox
commit together. A lost response is recoverable by polling or signed
receipt. Consumers should still deduplicate deliveries by event ID.
Downgrade refuses to discard lifecycle history, agreements or scheduled decisions.

## Choosing a strategy

Omit `strategy` to use the account default (initially `direct`). A backend
relaying a deliberate customer choice may submit one name from the profile's
`payment_options.choices`. The app allowlist is empty by default. Even a
permitted account strategy cannot be explicitly selected without it. Order
creation checks the entire approved total, captures the decision separately
from the checkout policy and does not debit or reserve funds. A later debit
rechecks the policy and capacity under the profile lock.

- Direct checkout keeps its original payload. A non-direct default cannot
  silently use the provider. Legacy checkout can return a capacity denial,
  or `order_routing_required` when it cannot represent the chosen route.
- Prepaid uses [unexpired, unreserved money lots](prepaid-lots.md) of matching
  currency and precision. A shortfall returns `insufficient_balance`. Recharge
  separately, never combine a partial spend with a card charge.
- [Postpaid](postpaid-policy.md) uses the currency's standard minor-unit
  exponent for limits and charges. Catalog and custom orders must match it;
  mismatched amounts are rejected rather than rounded or rescaled.
  Postpaid requires active business approval and a trusted
  invoicing and suspension check. A finite ceiling includes held and outstanding
  amounts. Insufficient capacity returns `credit_limit_exceeded`. Without that
  integration, routing fails closed and postpaid is not offered as a choice.
  Unlimited still posts the entire receivable. Free access uses manual grants.

## Payment track integration

Use the application-scoped database and READ COMMITTED. Authorize the payer
before calling the service. Supply the same trusted `billingorder.Router` to
order creation and collection. Its `Book` posts real charges. Its optional
`Check` is the transactional postpaid eligibility boundary, not a request flag.

1. Use [postpaid settlement](postpaid-policy.md#settlement-and-billing-runs)
   through `Router.PostpaidTx` for immediate purchase or managed reservation.
   For immediate collection, `Router.CollectTx` accepts the order ID, actor, approved strategy and a
   stable unique attempt ID. Never supply an amount. The service reads the
   immutable order. Roll back on errors. Commit successful charges and durable
   denials; surface the returned denial code without dispatching a provider.
2. Only a **new**, committed pending direct attempt may dispatch provider I/O.
   Use the attempt ID as provider idempotency key and correlate the entire
   snapshot total. A replay is not permission to dispatch again. Legacy
   checkout sessions keep their own recovery protocol.
3. Use `billingorder.RecordDirectTx` to record authoritative success (charged)
   or confirmed non-collection (denied). Mark timeouts uncertain. A reconciler
   must verify the provider outcome before closing uncertainty. A customer
   cannot report provider outcomes.
4. Only after denial may the caller approve another full-order attempt with
   a new ID, the denied `PreviousID`, and an explicitly allowed strategy.
   Pending, uncertain and charged predecessors block replacements. The order
   read model shows the latest choice and retains each previous decision.
   Never call generic posting helpers to collect a routed backend order.

Reapply runtime grants after migration 00030. Downgrade refuses to discard
recorded routing decisions or attempts.

[Prepaid recharges](prepaid-funding.md) have `purpose: recharge`. Only a
confirmed automatic payment settles them. Their fulfillment source is a
ledger entry, never an entitlement.

For order-related [journal entries](billing-ledger.md) use
`billingorder.Post` in the caller's scoped transaction. It validates the
partition and optional attempt before invoking the ledger. A reservation is
not settlement. Legacy journal references remain valid without an order.
No historical records are backfilled.
