# Approved payment-only Checkout

Use this opt-in flow when the seller's backend sets a final price rather than
selling a catalog price. It creates a new [order](billing-orders.md) and a
Stripe-hosted payment link. Collection is immediate unless the seller requests
a [manual card authorization](#manual-card-authorization). Neither path creates
a local reservation, subscription, credit fallback, invoice or access grant.
Keep supplier lookup, pricing and approval in the calling application.

For a separately authorized off-session collection, see
[approved saved charges](custom-saved-charges.md). Enabling Checkout does
not enable that endpoint.

## Enable one application

1. Apply migration 00036 and renew runtime grants. As the database owner,
   provision a row in `custom_checkout_policies` per allowed application and
   currency. Set `application_id`, `currency`, `minimum_minor`, `maximum_minor`
   and `provider_connection_id`. Use an active application-owned Stripe
   connection configured for Stripe Tax and the intended payment methods.
   The runtime can read but cannot provision this policy. No rows means off.
2. Assign an application role with exactly
   `billing:payments:charge_custom_amount` to a confidential backend client.
   Allow client credentials, the role scope and the exact application scope
   `/applications/{application_id}/billing/payments/charge_custom_amount`.
   Request that scope. Neither billing write, wildcard scopes nor an
   application-user session suffice.
3. Optionally name a single `control_user_id` in the policy. Only that Platform
   administrator, with current application write authority, sees the approval
   form in **Billing customers > Manage**. The control route uses the same
   request under `/v1/control/applications/{application_id}`.
4. Bind the legal seller and save an active billing address. Read
   `default_address_id` and `default_address_version` from the subject billing
   profile with `billing/read` and confirm they match the quoted location. Both the account
   default and its permitted strategies must allow direct payment. Resolve any
   workspace payer review before ordering. Use registered redirect URIs.

## Approve a payment

POST `/v1/applications/{application_id}/billing/custom-checkouts` with
`Idempotency-Key` (8–255 characters) and a server-generated body. Never
forward prices from a browser. Use a unique order reference per application,
opaque line references and a non-sensitive reason. Never put credentials,
payment details or personal data in these fields.

```json
{
  "merchant_id": "018fc001-1111-7000-8000-000000000001",
  "subject_type": "workspace",
  "subject_id": "018fc001-1111-7000-8000-000000000002",
  "address_id": "018fc001-1111-7000-8000-000000000003",
  "address_version": 1,
  "external_reference": "quote-17",
  "reason": "Approved service quote",
  "success_uri": "https://example.test/return",
  "cancel_uri": "https://example.test/cancel",
  "payment_method": "card",
  "currency": "EUR",
  "total_minor": 2400,
  "lines": [
    {"description": "Service", "quantity": 2, "unit_amount_minor": 1000,
     "currency": "EUR", "tax_code": "txcd_10000000", "tax_behavior": "exclusive",
     "tax_minor": 400, "reference": "service-1"}
  ]
}
```

Use 1–99 lines of positive integer units and amounts. All amounts use minor
units of the same two-decimal currency (EUR, USD, GBP or CHF). Configure limits
inside 1–99,999,999 and account for provider minimums. Use `card` or, for EUR
on an enabled account, `sepa_debit`. Tax is the whole line's approved tax,
including explicit zero. Add it to quantity times unit amount only for
exclusive lines. Inclusive tax is already within that product.

The server checks a [Stripe Tax calculation](https://docs.stripe.com/api/tax/calculations/create)
against the saved address version, immutable line IDs, amounts, quantities,
tax codes, tax behaviors, line taxes and gross total. An address or tax
mismatch requires fresh approval and a new reference and key. Unlike editable
automatic-tax Checkout, this session has fixed prices and one additional line
for aggregate exclusive tax when needed. It cannot change the approved currency,
quantities, discounts or tax. A later customer profile edit does not reprice or
cancel an already issued link. Expire any outstanding link before replacing it.

A 201 response includes `order_id`, `attempt_id`, `provider_session_id` and
`url`. Share the URL only with the intended payer. For ambiguous failures,
retry identical parameters as the same actor with the same key within 20 hours.
Do not start a second purchase. An active session is replayed, not recreated.
For an older or conflicting attempt reconcile with Stripe before taking action.
Once the order is recorded, its external reference stays reserved within
the application, even after denial, expiry or failure. A new key cannot
reuse it. Start a new order only after confirming the prior attempt cannot
collect and obtaining fresh approval with a different reference.

| Server client | Method |
| --- | --- |
| Go | `CreateCustomCheckout(ctx, input, key)` |
| TypeScript | `createCustomCheckout(input, key)` |
| PHP | `createCustomCheckout($input, $key)` |
| Python | `create_custom_checkout(request, idempotency_key)` |

## Manual card authorization

Apply migration 00048 after the payment lifecycle and fulfillment migrations
and reapply runtime grants. This reuses the tenant-scoped checkout and payment
tables. No catalog product or price is required. Existing policies stay
immediate-only. An installation owner can enable a particular application
and currency on its existing Stripe connection, for example:

```sql
UPDATE custom_checkout_policies
SET allow_manual_capture = true, allow_partial_capture = true
WHERE application_id = :application_id AND currency = 'EUR';
```

Enable only after checking that the connection supports manual card capture,
Stripe Tax and signed webhooks. Configure the signing secret and run the
reconciliation worker. The server checks the application-owned connection,
currency limits, explicit charge authority, approved direct terms and active
customer address. It uses a Stripe Customer for manual card association and
does not request storage of the payment method for future use.

Use the same endpoint, server SDK methods, approved lines and key rules.
For example, with an approved request in the TypeScript server client:

```ts
const checkout = await client.createCustomCheckout({
  ...approved,
  payment_method: "card",
  capture_method: "manual",
  allow_partial_capture: true,
  agree_to_expiry_capture: false,
}, key);
```

Go uses `CaptureMethod`, `AllowPartialCapture` and `AgreeToExpiryCapture`;
PHP and Python use the JSON names. SEPA is invalid for manual capture.
Both partial capture and capture on expiry default to false. A custom
authorization defaults to release **even when the catalog default is capture**.
To schedule full collection, enable application `allow_capture_on_expiry` and
set `agree_to_expiry_capture` only after obtaining explicit payer agreement.
This is the authorized backend or administrator's attestation, not a payer
signature collected by Platform93. Retain the evidence in the calling
application. The approval actor and effective terms are frozen before the
link is issued. Changing defaults does not change an outstanding authorization.

In **Billing customers > Manage > Payment-only Checkout**, the designated
administrator can select **Authorize card now, capture later**. The form
offers only the configured options. Creation is not confirmation of a hold.
For integration with a shared payments screen, use the order's
`attempts[].payment_ids` and the [existing payment controls](billing-orders.md).
Do not require a price, offer a grant, or treat a completed form as settlement.
Keep the approved line IDs, descriptions, references, quantities and tax visible.

After Checkout completion and authorization, use the **Platform93 payment ID**
at `/billing/payments/{payment_id}/capture` or `/release` under the application.
Use the separate capture or release authority, a reason and a new idempotency
key for the decision. Creation permission is insufficient. Omit
`fulfillEntitlement` or set it to false. A true value is rejected before
provider dispatch. Omit `amount_minor` for full capture. A smaller amount must
meet the snapshotted currency minimum and be permitted by both the policy and
request. It is final and releases the rest. Never retry a timeout with a new
key. Neither captured funds nor a release generate postpaid debt.

Compare `captured_minor` on the order with the approved `total_minor`.
The original lines are not prorated. For confirmed full capture the worker
records the approved Stripe Tax calculation independently of collection.
`tax_recording` is `pending` until confirmation, then `recorded`. After
20 hours of unresolved recording, or immediately for a partial capture, it
is `review_required`. Reconcile the transaction by order reference and
resolve tax against the actual supplied lines separately. The service never
records the full calculation for a partial payment or retries collection to
resolve tax.

### Monitor and recover manual card tax

The retry window starts at the local `payment.captured` lifecycle timestamp,
not the authorization or first tax request. At 20 hours the worker stops
starting requests. Billing administrators can read `tax_recording` on both
the list and detail endpoints under
`/v1/control/applications/{application_id}/billing/orders`. There is no
dedicated dashboard alert. A settled payment is not proof of tax recording.

Alert on increases in the worker Prometheus counter
`platform93_custom_card_tax_unconfirmed_total`. This counts unsuccessful
attempts, not distinct orders. A partial capture or an outage spanning the
window can require review without any attempt. Also schedule this read-only
query as a backlog gauge and alert on nonzero counts, even when the worker
is down:

```sql
SELECT reason, count(*) AS orders_requiring_review
FROM public.custom_card_tax_review
GROUP BY reason;
```

The view uses the caller's permissions and tenant scope. Use an authorized
monitoring connection with read access to the view and underlying relations.
Verify scope before interpreting an empty result. For triage select
`application_id, order_id, payment_id, captured_at, reason` from the same
view. Reasons are `window_elapsed` and `partial_capture`.

1. Match the seller, provider account and mode, order reference, payment,
   captured amount and supplied lines. Search provider tax transactions by
   the order reference. A timeout may have occurred after provider acceptance.
2. If a matching transaction exists, retain its ID and evidence with the
   order. If the result is ambiguous, escalate to the provider rather than
   replaying the request. Never reset the window, recapture or create a
   replacement order to clear the alert.
3. If absence is confirmed and automatic attempts have stopped, have the
   merchant reconcile the actual supplied lines through its tax process.
   Track the disposition externally by application and order ID. External
   remediation does not mark the local order recorded or remove it from the
   queue. Do not write a placeholder transaction ID.

### Migration 48 rollout

Adding the stored generated `custom_attempt_id` rewrites `checkout_sessions`
under `ACCESS EXCLUSIVE`, blocking ordinary reads and writes until commit.
The same ALTER relaxes `price_id` nullability. The foreign key uses the
existing unique constraint on `custom_checkouts(application_id, attempt_id)`
from migration 36. Rehearse on a representative copy, budget disk and WAL
for the rewrite and index rebuilds, and check replica lag. Schedule a
maintenance window, drain checkout traffic and workers, check long-running
transactions and use a bounded lock timeout. If lock acquisition fails,
reschedule rather than leaving requests queued behind the migration.

Downgrade refuses enabled manual policies, manual custom orders or any
checkout session without a price. Check these before rollback; disabling
the policy does not erase history. Preserve historical rows and roll
forward if the guard refuses downgrade.

## Confirm and reconcile

Subscribe the signed webhook to `checkout.session.completed`,
`checkout.session.expired`, `checkout.session.async_payment_succeeded`,
`checkout.session.async_payment_failed`, `payment_intent.created`,
`payment_intent.requires_action`, `payment_intent.processing`, `payment_intent.payment_failed` and
`payment_intent.succeeded`. A redirect, authentication challenge, processing
intent or completed unpaid SEPA session is **not** settlement. For immediate
collection wait for both
the paid session and matching successful intent. The integration records the
[Tax transaction](https://docs.stripe.com/api/tax/transactions/create_from_calculation)
from the approved calculation, using the order ID as reference. Retry failed
webhook delivery with the original event. Reconcile unresolved tax failures
against the provider before retrying collection.

Read `GET /billing/orders/{order_id}` under the same application with
`billing/read`. Use `settlement_status`, not fulfillment, for payment-only
orders. Reconcile the seller and subject, external reference, immutable lines,
attempt and payment IDs. No fulfillment source, invoice line or receivable is
created. Exclude direct settlements from unpaid invoice exports. Audit records
contain the actor, credential identifier, reason, attempt, currency and total.

For manual cards also subscribe to `payment_intent.amount_capturable_updated`
and `payment_intent.canceled`. Use the [payment lifecycle](billing-orders.md#reconcile-manual-cards)
and the latest Charge's capture cutoff, not the Checkout expiration. A
completed Checkout can still be unpaid. Only confirmed captured funds post
to the ledger. Missing or changed deadlines require review, not a new sale.

## Optional Stripe test-mode check

1. Use a disposable application, test-only Stripe credentials and webhook
   signing secret, a registered return URL and a test customer with an active
   address. Verify test mode on the connection and dashboard before proceeding.
   Never enter real card data. Configure Stripe Tax for the chosen test address.
2. Subscribe to the events above, start the worker and create independent
   quotes with unique references. Confirm the preapproved tax and totals.
   Check below-minimum, above-maximum, SEPA and unauthorized attempts are
   rejected without a Checkout Session.
3. Use a Stripe test card in hosted Checkout. Check the manual PaymentIntent,
   customer, currency, amount and latest Charge deadline. Redeliver signed
   events in the test dashboard. Expect one hold and no sale or entitlement.
4. On separate orders test full capture, final partial capture and release.
   Repeat each decision with its original key. Compare provider collection,
   released remainder, order lines, tax state, ledger and lifecycle events.
   Confirm a grant request and second capture cannot collect funds.
5. Expire an unbound open session separately. For a held card, withhold a
   webhook and verify polling recovers the result. Observe release and
   explicitly agreed collection on separate orders in the provider's actual
   deadline window. Do not edit the database cutoff to simulate Stripe.

Local doubles do not verify account capabilities, network behavior, hosted
authentication, tax acceptance, actual card-network deadlines or bank release
timing. Test mode does not establish live issuer behavior.

## Regression checks

Run the [published client regression](billing-profiles.md#released-client-regression)
and `go test ./internal/httpapi -run TestCustomCheckout -count=1` with a
disposable PostgreSQL database and a restricted runtime. The tests use provider
doubles only. Existing catalog Checkout clients do not need new permissions,
request fields or SDK upgrades.
