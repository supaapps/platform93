# Approved payment-only Checkout

Use this opt-in flow when the seller's backend sets a final price rather than
selling a catalog price. It creates a new [order](billing-orders.md) and a
Stripe-hosted payment link. There is no reservation, manual capture, reusable
payment method, subscription, credit fallback, invoice or access grant.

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

## Confirm and reconcile

Subscribe the signed webhook to `checkout.session.completed`,
`checkout.session.expired`, `checkout.session.async_payment_succeeded`,
`checkout.session.async_payment_failed`, `payment_intent.created`,
`payment_intent.requires_action`, `payment_intent.processing`, `payment_intent.payment_failed` and
`payment_intent.succeeded`. A redirect, authentication challenge, processing
intent or completed unpaid SEPA session is **not** settlement. Wait for both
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

## Regression checks

Run the [published client regression](billing-profiles.md#released-client-regression)
and `go test ./internal/httpapi -run TestCustomCheckout -count=1` with a
disposable PostgreSQL database and a restricted runtime. The tests use provider
doubles only. Existing catalog Checkout clients do not need new permissions,
request fields or SDK upgrades.
