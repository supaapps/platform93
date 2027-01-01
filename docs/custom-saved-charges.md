# Collect one approved custom order

This opt-in path is independent of [hosted custom Checkout](custom-checkout.md)
and [catalog purchases](catalog-charges.md). The application prices the
order and chooses suppliers. Platform93 verifies the approved terms and Stripe
Tax. There is no authorization hold, manual capture, access grant, credit
fallback or postpaid invoice line.

## Enablement

Apply migration 00049 after 00048 and renew runtime grants. As the installation
owner, set `saved_charges_enabled=true` only on the intended application's
`custom_checkout_policies` row for each currency. Existing rows default to off.
The policy must name an application-owned active Stripe connection configured
for tax, signed events, and the intended method. The seller-bound account
must use direct payments. Do not share a provider customer between agreements.

Assign the machine client application grants `billing:payments:charge` and
`billing:payments:charge_custom_amount`. Explicitly request **both** scopes
`/applications/{application_id}/billing/payments/charge` and
`/applications/{application_id}/billing/payments/charge_custom_amount`
in the same client-credentials request. Use a fresh token after upgrading:
older tokens cannot demonstrate this joint request. Neither a wildcard nor
a catalog grant alone suffices. Alternatively, a recently authenticated
billing administrator named by the policy's `control_user_id` can use the
control endpoint in Billing > Customers > Manage > Payment-only Checkout.
Select **Use one-time saved agreement** and enter its local ID.

**Compatibility note:** Both hosted `custom-checkouts` and saved
`custom-charges` require a live application-level custom amount assignment
for machine clients. A role assigned to a workspace no longer authorizes
hosted custom Checkout, even for that workspace. The policy returns HTTP
403; after an assignment change, stale tokens may first receive HTTP 401.
Review the broader authority before granting application access;
do not automatically promote workspace assignments.

## Payer approval

Show the payer the seller, account, billing location, reference, ordered
lines, quantities, minor-unit prices, taxes and final currency and amount.
Ask for positive agreement to exactly one off-session payment. Never let a
customer-supplied quote replace the seller's backend calculation.

Use a direct payer session with [method management](saved-payment-methods.md).
For a workspace the current owner must agree. Pass the same
`CustomCheckoutCreate` object as for immediate Checkout. Omit manual capture,
partial capture and expiry capture options, even if enabled for hosted
Checkout. A pending saved charge cannot switch to hosted Checkout. Registered
redirects apply to setup, not to payment confirmation. Use stable public
references and a non-sensitive reason. For example, after explicit consent:

```ts
const setup = await app.setupPaymentMethod(subject, {
  merchant_id: order.merchant_id, provider_id: providerId,
  agreement_version: "off_session_v1", agreed: true,
  purpose: "custom", timing: "once", custom_order: order,
  currency: order.currency, max_amount_minor: order.total_minor,
  success_uri: order.success_uri, cancel_uri: order.cancel_uri,
}, setupKey);
```

Complete hosted setup and wait for verified activation, not just a redirect.
Use `card` or, for EUR only, `sepa_debit` with an active Stripe multi-use
mandate for that bank method. The local authorization is **single use**
even if Stripe's mandate is reusable. The stored digest covers the complete
typed order, including address ID/version, line order, tax codes, amounts,
references, reason and URLs. No existing invoice, subscription, catalog or
default method qualifies. A changed order needs new payer consent. Initiate
the charge within 23 hours of agreement. A workspace transfer invalidates
the old owner's authority even after a transfer back.

## Collection and recovery

POST `/v1/applications/{application_id}/billing/custom-charges` with
`Idempotency-Key` (8 to 255 characters) and
`{ "payment_method_id": "<local agreement UUID>", "order": <approved order> }`.
The equivalent control route inserts `control/` before `applications`.
Server SDKs: TypeScript and PHP `chargeCustom`, Python `charge_custom`,
Go `ChargeCustom`. Persist the original key, body and attempt ID.

```ts
const result = await machine.chargeCustom({
  payment_method_id: setup.id, order,
}, collectionKey);
```

HTTP 200 describes an attempt, not necessarily funds. The response includes
`order_id`, `attempt_id`, `currency`, `amount_minor` and `status`.

- `pending`: wait for signed events. Replay the identical request as the
  same actor to read the original intent. A delayed debit is not paid.
- `action_required`: return the local attempt ID to the original payer.
  On explicit action call `app.authenticateCustomCharge(subject, setup.id, attemptId)`
  from their signed-in session. Complete card authentication with Stripe.js
  on that same intent. For `requires_payment_method`, use only the original
  failed method from the intent's last payment error, as for
  [catalog challenges](catalog-charges.md). Stop if unavailable. For
  `requires_action`, handle the existing action. Never log, persist or share the
  client secret. Authentication alone does not confirm payment.
- `declined`: stop. Do not retry with a different method or collection route.
- `succeeded`: the verified provider payment, direct order and tax transaction
  have been reconciled. Use the same order ID for downstream deduplication.

A conflicting request or changed tax/location must not be sent as another
charge. Investigate existing attempts first. Only the reservation creator
can submit an intent. If dispatch was interrupted, recovery without a stored
intent requires one exact match on a complete list of at most 100 intents
for the dedicated customer. An absent, incomplete or ambiguous result stays
pending. There is no background redispatch or time-based release. Escalate
unresolved attempts, including a failed tax transaction or loss of provider
access, for provider reconciliation. Withdrawal prevents future use but
does not cancel a payment already submitted.

The saved reservation and dispatch transactions each have a five-second
budget, including lock waits and provider calls inside that transaction.
Revocation that wins before the final consent check prevents submission.
Revocation queued behind dispatch cannot retract it. A timeout or failed
commit after submission can return HTTP 200 `pending`, not evidence of
rejection. Do not start a replacement payment.

### Administrative review of a stranded reservation

A crash after reservation but before submission looks like a lost response.
The attempt can remain pending indefinitely and its single-use agreement
stays consumed. Replay the original request first. If still unresolved:

1. Check the original provider account, customer, signed events and request
   history for key `custom-saved-<attempt_id>`. Verify application, attempt
   and external reference metadata, method, amount and currency.
2. For a matching intent, reconcile through verified event redelivery or
   same-key replay. Escalate incomplete or conflicting evidence to the
   provider. Neither elapsed time nor an empty search proves non-submission.
3. Only after authoritative confirmation that no payment can settle, record
   that evidence in the support case before seeking fresh payer approval
   with a new reference and key. The original reservation remains pending;
   there is no administrative reset or reuse of its agreement.

## Opt-in acceptance checks

Run `go test -race ./internal/httpapi -run 'TestCustomSaved|TestCustomCheckout|TestCatalog'`
on disposable PostgreSQL with owner and runtime URLs. These tests use doubles.
For a separate, explicitly authorized Stripe **test-mode** installation:

1. Verify the default denial, then enable only one application and currency.
   Check that a charge-only token, altered quantity, changed tax and revoked
   agreement create no payment.
2. With fresh agreements, test card success, issuer challenge, decline, and
   EUR SEPA processing followed by delayed confirmation. Configure signed
   setup, detachment and PaymentIntent lifecycle events. Check the original
   payer can resume a challenge but a replacement workspace owner cannot.
3. Replay the same key concurrently and redeliver success. Compare one
   PaymentIntent and tax transaction against the direct order and payment.
   Verify no entitlement or unpaid invoice export. Never use live credentials.
