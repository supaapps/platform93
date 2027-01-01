# Collect one catalog purchase with a saved card

This is optional. Ordinary Checkout, login and existing consents are unchanged.
It does not collect invoices, renew subscriptions, top up balances, fund custom
orders or retry failed local payments. Do not call it as a fallback.

## Payer agreement

Use [hosted card setup](saved-payment-methods.md) with a direct user session.
Display the legal seller, account, product, exact total and currency. Ask the
payer to agree explicitly to **one** off-session purchase at the displayed
price. Include these terms in the setup request alongside the provider,
merchant, agreement, affirmative action and registered redirects:

```json
{
  "purpose": "catalog",
  "timing": "once",
  "catalog_price_id": "01900000-0000-7000-8000-000000000001",
  "currency": "EUR",
  "max_amount_minor": 5000
}
```

The maximum must equal the price, not a spending allowance. Choose an active
one-time, inclusive, automatically captured price accepting cards, without
automatic tax or promotion codes. Only entitlement and payment-only products
are eligible. Wait for verified setup activation. Use the local consent ID,
not a Stripe identifier. A default, invoice agreement or subscription
agreement never substitutes for this purchase. A second purchase, including
after a decline, needs a new agreement and a different purchase reference.

## Backend

Assign `billing:payments:charge` to a confidential client and explicitly
request `/applications/{application_id}/billing/payments/charge` in OAuth.
POST to `/v1/applications/{application_id}/billing/catalog-charges` with
`Idempotency-Key` (8 to 255 characters). Persist the key, body and returned
attempt ID. A billing admin authenticated within ten minutes can use the same
operation under `/v1/control/applications/{application_id}` or **Billing >
Customers > Manage > Saved catalog charges**.
The charge form requires `can_charge_catalog` on the selected customer.
History uses local payment and attempt IDs. Saved attempts are not hosted
Checkout sessions and never offer manual capture or release actions.

```ts
const purchase = {
  subject_type: "user", subject_id: userId, merchant_id: merchantId,
  payment_method_id: consentId, price_id: priceId,
  external_reference: purchaseReference, reason: "Approved catalog purchase",
} as const;
const charge = await machine.chargeCatalog(purchase, key);
```

The server derives one unit at the frozen catalog price. There is no amount,
line list, order override or alternative strategy field. The account must use
direct payment. A separately authorized custom amount is not a catalog price.
Use an application-unique reference without personal data; the reference
can appear in payment events. The reason is recorded in the admin audit log.
The direct payment does not enter postpaid billing runs.

GET the same path for up to 50 charges newest first. For older results use
`cursor` equal to the last attempt ID. Optionally filter by both `subject_type`
and `subject_id`. Server helpers: TypeScript and PHP `chargeCatalog` /
`listCatalogCharges`, Python `charge_catalog` / `list_catalog_charges`, Go
`ChargeCatalog` / `ListCatalogCharges`. The user-facing client cannot initiate
a charge.

HTTP 200 reports the attempt, not necessarily funds:

- `pending`: replay the identical request with the same actor and key. This
  reads the original intent or looks up its attempt metadata on the dedicated
  Stripe customer. It never submits another payment. If a timeout or crash
  leaves no identifiable intent, keep the attempt pending and investigate
  manually. A crash after the reservation commits but before dispatch can
  leave the order pending indefinitely. An empty list cannot distinguish
  that case from a lost response. Replay only observes provider state;
  it cannot start the missing payment. Do not switch keys or create a
  replacement charge to bypass the pending attempt.
- `declined`: stop. Do not automatically retry with another card or route.
- `action_required`: send only the local attempt ID to the original payer.
  In the signed-in payer UI, after explicit user action, call
  `app.authenticateCatalogCharge(subject, consentId, charge.attempt_id)`.
  This POSTs `{"attempt_id":"..."}` to the method's `/authenticate` endpoint
  under the subject's payment methods. Use the returned `client_secret`
  with Stripe.js on that same PaymentIntent. For `requires_payment_method`,
  retrieve the intent in Stripe.js and use the original failed payment method
  from its last payment error with `confirmCardPayment`. Stop if the original
  method cannot be recovered; do not substitute another. For `requires_action`,
  handle that action on the existing intent. Never put secrets in links,
  logs, analytics or persistent browser state. Never create a second order.
- `succeeded`: validated collection. Matching payment, settlement and any
  eligible grant commit together. Never grant access from a browser redirect
  or a successful authentication callback alone.

## Opt-in Stripe test mode

1. Use a disposable installation, isolated Stripe test account and matching
   test-only keys. Confirm test mode before starting. Configure signed setup
   and detachment events plus `payment_intent.created`, `processing`,
   `requires_action`, `payment_failed`, `canceled` and `succeeded` under the
   payment-intent event family. Never use live credentials or real cards.
2. With a fresh agreement for each scenario, choose Stripe test cards for
   success, decline after successful setup, and authentication required even
   after setup. Complete setup, then invoke the backend once per reference.
   Compare the amount, customer and single intent in Stripe with history.
3. For the challenge, complete authentication in the payer's browser. Check
   that the order and attempt IDs stay unchanged. Redeliver signed events
   and replay the key. Expect one eligible grant, none for payment-only or
   declined orders, and no new postpaid lines.
4. Repeat with revoked consent and a different application's token; neither
   should create an intent. Simulate a lost response at a test proxy and
   reconcile via the original request and signed event, not a new key.

Automated tests use provider doubles. They cannot verify Stripe account
configuration, actual decline payloads, hosted setup, issuer challenge UX,
webhook delivery or real-world settlement.
