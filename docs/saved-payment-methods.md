# Personal payment methods

Ordinary Checkout does not require setup or any new permission. Saving a card
is a separate, optional flow. **No funds are reserved.** Setup does not create
a charge, debt, ledger entry, entitlement or subscription.

For one exact payment-only order use the separate
[custom agreement](custom-saved-charges.md). Only that purpose supports
SEPA Direct Debit in this flow; its method summary has no card expiry.

## Ask before redirecting

Use a direct application user session with `billing:payment_methods:manage`
in both current permissions and the token (application scope
`/applications/{application_id}/billing/payment_methods/manage`). The subject
must be the user or a workspace they currently own. A delegated session,
personal API key or workspace billing role cannot consent on someone's behalf.
The billing profile must already be bound to the named merchant. Use an active
Stripe connection available to that application with webhook signing configured.

Show the seller, account, purpose, timing, maximum per charge in the currency's
normal display units, withdrawal instructions and the following terms **before**
asking for an affirmative action. Do not preselect agreement. For example,
`off_session_v1` for invoices:

> I authorize the displayed seller to save this card and charge it without
> me being present for each invoice on this account on its due date, up to
> EUR 50 per charge. No funds are reserved. I can withdraw permission for
> future charges by removing the card.

For subscriptions specify each subscription renewal instead. The schedules are
`invoice` with `on_due_date`, `subscription` with `on_renewal`, or
[`catalog` with `once` and a specific price](catalog-charges.md).
Changing the terms requires new consent. Collect card details only on Stripe.

```ts
// Call only from the payer's explicit agreement action.
const subject = { subject_type: "workspace", subject_id: workspaceId } as const;
const setup = await app.setupPaymentMethod(subject, {
  merchant_id: merchantId, provider_id: connectionId,
  agreement_version: "off_session_v1", agreed: true,
  purpose: "invoice", timing: "on_due_date",
  currency: "EUR", max_amount_minor: 5000,
  success_uri: registeredReturn, cancel_uri: registeredCancel,
}, attemptKey);
location.assign(setup.checkout_uri);
```

## HTTP lifecycle

Base: `/v1/applications/{application_id}/subjects/{subject_type}/{subject_id}/billing/payment-methods`.

- `POST /setup` returns 201 with local ID, agreement timestamp, hosted URL and
  `funds_reserved: false`. Use a unique 8-255 character Idempotency-Key. Retry
  the same pending request within 23 hours with that key. Changed terms,
  completed or withdrawn setups and stale authority require a fresh agreement
  and key. Never log the hosted URL. Both redirects must be registered.
- `GET` lists active methods with local IDs, brand, last four digits, expiry,
  default and agreement details. A browser redirect is not proof of completion.
- `PUT /{method_id}/default` returns 204. The preference is scoped to the payer,
  billing profile, seller, purpose and currency. No method is selected implicitly.
- `DELETE /{method_id}` revokes local use immediately, even for pending setup.
  A 204 confirms local removal and, for an active card, detachment. A 202
  means revoked with provider cleanup pending: retry DELETE with the original
  ID. If the connection changed, arrange cleanup at the original provider.
  Withdrawal cannot reverse an already committed payment.

## Provider and charging boundaries

Configure signed `checkout.session.completed` and `payment_method.detached`
events. Each hosted setup uses a separate Stripe customer, not the customer
used by Checkout or the billing portal. The server verifies the session,
application, customer, [SetupIntent](https://docs.stripe.com/payments/setup-intents)
and expanded card against the stored setup. Only a successful off-session
intent activates a method. Setup payloads and client secrets are not retained;
activation is idempotent on the stored session. Revoked setups cannot reactivate.
Abandoned sessions expire at Stripe; withdrawing pending consent blocks local
use but does not close an already open hosted page. If the customer finishes
later, a verified completion webhook detaches the card without activating it.
Temporary cleanup failures return 503 for redelivery. If delivery retries
are exhausted or the provider connection has changed, verify the original
setup at Stripe and detach any remaining card from its setup customer there.

Saving or selecting a method never initiates collection. Charge code must independently
authorize the actor, establish the obligation and due date, and call
`platform.LockOffSessionMethod` with those trusted terms inside the transaction
reserving each charge. Verify the current provider customer association before
collection. A default is not permission. Owner transfer (including transfer
back), customer review, provider replacement or loss of provider authority
blocks use of old personal consent. Obtain fresh agreement and repeat hosted
setup; never copy payer authority or silently switch methods.
