# Customer billing profiles

All paths below are relative to `/v1/applications/{application_id}`.

A billing profile belongs to one application and one user or workspace. Migration
00016 extends it in place. IDs, versions, optional email and legacy `tax_id`,
addresses and provider customer mappings survive the upgrade. A null
`customer_type` means unknown, even for a workspace or a profile with a tax ID.
No backfill, new checkout permission, sign-in step or SDK update is required.

## Customer identity

Use GET and PATCH on `/me/billing-profile` or
`/workspaces/{workspace_id}/billing-profile` with existing billing access.
Include the current version; reload on conflict. For example:

```json
{
  "version": 1,
  "customer_type": "business",
  "legal_name": "Example Company",
  "contact_name": "Billing team",
  "billing_email": "billing@example.test",
  "locale": "en-US",
  "tax_ids": [{"type": "vat", "value": "EXAMPLE"}]
}
```

All fields except version are optional. Individuals can declare `individual`
without a tax number. Omitted fields and JSON `null` leave values unchanged.
Use `""` to clear `email`, `tax_id`, `legal_name`, `contact_name`, `billing_email`
or `locale`. Neither `name` nor `customer_type` can be cleared by PATCH.
A supplied `tax_ids` array replaces the list; use `[]` to clear it. This does
not change the legacy `tax_id`, or vice versa. Types are lowercase identifiers,
not proof of tax registration.

Use the existing user or workspace addresses for postal information, including
`country_code` and `region`. The active address is referenced by
`default_address_id`. When creating a Stripe customer, explicit legal name and
billing email take precedence over profile name and email. Only the legacy
`tax_id` is sent as `platform93_tax_id` metadata on creation. Typed `tax_ids`
stay local. Neither field registers tax IDs with Stripe. Existing customers
are reused; profile edits do not sync changes to them.

## Legal seller

A machine client with application `billing/write` can perform these operations.
Send a distinct `Idempotency-Key` for each operation and reuse it for retries.

1. POST `/billing/merchants` with `{"legal_name":"Example Seller"}`. Retain the returned seller ID.
2. POST `/subjects/{subject_type}/{subject_id}/billing/merchant` with the profile
   `version`, `merchant_id` and optionally an `accounting_reference`. Use the same
   seller and latest version to change the reference, or an empty string to clear it.
   Omitting the reference or sending `null` preserves it.
3. Read the updated profile via GET `/subjects/{subject_type}/{subject_id}/billing`
   with application `billing/read`, or through the existing profile endpoints.

An account cannot switch sellers or reference another application's seller.
A stale version, unavailable seller or reassignment returns 409. Seller identity
is independent of inherited payment credentials. Customer identity never alters
login data, payment strategy, credit limits or [checkout policies](recurring-checkout-policy.md).
Only collect missing seller or address data for features that need it.

## Admin customer management

New Stripe customers no longer receive the `platform93_tax_id` metadata
key. Tax identifiers stay in the billing database. Existing provider metadata
is not removed; integrations should not depend on that key.

**Billing > Customers** and the following control API require an organization
or installation owner or admin. A machine billing scope, workspace ownership
or application-user session is not control authority. Paths here are relative
to `/v1/control/applications/{application_id}/billing`.

- GET `/customers?q=...&cursor=...` searches active users and non-deleted
  workspaces by name, contact, email, subject ID or accounting reference.
  Use the returned cursor with the same query. Each page contains at most 50
  customers. Reads do not create profiles.
- GET and PATCH `/customers/{subject_type}/{subject_id}` use `user` or
  `workspace`. Send the current profile version (zero if absent). Reload on
  409. Admin responses indicate a recorded tax ID with `****`, never the value.
  Existing self-service and machine contracts remain unchanged.
- GET and PUT `/payment-choices` manage an independently versioned application
  allowlist. For example, `{"version":0,"allowlist":["direct","prepaid"]}`.
  An absent policy or `[]` disables customer choice.

PATCH only the groups being changed. For a contact send customer type and
billing email, plus legal name for a business or contact name for an individual.
For accounting, supply the existing seller or bind a seller from this application
once and optionally set `accounting_reference`. An empty reference clears it.
For the active `address` send street (`line1`), city, postal code, uppercase
two-letter country code and region (required for US, CA and AU). Include the
address ID and version when replacing an existing active address. The address
and profile changes commit together. Historical addresses are not rewritten.

### Payment options

Migration 00021 preserves direct checkout. Apply runtime grants after migration.
An administrator can set the permitted full-order options and one included
default together, for example:

```json
{"version":4,"default_strategy":"prepaid","permitted_strategies":["direct","prepaid"]}
```

This example **blocks legacy checkout** with 409 `order_routing_required`
or `insufficient_balance` for a configured account shortfall,
even if direct is permitted. It does not collect money. Reconcile open,
pending or unresolved recurring attempts before changing defaults. Historical
attempts are not converted. Postpaid requires [separate business approval](postpaid-policy.md);
without it account configuration rejects postpaid with 403
`postpaid_approval_required`. There is no inline approval field, automatic fallback,
mixed payment or complimentary strategy. Use manual grants for free access.

The generated TypeScript control operations are `listBillingCustomers`,
`getBillingCustomer`, `updateBillingCustomer`, `getBillingChoicePolicy` and
`updateBillingChoicePolicy`. Never distribute control credentials to customers.
User/workspace profile and machine billing reads include optional
`payment_options`: the account default, `checkout_available` for the legacy
route and `choices` for explicitly allowed, implemented whole-order routes.
Direct and configured prepaid money accounts can appear in the list. No
choice is sent to legacy checkout. See [order routing](billing-orders.md#choosing-a-strategy)
for capacity checks, provider handoff and explicit reapproval.

## Workspace ownership and payment consent

Transferring ownership changes the administrator, not the legal customer.
Keep the same workspace, billing profile, provider customer mappings, invoices,
subscriptions and obligations. The existing transfer body and response are
unchanged; the former owner remains a member by default. Membership is not
owner authority. Independent member permissions still apply. A workspace
owner's access to manage billing is not proof of consent to use a payment
method.

Migration 00027 adds an internal payer generation and review hold to the
existing tenant-scoped workspace. Every owner change advances the generation,
including recovery by an administrator and a transfer back to a former owner.
Ordinary edits do not. This does not create profiles, change balances or
rewrite historical evidence. Workspace billing profiles and provider customer
records cannot be reassigned to another subject.

### Different legal customer

An ownership change must not be used to replace a legal customer. An
administrator who identifies a different customer must flag it **before**
transfer. Do not infer identity from a display name, email or tax ID edit.
Use the control API at
`/v1/control/applications/{application_id}/workspaces/{workspace_id}/billing-review`:

1. GET the current workspace `version` and `review_required` flag.
2. As an organization or installation owner or admin, PUT a decision such as
   `{"version":3,"decision":"different_customer","reason":"Customer identity disputed"}`.
   Use a concise non-sensitive reason. The hold and audit record commit together.
3. Reload after a conflict. Only if review establishes the **same** customer,
   PUT `same_customer` with the latest version and reason to clear the hold.
   A genuinely different customer needs a separate workspace and billing account.
   There is no operation to move debt, credit, mandates or historical documents.

While held, owner transfer, new workspace checkout and portal creation return
409 `billing_customer_review_required`. Entering review invalidates prior
personal authority; clearing it does not restore that authority. A hold does
not revoke previously issued provider sessions, cancel subscriptions or
reverse committed payments. Reconcile outstanding operations separately.

### Payment integration boundary

No saved-method storage or provider charging worker is implemented here.
Use the helpers in `internal/platform/workspace_payment.go` as follows:

- At explicit personal authorization, call `LockWorkspaceAccount` and record
  its generation, the application/workspace/profile IDs, authenticated payer,
  permission for automatic use and immutable evidence ID in the same transaction.
  A verified company mandate is bound to the account, not to an owner; it has
  no personal payer or generation. Never infer a company mandate from customer type.
- At each new charge reservation, including automated jobs, authorize the
  initiating actor independently. Load and lock the actual evidence, checking
  its validity, revocation, provider binding and permitted usage. Never accept
  an authority projection from the request or substitute today's generation.
- Call `RecheckWorkspacePayment` with the target account, trusted evidence
  and initiating user ID (nil only for unattended use). Reject every error.
  A customer mismatch requires review; stale personal evidence requires new
  explicit payer consent, not approval by the successor.
- Reserve the charge exactly once **in that transaction** before committing.
  The shared workspace lock serializes with transfer and review. A reservation
  committed first remains attributable to its original payer. If transfer
  wins, a stale personal reservation fails. Do not hold database locks during
  provider I/O or turn a retry into a new reservation.

## Released client regression

With a disposable PostgreSQL instance configured via `PLATFORM93_DATABASE_URL`
and a non-owner `PLATFORM93_TEST_RUNTIME_URL`, run:

```sh
release=$(mktemp -d)
npm install --prefix "$release" --ignore-scripts @supaapps/platform93-sdk@0.9.1
PLATFORM93_RELEASED_SDK="$release/node_modules/@supaapps/platform93-sdk" \
  go test ./internal/httpapi -count=1 -run 'TestBilling(Identity|Merchant|Customer)|TestWorkspacePayment|TestRouting' -v
```

The published client reads and updates an upgraded profile, then checks out
against the HTTP API with a stubbed payment provider. A separate test enables
single-subscription enforcement and verifies duplicate checkout is denied.
The same published checkout call on an opted-in prepaid customer must return
409 without a provider request, payment, checkout reservation or grant.

The released workspace transfer method is also run unchanged after upgrading
a seeded database, with a separate denial for a workspace under review.
