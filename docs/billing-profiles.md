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
without a tax number. Omitted fields are preserved. Empty strings clear the new
contact, legal name, billing email and locale fields. A supplied `tax_ids`
array replaces the list; use `[]` to clear it. Types are lowercase identifiers,
not proof of tax registration. The legacy scalar remains separate.

Use the existing user or workspace addresses for postal information, including
`country_code` and `region`. The active address is referenced by
`default_address_id`. When creating a Stripe customer, explicit legal name and
billing email take precedence over profile name and email. Existing Stripe
customers are reused. Typed tax IDs are not sent as provider metadata.

## Legal seller

A machine client with application `billing/write` can perform these operations.
Send a distinct `Idempotency-Key` for each operation and reuse it for retries.

1. POST `/billing/merchants` with `{"legal_name":"Example Seller"}`. Retain the returned seller ID.
2. POST `/subjects/{subject_type}/{subject_id}/billing/merchant` with the profile
   `version`, `merchant_id` and optionally an `accounting_reference`. Use the same
   seller and latest version to change the reference, or an empty string to clear it.
3. Read the updated profile via GET `/subjects/{subject_type}/{subject_id}/billing`
   with application `billing/read`, or through the existing profile endpoints.

An account cannot switch sellers or reference another application's seller.
A stale version, unavailable seller or reassignment returns 409. Seller identity
is independent of inherited payment credentials. Customer identity never alters
login data, payment strategy, credit limits or [checkout policies](recurring-checkout-policy.md).
Only collect missing seller or address data for features that need it.

## Released client regression

With a disposable PostgreSQL instance configured via `PLATFORM93_DATABASE_URL`
and a non-owner `PLATFORM93_TEST_RUNTIME_URL`, run:

```sh
release=$(mktemp -d)
npm install --prefix "$release" --ignore-scripts @supaapps/platform93-sdk@0.9.1
PLATFORM93_RELEASED_SDK="$release/node_modules/@supaapps/platform93-sdk" \
  go test ./internal/httpapi -count=1 -run 'TestBilling(Identity|Merchant)' -v
```

The published client reads and updates an upgraded profile, then checks out
against the HTTP API with a stubbed payment provider. A separate test enables
single-subscription enforcement and verifies duplicate checkout is denied.
