# Customer invoice history

This API reads [external invoices and credit notes](external-invoices.md).
The provider invoice API at `/me/invoices` and its SDK method `listInvoices()`
are unchanged. Existing sign-ins and checkouts need no new settings or scopes.

## History

Use an application user's bearer token. All customer paths below are relative
to `/v1/applications/{application_id}/billing/invoice-history`.

- GET the base path for the caller's own account. Add `?workspace_id={id}`
  for a workspace. The current owner or an active member with both a current
  grant and token authority for workspace `billing:manage` can read it.
  Personal API keys, machine credentials and delegated sessions are not accepted.
- The response contains up to 25 matched documents in descending import ID
  order. Pass the last page's `next_cursor` as `cursor` until it is null.
  Signed monetary fields are decimal integer **strings** in currency minor
  units. A blank due date means none was supplied. Missing settlement
  amounts are null, not zero.
- Reference-only records show invoice details and `downloadable: false`.
  No archive URL or external document credentials are returned. The server
  never follows the reference.

Control administrators can inspect the same totals, dates, source, external
ID, invoice number and settlement status under Billing > Customers > Manage
or GET `/v1/control/applications/{application_id}/billing/customers/{subject_type}/{subject_id}/invoices`.
The admin history also includes imports under review. Invoice totals come
from `invoice_settlement_status` (migration 00042). Migration 00043 indexes
history and allocation lookups.

Both history GETs need a writable database. For matched invoices imported
before migration 00042, the first read can restore missing settlement lines
from encrypted metadata under shared profile and invoice locks. This affects
only the returned page, not the next cursor's rows. It creates no payment or
event. If the restored balances do not reconcile to the invoice gross, the
request fails rather than reporting an estimated balance.

Matched credit notes show as credited with signed
document amounts and null settlement totals. Count settlement amounts only
on the original invoice: a credit note documenting a waiver does not reduce
the outstanding amount again.

## Download a stored original

1. POST `/access` with `{"invoice_id":"..."}` and optionally `workspace_id`.
   The response contains a private `grant` and UTC `expires_at`.
2. Within 60 seconds POST `/download` with the same fields and `grant` in
   the JSON body. Use the same user session. Access is checked again,
   including workspace assurance, live membership, authority and review state.
3. Decode `content_base64` to obtain the exact original bytes. Treat these
   bytes as untrusted attachments. Do not render active content inline,
   log response bodies or grants, put grants into URLs, or cache the data
   in shared storage. There is no public file URL.

Access requires the same profile, merchant and original ledger subject.
[Workspace transfers](billing-profiles.md#workspace-ownership-and-payment-consent)
change the administrator, not the legal customer. A transfer invalidates
previous grants. A customer review blocks customer history and downloads;
confirming the same customer permits new grants, never old ones. A different
legal customer requires a separate account and cannot inherit documents.
Erased originals cannot be recovered through this API.

## SDK helpers

Supply a direct user access-token callback, not a machine secret. Download
helpers request a new grant and redeem it without navigating to a URL.

| Client | History | Original |
| --- | --- | --- |
| TypeScript application | `app.invoiceHistory({ workspaceId, cursor })` | `(await app.downloadInvoice(id, workspaceId)).content` |
| TypeScript server `createInvoiceClient({ baseUrl, applicationId, accessToken })` | `client.listInvoices({ workspaceId, cursor })` | `(await client.downloadInvoice(id, workspaceId)).content` |
| Go `client.Client` with `AccessToken` | `c.ListInvoices(ctx, workspaceID, cursor)` | `c.DownloadInvoice(ctx, id, workspaceID)` returns bytes in `Content` |
| Python `ApplicationAdministrationClient` | `api.list_invoices(workspace_id, cursor)` | `api.download_invoice(id, workspace_id)` |
| PHP `ApplicationAdministrationClient` | `$api->listInvoices($workspaceId, $cursor)` | `$api->downloadInvoice($id, $workspaceId)` |

Omit the workspace for personal history (empty string in Go). Use an empty
cursor for the first page. The generated client exposes `listCustomerInvoices`,
`requestInvoiceAccess`, `downloadCustomerInvoice` and `listAdminCustomerInvoices`.
