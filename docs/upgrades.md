# Upgrades

## Tenant isolation (migration 00015)

**Required credential change.** Keep one dedicated database per installation.
Applications and organizations share it. No export, recreation, or per-application
role is needed. Take a verified backup and plan a maintenance window: enabling
policies locks tenant tables. Stop old workers, dispatchers and API processes;
old owner connections would bypass isolation.

1. Keep the existing schema owner for maintenance. Create a separate unprivileged
   login, unique on this PostgreSQL cluster. For example, as a database
   administrator in psql, run `CREATE ROLE platform93_runtime LOGIN;` followed by
   `\password platform93_runtime`. Do not grant membership in other roles,
   database or schema ownership, schema CREATE, TRUNCATE, replication, role or
   database creation, superuser, or BYPASSRLS. Check inherited PUBLIC privileges
   on older databases. Use a dedicated database and public schema: migration
   grants runtime DML on tables there, excluding migration history.
2. Set `PLATFORM93_DATABASE_URL` (or its `_FILE` equivalent) to the owner URL in
   the maintenance job. Run `PLATFORM93_RUNTIME_ROLE=platform93_runtime platform93 migrate`,
   then `platform93 doctor`. Keep the role setting for future migrations, which
   refresh grants even if the schema is already current. This does not create
   logins or change passwords. Keep maintenance credentials out of runtime pods.
3. Use only the restricted login URL for `serve`, `worker`, `dispatcher`,
   `bootstrap` and `recover`. Check readiness and sign-in, a scoped list, and
   a test delivery before restoring traffic. For Helm, update the database Secret
   before upgrading, including `maintenance-url`, `runtime-role` and `database-url`.
   Do not reuse stale chart values. Compose uses `maintenance_url` and `database_url`
   and expects role `platform93_runtime`.
4. If rollout fails, stop new binaries and correct credentials or grants before
   retrying. Do not disable RLS or give runtime the owner password. To revert the
   schema, restore the pre-upgrade backup and matching release in isolation;
   reverting the new scope columns in place would discard attribution.

## Daily activity (migration 00014)

Apply the migration before updating token issuers. The signup index build blocks
writes to `users` until the migration commits. Schedule a low-traffic window for
large installations. Activity starts with updated issuers, so the first day and
any rolling upgrade period can undercount users.

Daily activity counts each application account once per UTC day on ordinary
sign-in or refresh, including background refreshes. The sweep retains 28 days.
Signups count all account creations, including later soft-deleted accounts, not
net growth. Hard deletion removes the account and its activity history.

## Stripe webhook acknowledgements and retries

Signed unsupported or clearly unrelated events now return HTTP 200 with a typed
`ignored` acknowledgement instead of an application-attribution 422. Processed and
completed duplicate deliveries return `processed` and `duplicate` acknowledgements.
No migration or new dashboard is required; ignored events have safe log diagnostics
and do not appear as processed application billing receipts.

Signature, application isolation and retryable failures remain enforced. Failed
receipts can now retry instead of being prematurely acknowledged as duplicates;
receipt completion, billing state, grants and events commit atomically. Replaying
an already completed receipt is a no-op. Existing reconciliation APIs remain
available for state reconciliation. See [Stripe provider setup](provider-inheritance.md#stripe).

## Application email sender names

Optional `email_sender_name` in internal application configuration overrides the
display name for that application's emails, including inherited SMTP. Configure it
under **Providers → Email**; clear it to restore the provider default. Existing
installations keep their current senders without a database migration. The shared
sender address and SMTP credentials are unchanged, as are other applications and
control-plane emails. See [provider inheritance](provider-inheritance.md).
All email display names now use standard mailbox quoting and RFC 2047 encoding,
with folding between encoded words for long Unicode names. Names with quotes or
non-ASCII characters retain their decoded text; clients should not depend on the
previous raw `From` header representation.

## Credential-bounded permission decisions

The permission-check endpoint now requires both the authenticated credential's
scope ceiling and current live user authority. Integrations that relied on a
restricted key/delegation or stale/empty-scope JWT receiving the user's full
permissions will receive denied decisions instead. `matched_scopes` reflects the
narrower intersection, not unrestricted user grants. No route, response-field or
database migration is required for this correction.

The response shape is unchanged; `matched_scopes` is sorted and deduplicated and
may contain narrower scopes than before. Consumers must not rely on its previous
ordering or unrestricted values.

Nonempty personal-key reductions correctly retain narrow permissions covered by
a broader live wildcard. Empty stored PAT reductions continue to inherit live
user access; empty JWT scopes remain deny-all for permission checks. PAT scope
restrictions are read atomically with authentication and retired applications
cannot authenticate keys. Consumer business-record authorization remains separate.
The wildcard-reduction correction also applies to other permission-protected
routes using the authenticated key's or delegation's effective permissions, not
only the permission-check endpoint; it never grants beyond either scope ceiling.

## Passwordless email delivery

Migration 00010 publishes delivery-aware versions of the unchanged English
authentication defaults, preserving their archived versions and all customizations.
For customized/localized templates, wrap optional code and link sections in
`{{#if code}}...{{/if}}` and `{{#if magic_link}}...{{/if}}`, respectively.
Code-only delivery no longer depends on a configured sign-in redirect. Link or
combined delivery without an explicit registered or configured redirect now returns
422 `sign_in_redirect_required` instead of silently sending an empty link. Configure
the application's sign-in flow or pass an allowed `redirect_uri` before requesting
`link` or `both`. See [notification templates](notifications.md).

## Application administration and invitations

The release adding application-user administration requires a forward migration
and an updated invitation client flow. Invitation URLs/codes no longer establish
sessions by themselves; recipients authenticate independently. Existing pending
invitations remain valid, while pre-upgrade invitation-only authorization codes
expire and in-flight provider invitations must restart. Administrative invitation
mutations require audit reasons, idempotency keys and explicit versions as applicable.
See [the administration and onboarding guide](application-user-administration.md).

Compatibility details for this upgrade:

- A credential-bearing account not verified before invitation creation requires
  fresh invitation-bound mailbox proof, including pending invitations. That proof
  atomically resets the old password, identities, MFA/passkeys and recovery codes,
  revokes stored sessions/OAuth credentials/PATs/delegations, invalidates pending
  authentication challenges and then accepts the invitation. Existing sessions
  or a later verification flag cannot authorize recovery. The UUID and application
  data remain unchanged. Established verified accounts keep their credentials.
  Explain this recovery to recipients in headless onboarding; they can configure
  new login methods after completion. Offline JWT integrations still observe old
  access tokens until expiry. No external-provider account deletion is attempted.
  Recovery also revokes OAuth consents and connected-app grants. In-flight login
  attempts are bound to the account's authentication epoch and cannot mint a new
  session or MFA challenge across a committed recovery. Old MFA methods are
  intentionally removed; applications requiring MFA must guide the recipient to
  enroll a new factor after recovery before exposing MFA-protected features.
  Credential-creation requests require a live non-delegated application session;
  personal keys cannot create replacement keys or provider links. A concurrent
  credential reset returns `401 authentication_restarted`; start authentication
  again rather than retrying the old proof or session.
  PAT/delegated/machine credentials receive `403 direct_authentication_required`
  for credential creation rather than a misleading expired-session response.
- Invitation list responses now default to 20 records, ordered by ascending UUID,
  with search, bounded limits and `next_cursor`. Follow pagination rather than
  assuming the response includes every invitation.
- Workspace owners refresh their token after workspace creation before managing
  invitations. Live ownership does not expand the token's original permissions.
- Administrative DELETE calls include a JSON audit `reason`. Application/machine
  invitation mutations require explicit versions where applicable. Control
  resend retains its existing optional version-header behavior.
- Resend uses the shared credential-rotation operation: old invitation codes,
  links and outstanding authentication challenges become invalid. Copy-only
  rotation does not send an email or change the last successful queue timestamp.
- Machine token permission paths already come from persisted role assignments
  and direct grants, not the client's OAuth protocol-scope allowlist alone.
  Invitation administration now also rechecks those grants live, so revocation
  takes effect without waiting for token expiry. Existing machine service-read
  contracts retain their ordinary token checks.
- New idempotency response receipts are encrypted; old plaintext receipts remain
  readable until normal retention cleanup. If encryption fails after a committed
  mutation, a 503 cannot imply rollback. Do not retry with a different key: inspect
  the resource before further action. Such an incomplete receipt cannot recover
  a one-time URL; use explicit invitation rotation if needed after the cooldown.

Platform93 uses forward-only application migrations during normal upgrades. Before an
upgrade, retain a tested PostgreSQL backup, the matching installation master key, the
current image digest, and the current Helm values.

```sh
platform93 backup /backups/pre-upgrade.dump
helm get values platform93 -n platform93 -o yaml > platform93-values.yaml
helm upgrade platform93 oci://ghcr.io/supaapps/charts/platform93 \
  --namespace platform93 --version TARGET_VERSION --reuse-values
kubectl -n platform93 wait --for=condition=complete job/platform93-migrate --timeout=5m
kubectl -n platform93 rollout status deployment/platform93-api
kubectl -n platform93 exec deployment/platform93-api -- /app/platform93 doctor
```

An application rollback is safe only when the target release supports the database
schema left by the newer release. If the release notes do not explicitly say so, restore
the pre-upgrade database backup and deploy the prior image together while all Platform93
processes are stopped.

## Alpha installations

The schemas published before `v0.1.0` are development snapshots and are not migration
targets. Recreate alpha databases, bootstrap a fresh installation, and configure the
required organizations, applications, users, providers, products, and roles again.
Platform93 does not automatically import data from older Supaapps installations and
does not adopt existing Stripe products, prices, customers, or subscriptions.

After `v0.1.0`, `migrations/00001_foundation.sql` is permanent history and must never be
edited or squashed. Every schema change requires a new numbered migration.
