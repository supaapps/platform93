# Application authorization

For app-owned user-management UIs and email/Google onboarding without control-plane
access, see [Application user administration](application-user-administration.md).

Platform93 authorizes application requests from the JWT `scope` claim. The
structured `roles` claim is for user interfaces and diagnostics; applications
must not authorize from role names alone.

## Checking the calling credential

`POST /v1/applications/{application_id}/me/permissions/check` evaluates the
intersection of the authenticated credential's scopes and the user's current
effective permissions. Both must cover each requested permission. A restricted
personal key or delegated session cannot borrow broader user roles or workspace
ownership. A JWT with an empty permission scope grants no permission, even if the
user has since received a role; refresh to pick up new grants. Revoked live grants
are denied even while the old token still contains them.

`matched_scopes` describes this intersection, retaining narrower paths where
wildcards overlap; denied results contain an empty array. Paths are matched only
at complete segment boundaries. Application-specific business-record rules still
belong to the consuming application; this endpoint does not prove record ownership.

Personal keys with an explicitly empty stored reduction list retain their existing
meaning of inheriting current live user scopes. This is distinct from an empty JWT
scope, which never means unrestricted access. Nonempty key reductions always cap
the key, including when live user access comes from a workspace-owner wildcard.

## New users and zero-permission tokens

Authentication does not automatically grant application permissions. Public
registration, including social registration, creates an application identity;
it does not assign a default role, create a workspace, or join an existing one.
A user can exist without a workspace.

The zero-permission application access-token contract is:

```json
{
  "actor_type": "user",
  "token_kind": "access",
  "scope": "",
  "roles": {
    "application": [],
    "workspaces": {}
  }
}
```

This is a claim excerpt, not a complete JWT. Normal issuer, audience,
application ID, session, subject, and expiry validation still applies. An empty
scope means no role markers or permission paths, not an invalid identity and
never unrestricted access. Permission-protected operations must deny access
unless their required scope is granted. Identity-bound self-service operations
can remain available according to their endpoint rules, including creating a
workspace as its owner.

The `scope` field must be present as a string, including when empty; do not
substitute `null`, a list, or a default wildcard. OAuth protocol scopes such as
`openid`, `profile`, and `email` do not grant application permissions.

## OAuth sessions and delegation

OAuth authorization-code and refresh exchanges require an active application user,
an unexpired, unrevoked session belonging to that user and application, an enabled
client, and active consent for that client. Revoking the session prevents new OAuth
tokens from being issued; ordinary offline JWT verification still cannot observe
revocation before an already-issued access token expires.

Delegated support sessions remain short-lived and non-renewable. They can use their
explicitly restricted application API permissions, but cannot authorize a new OAuth
grant. Existing OAuth grants bound to delegated sessions are also rejected during
exchange, refresh, introspection and userinfo; they cannot shed their restrictions
by becoming ordinary user tokens. Personal API keys cannot authorize OAuth grants.

Refresh-token consumption and successor persistence share a PostgreSQL transaction.
Only one overlapping rotation can succeed for the same credential. A persistence
failure rolls back consumption; later replay of a consumed credential revokes the
related OAuth token family. Clients should coordinate refresh requests rather than
retrying a consumed credential after an uncertain successful response.

Token-endpoint rate budgets separate failed authentication from verified issuance.
Invalid requests are accounted by client and peer address, while verified issuance
is accounted by client and authenticated subject. Failed requests cannot consume
the valid issuance budget, even behind a shared proxy. Forwarding headers are not
trusted as caller addresses; deployments must still apply appropriate ingress abuse
controls. These budgets do not replace client-secret entropy or ingress capacity limits.

## Default-role onboarding

There is currently no application setting that automatically assigns a role to
every newly registered user. A role named `member` or `default` has no special
behavior. Implement the desired onboarding policy explicitly:

1. In the application's **Roles** view, create an application-scoped role with
   the minimum required relative permissions. For example, `member` with
   `documents:read`.
2. Create or register the application user, then obtain their user ID from a
   verified session or administrative user record. Never trust a user-supplied
   ID as proof of identity.
3. In **Role assignments**, assign that role to the user without a workspace ID.
   The equivalent control API calls are shown below. These require an authorized
   Platform user, not the new user's token or a browser-held administrative secret.
4. Refresh the user's access token after assignment, or sign in again. Existing
   access tokens retain their earlier scopes until refreshed or expired.

```http
POST /v1/control/applications/{application_id}/roles
Content-Type: application/json

{"key":"member","name":"Member","scope":"application","permissions":["documents:read"]}
```

Use the returned role `id` in the assignment:

```http
POST /v1/control/applications/{application_id}/role-assignments
Content-Type: application/json

{"user_id":"{user_id}","role_id":"{role_id}"}
```

The refreshed token contains both the role marker
`/applications/{application_id}/roles/member` and the expanded permission
`/applications/{application_id}/documents/read`. Authorize against the permission,
not the role's display name. Application invitations can instead carry
`application_role_keys` and apply those roles atomically during acceptance.
Public registration alone does not perform that invitation assignment.

## Workspace onboarding

Workspace context is explicit in API paths and request bodies. Tokens contain
access to all assigned workspaces; there is no selected or implicit default
workspace claim. The consuming application may choose which workspace to show
in its UI, but must not treat that selection as authorization.

For a new personal workspace, the authenticated application user calls:

```http
POST /v1/applications/{application_id}/me/workspaces
Content-Type: application/json

{"key":"personal","name":"My workspace","metadata":{}}
```

Choose a key unique within the application; `personal` above is only an example.
The server binds ownership to the authenticated user. After refresh, the owner
receives `/applications/{application_id}/workspaces/{workspace_id}/*`. Owners are
not members and do not need a workspace membership role. Ownership transfer
still requires a live ownership check; the wildcard does not prove ownership.

For an existing workspace, invite the user with `workspace_role_keys`, or have
an authorized Platform user assign a workspace-scoped role using the control
role-assignment API with `workspace_id`. That assignment creates membership for
a non-owner user. Invitation acceptance applies membership and roles together.
User-driven invitations require `user_invitations_enabled`; administrative
invitations remain separate. Never place every registered user into a shared
workspace unless that is the application's explicit access policy.

## Permission keys

Role definitions, direct grants, delegation requests, and permission checks use
relative permission keys. A key is one or more lowercase ASCII segments joined
by `:`, for example `invoices:read`, `members:42:read`, or `members:42:*`.

Each segment starts with a lowercase letter or digit and may then contain
lowercase letters, digits, `.`, `_`, or `-`. `*` is valid only as the complete
final segment. A key is at most 160 characters. Whitespace, Unicode, `%`, path
separators, empty segments, traversal segments, and embedded wildcards are
rejected rather than escaped or normalized.

API callers never submit complete `/applications/...` paths. Platform93 combines
validated permission keys with trusted application and optional workspace UUIDs:

```text
invoices:read
-> /applications/{application_id}/invoices/read

members:42:*
-> /applications/{application_id}/workspaces/{workspace_id}/members/42/*
```

Wildcards match only complete path boundaries. A grant ending in `/*` does not
match a similarly prefixed sibling resource or another workspace.

## Roles and direct scopes

Roles are reusable application- or workspace-scoped permission sets. Direct
grants are immutable, additive assignments to one user or machine client and
are intended for dynamic resource-specific access. Revocation records who
revoked the grant and when; it does not mutate the original grant definition.

Workspace ownership is never represented by a grant. It remains a live database
fact and contributes the workspace owner wildcard only while ownership is active.
Invitations assign roles, not direct grants.

Tokens contain the sorted, deduplicated union of role markers, expanded role
permissions, active direct grants, and current workspace-owner wildcards. PATs
can only reduce the user's current effective scopes. Delegated tokens contain
only their validated reduction and expose empty structured roles.

## Verification

Use a Platform93 server SDK verifier. Verifiers require RS256, the installation
issuer, exact application audience and ID, a valid actor/token-kind pair, and
canonical authorization claims. A malformed, duplicated, cross-application, or
whitespace-injected scope invalidates the whole JWT.

Applications with many workspace assignments can produce large JWTs. Configure
ingress proxies and application servers to accept the required Authorization
header size; do not truncate the header or parse only a prefix.

## Access-token revocation

Ordinary application-user and machine access tokens carry a fresh UUIDv4
`jti`. Set `access_token_ttl_seconds` in the application's internal settings
to an integer from 60 through 300 (default 300). The setting applies to new and
refreshed access tokens, not existing tokens or refresh credentials. Permission
changes revoke affected unexpired access IDs without ending the user session.

| Backend verification | After local issuer, audience, actor, app, and expiry checks |
| --- | --- |
| Offline (default) | No network revocation check. Changed permissions can remain usable until expiry. |
| Cached | Check the complete UUID array from `GET /v1/applications/{application_id}/authorization/revocations`. The SDK coalesces polling per issuer/application at 30-second intervals and uses ETags. |
| Live | Check each request against `POST /v1/applications/{application_id}/authorization/verify-token` using a same-application machine client with `authorization:tokens:verify`. Return a temporary service error if verification is unavailable. |

Cached mode's 30-second window assumes successful polling. Failures or
malformed responses leave the last good list in effect: a known revoked ID is
still denied, while other otherwise-valid tokens can be accepted until expiry,
even on cold start. The public feed reveals revocation activity, but includes
no identity, session, or permission data. It covers permission changes, not
logout. Live verification also checks session, consent, or machine status.
Neither mode is a substitute for resource-token, delegation, or PAT validation.

TypeScript backends can opt in using `createRevocationAwareVerifier` from
`@supaapps/platform93-server`:

```ts
const verify = createRevocationAwareVerifier({
  issuer, applicationId, audience: `platform93:application:${applicationId}`,
  mode: "live", machineToken: () => verifierClient.token(),
});
```

In Go use `Verifier.VerifyCached` or `Verifier.VerifyLive`; in PHP and Python
use `RevocationVerifier`. For PHP-FPM, enable APCu for cached mode or select live
verification. Long-lived PHP workers can use the process-local cache. Use HTTPS
and never send API credentials to redirected verification endpoints.

Before any side effects, a consuming API should translate a stale-token error
to **HTTP 401** with an RFC 9457 JSON problem containing
`"code": "authorization_stale"`. Use the usual 401 for invalid credentials,
403 for an authenticated request that lacks permission, and 503 for live
verification unavailability. Platform93 authenticated request helpers renew and
retry a stale rejection once, with the original body and idempotency key.
Applications that supply their own HTTP layer need to apply the same rules;
do not retry arbitrary 401/403 responses or replay streaming requests.

Browser and native adapters keep refresh attempts across transient errors.
Explicit shared browser storage uses Web Locks for cross-tab serialization
and stores a refresh-attempt ID linked to a hash of the current credential.
Default browser storage remains in-memory. For cookie/BFF integrations, the
BFF must serialize refresh and preserve its own recovery attempt ID across lost
responses, and return a definitive `invalid_refresh_token` or `no_session`
problem (or 204 for no session) only when reauthentication is needed.
OAuth integrations can send `attempt_id` on ordinary refresh requests. Reuse
the same random UUIDv4 and request parameters to recover a committed result
within 30 seconds; a different attempt with the consumed credential is replay.

**Rolling upgrades:** Apply the migration and upgrade all P93 API/worker
instances while `PLATFORM93_REQUIRE_TRACKED_ACCESS_TOKENS` is unset. Wait at
least **five minutes and 30 seconds** after removing the last legacy issuer,
then set it to `true` on all API instances to reject missing registry entries.
For Helm, set `requireTrackedAccessTokens: true` only after that wait.
During the rollout, permission checks still reject registry entries already
marked revoked. Offline integrations require no rollout change.

## Connected Applications

Optional [resource authorization](resource-authorization.md) lets an external
OAuth client act for a user within explicitly consented capabilities and personal
or workspace contexts. It is separate from Platform-user support delegation,
roles, and direct grants. Resource tokens use `token_kind=resource_access`, a
registered resource audience, empty roles, and a required live authorization
check. Ordinary application verifiers reject them. Existing application tokens
and their scope behavior are unchanged.
