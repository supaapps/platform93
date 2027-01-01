# Application authentication assurance

The default is no mandatory enrollment and no discoverable login. Password,
email, invitation and social sign-in still challenge users with active second
factors. This policy does not configure Platform users or machine clients.

## Rollout

Personal API keys and support delegations cannot prove a second factor. A
mandatory policy denies those credentials, including existing delegations,
for the affected scope. Review automated workflows before enforcement. The
enrollment preview counts users, not API keys or delegated sessions.

Enabling discoverable login requires resident credentials for new WebAuthn
registrations. After enrolling, sign in with each passkey to verify discovery;
registration alone does not count towards the passkey minimum. Password and
TOTP alone cannot satisfy a passkey minimum.

Use the application's authentication settings, or GET and PUT
`/v1/control/applications/{application_id}/assurance`. Preview first:

```json
{
  "preview": true,
  "policy": {
    "require_mfa": true,
    "methods": ["totp", "webauthn"],
    "passkey_login": true,
    "minimum_passkeys": 0
  }
}
```

PUT replaces the entire floor. Use `preview: false` to apply. Preview returns
the previous settings and active-user counts in scope, including users needing
setup and users with no unused recovery codes. These are inventory counts, not
proof that someone can reach a credential, access a code, or sign in from a
particular origin. Arrange recovery support before enforcement. Changes can
interrupt active sessions and refresh, including older clients that cannot
handle a 202 continuation.

Instead of `policy`, supply `tier` and exactly one of `user_id` or
`workspace_id`. Values are `inherit`, `mfa`, `passkey`, and `two_passkeys`.
User requirements apply throughout the application. Workspace requirements
apply to that workspace, not general login or other workspaces. Inherit
removes only the extra requirement. Mandatory flags combine with OR and the
highest minimum wins. The application defines eligible methods. Enable
passkey login and WebAuthn before assigning a passkey tier. Remove dependent
tiers before disabling passkey login.

A positive minimum (1-10) requires mandatory MFA and passkey-first sign-in.
Only active credential IDs that completed a discoverable assertion with user
verification count, not registrations or ordinary second-factor assertions.
The count is application-wide across RP IDs. Two IDs do not prove independent
devices. A single verified assertion is used at sign-in; the minimum is an
inventory requirement, not a quorum of signatures.

## Sign-in

Paths below are relative to `/v1/applications/{application_id}`.

1. For passkey login POST `/auth/passkey/options` with an optional trusted
   origin. Use the returned public-key options with the browser's credentials
   API. POST `ceremony_id` and the serialized assertion as `credential` to
   `/auth/passkey/verify`. A failed assertion needs fresh options. Register
   and sign in at the same RP; use the hosted origin for hosted sign-in.
2. On 202 with `mfa_required`, prove an existing method using the ordinary
   MFA challenge endpoints. A recovery code permits replacement enrollment
   rather than satisfying mandatory MFA. When a passkey tier is already met
   in inventory, start with passkey login rather than password plus WebAuthn.
3. On 202 with `enrollment_token`, send that bearer only to
   `/auth/enroll/totp` then `/auth/enroll/totp/{method_id}/activate`, or
   `/auth/enroll/webauthn/options` then `/auth/enroll/webauthn/verify`.
   Use the same bodies as authenticated MFA registration. The continuation
   expires in five minutes and is consumed at activation. Store any new
   recovery codes securely. Sign in again, selecting the newly registered
   passkey to verify it. Repeat for additional credentials. For a workspace
   step-up, signed-in users can enroll via `/me/mfa` after recent direct
   authentication and sign in again before retrying access.
4. Hosted flows keep continuations in private interaction state. The browser
   uses the enrollment stage and resumes sign-in, not OAuth approval, after
   registration.

## Token evidence

`auth_time` is the session authentication time in Unix seconds. `amr` lists
the methods used. `acr` is `urn:platform93:primary`, `urn:platform93:mfa`
(TOTP or WebAuthn second factor), or `urn:platform93:passkey-uv` (discoverable
login with verified user interaction, AMR `webauthn` and `passkey_uv`).
Recovery alone is not reported as MFA. These are local classes, not device
attestation, hardware backing or a certification level. Refresh does not
upgrade evidence. Older tokens may lack these claims.

Offline signature and expiry checks do not see policy, tier, factor inventory
or session changes. Scope and role claims are not proof of workspace
assurance. Use online authorization for protected operations, including the
specific workspace on resource checks. Do not rely on an application-wide
introspection result alone to authorize a workspace.
