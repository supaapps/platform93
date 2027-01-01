# Delayed account changes

For secondary destinations see [Security contacts](security-contacts.md).
They always have a hold, even when other account changes have no delay.

Existing applications have no hold. In application settings, open **Account
change delays** under authentication and access. Configure a verified email
provider first. An account must have an existing verified primary email before
it can request a delayed change. The new destination cannot approve a change.
Use the internal configuration PATCH with the current application ETag:

```json
{
  "account_change_delays": {"password": 3600, "recovery": 86400, "email": 3600},
  "account_change_tiers": {"mfa": {"mfa_removal": 86400, "unlink": 7200}}
}
```

Each supplied map replaces that map; omit it to preserve the current settings.
Seconds range from zero to 31536000. User tiers are mfa, passkey and
two_passkeys. Account credentials are personal, not workspace-specific.
The longer of the user tier and application minimum applies. Recovery also
respects the password delay. Reducing the policy never releases an existing
hold early. Disabling delegation is independent; even enabled delegation
cannot act as a direct session. There is no support override.

## Client behavior

Continue using the existing current-password, new-email verification, password
reset, MFA removal and identity unlink routes. Do not equate any 2xx response
with immediate activation. A 202 body with status pending includes id, action
and apply_after (a UTC lower bound). A password reset may instead return an
authentication continuation. A pending reset never starts a session.

```ts
const app = client.application();
const { items } = await app.listAccountChanges();
for (const item of items) {
  if (item.status !== "pending") continue;
  showPending(item.action, new Date(item.apply_after), async () => {
    await app.cancelAccountChange(item.id);
  });
}
```

Use a direct application session. The last 50 requests are returned, newest
first. Present the cancellation callback only after explicit user confirmation.
The old address also receives a security notice. Opening its link is safe;
only submitting the separate cancellation code can cancel a pending request.
The code is not an authentication credential. It expires on cancellation or
application. Do not send it to an application backend or put it in a URL.

The lifecycle worker rechecks the original account version, status and
policy. Any account version change, including an unrelated profile edit,
invalidates the original request. If the alert is still queued or retrying
at the first due check, the request is cancelled; initiate a new request
once delivery is working. A delayed but successful SMTP
delivery extends the cancellation window; failed delivery, account changes
or a conflicting factor minimum cancel the request. Applied password resets
revoke all sessions; email and password changes revoke other sessions.
Sign in again after a delayed reset. If invitation recovery would replace
pre-existing credentials without a trusted prior contact, a configured hold
blocks that recovery path; possession of an invitation does not bypass it.
Administrative profile editing cannot set passwords or remove factors.

The pending, cancelled and applied account.change events carry only the user
ID, change ID and action. Never use these events as proof of authentication.
