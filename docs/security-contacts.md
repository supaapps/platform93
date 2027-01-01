# Security contacts

Use the application's **direct user session**, not a delegated session,
personal token or backend. Contacts are alert destinations only. They are
never sign-in, MFA, password reset or recovery factors. Push is not supported.

## Enrollment and changes

Configure a verified primary mailbox and email provider first. A user can
have up to five active contacts. The React package exports
`SecurityContactsPanel`; pass a stable application client and remount it
when the signed-in account changes. Enable its SMS option only when an
adapter is installed.

```tsx
const app = auth.client.application();
<SecurityContactsPanel key={userId} application={app} />
```

For a custom UI, use the same session for both calls:

```ts
const { contact_id } = await app.startSecurityContact({
  channel: "email", destination: secondaryEmail,
  // Optional: replaces: existingContactId
});
const change = await app.verifySecurityContact(contact_id, enteredCode);
showPending(change.apply_after);
```

The first POST sends an independent code to the destination. Verification
expires after ten minutes or eight failed attempts. Neither the destination
nor its code is a cancellation credential. Send proof only in a POST body.
The second POST returns 202, **not activation**. Replacements and
`app.removeSecurityContact(id)` use the same [held changes](account-changes.md).
The minimum delay is the longest of one hour, the email delay and the
`security_contact` delay, including applicable tier rules. The primary alert
must be delivered and the full window must elapse. Only the verified primary
email receives a cancellation code. Existing active contacts get a separate
notice without the code. A replacement switches atomically at application.
Use `listAccountChanges()` and `cancelAccountChange(change.id)` to review
and cancel. `listSecurityContacts()` returns active IDs and channels only.

## Delivery

Run both lifecycle and delivery workers. Direct sign-ins, WebAuthn activation
and removal, pending changes, and signed Stripe payment method attached,
updated and detached events for mapped user customers enqueue independent
deliveries. Subscribe the provider endpoint to those events. Detach events
need the previous customer reference if the current one is absent.

- Secondary email uses a verified SMTP provider on a public host with implicit
  TLS or mandatory STARTTLS. Use a mailbox distinct from the primary.
- SMS requires an E.164 number and a trusted implementation of
  `platform.SecuritySMS` installed on the API and worker apps. Honor the
  context deadline, deduplicate by delivery ID and use a fixed secure provider,
  not a user-provided endpoint. The worker caps attempts at 100 per application
  per 24-hour window, including verification and retries. Sign-in alerts stop
  at 80 attempts to reserve capacity for other messages. Limited alerts retry
  in the next window within the three-attempt budget. Verification codes are
  never carried over to a new window.
- Webhooks require public HTTPS on port 443, no credentials, query or fragment,
  and a separately generated shared signing key (32-128 characters) in the
  `signing_key` body field. Never put secrets in paths or URLs. Resolution is
  checked again at dial time, with redirects and proxies disabled. Obtain the
  verification code from the signed verification message, not an HTTP response.
  Validate `Platform93-Signature: t=<unix-seconds>,v1=<hex>` using HMAC-SHA256
  with the UTF-8 key over the ASCII timestamp, a period and the exact body bytes.
  Compare in constant time, reject stale timestamps and deduplicate the JSON
  `id`. The only other fields are `type` and `message`. Return 2xx.

Delivery is at least once. Each contact/event has one queue row with redacted
results, up to three attempts and one- then two-minute retry delays. No raw
provider failures, addresses or codes are copied to audit records. Held
contact transitions use the account-change audit log, not the closed v1
account-change event enum. Downgrading below migration 29 drops contacts,
delivery history and their holds; upgrading again does not restore them.

## Application backend

Assign the application role permission `security-alerts:send`, allow the
scope on the machine client, and explicitly request it. Reuse an event UUID
for retries. No arbitrary message, destination, credentials, links or
marketing content are accepted.

```ts
const backend = new Platform93MachineClient({
  baseUrl, applicationId, clientId, clientSecret,
  scopes: [`/applications/${applicationId}/security-alerts/send`],
});
await backend.sendSecurityAlert({
  template: "suspicious_activity", user_id: userId, event_id: eventId,
});
```

Only active users of this application are valid subjects. The response is
204 even with no contacts. Requests including retries count toward limits
of three per user and 60 per application per hour. The audited event ID,
client and subject deduplicate retries without disclosing delivery counts.
