# One proof per operation

Action proof supplements, never replaces, normal authorization, application
assurance, account holds or the ten-minute recent-login requirement. A new
TOTP or user-verified discoverable WebAuthn assertion proves one operation.
Neither ceremony updates the session, and refreshing access does not renew
the proof. The opaque assertion is not a JWT or an access token.

## Policy and rollout

GET or PUT `/v1/control/applications/{application_id}/step-up`. PUT replaces
all rules. By default the map is empty and self-service behavior is unchanged.
For example:

```json
{"rules":{
  "me.password.change":{"strength":"mfa","max_age_seconds":60},
  "document.publish":{"strength":"passkey","max_age_seconds":30}
}}
```

A backend challenge always requires fresh proof, even without an action rule.
The stronger requirement and shorter lifetime win. The service rechecks live
session, active method, assurance, workspace membership and rule at use.
`mfa` permits eligible TOTP or verified passkey; `passkey` requires a
discoverable WebAuthn credential with UV. A synced passkey is not evidence
of hardware backing. Enroll factors before rollout. A TOTP already used in
the current step may require waiting for a new code. Recovery codes cannot
authorize an action.

All paths below are under `/v1/applications/{application_id}`. Never log
authorization, Step-Up-User, Step-Up-Assertion, proofs or sensitive bodies.
Use TLS and non-secret, immutable resource identifiers for targets.

## Hosted OIDC and a backend

After hosted login, the relying party keeps the ordinary user access token
server-side. Use a confidential machine client with the application
`step_up:manage` permission. Send its bearer to
`POST /service/step-up/challenges` and `POST /service/step-up/consume`,
with the raw user access token in `Step-Up-User`. The client identity is
the audience. Machine, delegated, personal API key, resource and control
credentials are not user proof.

Example using the TypeScript server package and an existing authenticated
backend. Derive action, immutable target, workspace and payload on the server.
Keep the operation ID stable across retries.

```ts
const step = machine.stepUp();
const operation = {
  operation_id: pending.id, action: "document.publish",
  target: pending.documentVersion, workspace_id: pending.workspace,
  requirement: { strength: "passkey" as const, max_age_seconds: 30 }
};
const bytes = new TextEncoder().encode(pending.exactRequestBody);
const challenge = await step.start(session.accessToken, operation, bytes);
```

Show the pending operation and request explicit confirmation. Your
CSRF-protected backend relays the following calls with the same user bearer.
Keep the challenge ID and nonce in the pending operation. Register and use
the passkey on the same verified RP origin. A passkey registered on another
host cannot be used from an unrelated relying party.

```js
// Browser: relay posts only to your backend's fixed, session-bound endpoints.
const { options } = await relay("options", { origin: location.origin });
const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options.publicKey);
const credential = await navigator.credentials.get({ publicKey });
if (!credential) throw new Error("Cancelled");
await relay("prove", { credential: credential.toJSON() });
```

Relay `options` to `POST /me/step-up/challenges/{challenge_id}/options`,
and `prove` to the sibling `/prove` with the stored nonce. For TOTP skip
options and send `{nonce, code}` to prove. Keep the returned assertion
server-side. On cancellation DELETE the challenge path. Never accept a
client-selected relay URL or forward backend credentials to the browser.

```ts
// Backend: reload and lock the operation. Rebuild bytes from the actual
// proposed change, not a browser-supplied digest.
const receipt = await step.consume(session.accessToken, assertion, operation, bytes);
if (receipt.user_id !== session.sub || receipt.session_id !== session.sid)
  throw new Error("Wrong user session");
await commitOnce(operation.operation_id, bytes);
```

Go servers use `client.StartStepUp(ctx, userToken, action, payload)` and
`client.ConsumeStepUp(ctx, userToken, assertion, action, payload)` with
`client.StepAction`. Reject any error or unexpected subject/session.

## Headless self-service

Initiate with the user's own bearer via `POST /me/step-up/challenges`.
The reserved actions and targets are:

| Actions | Target |
| --- | --- |
| me.password.change, me.email.start, me.email.verify | User UUID |
| me.delete, me.anonymize, me.recovery.regenerate | User UUID |
| me.mfa.remove | Method UUID |
| me.identity.unlink | Identity UUID |

Example with a JSON helper that rejects non-success responses and sends the
same user bearer on each request:

```js
const body = JSON.stringify({ current_password, new_password });
const sum = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(body));
const payload_sha256 = Array.from(new Uint8Array(sum),
  b => b.toString(16).padStart(2, "0")).join("");
const operation_id = crypto.randomUUID();
const { challenge_id, nonce, methods } = await post("/me/step-up/challenges", {
  operation_id, action: "me.password.change", target: userId, payload_sha256,
  requirement: { strength: "mfa", max_age_seconds: 60 }
});
if (!methods.includes("totp")) throw new Error("Use a passkey");
const { assertion } = await post("/me/step-up/challenges/" + challenge_id + "/prove",
  { nonce, code: await askForNewCode() });
await sendExactBody("/me/password/change", body,
  { "Step-Up-Assertion": assertion, "Idempotency-Key": operation_id });
```

Hash exact request bytes, including whitespace. Hash zero bytes for an empty
body. Each challenge expires within five minutes and a successful proof
cannot extend it. A mismatch does not consume an assertion. Self-service
consumption and the mutation commit together. The separate operation ledger
prevents a second commit with the same application, audience, user and
operation ID even after challenge cleanup.

## Failure boundaries

When a protected account change returns 202, the proof is spent even if the
response is lost. Replaying it returns 403. Inspect `GET /me/account-changes`
under the application first. If a new operation is necessary, obtain a new
challenge and proof rather than resubmitting the old one.

A backend receipt authorizes one attempt, not a reusable session upgrade.
Keep an independent unique operation ID and outcome in the backend's own
transaction with the side effect, or use an outbox and a downstream
idempotency key. A remote consume and your database cannot commit atomically.
A lost response might mean the proof was consumed without the action running.
Reconcile durable state before retrying; do not generate a fresh operation ID
blindly. On a timeout, invalid receipt or unavailable verifier, do not act.
Offline JWT verification cannot establish a current or unused action proof.
