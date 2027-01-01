import test from "node:test";
import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { createStepUpClient } from "../dist/index.js";

test("step-up binds payload and fails closed on bad evidence or transport", async () => {
  const app = randomUUID();
  const action = { operation_id: randomUUID(), target: "item", action: "publish", requirement: { strength: "passkey", max_age_seconds: 30 } };
  const payload = new TextEncoder().encode("immutable");
  const expected = createHash("sha256").update(payload).digest("hex");
  let scenario = "ok";
  const client = createStepUpClient("https://platform.example.test", app, async () => "machine", async (url, init) => {
    assert.equal(init.redirect, "error");
    assert.equal(init.headers.Authorization, "Bearer machine");
    assert.equal(init.headers["Step-Up-User"], "subject");
    const body = JSON.parse(init.body);
    if (url.endsWith("/challenges")) {
      assert.equal(body.payload_sha256, expected);
      return Response.json({ challenge_id: randomUUID(), nonce: "opaque", methods: ["passkey_uv"], requirement: action.requirement, expires_at: new Date(Date.now()+30000).toISOString() }, { status: 201 });
    }
    assert.equal(body.operation.payload_sha256, expected);
    if (scenario === "offline") throw new Error("offline");
    if (scenario === "denied") return Response.json({}, {status: 403});
    const receipt = { application_id: app, user_id: randomUUID(), session_id: randomUUID(), operation: body.operation, factor: "passkey_uv", auth_time: Math.floor(Date.now()/1000) };
    if (scenario === "stale") receipt.auth_time -= 60;
    if (scenario === "method") receipt.factor = "totp";
    if (scenario === "payload") receipt.operation.payload_sha256 = "wrong";
    if (scenario === "target") receipt.operation.target = "different";
    return Response.json(receipt);
  });
  assert.equal((await client.start("subject", action, payload)).nonce, "opaque");
  const consume = () => client.consume("subject", "p93_step_example", action, payload);
  assert.equal((await consume()).factor, "passkey_uv");
  for (scenario of ["stale", "method", "payload", "target", "offline", "denied"]) await assert.rejects(consume);
});
