import assert from "node:assert/strict";
import test from "node:test";
import { Platform93Client } from "./dist/index.js";

test("saved methods keep subject, explicit agreement and pending detach status", async () => {
  const subject = { subject_type: "workspace", subject_id: "a/b" };
  const path = "/v1/applications/app/subjects/workspace/a%2Fb/billing/payment-methods";
  const terms = { agreed: true, agreement_version: "off_session_v1", purpose: "invoice",
    timing: "on_due_date", currency: "EUR", max_amount_minor: 5000, provider_id: "provider",
    merchant_id: "seller", success_uri: "https://example.test/ok", cancel_uri: "https://example.test/cancel" };
  const calls = [];
  const app = new Platform93Client({
    baseUrl: "https://issuer.example", applicationId: "app", accessToken: () => "user",
    fetch: async (url, init) => {
      calls.push([init.method, new URL(url).pathname]);
      if (new URL(url).pathname.endsWith("/authenticate")) {
        assert.deepEqual(JSON.parse(init.body), { attempt_id: "attempt" });
        return Response.json({ client_secret: "test-secret", status: "requires_action" });
      }
      if (init.method === "POST") {
        assert.equal(init.headers["Idempotency-Key"], "setup-key");
        assert.deepEqual(JSON.parse(init.body), terms);
        return Response.json({ funds_reserved: false }, { status: 201 });
      }
      if (init.method === "GET") return Response.json({ items: [] });
      if (init.method === "DELETE") return Response.json({ revoked: true, detach_pending: true }, { status: 202 });
      return new Response(null, { status: 204 });
    },
  }).application();
  assert.equal((await app.setupPaymentMethod(subject, terms, "setup-key")).funds_reserved, false);
  assert.deepEqual(await app.listSavedPaymentMethods(subject), { items: [] });
  assert.equal((await app.authenticateCatalogCharge(subject, "m/1", "attempt")).status, "requires_action");
  assert.equal((await app.authenticateCustomCharge(subject, "m/1", "attempt")).status, "requires_action");
  await app.defaultPaymentMethod(subject, "m/1");
  assert.equal((await app.removePaymentMethod(subject, "m/1")).detach_pending, true);
  assert.deepEqual(calls, [
    ["POST", path + "/setup"], ["GET", path], ["POST", path + "/m%2F1/authenticate"], ["POST", path + "/m%2F1/authenticate"],
    ["PUT", path + "/m%2F1/default"], ["DELETE", path + "/m%2F1"],
  ]);
});
