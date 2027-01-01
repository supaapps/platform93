import assert from "node:assert/strict";
import test from "node:test";
import { Platform93Client } from "./dist/index.js";

test("account change deadlines are not authentication results", async () => {
  const change = { id: "change", action: "recovery", status: "pending", apply_after: "2027-01-03T11:00:00Z" };
  const calls = [];
  const client = new Platform93Client({
    baseUrl: "https://issuer.example", applicationId: "app", accessToken: () => "user-token",
    fetch: async (url, init) => {
      calls.push([init.method, new URL(url).pathname]);
      if (url.endsWith("/cancel")) return new Response(null, { status: 204 });
      if (init.method === "GET") return Response.json({ items: [change] });
      return Response.json(change, { status: 202 });
    },
  }).application();
  assert.deepEqual(await client.verifyPasswordReset({ challenge_id: "id", code: "proof", password: "example" }), change);
  assert.deepEqual((await client.listAccountChanges()).items, [change]);
  assert.equal(await client.cancelAccountChange("a/b"), undefined);
  assert.deepEqual(calls, [
    ["POST", "/v1/applications/app/auth/password/reset/verify"],
    ["GET", "/v1/applications/app/me/account-changes"],
    ["POST", "/v1/applications/app/me/account-changes/a%2Fb/cancel"],
  ]);
});
