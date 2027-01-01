import assert from "node:assert/strict";
import test from "node:test";
import { Platform93Client } from "./dist/index.js";

test("security contact proof is body-only and changes stay pending", async () => {
  const calls = [];
  const pending = { id: "change", action: "security_contact", status: "pending", apply_after: "2027-01-03T11:00:00Z" };
  const app = new Platform93Client({
    applicationId: "app", baseUrl: "https://issuer.example", accessToken: () => "direct",
    fetch: async (url, init) => {
      const endpoint = String(url).split("/me/")[1];
      calls.push([init.method, endpoint, init.body && JSON.parse(init.body)]);
      if (init.method === "GET") return Response.json({ items: [] });
      return Response.json(endpoint === "security-contacts" ? { contact_id: "new" } : pending, { status: 202 });
    },
  }).application();
  const input = { channel: "email", destination: "other@example.test", replaces: "old" };
  const { contact_id } = await app.startSecurityContact(input);
  assert.deepEqual(await app.verifySecurityContact(contact_id, "CODE"), pending);
  assert.deepEqual(await app.removeSecurityContact("old"), pending);
  assert.deepEqual(await app.listSecurityContacts(), { items: [] });
  assert.deepEqual(calls, [
    ["POST", "security-contacts", input],
    ["POST", "security-contacts/new/verify", { code: "CODE" }],
    ["DELETE", "security-contacts/old", undefined],
    ["GET", "security-contacts", undefined],
  ]);
});
