import assert from "node:assert/strict";
import test from "node:test";
import { createInvoiceClient } from "../dist/index.js";

test("invoice downloads forward the user bearer and keep short-lived grants out of URLs", async () => {
  const calls = [];
  const client = createInvoiceClient({
    applicationId: "app", baseUrl: "https://platform93.test", accessToken: () => "user",
    fetch: async (target, init) => {
      const url = new URL(target);
      calls.push(url.pathname);
      assert.equal(init.headers.Authorization, "Bearer user");
      assert.ok(!target.includes("private-grant"));
      if (init.method === "GET") {
        assert.equal(url.searchParams.get("workspace_id"), "team");
        assert.equal(url.searchParams.get("cursor"), "next");
        return Response.json({ items: [], next_cursor: null });
      }
      const body = JSON.parse(init.body);
      assert.equal(body.workspace_id, "team");
      assert.equal(body.invoice_id, "invoice");
      if (url.pathname.endsWith("/access")) return Response.json({ grant: "private-grant" });
      assert.equal(body.grant, "private-grant");
      return Response.json({ format: "pdf", content_base64: "AP8=" });
    },
  });
  await client.listInvoices({ workspaceId: "team", cursor: "next" });
  const result = await client.downloadInvoice("invoice", "team");
  assert.deepEqual(result.content, new Uint8Array([0, 255]));
  assert.deepEqual(calls, ["", "/access", "/download"].map(x => "/v1/applications/app/billing/invoice-history" + x));
});
