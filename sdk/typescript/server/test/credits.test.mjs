import assert from "node:assert/strict";
import test from "node:test";
import { Platform93MachineClient } from "../dist/index.js";

test("machine credit operations preserve decimal strings, correlation and keys", async () => {
  const input = {
    reason: "Usage", external_reference: "work",
    service: { merchant_id: "seller", subject_type: "user", subject_id: "user", unit: "CPU", precision: 2 },
  };
  let action;
  const fetch = async (target, init) => {
    const url = new URL(target);
    if (url.pathname === "/oidc/token") return Response.json({ access_token: "machine", expires_in: 300 });
    assert.equal(init.headers.Authorization, "Bearer machine");
    if (init.method === "GET") {
      assert.equal(url.pathname, "/v1/applications/app/subjects/user/user/billing/credits");
      assert.equal(url.searchParams.get("cursor"), "page");
      return Response.json({ items: [], totals: [] });
    }
    assert.equal(url.pathname, "/v1/applications/app/billing/credits/" + action);
    assert.equal(init.headers["Idempotency-Key"], "credit-" + action);
    assert.deepEqual(JSON.parse(init.body), input);
    return Response.json({ consumed: "9007199254740993" });
  };
  const client = new Platform93MachineClient({ baseUrl: "https://platform93.example", applicationId: "app", clientId: "client", clientSecret: "secret", fetch });
  for (action of ["consume", "reserve", "capture", "release"]) {
    input.amount = action === "release" ? undefined : "90071992547409.93";
    if (action === "release") delete input.amount;
    if (action === "reserve") input.ttl_seconds = 60;
    if (action === "capture" || action === "release") {
      delete input.ttl_seconds;
      input.hold_id = "held";
    }
    const result = await client[action + "Credits"](input, "credit-" + action);
    assert.equal(result.consumed, "9007199254740993");
  }
  assert.deepEqual((await client.getCreditHistory("user", "user", "page")).items, []);
});
