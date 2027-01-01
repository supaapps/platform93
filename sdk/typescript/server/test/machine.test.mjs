import assert from "node:assert/strict";
import test from "node:test";
import { Platform93MachineClient } from "../dist/index.js";

test("catalog charge uses a fixed price and reads the original attempt", async () => {
  const input = { merchant_id: "seller", subject_type: "user", subject_id: "buyer", payment_method_id: "card",
    price_id: "price", external_reference: "sale", reason: "Approved sale" };
  const fetch = async (url, init) => {
    if (new URL(url).pathname === "/oidc/token") return Response.json({ access_token: "machine", expires_in: 300 });
    assert.equal(new URL(url).pathname, "/v1/applications/app/billing/catalog-charges");
    if (init.method === "GET") return Response.json({ items: [] });
    assert.equal(init.headers["Idempotency-Key"], "charge-once");
    assert.deepEqual(JSON.parse(init.body), input);
    return Response.json({ status: "action_required" });
  };
  const client = new Platform93MachineClient({ baseUrl: "https://platform93.example", applicationId: "app", clientId: "client", clientSecret: "fixture", fetch });
  assert.equal((await client.chargeCatalog(input, "charge-once")).status, "action_required");
  assert.deepEqual((await client.listCatalogCharges()).items, []);
});

test("custom checkout sends an approved order, not a catalog checkout", async () => {
  const input = {
    merchant_id: "seller", subject_type: "user", subject_id: "buyer", currency: "EUR", total_minor: 250,
    reason: "Approved quote", external_reference: "purchase", payment_method: "card",
    address_id: "address", address_version: 1, success_uri: "https://example.test/ok", cancel_uri: "https://example.test/back",
    lines: [{ description: "Setup", quantity: 2, unit_amount_minor: 125, currency: "EUR", tax_code: "txcd_10000000", tax_minor: 0, tax_behavior: "inclusive" }],
  };
  const fetch = async (url, init) => {
    if (new URL(url).pathname === "/oidc/token") return Response.json({ access_token: "machine", expires_in: 300 });
    if (new URL(url).pathname === "/v1/applications/app/billing/custom-charges") {
      assert.equal(init.method, "POST");
      assert.equal(init.headers["Idempotency-Key"], "saved-order");
      assert.deepEqual(JSON.parse(init.body), { order: input, payment_method_id: "method" });
      return Response.json({ status: "pending" });
    }
    assert.equal(new URL(url).pathname, "/v1/applications/app/billing/custom-checkouts");
    assert.equal(init.method, "POST");
    assert.equal(init.headers.Authorization, "Bearer machine");
    assert.equal(init.headers["Idempotency-Key"], "custom-order");
    assert.deepEqual(JSON.parse(init.body), input);
    return Response.json({ order_id: "order" }, { status: 201 });
  };
  const client = new Platform93MachineClient({ baseUrl: "https://platform93.example", applicationId: "app", clientId: "client", clientSecret: "fixture", fetch });
  assert.equal((await client.createCustomCheckout(input, "custom-order")).order_id, "order");
  assert.equal((await client.chargeCustom({ order: input, payment_method_id: "method" }, "saved-order")).status, "pending");
  Object.assign(input, { capture_method: "manual", allow_partial_capture: true, agree_to_expiry_capture: false });
  assert.equal((await client.createCustomCheckout(input, "custom-order")).order_id, "order");
});

test("card payments search, read and send final decisions with stable keys", async () => {
  const calls = [];
  const fetch = async (input, init) => {
    const url = new URL(input);
    if (url.pathname === "/oidc/token") return Response.json({ access_token: "mock", expires_in: 300 });
    const base = "/v1/applications/app/billing/payments";
    assert.equal(init.headers.Authorization, "Bearer mock");
    if (url.pathname === base) {
      assert.equal(url.searchParams.get("external_reference"), "A&B");
      assert.equal(url.searchParams.get("limit"), "2");
      return Response.json({ items: [], next_cursor: null });
    }
    if (url.pathname === base + "/hold") return Response.json({ id: "hold", price_id: null });
    calls.push([init.method, url.pathname.slice(base.length), JSON.parse(init.body), init.headers["Idempotency-Key"]]);
    return Response.json({ status: "succeeded" });
  };
  const client = new Platform93MachineClient({ baseUrl: "https://platform93.example", applicationId: "app", clientId: "client", clientSecret: "fixture", fetch });
  assert.deepEqual((await client.listPayments({ external_reference: "A&B", limit: 2 })).items, []);
  assert.equal((await client.getPayment("hold")).price_id, null);
  const capture = { reason: "Delivered", amount_minor: 7500, fulfillEntitlement: true };
  await client.capturePayment("hold", capture, "capture-key");
  await client.releasePayment("other", { reason: "Canceled" }, "release-key");
  assert.deepEqual(calls, [
    ["POST", "/hold/capture", capture, "capture-key"],
    ["POST", "/other/release", { reason: "Canceled" }, "release-key"],
  ]);
});

test("machine orders preserve approved amounts, keys and pagination", async () => {
  const input = {
    merchant_id: "seller", subject_type: "user", subject_id: "user",
    currency: "EUR", total_minor: 250,
    lines: [{ description: "Support", quantity: 2, unit: "hour", unit_amount_minor: 125, currency_exponent: 2, tax_behavior: "inclusive" }],
  };
  const fetch = async (inputURL, init = {}) => {
    const url = new URL(inputURL);
    if (url.pathname === "/oidc/token") return Response.json({ access_token: "machine-token", expires_in: 300 });
    assert.equal(init.headers.Authorization, "Bearer machine-token");
    const path = "/v1/applications/app/billing/orders";
    if (url.pathname === path + "/order/postpaid") {
      assert.equal(init.method, "POST");
      assert.deepEqual(JSON.parse(init.body), { action: "capture", attempt_id: "attempt", amount_minor: 125 });
      return Response.json({ attempt_id: "attempt", amount_minor: 125, status: "charged" });
    }
    if (init.method === "POST") {
      assert.equal(url.pathname, path);
      assert.deepEqual(JSON.parse(init.body), input);
      assert.equal(init.headers["Idempotency-Key"], "order-test");
      return Response.json({ id: "order" }, { status: 201 });
    }
    if (url.pathname === path) {
      assert.equal(url.searchParams.get("cursor"), "order");
      assert.equal(url.searchParams.get("limit"), "2");
      return Response.json({ items: [], next_cursor: null });
    }
    assert.equal(url.pathname, path + "/order");
    return Response.json({ id: "order", total_minor: 250 });
  };
  const client = new Platform93MachineClient({ baseUrl: "https://platform93.example", applicationId: "app", clientId: "client", clientSecret: "secret", fetch });
  const order = await client.createBillingOrder(input, "order-test");
  assert.equal((await client.postpaidOrder(order.id, { action: "capture", attempt_id: "attempt", amount_minor: 125 })).status, "charged");
  assert.equal((await client.getBillingOrder(order.id)).total_minor, 250);
  assert.deepEqual((await client.listBillingOrders({ cursor: order.id, limit: 2 })).items, []);
});

test("security alerts request an explicit scope and receive no recipient data", async () => {
  const scope = "/applications/app/security-alerts/send";
  const alert = { user_id: "user", event_id: "event", template: "suspicious_activity" };
  const client = new Platform93MachineClient({
    baseUrl: "https://issuer.example", applicationId: "app", clientId: "client", clientSecret: "fixture",
    scopes: [scope],
    fetch: async (url, init) => {
      if (url.endsWith("/oidc/token")) {
        assert.equal(new URLSearchParams(init.body).get("scope"), scope);
        return Response.json({ access_token: "machine-token", expires_in: 300 });
      }
      assert.equal(url, "https://issuer.example/v1/applications/app/security-alerts");
      assert.deepEqual(JSON.parse(init.body), alert);
      return new Response(null, { status: 204 });
    },
  });
  assert.equal(await client.sendSecurityAlert(alert), undefined);
});

test("machine client caches tokens and invalidates after secret rotation", async () => {
  let tokenRequests = 0;
  const fetch = async (input, init = {}) => {
    const url = String(input);
    if (url.endsWith("/oidc/token")) {
      tokenRequests += 1;
      assert.match(String(init.headers.Authorization), /^Basic /);
      return Response.json({ access_token: "machine-token", expires_in: 300 });
    }
    assert.equal(init.headers.Authorization, "Bearer machine-token");
    return Response.json({ items: [], next_cursor: null });
  };
  const client = new Platform93MachineClient({ baseUrl: "https://platform93.example", applicationId: "app", clientId: "client", clientSecret: "secret", fetch });
  await client.listUsers();
  await client.listUsers();
  assert.equal(tokenRequests, 1);
  client.updateSecret("rotated");
  await client.listUsers();
  assert.equal(tokenRequests, 2);
});

test("machine billing summary and cancellation preserve typed data and idempotency", async () => {
  const fetch = async (input, init = {}) => {
    const url = String(input);
    if (url.endsWith("/oidc/token")) return Response.json({ access_token: "machine-token", expires_in: 300 });
    assert.equal(init.headers.Authorization, "Bearer machine-token");
    if (url.endsWith("/billing/cancel")) {
      assert.equal(init.headers["Idempotency-Key"], "cancel-fixture-key");
      assert.deepEqual(JSON.parse(init.body), { at_period_end: false });
      assert.equal(url, "https://platform93.example/v1/applications/app/subjects/workspace/workspace/billing/cancel");
      return new Response(null, { status: 204 });
    }
    return Response.json({ subject_type: "workspace", subject_id: "workspace", billing_profile: { id: "profile", subject_type: "workspace", subject_id: "workspace", version: 1 }, subscriptions: [{ id: "subscription", provider_subscription_id: "sub_fixture", past_due_since: "2026-10-01T00:00:00Z" }] });
  };
  const client = new Platform93MachineClient({ baseUrl: "https://platform93.example", applicationId: "app", clientId: "client", clientSecret: "secret", fetch });
  const summary = await client.getBilling("workspace", "workspace");
  assert.equal(summary.subscriptions[0].provider_subscription_id, "sub_fixture");
  assert.equal(summary.subscriptions[0].past_due_since, "2026-10-01T00:00:00Z");
  assert.equal(await client.cancelWorkspaceBilling("workspace", "cancel-fixture-key", false), undefined);
});
