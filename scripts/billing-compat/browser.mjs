import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { build } from "esbuild";
import { chromium } from "playwright";

const f = JSON.parse(process.env.FIXTURE);
const replay = f.Mode === "legacy" && process.env.LABEL.includes("after");
const pass = scenario => console.log("PASS", process.env.LABEL, scenario);
const bundle = await build({
  stdin: { contents: 'export { Platform93Client } from "@supaapps/platform93-sdk"', resolveDir: process.cwd() },
  bundle: true, globalName: "sdk", write: false,
});
const browser = await chromium.launch();
try {
  const page = await browser.newPage();
  await page.goto(f.URL);
  await page.addScriptTag({ content: bundle.outputFiles[0].text });
  await page.evaluate(({ App, OtherApp, Token }) => {
    const application = applicationId => new sdk.Platform93Client({
      baseUrl: location.origin, applicationId, accessToken: () => Token,
      fetch: async (...args) => {
        const response = await fetch(...args);
        window.statusCode = response.status;
        return response;
      },
    }).application();
    window.app = application(App);
    window.other = application(OtherApp);
  }, f);

  const forApp = target => async (method, status, ...args) => {
    const result = await page.evaluate(async ({ target, method, args }) => {
      window.statusCode = null;
      try {
        return { body: await window[target][method](...args), status: window.statusCode };
      } catch (e) {
        if (!e.problem) throw e;
        return { body: e.problem, status: window.statusCode };
      }
    }, { target, method, args });
    assert.equal(result.status, status, method + ": " + JSON.stringify(result.body));
    return result.body;
  };
  const call = forApp("app");
  const other = forApp("other");

  const callback = "https://client.example.test/callback";
  const input = { price_id: f.Price, success_uri: callback, cancel_uri: callback };
  assert.equal((await call("checkout", 422, { ...input, price_id: f.OtherPrice }, "foreign-price")).code, "checkout_unavailable");
  assert.equal((await call("localCheckout", 422, { price_id: f.OtherLocal }, "foreign-local")).code, "local_price_unavailable");
  pass("browser foreign prices rejected");
  assert.equal((await other("getBillingProfile", 401)).code, "invalid_access_token");
  assert.equal((await other("updateBillingProfile", 401, { name: "Denied", version: 1 })).code, "invalid_access_token");
  for (const [method, body] of [["checkout", input], ["localCheckout", { price_id: f.Local }]]) {
    const problem = await call(method, 403, { ...body, subject_type: "user", subject_id: f.OtherUser }, "other-" + method);
    assert.equal(problem.code, "subject_forbidden");
  }
  pass("browser cross-application isolation");
  if (f.Mode === "single") {
    for (const key of ["policy-deny-1", "policy-deny-1", "policy-deny-2"]) {
      assert.equal((await call("checkout", 409, input, key)).code, "subscription_exists");
    }
    pass("browser checkout denied 409 subscription_exists");
  } else {
    const session = await call("checkout", 201, input, "checkout");
    assert.equal(session.status, "open");
    assert.equal(session.provider_session_id, "cs_fixture");
    assert.equal(session.checkout_uri, "https://checkout.stripe.com/fixture");
    assert.deepEqual(await call("checkout", 201, input, "checkout"), session);
    assert.equal((await call("checkoutSession", 200, session.id)).id, session.id);
    pass("browser checkout + replay");

    const profile = await call("getBillingProfile", 200);
    assert.equal(profile.subject_type, "user");
    assert.equal(profile.subject_id, f.User);
    assert.equal(typeof profile.name, "string");
    assert.equal(profile.version, replay ? 2 : 1);
    const update = { name: "Fixture", version: 1 };
    if (!replay) await call("updateBillingProfile", 204, update);
    assert.equal((await call("updateBillingProfile", 409, update)).code, "billing_profile_version_conflict");
    const updated = await call("getBillingProfile", 200);
    assert.equal(updated.name, update.name);
    assert.equal(updated.version, 2);
    const subs = await call("listSubscriptions", 200);
    assert.equal(subs.items.length, 1);
    const [sub] = subs.items;
    assert.equal(sub.status, "trialing");
    assert.equal(sub.subject_id, f.User);
    assert.equal(sub.cancel_at_period_end, false);
    assert.ok(Date.parse(sub.trial_end) > Date.now());
    pass("browser profile + trial subscription");

    const local = await call("localCheckout", 201, { price_id: f.Local }, "local-key");
    assert.equal(local.status, "pending");
    assert.equal(local.price_snapshot.mode, "local");
    assert.equal(local.subject_id, f.User);
    assert.deepEqual(await call("localCheckout", 201, { price_id: f.Local }, "local-key"), local);
    pass("browser local request + subject boundaries");

    // Control operations have no end-user or machine client convenience methods.
    async function control(path, body, status, key) {
      const r = await fetch(f.URL + "/v1/control/applications/" + f.App + path, {
        method: "POST", body: JSON.stringify(body),
        headers: { Cookie: "p93_control_access=" + f.Control, Origin: "https://platform93.test",
          "Content-Type": "application/json", "Idempotency-Key": key },
      });
      const value = await r.json();
      assert.equal(r.status, status, path + ": " + JSON.stringify(value));
      return value;
    }
    const approve = status => control("/local-entitlement-requests/" + local.id + "/approve",
      { reason: "fixture" }, status, "approve");
    if (!replay) {
      assert.equal((await approve(200)).status, "approved");
    }
    assert.equal((await approve(409)).code, "local_request_not_pending");
    assert.equal((await call("getLocalRequest", 200, local.id)).status, "approved");
    const grant = () => control("/entitlements", {
      subject_type: "user", subject_id: f.User, reason: "fixture",
    }, 201, "manual-grant");
    const manual = await grant();
    assert.equal(manual.source_type, "manual");
    assert.equal(manual.expires_at, null);
    assert.ok(Number.isFinite(Date.parse(manual.starts_at)));
    assert.deepEqual(await grant(), manual);
    assert.equal((await call("listEntitlements", 200)).sources.length, 2);
    const snapshot = {
      checkout: session.id, request: local.id, grant: manual.id, starts: manual.starts_at,
      profile: updated.id, subscription: sub.id, trial: sub.trial_end,
    };
    for (const id of [session.id, local.id, manual.id, updated.id, sub.id]) {
      assert.match(id, /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/);
    }
    if (replay) assert.deepEqual(snapshot, JSON.parse(readFileSync("baseline.json")));
    else if (f.Mode === "legacy") writeFileSync("baseline.json", JSON.stringify(snapshot));
    pass("HTTP approval + manual grant + replay");
  }
} finally {
  await browser.close();
}
