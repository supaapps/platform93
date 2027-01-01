import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHmac } from "node:crypto";
import { Platform93MachineClient } from "@supaapps/platform93-server";
import { verifyWebhook } from "@supaapps/platform93-events";

const f = JSON.parse(process.env.FIXTURE);
const scopes = ["billing/read", "entitlements/read"].map(s => "/applications/" + f.App + "/" + s);
const client = new Platform93MachineClient({
  baseUrl: f.URL, applicationId: f.App, clientId: f.Client, clientSecret: "fixture-secret", scopes,
});
const summary = await client.getBilling("user", f.User);
assert.equal(summary.billing_profile.subject_id, f.User);
assert.equal(summary.subscriptions.length, 1);
assert.equal(summary.subscriptions[0].status, "trialing");
assert.ok(Date.parse(summary.subscriptions[0].trial_end) > Date.now());
const grants = await client.getEntitlements("user", f.User);
assert.deepEqual(grants.items.map(g => g.source_type).sort(), ["local_request", "manual"]);

await assert.rejects(client.getBilling("user", f.OtherUser),
  e => e.problem?.status === 404 && e.problem.code === "billing_subject_not_found");
assert.deepEqual((await client.getEntitlements("user", f.OtherUser)).items, []);
const token = await client.token();
for (const resource of ["billing", "entitlements"]) {
  const response = await fetch(`${f.URL}/v1/applications/${f.OtherApp}/subjects/user/${f.OtherUser}/${resource}`, {
    headers: { Authorization: "Bearer " + token },
  });
  assert.equal(response.status, 401);
  assert.equal((await response.json()).code, "invalid_access_token");
}
console.log("PASS", process.env.LABEL, "machine cross-application isolation");

await assert.rejects(client.cancelWorkspaceBilling(f.User, "forbidden-cancel"),
  e => e.problem?.status === 403 && e.problem.code === "application_permission_required");
const timestamp = Math.floor(Date.now() / 1000);
const signature = createHmac("sha256", "fixture").update(timestamp + "." + f.Event).digest("hex");
const header = "t=" + timestamp + ",v1=" + signature;
const event = verifyWebhook(Buffer.from(f.Event), header, "fixture");
assert.equal(event.type, "entitlement.granted");
assert.equal(event.schema_version, "1.0");
assert.equal(event.data.status, "active");
assert.ok(grants.items.some(g => g.id === event.data.grant_id));
assert.throws(() => verifyWebhook(Buffer.from(f.Event + " "), header, "fixture"));
console.log("PASS", process.env.LABEL, "TypeScript machine billing, grants and signed event");
for (const [command, ...args] of [["./machine"], ["php", "machine.php"], ["venv/bin/python", "webhook.py"]]) {
  execFileSync(command, args, {
    stdio: "inherit", env: { ...process.env, SIGNATURE: header, SCOPES: scopes.join(" ") },
  });
}
