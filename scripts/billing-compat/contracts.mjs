import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { parse } from "yaml";

const [released, candidate] = process.argv.slice(2);
const read = (root, path) => readFileSync(join(root, path), "utf8");
const api = root => parse(read(root, "api/openapi/platform93.yaml"));
const legacy = api(released);
const current = api(candidate);
const methods = ["get", "post", "put", "patch", "delete"];
const billing = (path, operation) =>
  /billing|entitlement|subscription|checkout|catalog|address|stripe/.test(path) ||
  operation.tags?.some(tag => ["Billing", "Entitlements", "Catalog"].includes(tag));

// Traverse only the public billing graph. An optional property or a separate
// operation is additive; even widening an existing response enum is unsafe.
function compare(old, next, path, seen = new Set()) {
  if (old === null || typeof old !== "object" || Array.isArray(old)) {
    assert.deepEqual(next, old, path);
    return;
  }
  assert.ok(next && typeof next === "object", path);
  for (const key of ["required", "enum", "default", "security", "const", "additionalProperties"]) {
    assert.deepEqual(next[key], old[key], path + "/" + key);
  }
  for (const [key, value] of Object.entries(old)) {
    if (["description", "summary", "example", "examples", "title"].includes(key) && typeof value === "string") continue;
    if (key === "$ref" && value.startsWith("#/components/") && !seen.has(value)) {
      seen.add(value);
      const resolve = doc => value.split("/").slice(1).reduce((obj, part) => obj?.[part], doc);
      assert.ok(resolve(legacy), value);
      compare(resolve(legacy), resolve(current), value, seen);
    }
    if (Array.isArray(value)) {
      assert.equal(next[key]?.length, value.length, path + "/" + key);
      value.forEach((v, i) => compare(v, next[key][i], path + "/" + key + "/" + i, seen));
    } else {
      compare(value, next[key], path + "/" + key, seen);
    }
  }
  if (!old.parameters && next.parameters) {
    assert.ok(next.parameters.every(p => !p.required && !p.$ref), path + "/parameters");
  }
  if (!old.requestBody && next.requestBody) {
    assert.ok(!next.requestBody.required && !next.requestBody.$ref, path + "/requestBody");
  }
}

function routes(before, after) {
  let total = 0;
  compare(before.security, after.security, "global security");
  compare(before.components.securitySchemes, after.components.securitySchemes, "security schemes");
  for (const [path, item] of Object.entries(before.paths)) {
    for (const method of methods) {
      if (!item[method] || !billing(path, item[method])) continue;
      const operation = endpoint => ({
        parameters: endpoint?.parameters ?? [], operation: endpoint?.[method],
      });
      compare(operation(item), operation(after.paths[path]), method + " " + path);
      total++;
    }
  }
  assert.ok(total > 0);
  return total;
}

function events(root) {
  const registry = read(root, "sdk/go/webhooks/webhooks.go");
  const entries = registry.matchAll(/"((?:billing|entitlement|local_entitlement_request)\.[^"]+)"\s*:\s*"([^"]+)"/g);
  const versions = {};
  for (const [, type, version] of entries) {
    assert.match(version, /^[1-9]\d*\.\d+$/);
    assert.ok(!versions[type], "duplicate event " + type);
    versions[type] = version;
  }
  assert.ok(versions["entitlement.granted"] && versions["billing.subscription.updated"]);
  return versions;
}

const count = routes(legacy, current);
const versions = events(released);
compare(versions, events(candidate), "event registry");
for (const name of readdirSync(join(released, "schemas/events"))) {
  if (!name.endsWith(".schema.json")) continue;
  const schema = root => JSON.parse(read(root, "schemas/events/" + name));
  compare(schema(released), schema(candidate), name);
}

// Mutation controls: prove the comparisons reject these regressions.
const model = { required: ["status"], properties: { status: { enum: ["open"] }, trial: { default: false } } };
for (const change of [
  m => m.required.push("trial"),
  m => m.properties.status.enum.push("new"),
  m => { m.properties.trial.default = true; },
  m => { delete m.properties.status; },
]) {
  const mutated = structuredClone(model);
  change(mutated);
  assert.throws(() => compare(model, mutated, "mutation"));
}
compare(model, { ...model, properties: { ...model.properties, extra: { type: "string" } } }, "optional");
assert.throws(() => routes(legacy, { ...legacy, paths: {} }));
assert.throws(() => compare(versions, { ...versions, "entitlement.granted": "2.0" }, "event reuse"));
console.log("PASS", count, "legacy billing operations,", Object.keys(versions).length, "event versions and mutation controls");
