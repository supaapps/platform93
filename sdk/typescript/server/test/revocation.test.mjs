import assert from "node:assert/strict";
import test from "node:test";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { createRevocationAwareVerifier } from "../dist/index.js";

const issuer = "https://revocations.example/oidc";
const app = "01900000-0000-7000-8000-000000000093";
const revoked = "6c281020-cb20-49ff-aea2-a1a0be568ac4";
const unaffected = "1bf66176-1c9a-446c-920c-2c2d2221192b";
const audience = `platform93:application:${app}`;
const { privateKey, publicKey } = await generateKeyPair("RS256");
const jwk = { ...await exportJWK(publicKey), kid: "primary", alg: "RS256", use: "sig" };
const options = { issuer, audience, applicationId: app };
const timestamp = Math.floor(Date.now() / 1000);
const signed = (jti, more = {}) => new SignJWT({
  iss: issuer, aud: audience, sub: app, application_id: app,
  jti, actor_type: "user", token_kind: "access", scope: "",
  roles: { application: [], workspaces: {} },
  iat: timestamp, nbf: timestamp - 1, exp: timestamp + 240, ...more,
}).setProtectedHeader({ alg: "RS256", kid: "primary", typ: "JWT" }).sign(privateKey);
const code = (expected) => (error) => error.code === expected;

test("cached verification shares one conditional poll and retains revocations during failures", async (t) => {
  const originalNow = Date.now;
  const fakeNow = t.mock.method(Date, "now", originalNow);
  let polls = 0;
  const fetch = async (input, init) => {
    const url = String(input);
    if (url.endsWith("/jwks.json")) return Response.json({ keys: [jwk] });
    assert.ok(url.endsWith(`/v1/applications/${app}/authorization/revocations`));
    if (++polls === 1) return Response.json([revoked], { headers: { ETag: '"snapshot"' } });
    assert.equal(init.headers["If-None-Match"], '"snapshot"');
    if (polls === 2) throw new TypeError("feed is unavailable");
    return Response.json([revoked + "\n"]);
  };
  const a = createRevocationAwareVerifier({ ...options, mode: "cached", fetch });
  const b = createRevocationAwareVerifier({ ...options, mode: "cached", fetch });
  const denied = await signed(revoked);
  const allowed = await signed(unaffected);
  const extraAudience = await signed(unaffected, { aud: [audience, "other"] });
  await Promise.all([assert.rejects(a(denied), code("authorization_stale")), b(allowed)]);
  assert.equal(polls, 1);
  await assert.rejects(a(extraAudience), code("invalid_access_token"));
  assert.equal(polls, 1);
  const now = originalNow();
  fakeNow.mock.mockImplementation(() => now + 31_000);
  await a(allowed);
  await assert.rejects(b(denied), code("authorization_stale"));
  assert.equal(polls, 2);
  fakeNow.mock.mockImplementation(() => now + 62_000);
  await assert.rejects(b(denied), code("authorization_stale"));
  assert.equal(polls, 3);
});

test("live verification performs a check on every request and fails closed during outages", async () => {
  let checks = 0;
  let status = 204;
  const fetch = async (input, init) => {
    if (String(input).endsWith("/jwks.json")) return Response.json({ keys: [jwk] });
    assert.ok(String(input).endsWith("/verify-token"));
    assert.equal(init.headers.Authorization, "Bearer verifier-credential");
    checks++;
    if (status === 503) return new Response(null, { status });
    if (status === 401) return Response.json({ code: "authorization_stale" }, {
      status, headers: { "X-Platform93-Verification-Target": "true" },
    });
    return new Response(null, { status });
  };
  const verify = createRevocationAwareVerifier({ ...options, mode: "live", fetch, machineToken: async () => "verifier-credential" });
  const access = await signed(unaffected);
  await verify(access);
  status = 401;
  await assert.rejects(verify(access), code("authorization_stale"));
  status = 503;
  await assert.rejects(verify(access), code("authorization_unavailable"));
  assert.equal(checks, 3);
});
