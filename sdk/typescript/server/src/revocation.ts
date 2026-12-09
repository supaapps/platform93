import { createVerifier, type VerifierOptions } from "./index.js";

type Snapshot = { ids: Set<string>; etag?: string; nextPoll: number; inFlight?: Promise<void> };
const snapshots = new Map<string, Snapshot>();
const uuid = (value: unknown): value is string => typeof value === "string" && value.length === 36 &&
  /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(value);

export class AccessTokenStatusError extends Error {
  constructor(readonly code: "authorization_stale" | "invalid_access_token" | "authorization_unavailable") {
    super(code);
  }
}

export function createRevocationAwareVerifier(options: VerifierOptions & (
  { mode: "cached" } | { mode: "live"; machineToken: () => Promise<string> }
)) {
  const verify = createVerifier({ ...options, clockToleranceSeconds: Math.min(options.clockToleranceSeconds ?? 30, 30) });
  const issuer = new URL(options.issuer);
  if (issuer.protocol !== "https:" || issuer.username || issuer.password || !uuid(options.applicationId) ||
      options.audience !== `platform93:application:${options.applicationId}`) throw new Error("Invalid Platform93 verification context");
  const root = `${issuer.origin}/v1/applications/${options.applicationId}/authorization`;
  const fetcher = options.fetch ?? globalThis.fetch.bind(globalThis);
  const key = `${issuer.href}:${options.applicationId}`;
  const snapshot = snapshots.get(key) ?? { ids: new Set<string>(), nextPoll: 0 };
  if (options.mode === "cached") snapshots.set(key, snapshot);

  return async (token: string) => {
    const claims = await verify(token);
    if (claims.act) {
      if (options.mode === "live") throw new AccessTokenStatusError("invalid_access_token");
      return claims;
    }
    const audience = typeof claims.aud === "string" ? [claims.aud] : claims.aud;
    if (audience?.length !== 1 || audience[0] !== options.audience) throw new AccessTokenStatusError("invalid_access_token");
    if (!uuid(claims.jti)) throw new AccessTokenStatusError("invalid_access_token");
    const signal = () => AbortSignal.timeout(options.timeoutMs ?? 5_000);
    if (options.mode === "live") {
      try {
        const reply = await fetcher(`${root}/verify-token`, {
          method: "POST", redirect: "error", signal: signal(),
          headers: { Authorization: `Bearer ${await options.machineToken()}`, "Content-Type": "application/json" },
          body: JSON.stringify({ access_token: token }),
        });
        if (reply.status === 204) return claims;
        if (reply.status === 401 && reply.headers.get("X-Platform93-Verification-Target") === "true") {
          const problem = await reply.json() as { code?: string };
          if (problem.code === "authorization_stale") throw new AccessTokenStatusError("authorization_stale");
          if (["invalid_access_token", "inactive_user_session", "inactive_machine_client", "oauth_consent_inactive"].includes(problem.code ?? "")) {
            throw new AccessTokenStatusError("invalid_access_token");
          }
        }
      } catch (error) {
        if (error instanceof AccessTokenStatusError) throw error;
      }
      throw new AccessTokenStatusError("authorization_unavailable");
    }

    if (!snapshot.inFlight && Date.now() >= snapshot.nextPoll) {
      snapshot.nextPoll = Date.now() + 30_000;
      snapshot.inFlight = (async () => {
        const reply = await fetcher(`${root}/revocations`, {
          redirect: "error", signal: signal(), headers: snapshot.etag ? { "If-None-Match": snapshot.etag } : {},
        });
        if (reply.status !== 200) return;
        const ids: unknown = await reply.json();
        if (!Array.isArray(ids) || !ids.every(uuid)) return;
        snapshot.ids = new Set(ids as string[]);
        snapshot.etag = reply.headers.get("ETag") ?? undefined;
      })().catch(() => undefined).finally(() => { snapshot.inFlight = undefined; });
    }
    await snapshot.inFlight;
    if (snapshot.ids.has(claims.jti)) throw new AccessTokenStatusError("authorization_stale");
    return claims;
  };
}
