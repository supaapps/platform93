import type { generated } from "@supaapps/platform93-sdk";

export type StepAction = Omit<generated.StepOperation, "payload_sha256">;

function denied(): never {
  throw new Error("Step-up verification unavailable or denied");
}

export function createStepUpClient(baseUrl: string, applicationId: string, machineToken: () => Promise<string>, fetcher = globalThis.fetch) {
  const base = baseUrl.replace(/\/$/, "") + "/v1/applications/" + encodeURIComponent(applicationId) + "/service/step-up/";

  async function post(path: string, userToken: string, body: unknown, status: number) {
    const machine = await machineToken();
    if (!machine || !userToken) denied();
    const response = await fetcher(base + path, {
      method: "POST", cache: "no-store", redirect: "error", signal: AbortSignal.timeout(10_000),
      headers: { Authorization: "Bearer " + machine, "Step-Up-User": userToken, "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    if (response.status !== status || response.redirected) denied();
    return response.json();
  }

  async function bind(action: StepAction, payload: Uint8Array): Promise<generated.StepOperation> {
    const snapshot = { ...action, requirement: { ...action.requirement } };
    const digest = await crypto.subtle.digest("SHA-256", new Uint8Array(payload));
    return { ...snapshot, payload_sha256: Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("") };
  }

  return {
    async start(userToken: string, action: StepAction, payload: Uint8Array): Promise<generated.StepChallenge> {
      const result = await post("challenges", userToken, await bind(action, payload), 201);
      if (!result?.challenge_id || !result.nonce || !(Date.parse(result.expires_at) > Date.now()) ||
          !Array.isArray(result.methods) || !result.methods.length) denied();
      return result;
    },

    /** Never cache receipts. Commit the operation ID with the application's side effect. */
    async consume(userToken: string, assertion: string, action: StepAction, payload: Uint8Array): Promise<generated.StepReceipt> {
      if (!assertion.startsWith("p93_step_")) denied();
      const operation = await bind(action, payload);
      const receipt = await post("consume", userToken, { operation, assertion }, 200);
      const bound = receipt?.operation;
      const age = Math.floor(Date.now() / 1000) - receipt?.auth_time;
      const rule = operation.requirement;
      if (receipt?.application_id !== applicationId || typeof receipt.user_id !== "string" || !receipt.user_id ||
          typeof receipt.session_id !== "string" || !receipt.session_id ||
          !Number.isSafeInteger(receipt.auth_time) || age < 0 || age >= rule.max_age_seconds ||
          !Number.isInteger(rule.max_age_seconds) || rule.max_age_seconds < 1 || rule.max_age_seconds > 300 ||
          !["mfa", "passkey"].includes(rule.strength) ||
          !(receipt.factor === "passkey_uv" || rule.strength === "mfa" && receipt.factor === "totp") ||
          !bound || bound.action !== operation.action || bound.target !== operation.target ||
          bound.operation_id !== operation.operation_id || bound.workspace_id !== operation.workspace_id ||
          bound.payload_sha256 !== operation.payload_sha256 || bound.requirement?.strength !== rule.strength ||
          bound.requirement?.max_age_seconds !== rule.max_age_seconds) denied();
      return receipt;
    },
  };
}
