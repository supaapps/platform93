"use client";

import { useEffect, useState, type FormEvent } from "react";
import type { generated, Platform93Client } from "@supaapps/platform93-sdk";

export function ApplicationAssurance({ api, basePath, onError }: {
  api: Platform93Client;
  basePath: string;
  onError: (error: unknown) => void;
}) {
  const path = basePath + "/assurance";
  const [policy, setPolicy] = useState<generated.AssurancePolicy>();
  const [scope, setScope] = useState("application");
  const [impact, setImpact] = useState<generated.AssuranceImpact>();
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    let current = true;
    api.request<generated.AssurancePolicy>("GET", path)
      .then(value => { if (current) setPolicy(value); })
      .catch(() => { if (current) setFailed(true); });
    return () => { current = false; };
  }, [api, path]);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const change = scope === "application" ? { policy: {
      require_mfa: data.has("mandatory"), passkey_login: data.has("discover"),
      methods: data.getAll("methods"), minimum_passkeys: Number(data.get("minimum")),
    } } : { [scope]: data.get("target"), tier: data.get("tier") };
    setBusy(true);
    try {
      const result = await api.request<generated.AssuranceImpact>("PUT", path, { ...change, preview: !impact || impact.applied });
      setImpact(result);
      if (result.applied && scope === "application") setPolicy(await api.request<generated.AssurancePolicy>("GET", path));
    } catch (error) { setImpact(undefined); onError(error); }
    finally { setBusy(false); }
  }

  if (!policy) return <p>{failed ? "Unable to load policy." : "Loading policy..."}</p>;
  if (!Array.isArray(policy.methods)) return <p>Unable to load policy.</p>;
  return <form onSubmit={submit} onChange={() => setImpact(undefined)}>
    <fieldset disabled={busy}>
      <label>Applies to<select value={scope} onChange={event => setScope(event.target.value)}>
        <option value="application">All application users</option>
        <option value="user_id">One user</option>
        <option value="workspace_id">One workspace</option>
      </select></label>
      {scope === "application" ? <>
        <label><input type="checkbox" name="mandatory" defaultChecked={policy.require_mfa} /> Require MFA</label>
        <p>Eligible factors</p>
        {(["totp", "webauthn"] as const).map(method => <label key={method}>
          <input type="checkbox" name="methods" value={method} defaultChecked={policy.methods.includes(method)} />
          {method === "totp" ? "Authenticator code" : "WebAuthn"}
        </label>)}
        <label><input type="checkbox" name="discover" defaultChecked={policy.passkey_login} /> Allow passkey sign-in</label>
        <label>Minimum verified passkeys<input required type="number" min={0} max={10} name="minimum" defaultValue={policy.minimum_passkeys} /></label>
        <small>Above zero requires MFA, WebAuthn and passkey sign-in. Credentials can sync across devices.</small>
      </> : <>
        <label>{scope === "user_id" ? "User" : "Workspace"} ID<input name="target" required /></label>
        <label>Additional requirement<select name="tier">
          <option value="inherit">No additional requirement</option>
          <option value="mfa">MFA</option>
          <option value="passkey">One verified passkey</option>
          <option value="two_passkeys">Two verified passkeys</option>
        </select></label>
      </>}
      {impact && <p role="status">{impact.applied ? "Applied." : "Preview:"} {impact.users} active users, {impact.needs_enrollment} need setup, {impact.without_recovery_codes} have no unused recovery codes. {impact.previous_tier && "Previous tier: " + impact.previous_tier}</p>}
      <button>{impact && !impact.applied ? "Apply requirements" : "Preview impact"}</button>
    </fieldset>
  </form>;
}
