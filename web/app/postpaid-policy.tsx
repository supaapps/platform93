"use client";

import { useState, type FormEvent } from "react";
import type { generated } from "@supaapps/platform93-sdk";
import { SelectControl } from "./ui/select";
import { Toggle } from "./ui/toggle";

export function PostpaidPolicyEditor({ policy, busy, onSave }: {
  policy: generated.PostpaidPolicy;
  busy: boolean;
  onSave: (body: generated.PostpaidPolicyUpdate) => void;
}) {
  const terms = policy.approved ? policy.terms : undefined;
  const exposure = policy.exposure;
  const [revoke, setRevoke] = useState(false);
  const [unlimited, setUnlimited] = useState(terms?.limit_mode === "unlimited");
  const [suspend, setSuspend] = useState(terms?.suspension_enabled ?? false);

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const reason = String(form.get("reason")).trim();
    const decision = { version: policy.version, reason, approved: !revoke };
    if (revoke) return onSave(decision);
    const cycle = form.get("cycle");
    if (cycle !== "weekly" && cycle !== "monthly") return;
    onSave({ ...decision, terms: {
      currency: String(form.get("currency")).toUpperCase(),
      limit_mode: unlimited ? "unlimited" : "limited",
      credit_limit_minor: unlimited ? undefined : Number(form.get("limit")),
      invoice_cycle: cycle,
      payment_terms_days: Number(form.get("terms")),
      suspension_enabled: suspend,
      grace_period_days: suspend ? Number(form.get("grace")) : undefined,
    } });
  }

  return <details>
    <summary>Postpaid billing · {policy.approved ? "Approved" : "Off"}</summary>
    {exposure && <section aria-label="Postpaid exposure">
      <p>Exposure ({policy.terms?.currency}, minor units): {exposure.total_minor} total,
        {" "}{exposure.reserved_minor} reserved, {exposure.uninvoiced_minor} uninvoiced,
        {" "}{exposure.invoiced_minor} invoiced. Remaining credit: {exposure.remaining_minor ?? "Unlimited"}.</p>
      <p>Overdue (gross): {exposure.overdue_minor}.
        {exposure.grace_ends_at && <> Grace ends {exposure.grace_ends_at}.</>}
        {exposure.restricted && " Postpaid access restricted."}</p>
    </section>}
    <form className="detail-form" name="postpaid" onSubmit={submit}>
      <p className="full-field">Approval does not change payment options. Lowering a limit or revoking approval leaves outstanding balances in place.</p>
      {policy.approved && <label className="checkbox-field">
        <Toggle checked={revoke} onChange={e => setRevoke(e.target.checked)} />Revoke approval
      </label>}
      {!revoke && <>
        <label><span>Currency</span><input name="currency" required pattern="[A-Za-z]{3}" maxLength={3} defaultValue={terms?.currency} /></label>
        <label><span>Invoice cycle</span><SelectControl name="cycle" label="Invoice cycle" required defaultValue={terms?.invoice_cycle ?? ""}>
          <option value="">Select cycle</option><option value="weekly">Weekly</option><option value="monthly">Monthly</option>
        </SelectControl></label>
        <label><span>Payment terms (days)</span><input name="terms" type="number" required min={0} max={365} defaultValue={terms?.payment_terms_days} /></label>
        <label className="checkbox-field"><Toggle checked={unlimited} onChange={e => setUnlimited(e.target.checked)} />Approve unlimited credit</label>
        {!unlimited && <label><span>Credit limit (minor units, zero blocks spend)</span>
          <input name="limit" type="number" required min={0} max={Number.MAX_SAFE_INTEGER} defaultValue={terms?.credit_limit_minor} />
        </label>}
        <label className="checkbox-field"><Toggle checked={suspend} onChange={e => setSuspend(e.target.checked)} />Suspend overdue accounts</label>
        {suspend && <label><span>Grace period (days)</span><input name="grace" type="number" required min={0} max={365} defaultValue={terms?.grace_period_days} /></label>}
      </>}
      <label><span>Decision reason</span><input name="reason" required maxLength={500} /></label>
      <button disabled={busy}>{revoke ? "Confirm revocation" : unlimited ? "Save unlimited approval" : "Save postpaid approval"}</button>
    </form>
  </details>;
}
