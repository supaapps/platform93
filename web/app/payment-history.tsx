"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";
import { ResourceLabels, ResourceSummary } from "./resource-summary";
import type { generated, Platform93Client } from "@supaapps/platform93-sdk";
import { SelectControl } from "./ui/select";

type Payment = generated.Payment;
type Page = { items: Payment[]; next_cursor?: string | null };
type Props = { api: Platform93Client; base: string };
const errorText = (error: unknown) => error instanceof Error ? error.message : "Could not load payment.";

function Summary({ p }: { p: Payment }) {
  return <div>
    {p.authorization_snapshot_id ? <>
      <strong>{p.customer_name || p.subject_id || "Unknown customer"} · {p.authorization_status || p.status}</strong>
      <small>{[p.product_name, p.external_reference, p.id].filter(Boolean).join(" · ")}</small>
      <p>{p.currency} (minor units) · Authorized {p.authorized_minor} · Capturable {p.capturable_minor} · Captured {p.captured_minor} · Released {p.released_minor}</p>
      <small>Provider deadline: {p.capture_before || "Not reported"} · Expiry action: {p.expiry_action || "review"}</small>
    </> : <>
      <ResourceSummary item={p} resource="billing/payments" />
      <small>{[p.customer_name !== p.subject_id && p.customer_name, p.external_reference].filter(Boolean).join(" · ")}</small>
    </>}
    {p.stripe_url && /^https:\/\/dashboard\.stripe\.com\/(test\/)?payments\/pi_[a-zA-Z0-9_]+$/.test(p.stripe_url) &&
      <a href={p.stripe_url} target="_blank" rel="noopener noreferrer">View in Stripe</a>}
  </div>;
}

export function PaymentHistory({ api, base, subject, revision, onInspect }: Props & {
  subject?: generated.BillingCustomer; revision?: number; onInspect: (id: string) => void;
}) {
  const [query, setQuery] = useState("");
  const [before, setBefore] = useState("");
  const [reload, setReload] = useState(0);
  const [result, setResult] = useState<{ path: string; page?: Page; error?: string }>();
  const params = new URLSearchParams(query);
  params.set("limit", "25");
  if (subject) {
    params.set("subject_type", subject.subject_type);
    params.set("subject_id", subject.subject_id);
  }
  if (before) params.set("before", before);
  const path = base + "/payments?" + params;
  useEffect(() => {
    let current = true;
    api.request<Page>("GET", path)
      .then(page => { if (current) setResult({ path, page }); })
      .catch(error => { if (current) setResult({ path, error: errorText(error) }); });
    return () => { current = false; };
  }, [api, path, revision, reload]);
  const active = result?.path === path ? result : undefined;
  const page = active?.page;
  const lookup = useCallback((url: string) => api.request<{ items: Record<string, unknown>[] }>("GET", url), [api]);
  return <>
    <form className="detail-form" onSubmit={event => {
      event.preventDefault();
      const form = new FormData(event.currentTarget);
      setQuery(new URLSearchParams({ q: String(form.get("q")).trim(), status: String(form.get("status") || "") }).toString());
      setBefore("");
      setReload(value => value + 1);
    }}>
      <label>Find a payment<input name="q" maxLength={256} placeholder="Reference, customer or ID" /></label>
      <label>Payment status<SelectControl label="Payment status" name="status" defaultValue="">
        <option value="">All statuses</option>
        {["authorized", "captured", "released", "expired"].map(value => <option key={value} value={value}>{value}</option>)}
      </SelectControl></label>
      <button>Search payments</button>
    </form>
    <section className="table">
      <div className="table-head"><span>Payment history</span><button onClick={() => setReload(value => value + 1)}>Refresh payments</button></div>
      {!active && <p>Loading payments...</p>}
      {active?.error && <p role="alert">{active.error}</p>}
      {page?.items.length === 0 && <div className="table-empty">No payments found.</div>}
      {page && <ResourceLabels items={page.items} basePath={base.replace(/\/billing$/, "")} lookup={lookup}>
      {page.items.map(payment => <article key={payment.id}>
        <Summary p={payment} />
        <button onClick={() => onInspect(payment.id)}>Payment details</button>
      </article>)}
      </ResourceLabels>}
      {before && <button onClick={() => setBefore("")}>First page</button>}
      {page?.next_cursor && <button onClick={() => setBefore(page.next_cursor || "")}>Next payments</button>}
    </section>
  </>;
}

export function PaymentDetail({ api, base, payment: p, onChanged }: Props & { payment: Payment; onChanged: () => void }) {
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [openedAt] = useState(() => Date.now());
  const deadline = Date.parse(p.capture_before || "");
  const available = p.capturable_minor ?? 0;
  const open = !!p.authorization_snapshot_id && p.status === "requires_capture" && !p.operation_id && deadline > openedAt && available > 0;
  const collect = open && p.can_capture === true && p.fulfillment_mode !== "credit_balance";
  const grant = collect && p.can_capture_and_fulfill === true && p.fulfillment_eligible === true && p.fulfillment_mode === "entitlement";
  const release = open && p.can_release === true;

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const choice = ((event.nativeEvent as SubmitEvent).submitter as HTMLButtonElement | null)?.value;
    if (busy || !(choice === "grant" ? grant : choice === "capture" ? collect : choice === "release" && release)) return;
    if (!(deadline > Date.now())) {
      setMessage("Deadline passed. Refresh the payment status.");
      return;
    }
    const form = new FormData(event.currentTarget);
    const reason = String(form.get("reason") || "").trim();
    const capture = choice !== "release";
    const fulfill = choice === "grant";
    const amount = capture && form.get("amount");
    const minor = amount ? Number(amount) : available;
    if (!reason || !Number.isSafeInteger(minor) || minor < 1 || minor > available) {
      setMessage("Enter a reason and a valid amount within the remaining authorization.");
      return;
    }
    const summary = capture
      ? `Capture ${minor} minor units of ${p.currency} and release ${available - minor}? ${fulfill ? "Grant the full entitlement." : "No access will be granted."}`
      : `Release ${available} minor units of ${p.currency} without collecting funds or granting access?`;
    if (!window.confirm(summary)) return;
    setBusy(true);
    try {
      await api.request("POST", base + "/payments/" + p.id + (capture ? "/capture" : "/release"),
        capture ? { reason, fulfillEntitlement: fulfill, amount_minor: minor } : { reason },
        { idempotencyKey: "card-decision:" + p.id });
      setMessage("Decision submitted. Check payment history for the confirmed outcome.");
      onChanged();
    } catch (error) { setMessage(errorText(error)); setBusy(false); }
  }
  return <>
    <Summary p={p} />
    {collect || release ? <form className="detail-form" onSubmit={submit}>
      <strong>Card authorization</strong>
      {collect && p.allow_partial_capture && <label>Amount in minor units<input name="amount" type="number" min={1} max={available} placeholder="Full authorization" /></label>}
      <label>Reason<input name="reason" required maxLength={500} /></label>
      {collect && <small className="full-field">Capture is final. Any remainder is released. Access is never prorated.</small>}
      {collect && <button disabled={busy} value="capture">Capture payment</button>}
      {grant && <button disabled={busy} value="grant">Capture payment and grant entitlement</button>}
      {release && <button disabled={busy} value="release">Release authorization</button>}
    </form> : p.status === "requires_capture" && <p>Actions unavailable. Check permissions, recent authentication, deadline and pending decisions.</p>}
    {message && <p role="status">{message}</p>}
    <h4>Audit history</h4>
    {!p.audit_history?.length && <p>No visible payment events.</p>}
    {p.audit_history?.map((row, i) => <article key={i}>
      <strong>{row.event}</strong> <time>{row.at}</time>
      <p>{[row.actor_type, row.actor_id, row.reason].filter(Boolean).join(" · ")}</p>
      {row.amount_minor != null && <small>{row.amount_minor} minor units of {p.currency} · {row.fulfillEntitlement ? "Full entitlement requested" : "No grant requested"}</small>}
    </article>)}
  </>;
}
