"use client";

import { useState, type FormEvent } from "react";
import type { generated, Platform93Client } from "@supaapps/platform93-sdk";

export function CatalogCharges({ api, path, customer }: {
  api: Platform93Client; path: string; customer: generated.BillingCustomer;
}) {
  const [items, setItems] = useState<generated.CatalogCharge[]>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<generated.CatalogCharge>();
  const { subject_type, subject_id, merchant_id } = customer;
  const eligible = customer.can_charge_catalog === true && customer.default_strategy === "direct"
    && customer.permitted_strategies.includes("direct");

  async function history(cursor?: string) {
    setBusy(true);
    setError("");
    try {
      const query = new URLSearchParams({ subject_type, subject_id });
      if (cursor) query.set("cursor", cursor);
      const page = await api.request<generated.CatalogChargePage>("GET", path + "?" + query);
      setItems(page.items);
    } catch { setError("Could not read charges. Check your admin session."); }
    finally { setBusy(false); }
  }

  async function charge(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || !eligible || !merchant_id) return;
    const data = new FormData(event.currentTarget);
    const get = (name: string) => String(data.get(name) ?? "").trim();
    const input: generated.CatalogChargeRequest = {
      subject_type, subject_id, merchant_id, payment_method_id: get("method"),
      price_id: get("price"), external_reference: get("reference"), reason: get("reason"),
    };
    setBusy(true);
    setError("");
    setResult(undefined);
    try {
      setResult(await api.request<generated.CatalogCharge>("POST", path, input, { idempotencyKey: get("key") }));
      setItems(undefined);
    } catch { setError("Charge not confirmed. Check consent and recent sign-in. Reconcile using the same key and details."); }
    finally { setBusy(false); }
  }

  return <details>
    <summary>Saved catalog charges</summary>
    {merchant_id && eligible && <form className="detail-form" onSubmit={charge}>
      <p className="full-field">Charge {customer.name} once at the exact catalog price approved by the payer. Reuse the same key and details to check an uncertain result.</p>
      <label>Payment method ID<input required name="method" /></label>
      <label>Price ID<input required name="price" /></label>
      <label>Purchase reference<input required name="reference" maxLength={200} /></label>
      <label>Reason<input required name="reason" maxLength={500} /></label>
      <label>Idempotency key<input required name="key" minLength={8} maxLength={255} /></label>
      <button disabled={busy}>Charge approved price</button>
    </form>}
    {error && <p role="alert">{error}</p>}
    {result && <p role="status">{result.external_reference}: {result.status.replaceAll("_", " ")}. Attempt {result.attempt_id}.
      {result.status === "action_required" && " Ask the original payer to authenticate this attempt."}</p>}
    <button disabled={busy} onClick={() => void history()}>Latest charges</button>
    {items?.length === 0 && <p>No charges found.</p>}
    {items?.map(item => <article key={item.attempt_id}>
      <strong>{item.external_reference} · {item.status.replaceAll("_", " ")}</strong>
      <small>{item.currency} {item.amount_minor} minor units · {item.created_at}</small>
      <small>Order {item.order_id} · Attempt {item.attempt_id}</small>
    </article>)}
    {items?.length === 50 && <button disabled={busy} onClick={() => void history(items[49]!.attempt_id)}>Older charges</button>}
  </details>;
}
