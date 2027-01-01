"use client";

import { useState, type FormEvent } from "react";
import type { generated, Platform93Client } from "@supaapps/platform93-sdk";
import { SelectControl } from "./ui/select";

type Limits = NonNullable<generated.BillingChoicePolicy["custom_checkout_limits"]>;

export function CustomCheckoutForm({ api, path, customer, limits }: {
  api: Platform93Client; path: string; customer: generated.BillingCustomer; limits: Limits;
}) {
  const [count, setCount] = useState(1);
  const [limit, setLimit] = useState(limits[0]!);
  const [result, setResult] = useState<generated.CustomCheckout>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const indexes = Array.from({ length: count }, (_, i) => i);
  const address = customer.address;
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!customer.merchant_id || !address?.id || !address.version || busy) return;
    const data = new FormData(event.currentTarget);
    const get = (name: string) => String(data.get(name) ?? "").trim();
    const input: generated.CustomCheckoutCreate = {
      merchant_id: customer.merchant_id, subject_type: customer.subject_type, subject_id: customer.subject_id,
      address_id: address.id, address_version: address.version, currency: limit.currency,
      external_reference: get("reference"), reason: get("reason"), total_minor: Number(get("total")),
      payment_method: get("method") === "sepa_debit" ? "sepa_debit" : "card",
      success_uri: get("success"), cancel_uri: get("cancel"),
      lines: indexes.map(i => ({
        description: get("description" + i), quantity: Number(get("quantity" + i)), currency: limit.currency,
        unit_amount_minor: Number(get("amount" + i)), tax_minor: Number(get("tax" + i)),
        tax_code: get("code" + i), tax_behavior: get("behavior" + i) === "exclusive" ? "exclusive" : "inclusive",
        reference: get("line" + i) || undefined,
      })),
    };
    setBusy(true);
    setError("");
    try {
      setResult(await api.request<generated.CustomCheckout>("POST", path, input, { idempotencyKey: get("key") }));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Retry with the same key and terms.");
    } finally { setBusy(false); }
  }
  return <details>
    <summary>Payment-only Checkout</summary>
    <p>Approve a direct payment for {customer.name} at {address?.line1}, {address?.postal_code} {address?.city}, {address?.country_code}. No access is granted.</p>
    {error && <p role="alert">{error}</p>}
    {result ? <p role="status">Order {result.order_id} created. <a href={result.url} rel="noreferrer" target="_blank">Open Checkout</a>. Payment is not yet confirmed.</p> :
      <form className="detail-form" onSubmit={submit}>
        <label><span>Order reference</span><input name="reference" required maxLength={255} /></label>
        <label><span>Retry key</span><input name="key" required minLength={8} maxLength={255} /></label>
        <label><span>Reason</span><input name="reason" required maxLength={500} /></label>
        <label><span>Currency</span><SelectControl label="Currency" value={limit.currency}
          onValueChange={v => setLimit(limits.find(l => l.currency === v)!)}>
          {limits.map(l => <option key={l.currency} value={l.currency}>{l.currency}</option>)}
        </SelectControl></label>
        <label><span>Payment method</span><SelectControl key={limit.currency} name="method" label="Payment method" defaultValue="card">
          <option value="card">Card</option>{limit.currency === "EUR" && <option value="sepa_debit">SEPA Direct Debit</option>}
        </SelectControl></label>
        <label><span>Success URL</span><input name="success" type="url" required /></label>
        <label><span>Cancel URL</span><input name="cancel" type="url" required /></label>
        <p className="full-field">Use minor units. Enter the tax for the whole line, not per unit.</p>
        {indexes.map(i => <fieldset key={i} className="full-field detail-form">
          <legend>Line {i + 1}</legend>
          <label><span>Description</span><input name={"description" + i} required maxLength={250} /></label>
          <label><span>Line reference</span><input name={"line" + i} maxLength={255} /></label>
          <label><span>Quantity</span><input name={"quantity" + i} type="number" min={1} required /></label>
          <label><span>Unit amount</span><input name={"amount" + i} type="number" min={1} required /></label>
          <label><span>Stripe tax code</span><input name={"code" + i} required pattern="txcd_[0-9]{8}" /></label>
          <label><span>Tax behavior</span><SelectControl label="Tax behavior" name={"behavior" + i} defaultValue="inclusive">
            <option value="inclusive">Inclusive</option><option value="exclusive">Exclusive</option>
          </SelectControl></label>
          <label><span>Line tax</span><input name={"tax" + i} type="number" min={0} required /></label>
        </fieldset>)}
        <button type="button" disabled={busy || count >= 99} onClick={() => setCount(count + 1)}>Add line</button>
        {count > 1 && <button type="button" disabled={busy} onClick={() => setCount(count - 1)}>Remove last line</button>}
        <label><span>Approved total including tax ({limit.currency})</span>
          <input name="total" type="number" required min={limit.minimum_minor} max={limit.maximum_minor} /></label>
        <button disabled={busy}>Approve and create Checkout</button>
      </form>}
  </details>;
}
