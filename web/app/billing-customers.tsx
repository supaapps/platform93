"use client";

import { useEffect, useState, type FormEvent } from "react";
import type { generated, Platform93Client } from "@supaapps/platform93-sdk";
import { SelectControl } from "./ui/select";
import { Toggle } from "./ui/toggle";

type Customer = generated.BillingCustomer;
type Update = generated.BillingCustomerUpdate;
type Choice = generated.BillingChoicePolicy;
const customerPath = (c: Customer) => "/customers/" + c.subject_type + "/" + c.subject_id;
const errorText = (error: unknown) => error instanceof Error ? error.message : "Could not load billing data.";
const field = (form: FormData, key: string) => String(form.get(key) ?? "").trim();

export function BillingCustomers({ applicationID, api }: { applicationID: string; api: Platform93Client }) {
  const base = "/v1/control/applications/" + applicationID + "/billing";
  const [query, setQuery] = useState("");
  const [page, setPage] = useState<generated.BillingCustomerPage>();
  const [policy, setPolicy] = useState<Choice>();
  const [customer, setCustomer] = useState<Customer>();
  const [revision, refresh] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  useEffect(() => {
    let current = true;
    Promise.all([
      api.request<generated.BillingCustomerPage>("GET", base + "/customers?" + query),
      api.request<Choice>("GET", base + "/payment-choices"),
    ]).then(([result, choices]) => {
      if (current) { setPage(result); setPolicy(choices); setError(""); }
    }).catch((e) => {
      if (current) { setError(errorText(e)); setPage(undefined); setPolicy(undefined); }
    });
    return () => { current = false; };
  }, [api, base, query, revision]);

  async function save(path: string, body: Choice | Update) {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await api.request(path === "/payment-choices" ? "PUT" : "PATCH", base + path, body);
      setCustomer(undefined);
      setNotice("Billing settings saved.");
      refresh(v => v + 1);
    } catch (e) { setError(errorText(e)); }
    finally { setBusy(false); }
  }

  return <section aria-label="Billing customers">
    {error && <p role="alert">{error}</p>}
    {notice && <p role="status">{notice}</p>}
    {customer ? <CustomerEditor key={customerPath(customer)} customer={customer} busy={busy}
      onSave={body => void save(customerPath(customer), body)}
      onClose={() => { setCustomer(undefined); setError(""); refresh(v => v + 1); }} /> : <>
      {policy && <details>
        <summary>Application payment choices · {policy.allowlist.length ? "Enabled" : "Off"}</summary>
        <form className="detail-form" key={policy.version} onSubmit={event => {
          event.preventDefault();
          const form = new FormData(event.currentTarget);
          const allowlist = form.getAll("strategy") as Choice["allowlist"];
          void save("/payment-choices", { version: policy.version, allowlist });
        }}>
          <p className="full-field">Allow customer choice for a whole order. Clear both to disable. Only available routes permitted on the account can appear at checkout.</p>
          {(["direct", "prepaid"] as const).map(value => <label key={value} className="checkbox-field">
            <Toggle name="strategy" value={value} defaultChecked={policy.allowlist.includes(value)} />
            {value === "direct" ? "Direct" : "Prepaid (routing unavailable)"}
          </label>)}
          <button disabled={busy}>Save application choices</button>
        </form>
      </details>}
      <form className="detail-form" onSubmit={event => {
        event.preventDefault();
        setQuery(new URLSearchParams({ q: field(new FormData(event.currentTarget), "q") }).toString());
        setNotice("");
        refresh(v => v + 1);
      }}>
        <label><span>Find a customer</span><input name="q" placeholder="Name, email, ID or accounting reference" maxLength={256} defaultValue={new URLSearchParams(query).get("q") ?? ""} /></label>
        <button disabled={busy}>Search customers</button>
      </form>
      {page && <section className="table">
        <div className="table-head"><span>Customers</span><span>{page.items.length} loaded</span></div>
        {!page.items.length && <div className="table-empty">No customers found.</div>}
        {page.items.map(c => <article key={customerPath(c)}>
          <div><strong>{c.legal_name || c.name || c.email || c.subject_id}</strong>
            <small>{[c.subject_type, c.billing_email || c.email, c.accounting_reference, c.default_strategy].filter(Boolean).join(" · ")}</small></div>
          <button disabled={busy} onClick={() => { setCustomer(c); setNotice(""); setError(""); }}>Manage</button>
        </article>)}
        {page.next_cursor && <button onClick={() => {
          const params = new URLSearchParams(query);
          params.set("cursor", page.next_cursor!);
          setQuery(params.toString());
        }}>Next customers</button>}
      </section>}
    </>}
  </section>;
}

function CustomerEditor({ customer: c, onSave, onClose, busy }: {
  customer: Customer; onSave: (body: Update) => void; onClose: () => void; busy: boolean;
}) {
  const [kind, setKind] = useState(c.customer_type || "individual");
  const [strategy, setStrategy] = useState<string>(c.default_strategy);
  const [country, setCountry] = useState(c.address?.country_code || "");
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const get = (name: string) => field(form, name);
    const version = c.version;
    switch (event.currentTarget.name) {
      case "contact":
        onSave({ version, customer_type: kind === "business" ? "business" : "individual",
          contact_name: get("contact_name"), legal_name: get("legal_name"), billing_email: get("billing_email") });
        break;
      case "accounting":
        onSave({ version, merchant_id: c.merchant_id || get("merchant_id"), accounting_reference: get("accounting_reference") });
        break;
      case "address":
        onSave({ version, address: { id: c.address?.id, version: c.address?.version,
          line1: get("line1"), line2: get("line2"), name: get("recipient"), city: get("city"),
          region: get("region"), postal_code: get("postal_code"), country_code: country } });
        break;
      case "payment":
        onSave({ version, default_strategy: strategy === "direct" ? "direct" : "prepaid",
          permitted_strategies: get("both") ? ["direct", "prepaid"] : [strategy === "direct" ? "direct" : "prepaid"] });
    }
  }

  return <>
    <button disabled={busy} onClick={onClose}>Back to customers</button>
    <h3>{c.name || c.email || c.subject_id}</h3>
    <p>{c.subject_type} · {c.subject_id} · Tax ID: {c.masked_tax_id || "Not recorded"}</p>
    <form className="detail-form" name="contact" onSubmit={submit}>
      <strong>Billing contact</strong>
      <label><span>Customer type</span><SelectControl label="Customer type" value={kind} onValueChange={setKind}>
        <option value="individual">Individual</option><option value="business">Business</option>
      </SelectControl></label>
      <label><span>Legal name</span><input name="legal_name" required={kind === "business"} defaultValue={c.legal_name || ""} /></label>
      <label><span>Contact name</span><input name="contact_name" required={kind === "individual"} defaultValue={c.contact_name || ""} /></label>
      <label><span>Billing email</span><input type="email" name="billing_email" required defaultValue={c.billing_email || ""} /></label>
      <button disabled={busy}>Save contact</button>
    </form>
    <form className="detail-form" name="address" onSubmit={submit}>
      <strong>Active billing address</strong>
      <label><span>Recipient</span><input name="recipient" defaultValue={c.address?.name} /></label>
      <label><span>Street</span><input name="line1" required defaultValue={c.address?.line1} /></label>
      <label><span>Address line 2</span><input name="line2" defaultValue={c.address?.line2} /></label>
      <label><span>City</span><input name="city" required defaultValue={c.address?.city} /></label>
      <label><span>Postal code</span><input name="postal_code" required defaultValue={c.address?.postal_code} /></label>
      <label><span>Country code</span><input maxLength={2} minLength={2} required value={country} onChange={e => setCountry(e.target.value.toUpperCase())} /></label>
      <label><span>State or region</span><input name="region" required={["US", "CA", "AU"].includes(country)} defaultValue={c.address?.region} /></label>
      <button disabled={busy}>Save address</button>
    </form>
    <form className="detail-form" name="accounting" onSubmit={submit}>
      <strong>Accounting</strong>
      <label><span>Seller ID (permanent)</span><input name="merchant_id" required readOnly={!!c.merchant_id} defaultValue={c.merchant_id || ""} /></label>
      <label><span>Accounting reference</span><input name="accounting_reference" defaultValue={c.accounting_reference || ""} /></label>
      <button disabled={busy}>Save accounting</button>
    </form>
    <form className="detail-form" name="payment" onSubmit={submit}>
      <strong>Payment options</strong>
      <label><span>Account default</span><SelectControl label="Account default" value={strategy} onValueChange={setStrategy}>
        <option value="direct">Direct</option><option value="prepaid">Prepaid</option>
      </SelectControl></label>
      <label className="checkbox-field"><Toggle name="both" defaultChecked={c.permitted_strategies.length > 1} />Permit both direct and prepaid</label>
      <p className="full-field">Prepaid blocks legacy checkout until order routing is available. Postpaid requires separate approval.</p>
      <button disabled={busy}>Save payment options</button>
    </form>
  </>;
}
