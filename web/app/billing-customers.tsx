"use client";

import { useEffect, useState, type FormEvent } from "react";
import type { generated, Platform93Client } from "@supaapps/platform93-sdk";
import { SelectControl } from "./ui/select";
import { Toggle } from "./ui/toggle";
import { PostpaidPolicyEditor } from "./postpaid-policy";
import { CatalogCharges } from "./catalog-charges";
import { CustomCheckoutForm } from "./custom-checkout";
import { CreditHistory } from "./credit-history";
import { PaymentHistory } from "./payment-history";

type Customer = generated.BillingCustomer;
type Update = generated.BillingCustomerUpdate;
type Choice = generated.BillingChoicePolicy;
const customerPath = (c: Customer) => "/customers/" + c.subject_type + "/" + c.subject_id;
const errorText = (error: unknown) => error instanceof Error ? error.message : "Could not load billing data.";
const field = (form: FormData, key: string) => String(form.get(key) ?? "").trim();

export function BillingCustomers({ applicationID, api, onPayment }: { applicationID: string; api: Platform93Client; onPayment: (id: string) => void }) {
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

  async function save(path: string, body: Choice | Update | generated.PostpaidPolicyUpdate) {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await api.request(path === "/payment-choices" || path.endsWith("/postpaid") ? "PUT" : "PATCH", base + path, body);
      setCustomer(undefined);
      setNotice("Billing settings saved.");
      refresh(v => v + 1);
    } catch (e) { setError(errorText(e)); }
    finally { setBusy(false); }
  }

  return <section aria-label="Billing customers">
    {error && <p role="alert">{error}</p>}
    {notice && <p role="status">{notice}</p>}
    {customer ? <>
      <CustomerEditor key={base + customerPath(customer)} customer={customer} busy={busy}
      api={api} customerURL={base + customerPath(customer)}
      onPolicy={body => void save(customerPath(customer) + "/postpaid", body)}
      onSave={body => void save(customerPath(customer), body)}
      onClose={() => { setCustomer(undefined); setError(""); refresh(v => v + 1); }} />
      <CatalogCharges key={"catalog:" + base + customerPath(customer)} customer={customer} api={api} path={base + "/catalog-charges"} />
      {policy?.custom_checkout_limits?.length && customer.default_strategy === "direct" && customer.address?.id && customer.merchant_id
        ? <CustomCheckoutForm key={"checkout:" + base + customerPath(customer)} customer={customer} limits={policy.custom_checkout_limits}
          allowExpiry={policy.allow_capture_on_expiry === true} api={api} path={base + "/custom-checkouts"} /> : null}
      <PaymentHistory key={customerPath(customer)} base={base} api={api} subject={customer} onInspect={onPayment} />
    </> : <>
      {policy && <details>
        <summary>Application payment choices · {policy.allowlist.length ? "Enabled" : "Off"}</summary>
        <form className="detail-form" key={policy.version} onSubmit={event => {
          event.preventDefault();
          const form = new FormData(event.currentTarget);
          const allowlist = form.getAll("strategy") as Choice["allowlist"];
          void save("/payment-choices", { version: policy.version, allowlist,
            default_expiry_action: field(form, "default_expiry_action") === "capture" ? "capture" : "release",
            allow_capture_on_expiry: form.has("allow_capture_on_expiry"),
          });
        }}>
          <p className="full-field">Customers can choose one permitted strategy for the whole order. Clear all to disable choice. Postpaid requires active business approval and invoice readiness.</p>
          {(["direct", "prepaid", "postpaid"] as const).map(value => <label key={value} className="checkbox-field">
            <Toggle name="strategy" value={value} defaultChecked={policy.allowlist.includes(value)} />
            {value === "direct" ? "Direct" : value === "postpaid" ? "Postpaid" : "Prepaid"}
          </label>)}
          <label><span>Card hold expiry default</span><SelectControl label="Card hold expiry default" name="default_expiry_action" defaultValue={policy.default_expiry_action ?? "release"}>
            <option value="release">Release</option><option value="capture">Capture</option>
          </SelectControl></label>
          <label className="checkbox-field"><Toggle name="allow_capture_on_expiry" defaultChecked={policy.allow_capture_on_expiry ?? false} />Permit capture on expiry</label>
          <small className="full-field">Applies to new manual card authorizations. Scheduled capture also requires explicit agreement.</small>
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

function CustomerInvoices({ api, path }: { api: Platform93Client; path: string }) {
  const [cursor, setCursor] = useState("");
  const [page, setPage] = useState<generated.InvoiceHistoryPage>();
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    let active = true;
    api.request<generated.InvoiceHistoryPage>("GET", path + (cursor ? "?cursor=" + encodeURIComponent(cursor) : ""))
      .then(result => { if (active) setPage(result); })
      .catch(() => { if (active) setFailed(true); });
    return () => { active = false; };
  }, [api, path, cursor]);
  return <section className="table" aria-label="Invoice history">
    <div className="table-head"><span>Invoice history</span><span>Amounts in minor units</span></div>
    {failed ? <p role="alert">Could not load invoice history.</p> : !page ? <p>Loading invoices...</p> :
      !page.items.length ? <div className="table-empty">No invoices found.</div> :
        page.items.map(i => <article key={i.id}>
          <div><strong>{i.number} · {i.status.replaceAll("_", " ")}</strong>
            <small>{i.source} · {i.external_id}</small>
            <small>Issued {i.issued_on} · Due {i.due_on || "not specified"}</small></div>
          <div><strong>{i.currency} {i.gross_minor} total</strong>
            {i.open_minor != null && <small>{i.open_minor} open · {i.paid_minor} paid</small>}
            {i.credited_minor != null && <small>{i.credited_minor} credited · {i.waived_minor} waived</small>}</div>
        </article>)}
    {page?.next_cursor && <button onClick={() => { setCursor(page.next_cursor!); setPage(undefined); }}>Next invoices</button>}
    {cursor && <button onClick={() => { setCursor(""); setPage(undefined); setFailed(false); }}>Latest invoices</button>}
  </section>;
}

function CustomerEditor({ customer: c, onSave, onClose, busy, api, customerURL, onPolicy }: {
  api: Platform93Client; customerURL: string; onPolicy: (body: generated.PostpaidPolicyUpdate) => void;
  customer: Customer; onSave: (body: Update) => void; onClose: () => void; busy: boolean;
}) {
  const [kind, setKind] = useState(c.customer_type || "individual");
  const [strategy, setStrategy] = useState(c.default_strategy);
  const policyPath = customerURL + "/postpaid";
  const [approval, setApproval] = useState<generated.PostpaidPolicy>();
  const [approvalError, setApprovalError] = useState("");
  const eligible = c.customer_type === "business" && !!c.merchant_id;
  const hasPostpaid = c.permitted_strategies.includes("postpaid");
  useEffect(() => {
    if (!eligible) return;
    let active = true;
    api.request<generated.PostpaidPolicy>("GET", policyPath)
      .then(value => { if (active) setApproval(value); })
      .catch(error => { if (active) setApprovalError(errorText(error)); });
    return () => { active = false; };
  }, [api, policyPath, eligible]);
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
        onSave({ version, default_strategy: strategy,
          permitted_strategies: approval?.approved
            ? strategies.filter(value => value === strategy || get(value))
            : get("both") ? ["direct", "prepaid"] : [strategy] });
    }
  }

  const strategies: generated.PaymentStrategy[] = ["direct", "prepaid", "postpaid"];
  return <>
    <button disabled={busy} onClick={onClose}>Back to customers</button>
    <h3>{c.name || c.email || c.subject_id}</h3>
    <p>{c.subject_type} · {c.subject_id} · Tax ID: {c.masked_tax_id || "Not recorded"}</p>
    <CreditHistory api={api} path={customerURL + "/credits"} />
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
    {approvalError && <p role="alert">{approvalError}</p>}
    {approval && <PostpaidPolicyEditor policy={approval} busy={busy} onSave={onPolicy} />}
    <form className="detail-form" name="payment" onSubmit={submit}>
      <strong>Payment options</strong>
      <label><span>Account default</span><SelectControl label="Account default" value={strategy}
        onValueChange={value => setStrategy(value as generated.PaymentStrategy)}>
        <option value="direct">Direct</option><option value="prepaid">Prepaid</option>
        {(approval?.approved || strategy === "postpaid") && <option value="postpaid" disabled={!approval?.approved}>Postpaid</option>}
      </SelectControl></label>
      {approval?.approved ? strategies.filter(value => value !== strategy).map(value =>
        <label key={value} className="checkbox-field"><Toggle name={value} defaultChecked={c.permitted_strategies.includes(value)} />Also permit {value}</label>
      ) : <label className="checkbox-field"><Toggle name="both" defaultChecked={c.permitted_strategies.includes("direct") && c.permitted_strategies.includes("prepaid")} />Permit both direct and prepaid</label>}
      <p className="full-field">Prepaid and postpaid defaults block legacy checkout. Postpaid requires a seller-bound business and separate approval.</p>
      <button disabled={busy || (hasPostpaid && eligible && !approval) || (strategy === "postpaid" && !approval?.approved)}>Save payment options</button>
    </form>
    <CustomerInvoices api={api} path={customerURL + "/invoices"} />
  </>;
}
