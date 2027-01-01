"use client";

import { useState } from "react";
import type { generated, Platform93Client } from "@supaapps/platform93-sdk";
import styles from "./credit-history.module.css";

// Atoms can exceed Number.MAX_SAFE_INTEGER. Insert the decimal point without rounding.
function amount(atoms: string, precision: number) {
  const digits = atoms.padStart(precision + 1, "0");
  return precision ? digits.slice(0, -precision) + "." + digits.slice(-precision) : digits;
}

function unitLabel(unit: string) {
  return unit.startsWith("MONEY_") ? unit.slice(6) + " (currency)" : unit.replace(/^UNIT_/, "") + " (service)";
}

export function CreditHistory({ api, path }: { api: Platform93Client; path: string }) {
  const [history, setHistory] = useState<generated.CreditHistory>();
  const [loading, setLoading] = useState(false);
  const [failed, setFailed] = useState(false);

  async function load(cursor?: string) {
    setLoading(true);
    setFailed(false);
    try {
      const page = await api.request<generated.CreditHistory>("GET", path + (cursor ? "?cursor=" + encodeURIComponent(cursor) : ""));
      setHistory(previous => cursor && previous ? { ...page, items: [...previous.items, ...page.items] } : page);
    } catch {
      setFailed(true);
    } finally {
      setLoading(false);
    }
  }

  return <details onToggle={event => {
    if (event.currentTarget.open && !history && !loading) void load();
  }}>
    <summary>Prepaid credit history</summary>
    {failed && <p role="alert">Could not load credit history. Refresh to try again.</p>}
    {loading && <p role="status">Loading credit history…</p>}
    <section className={styles.history} aria-label="Credit balances" aria-busy={loading}>
      <div className="table-head">
        <span>Current balances</span>
        <button type="button" className="table-refresh" disabled={loading} onClick={() => void load()}>Refresh credits</button>
      </div>
      {history && !history.totals.length && <p>No prepaid accounts for this customer.</p>}
      {history?.totals.map(total => <div className={styles.balance} key={total.unit}>
        <strong>{unitLabel(total.unit)}</strong>
        <dl>{(["available", "reserved", "consumed"] as const).map(field =>
          <div key={field}><dt>{field}</dt><dd>{amount(total[field], total.precision)}</dd></div>)}</dl>
      </div>)}
      {!!history?.totals.length && <>
        <h4>Credit movements</h4>
        {!history.items.length && <p>No credit movements yet.</p>}
        {history.items.map(entry => {
          const total = history.totals.find(t => t.unit === entry.unit);
          const quantity = total ? amount(entry.amount, total.precision) : entry.amount + " atoms";
          return <div key={entry.id} className={styles.movement}>
            <div><strong>{entry.kind.replaceAll("_", " ")}</strong>{entry.hold_status && " · " + entry.hold_status}
              <small>{new Date(entry.created_at).toLocaleString()}</small>
              {entry.expires_at && <small>Expiry: {new Date(entry.expires_at).toLocaleString()}</small>}
            </div>
            <span>{quantity} {unitLabel(entry.unit)}</span>
          </div>;
        })}
        {history.next_cursor && <button type="button" disabled={loading} onClick={() => void load(history.next_cursor)}>Older movements</button>}
      </>}
    </section>
  </details>;
}
