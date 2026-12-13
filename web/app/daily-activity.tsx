import { useEffect, useState } from "react";
import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import styles from "./daily-activity.module.css";

type Counts = { application_id: string; name: string; day: string; signups: number; active: number };
export type Statistics = { tracking_started_at: string; items: Counts[] };
type Props = { scope: string; load: (path: string) => Promise<Statistics>; refresh?: number };
const colors = ["#007861", "#2456bd", "#af490b", "#903898", "#ad2549", "#476705"];
const metrics = { active: "Daily active users", signups: "New signups" };
const shortDate = new Intl.DateTimeFormat("en", { day: "numeric", month: "short", timeZone: "UTC" });

export function DailyActivity({ scope, load, refresh }: Props) {
  const [days, setDays] = useState(28);
  const [metric, setMetric] = useState<keyof typeof metrics>("active");
  const [data, setData] = useState<Statistics | null>(null);
  const [failed, setFailed] = useState(false);
  const [retry, setRetry] = useState(0);
  const [selected, select] = useState("");
  useEffect(() => {
    let current = true;
    const fetchCounts = () => load("/v1/control/daily-statistics?" + scope).then(result => {
      if (current) { setData(result); setFailed(false); }
    }).catch(() => { if (current) setFailed(true); });
    void fetchCounts();
    const timer = window.setInterval(() => { if (!document.hidden) void fetchCounts(); }, 300000);
    return () => { current = false; window.clearInterval(timer); };
  }, [scope, load, refresh, retry]);

  if (failed || (data && !Number.isFinite(Date.parse(data.tracking_started_at)))) {
    return <p role="status">Activity unavailable. <button onClick={() => setRetry(retry + 1)}>Retry</button></p>;
  }
  if (!data) return <p role="status">Loading activity...</p>;
  if (!data.items?.length) return null;
  const start = new Date(data.tracking_started_at).toISOString().slice(0, 10);
  const dates = [...new Set(data.items.map(row => row.day))].sort().slice(-days);
  const firstDay = dates[0]!;
  const lastDay = dates[dates.length - 1]!;
  const apps = new Map<string, { name: string; values: Map<string, Counts>; total: number }>();
  const today = { active: 0, signups: 0 };
  for (const row of data.items) {
    if (row.day < firstDay) continue;
    const id = row.application_id;
    if (!apps.has(id)) apps.set(id, { name: row.name, values: new Map(), total: 0 });
    const app = apps.get(id)!;
    app.values.set(row.day, row);
    app.total += row[metric];
    if (row.day === dates.at(-1)) {
      today.active += row.active;
      today.signups += row.signups;
    }
  }
  const ranked = [...apps].sort((a,b) => b[1].total - a[1].total);
  const focus = apps.has(selected) ? selected : "";
  const series = focus ? ranked.filter(([id]) => id === focus) : ranked.slice(0,6);
  // Keep the palette independent of the metric, rank and selected line.
  const palette = new Map([...apps.keys()].sort().map((id, i) =>
    [id, colors[i] ?? `hsl(${(i * 137.508) % 360} 65% 36%)`] as const
  ));
  const points = dates.map(day => ({
    day, ...Object.fromEntries(series.map(([id, app]) => [id, metric === "active" && day < start ? null : app.values.get(day)?.[metric]]))
  }));
  const label = (id: string, name: string) => ranked.some(([other,a]) => other !== id && a.name === name) ? name + " · " + id.slice(-6) : name;
  return <section className={styles.panel} aria-label="Daily activity">
    <div className={styles.header}>
      <div className={styles.cards}>
        {(["active", "signups"] as const).map(key => (
          <button key={key} aria-pressed={metric === key} onClick={() => setMetric(key)}>
            <span>{metrics[key]}</span>
            <strong>{today[key].toLocaleString()}</strong> today
          </button>
        ))}
      </div>
      <div className={styles.controls}>
        <span>UTC</span>
        <div className={styles.range} role="group" aria-label="Chart range">
          {[7, 28].map(n => <button key={n} aria-pressed={days === n} onClick={() => setDays(n)}>{n} days</button>)}
        </div>
        <details className="page-help">
          <summary aria-label="About activity metrics">?</summary>
          <div>
            <b>Daily active users</b> counts each account once per day when it signs in or refreshes a session, including background refreshes.
            <br /><br />
            <b>New signups</b> counts all new accounts, including those created by an admin or through an invitation.
            <br /><br />
            Both use UTC days. Today is still in progress. The cards show totals across the current context, even when you isolate a line.
          </div>
        </details>
      </div>
    </div>
    {metric === "active" && firstDay <= start && <p>Tracking began {start} (partial day). Earlier activity unavailable.</p>}
    <ResponsiveContainer width="100%" height={235} minWidth={0}>
      <LineChart data={points} margin={{top:10,right:24,left:0,bottom:0}}>
        <CartesianGrid vertical={false} stroke="#dde5eb" />
        <XAxis dataKey="day" tickFormatter={day => shortDate.format(new Date(day))} minTickGap={20} fontSize={12} />
        <YAxis allowDecimals={false} width={44} fontSize={12} />
        <Tooltip />
        {series.map(([id,app]) => <Line key={id} type="linear" dataKey={id} name={label(id,app.name)} stroke={palette.get(id)} strokeWidth={2.5} dot={{r:3}} isAnimationActive={false} />)}
      </LineChart>
    </ResponsiveContainer>
    {apps.size > 1 && <div className={styles.legend}>
      <button aria-pressed={!focus} onClick={() => select("")}>{apps.size > 6 ? "Top 6" : "All apps"}</button>
      {ranked.map(([id,app]) => {
        const index = series.findIndex(([key]) => key === id);
        return <button key={id} aria-pressed={focus === id} onClick={() => select(id === focus ? "" : id)}>
          <span style={{background:index < 0 ? "#bac4d2" : palette.get(id)}} />{label(id,app.name)} · {app.values.get(lastDay)?.[metric]} today
        </button>;
      })}
    </div>}
    <details className={styles.breakdown}><summary>Daily counts by application</summary>
      <table><thead><tr><th>Date</th><th>Application</th><th>Active</th><th>Signups</th></tr></thead>
      <tbody>{dates.slice().reverse().map(day => ranked.map(([id,app]) => {
        const item = app.values.get(day);
        return <tr key={id+day}><td>{day}</td><td>{label(id,app.name)}</td><td>{day < start ? "Unavailable" : item?.active}</td><td>{item?.signups}</td></tr>;
      }))}</tbody></table>
    </details>
  </section>;
}
