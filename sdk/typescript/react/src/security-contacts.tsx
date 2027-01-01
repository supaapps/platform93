import { useEffect, useState } from "react";
import type { Platform93Auth } from "@supaapps/platform93-auth";

type Application = ReturnType<Platform93Auth["client"]["application"]>;
type Contact = Awaited<ReturnType<Application["listSecurityContacts"]>>["items"][number];
type Change = Awaited<ReturnType<Application["verifySecurityContact"]>>;

export function SecurityContactsPanel({ application, sms = false }: { application: Application; sms?: boolean }) {
  const [contacts, setContacts] = useState<Contact[]>([]);
  const [pending, setPending] = useState<Change>();
  const [challenge, setChallenge] = useState("");
  const [channel, setChannel] = useState<Contact["channel"]>("email");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => {
    let current = true;
    Promise.all([application.listSecurityContacts(), application.listAccountChanges()])
      .then(([list, changes]) => {
        if (!current) return;
        setContacts(list.items);
        setPending(changes.items.find(c => c.action === "security_contact" && c.status === "pending"));
      }).catch(() => { if (current) setError("Sign in directly to manage contacts."); });
    return () => { current = false; };
  }, [application]);

  async function run(action: () => Promise<void>) {
    setBusy(true);
    setError("");
    try { await action(); }
    catch { setError("Could not complete the request. Check the destination or code and try again."); }
    finally { setBusy(false); }
  }
  const label = (item: Contact) => item.channel + " (" + item.id.slice(-6) + ")";
  return <section aria-label="Security contacts">
    <h2>Security contacts</h2>
    <p>These contacts receive alerts only. They cannot sign in or recover your account.</p>
    {error && <p role="alert">{error}</p>}
    <ul>{contacts.map(item => <li key={item.id}>
      {label(item)} <button type="button" disabled={busy || !!pending || !!challenge}
        onClick={() => void run(async () => setPending(await application.removeSecurityContact(item.id)))}>
        Request removal
      </button>
    </li>)}</ul>
    {pending ? <div role="status">
      Change pending until at least {new Date(pending.apply_after).toLocaleString()}. Existing contacts remain active.
      <button type="button" disabled={busy} onClick={() => void run(async () => {
        await application.cancelAccountChange(pending.id);
        setPending(undefined);
      })}>Cancel change</button>
    </div> : challenge ? <form method="post" onSubmit={event => {
      event.preventDefault();
      const code = String(new FormData(event.currentTarget).get("code"));
      void run(async () => {
        setPending(await application.verifySecurityContact(challenge, code));
        setChallenge("");
      });
    }}>
      <label>Destination code <input name="code" required autoComplete="off" /></label>
      <button disabled={busy}>Verify and request change</button>
      <button type="button" disabled={busy} onClick={() => setChallenge("")}>Start over</button>
    </form> : <form method="post" autoComplete="off" onSubmit={event => {
      event.preventDefault();
      const data = new FormData(event.currentTarget);
      void run(async () => {
        const result = await application.startSecurityContact({
          channel, destination: String(data.get("destination")),
          replaces: String(data.get("replaces") || "") || undefined,
          signing_key: channel === "webhook" ? String(data.get("key")) : undefined,
        });
        setChallenge(result.contact_id);
      });
    }}>
      <fieldset disabled={busy}>
        <legend>Add or replace a contact</legend>
        <label>Action <select name="replaces">
          <option value="">Add contact</option>
          {contacts.map(item => <option key={item.id} value={item.id}>Replace {label(item)}</option>)}
        </select></label>
        <label>Channel <select value={channel} onChange={event => setChannel(event.target.value as Contact["channel"])}>
          <option value="email">Secondary email</option>
          {sms && <option value="sms">SMS</option>}
          <option value="webhook">HTTPS webhook</option>
        </select></label>
        <label>Destination <input key={channel} required name="destination"
          type={channel === "webhook" ? "url" : channel === "sms" ? "tel" : "email"} /></label>
        {channel === "webhook" && <label>Shared signing key <input name="key" type="password" minLength={32} required /></label>}
        <button>Send verification code</button>
      </fieldset>
    </form>}
  </section>;
}
