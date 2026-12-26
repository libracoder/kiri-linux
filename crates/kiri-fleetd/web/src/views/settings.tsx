import { useState } from "react";
import type { IconName } from "../components/icons";
import { Icon } from "../components/icons";
import { ThemeSeg, TAB_NAME } from "../components/shell";
import { Banner, Btn, Check, copyText, IconBtn, Kv, Link, Mono, Muted, Seg, SetRow, St } from "../components/ui";
import { plural } from "../lib/format";
import { go, useRoute } from "../state/router";
import { S, setPrefs, setRackFinish, setTheme, signOut, toast, useStore } from "../state/store";
import { PREF_DEFAULTS, withLevels, type Prefs } from "../state/prefs";
import { cap, shortImage } from "../lib/format";

const NAV: [string, IconName, string][] = [["appearance", "sun", "For you"], ["live", "observe", ""], ["account", "people", ""], ["notify", "bell", "For everyone"], ["controller", "node", ""]];
export function Settings() {
  const { tab } = useRoute();
  return (
    <section className="page on" id="p-settings"><div className="setlay">
      <nav className="setnav" aria-label="Settings sections">{NAV.map(([id, icon, head]) => <span key={id} style={{ display: "contents" }}>{head && <small>{head}</small>}<button type="button" aria-current={tab === id ? "page" : undefined} onClick={() => go("settings", { tab: id })}><Icon n={icon} />{TAB_NAME.settings?.[id]}</button></span>)}</nav>
      <div className="stack" id="settings-body">{tab === "live" ? <Live /> : tab === "account" ? <Account /> : tab === "notify" ? <Notify /> : tab === "controller" ? <Controller /> : <Appearance />}
        {["appearance", "live", "account"].includes(tab) && <div className="setfoot"><Link onClick={() => { setPrefs({ ...PREF_DEFAULTS }); setTheme("dark"); toast("Your settings are back to the defaults"); }}>Put my own settings back to the defaults</Link></div>}</div></div></section>
  );
}
const set = (p: Partial<Prefs>): void => setPrefs({ ...S().prefs, ...p });
const Head = ({ t, s }: { t: string; s?: string }) => <div className="card-h"><h3>{t}</h3>{s && <span>{s}</span>}</div>;
function Appearance() {
  const { prefs: p } = useStore();
  return <div className="card" data-set=""><Head t="Appearance" s="Only for you, kept in this browser" /><SetRow title="Theme"><ThemeSeg /></SetRow>
    <SetRow title="Density" text="How much room rows get in tables and lists."><Seg label="Density" at={p.density} onPick={(density) => set({ density })} items={[{ id: "comfortable", label: "Comfortable", icon: "grid" }, { id: "compact", label: "Compact", icon: "table" }]} /></SetRow>
    <SetRow title="Times" text="How past moments are written across the console."><Seg label="Times" at={p.time} onPick={(time) => set({ time })} items={[{ id: "ago", label: "5m ago" }, { id: "clock", label: "Clock time" }]} /></SetRow>
    <SetRow title="Rack finish" text="The colour of the rack drawn on the Overview."><Seg label="Rack finish" at={p.rackFinish} onPick={setRackFinish} items={[{ id: "black", label: "Black" }, { id: "silver", label: "Silver" }]} /></SetRow></div>;
}
function Live() {
  const { prefs: p } = useStore(), level = (k: "warnAt" | "critAt", label: string) => <Level key={`${k}${p[k]}`} label={label} value={p[k]} onSet={(v) => setPrefs(withLevels(S().prefs, k, v))} />;
  return <div className="card" data-set=""><Head t="Live data" s="Only for you, kept in this browser" /><SetRow title="Refresh" text="How often this console asks the controller for new readings."><Seg label="Refresh" at={String(p.poll)} onPick={(v) => set({ poll: Number(v) })} items={[{ id: "0", label: "Live" }, { id: "5000", label: "Every 5 seconds" }, { id: "30000", label: "Every 30 seconds" }, { id: "-1", label: "Paused" }]} /></SetRow>
    <SetRow title="Warning levels" text="Usage bars and figures change colour at these points."><span className="setnum">Amber at {level("warnAt", "Amber at, percent")} % and red at {level("critAt", "Red at, percent")} %</span></SetRow></div>;
}
function Level({ value, onSet, label }: { value: number; onSet: (v: number) => void; label: string }) {
  const [v, setV] = useState(String(value));
  return <input className="inp" type="number" min={1} max={100} aria-label={label} value={v} onChange={(e) => setV(e.target.value)} onBlur={() => { if (Number(v) !== value) onSet(Number(v)); }} onKeyDown={(e) => { if (e.key === "Enter") e.currentTarget.blur(); }} />;
}
function Account() {
  const { me, demo, prefs: p } = useStore();
  return <div className="card" data-set=""><Head t="Your account" s="Only for you" /><SetRow title="Signed in as"><b>{me.name}</b> <span className="tag">{cap(me.role)}</span></SetRow><SetRow title="How you signed in">{demo ? "Looking at the sample fleet, no sign-in" : "With an API key"}</SetRow>
    <SetRow title="Log out when idle" text="Ends your session in this browser after no clicks or typing."><Seg label="Log out when idle" at={String(p.idle)} onPick={(v) => set({ idle: Number(v) })} items={[{ id: "0", label: "Never" }, { id: "15", label: "After 15 minutes" }, { id: "60", label: "After 1 hour" }]} /></SetRow>
    <SetRow title={demo ? "Leave the sample fleet" : "Log out"} text={demo ? "Takes you to the sign-in page." : "Removes your key from this browser. Nothing changes on the controller."}><Btn tone="d" icon="out" onClick={signOut}>{demo ? "Leave" : "Log out"}</Btn></SetRow></div>;
}

/* The controller has no route for these yet. The sample fleet shows how they will work; a live one says so and keeps them locked. */
const sample = { email: "ops@example.com", hook: "", offline: true, rollback: true, security: true, upgrade: false };
function Notify() {
  const { demo } = useStore(), [f, setF] = useState(demo ? sample : { email: "", hook: "", offline: false, rollback: false, security: false, upgrade: false }), up = (p: Partial<typeof f>): void => { const n = { ...f, ...p }; setF(n); if (demo) Object.assign(sample, n); };
  return (
    <div className="card" data-set=""><Head t="Notifications" s="For everyone, kept on the controller" />{!demo && <Banner tone="warnb" title="Not available yet">This controller cannot send notifications, so nothing here can be changed. Open alerts still show in the top bar and on the Overview.</Banner>}
      <SetRow title="Email" text="Where alerts are sent."><input className="inp" type="email" aria-label="Email" disabled={!demo} value={f.email} onChange={(e) => up({ email: e.target.value })} placeholder="ops@example.com" autoComplete="off" /></SetRow><SetRow title="Webhook" text="A URL the controller posts each alert to, for Slack or your pager."><input className="inp mono" type="url" aria-label="Webhook" disabled={!demo} value={f.hook} onChange={(e) => up({ hook: e.target.value })} placeholder="https://hooks.example.com/..." autoComplete="off" spellCheck={false} /></SetRow>
      <SetRow title="Tell me when"><div className="chk">{([["offline", "A node goes offline"], ["rollback", "A node rolls back"], ["security", "A security alert opens"], ["upgrade", "An upgrade finishes"]] as const).map(([k, t]) => <Check key={k} disabled={!demo} checked={f[k]} onChange={(v) => up({ [k]: v })}>{t}</Check>)}</div></SetRow>
      {demo && <SetRow title="Try it" text="Sends one test alert to the email and webhook above."><Btn icon="bell" edit onClick={() => toast("This is the sample fleet, so nothing was sent")}>Send a test alert</Btn></SetRow>}</div>
  );
}
function Controller() {
  const { overview: o, caps, apiMs, machines, error, demo } = useStore();
  const waiting = machines.filter((m) => m.state === "pending").length;
  if (!o) return <div className="card" data-set=""><Head t="Controller" /><div className="card-b muted">Not reached yet.</div></div>;
  return (
    <div className="card" data-set=""><Head t="Controller" /><div className="card-b"><Kv wide rows={[["Fleet", o.fleet_name], ["Status", error ? <St tone="bad">{error}</St> : demo ? <St tone="ok">Sample data, no controller</St> : <St tone="ok">Connected{apiMs ? `, answers in ${Math.round(apiMs)} ms` : ""}</St>], ["Address", <Mono>{o.controller_url}</Mono>], ["CA fingerprint", <span className="osline"><span className="mono wrap">{o.ca_fingerprint}</span><IconBtn icon="copy" label="Copy the CA fingerprint" onClick={() => void copyText(o.ca_fingerprint, "Fingerprint copied")} /></span>],
      ["Mesh network", <Mono>{o.mesh_cidr}</Mono>], ["Newest Kiri Linux", <Mono>{shortImage(o.latest_image)}</Mono>], ["Version", caps ? <Mono>{caps.version}</Mono> : <Muted>Not reported</Muted>], ["Edition", caps ? cap(caps.edition) : <Muted>Not reported</Muted>], ["Modules", caps?.modules.length ? caps.modules.map((m) => <span className="tag" key={m}>{m}</span>) : <Muted>None reported</Muted>], ["Nodes", plural(machines.filter((m) => m.state !== "pending" && m.state !== "revoked").length, "node") + (waiting ? `, ${waiting} waiting for approval` : "")]]} /></div></div>
  );
}
