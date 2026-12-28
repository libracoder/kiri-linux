import { useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from "react";
import { hostOf, capacity, level, nodePlace, plainCtrs, realNodes, machineOf } from "../lib/fleet";
import { cap, plural } from "../lib/format";
import { resolveTheme, type ThemePick } from "../state/prefs";
import { canGoBack, closeDrawer, go, PAGE_NAME, TABS, useRoute, type Page } from "../state/router";
import { canEdit, S, setTheme, signIn, signOut, startDemo, useStore } from "../state/store";
import { Icon, KiriMark, type IconName } from "./icons";
import { closeModal, modalOpen, useTrap } from "./overlay";
import { Btn, copyText, cx, IconBtn, Seg } from "./ui";

const NAV: { page: Page; label: string; icon: IconName }[] = [
  { page: "home", label: "Overview", icon: "home" }, { page: "machines", label: "Nodes", icon: "node" }, { page: "ctrs", label: "Containers", icon: "ctr" }, { page: "stacks", label: "Stacks", icon: "stack" }, { page: "vms", label: "Virtual machines", icon: "vm" }, { page: "clusters", label: "Kubernetes", icon: "kube" },
  { page: "storage", label: "Storage", icon: "storage" }, { page: "backups", label: "Backups", icon: "backup" }, { page: "netcfg", label: "Network", icon: "network" }, { page: "media", label: "Pairing", icon: "pair" }, { page: "observe", label: "Observability", icon: "observe" },
];
const ADMIN: typeof NAV = [{ page: "access", label: "Access and audit", icon: "access" }, { page: "settings", label: "Settings", icon: "settings" }];
export const TAB_NAME: Partial<Record<Page, Record<string, string>>> = {
  home: { look: "Nodes", capacity: "Capacity", usage: "Usage", activity: "Activity" }, machines: { table: "Table", cards: "Hardware cards" }, vms: { list: "All", templates: "Templates", new: "Create VM" }, ctrs: { list: "All", new: "Run a container" }, stacks: { list: "All", deploy: "Deploy and migrate", secrets: "Secrets", routes: "Routes and nodes" }, storage: { pools: "Pools", disks: "Disks", content: "Content" },
  backups: { list: "Virtual machines", etcd: "etcd" }, netcfg: { map: "Traffic map", firewall: "Firewall", interfaces: "Interfaces" }, clusters: { list: "Clusters", upgrades: "Upgrades", backups: "etcd backups" }, media: { waiting: "Waiting for approval", new: "New join token", tokens: "Join tokens", boot: "Boot profile" },
  observe: { metrics: "Metrics", flows: "Network flows", alerts: "Runtime alerts", rules: "Rules", gpus: "GPUs" }, access: { team: "Team", api: "API access", certs: "Certificates", audit: "Audit log" }, settings: { appearance: "Appearance", live: "Live data and warnings", account: "Your account", notify: "Notifications", controller: "Controller" },
};

function useOutside(ref: React.RefObject<HTMLDetailsElement | null>): void {
  useEffect(() => { const f = (e: Event): void => { const d = ref.current; if (d?.open && !d.contains(e.target as Node)) d.open = false; }; document.addEventListener("pointerdown", f); return () => document.removeEventListener("pointerdown", f); }, [ref]);
}
export const ThemeSeg = () => { const { theme } = useStore(); return <Seg<ThemePick> label="Theme" at={theme} onPick={setTheme} items={[{ id: "dark", label: "Dark", icon: "moon" }, { id: "light", label: "Light", icon: "sun" }, { id: "system", label: "System", icon: "settings" }]} />; };
const flip = (): void => setTheme(resolveTheme(S().theme) === "dark" ? "light" : "dark");
const ThemeBtn = () => { const { theme } = useStore(); return <IconBtn icon={resolveTheme(theme) === "dark" ? "sun" : "moon"} label="Switch theme" onClick={flip} />; };

function Sidebar({ on, close }: { on: boolean; close: () => void }) {
  const s = useStore(), r = useRoute(), fleet = useRef<HTMLDetailsElement>(null), user = useRef<HTMLDetailsElement>(null), [copied, setCopied] = useState(false), copyTimer = useRef<number>(0), nodes = realNodes(), at = r.page === "cluster" || r.page === "create" ? "clusters" : r.page, name = s.me.name || "Operator", c = capacity(nodes);
  useOutside(fleet);
  useOutside(user);
  useEffect(() => () => clearTimeout(copyTimer.current), []);
  const copyAddr = (): void => { void copyText(s.overview?.controller_url ?? "", ""); setCopied(true); clearTimeout(copyTimer.current); copyTimer.current = window.setTimeout(() => setCopied(false), 1800); };
  const shut = (d: React.RefObject<HTMLDetailsElement | null>, run: () => void): void => { if (d.current) d.current.open = false; close(); run(); };
  const count: Partial<Record<Page, [number, string?]>> = { machines: [nodes.length], ctrs: [plainCtrs().length], ...(s.stacks ? { stacks: [s.stacks.stacks.length] as [number] } : {}), vms: [s.vms.length], clusters: [s.clusters.length], ...(s.overview?.pending_machines ? { media: [s.overview.pending_machines, "warn"] } : {}), ...(s.obs?.open_alerts ? { observe: [s.obs.open_alerts, "bad"] } : {}) };
  const item = ({ page, label, icon }: (typeof NAV)[number]): ReactNode => { const n = count[page]; return <button type="button" key={page} className={at === page ? "on" : ""} aria-current={at === page ? "page" : undefined} onClick={() => { close(); go(page); }}><Icon n={icon} />{label}{n && <span className={cx("n", n[1])}>{n[0]}</span>}</button>; };
  const bars: [string, number | null][] = [["CPU", c.cpu], ["RAM", c.mem], ["Disk", c.disk]];
  return (
    <aside className={cx("side", on && "on")} id="side">
      <details className="fleet-sw" ref={fleet}>
        <summary aria-label="Fleet and connection"><span className="badge"><KiriMark /></span><span>Fleet Console</span><Icon n="down" /></summary>
        <div className="fleet-pop">{s.overview?.fleet_name && <p>Fleet<span>{s.overview.fleet_name}</span></p>}<div className="fleet-ctrl"><span>Controller</span><div className="fleet-addr"><span className="mono">{(s.overview?.controller_url ?? "").replace(/^https?:\/\//, "")}</span><button type="button" className={cx("fleet-cp", copied && "ok")} aria-label={copied ? "Copied" : "Copy address"} title={copied ? "Copied" : "Copy address"} onClick={copyAddr}><Icon n={copied ? "check" : "copy"} />{copied && <span className="fleet-tip" role="status">Copied</span>}</button></div></div>
          <button type="button" onClick={() => shut(fleet, signOut)}><Icon n="out" />{s.demo ? "Exit sample data" : "Disconnect this browser"}</button></div>
      </details>
      <nav className="nav" aria-label="Fleet console">{NAV.map(item)}</nav>
      <nav className="nav" aria-label="Administration">{ADMIN.map(item)}</nav>
      {nodes.length > 0 && <button type="button" className="capa" onClick={() => { close(); go("home", { tab: "capacity" }); }} aria-label={`Fleet capacity: ${bars.map(([k, v]) => `${k} ${v === null ? "not reported" : `${Math.round(v)} percent`}`).join(", ")}`}><span>Fleet capacity<b>{c.up}/{nodes.length}</b></span>
        {bars.map(([k, v]) => <div key={k}><span>{k}</span><span className={cx("bar", level(v ?? 0))}><i style={{ width: `${v ?? 0}%` }} /></span><b>{v === null ? "n/a" : `${Math.round(v)}%`}</b></div>)}</button>}
      <details className="user-sw" ref={user}>
        <summary aria-label="Your account"><span className="me" aria-hidden="true">{name.replace(/[^a-z0-9]/gi, "").slice(0, 2).toUpperCase() || "OP"}</span><span>{name.toLowerCase() === s.me.role.toLowerCase() ? cap(name) : `${name} · ${cap(s.me.role)}`}</span><Icon n="down" /></summary>
        <div className="user-pop"><p><b>{name}</b><span>{cap(s.me.role)}, {s.demo ? "looking at sample data" : "signed in with a token"}</span></p>
          <button type="button" onClick={() => shut(user, () => go("settings", { tab: "account" }))}><Icon n="people" />Your account</button><button type="button" onClick={() => shut(user, () => go("settings"))}><Icon n="settings" />Your settings</button>
          <div className="user-theme"><span>Theme</span><ThemeSeg /></div><button type="button" className="out" onClick={() => shut(user, signOut)}><Icon n="out" />{s.demo ? "Exit sample data" : "Log out"}</button></div>
      </details>
    </aside>
  );
}

function Trail() {
  const r = useRoute(), s = useStore(), root: Page = r.page === "cluster" || r.page === "create" ? "clusters" : r.page, steps: [string, (() => void) | null][] = [[PAGE_NAME[r.page], () => go(root)]];
  if (r.page === "cluster") steps.push([r.name, closeDrawer]);
  else if (r.page === "create") steps.push(["Create cluster", closeDrawer]);
  else if (r.page !== "home" && r.tab && (r.tab !== TABS[r.page]?.[0] || !["vms", "ctrs", "stacks", "machines"].includes(r.page))) steps.push([TAB_NAME[r.page]?.[r.tab] ?? r.tab, closeDrawer]);
  if (r.drawer) { const { kind, id } = r.drawer; steps.push([kind === "node" ? hostOf(id) : kind === "vm" ? s.vms.find((v) => v.id === id)?.name ?? id : plainCtrs().find((c) => c.id === id)?.name ?? id, null]); }
  return (
    <nav className="trail" id="trail" aria-label="Where you are"><IconBtn icon="back" label="Back to where you were" disabled={!canGoBack()} onClick={() => history.back()} />
      {steps.map(([t, run], i) => i === steps.length - 1 ? <b key={i} aria-current="page">{t}</b> : <span key={i} style={{ display: "contents" }}><button type="button" className="tc" onClick={run ?? undefined}>{t}</button><Icon n="right" /></span>)}</nav>
  );
}

/* ---- Search and commands ---- */
interface Hit { group: string; icon: IconName; title: string; sub: string; keys: string; run: () => void }
function everything(): Hit[] {
  const s = S(), out: Hit[] = [], page = (p: Page, tab: string, keys = ""): void => { out.push({ group: "Go to", icon: [...NAV, ...ADMIN].find((n) => n.page === p)?.icon ?? "right", title: TAB_NAME[p]?.[tab] ?? tab, sub: PAGE_NAME[p], keys, run: () => go(p, { tab }) }); };
  for (const m of s.machines) out.push({ group: "Nodes", icon: "node", title: m.hostname, sub: m.state === "pending" ? "Waiting for approval" : `${nodePlace(m)} · ${m.mesh_ip}`, keys: `${m.id} ${m.cluster ?? ""} ${m.lan_ip ?? ""} ${m.state}`, run: () => (m.state === "pending" ? go("media") : go("machines", { drawer: { kind: "node", id: m.id, tab: "" } })) });
  for (const c of plainCtrs()) out.push({ group: "Containers", icon: "ctr", title: c.name, sub: `${c.image} · ${c.node.hostname}`, keys: c.state, run: () => go("ctrs", { drawer: { kind: "ctr", id: c.id, tab: "" } }) });
  for (const k of s.stacks?.stacks ?? []) out.push({ group: "Stacks", icon: "stack", title: k.name, sub: plural(k.services_count, "service"), keys: `${k.status} ${k.domains.join(" ")} compose`, run: () => go("stacks", { drawer: { kind: "stack", id: k.name, tab: "" } }) });
  for (const v of s.vms) out.push({ group: "Virtual machines", icon: "vm", title: v.name, sub: `${v.guestOs} · ${hostOf(v.machineId)}`, keys: `${v.ipAddress} ${v.status} ${v.isTemplate ? "template" : ""}`, run: () => go("vms", { drawer: { kind: "vm", id: v.id, tab: "" } }) });
  for (const c of s.clusters) out.push({ group: "Clusters", icon: "kube", title: c.name, sub: `${c.k3s_enabled ? c.k3s_version : "Containers"} · ${plural(c.control_plane.length + c.workers.length, "node")}`, keys: "kubernetes", run: () => go("cluster", { name: c.name }) });
  for (const n of [...NAV, ...ADMIN]) out.push({ group: "Go to", icon: n.icon, title: n.label, sub: "", keys: "page", run: () => go(n.page) });
  const keys: Record<string, string> = { "stacks/deploy": "compose yaml swarm plan", "stacks/secrets": "password key rotate", "stacks/routes": "domains ingress edge cordon worker", "storage/disks": "smart wear health", "netcfg/firewall": "rules ports", "vms/templates": "clone golden image", "media/boot": "pxe ipxe netboot", "observe/alerts": "security", "observe/gpus": "nvidia amd vram", "backups/etcd": "restore", "settings/live": "refresh thresholds", "access/audit": "log security" };
  for (const p of ["stacks", "vms", "storage", "netcfg", "backups", "clusters", "media", "observe", "access", "settings"] as const) for (const t of TABS[p] ?? []) if (t !== "list" && t !== "new") page(p, t, keys[`${p}/${t}`]);
  const act = (icon: IconName, title: string, k: string, run: () => void): void => { out.push({ group: "Actions", icon, title, sub: "", keys: k, run }); };
  if (canEdit()) { act("plus", "Pair a node", "new join token", () => go("media", { tab: "new" })); act("plus", "Run a container", "new docker image", () => go("ctrs", { tab: "new" })); act("plus", "Deploy a stack", "new compose yaml", () => go("stacks", { tab: "deploy" })); act("plus", "Create a virtual machine", "new vm", () => go("vms", { tab: "new" })); act("plus", "Create a cluster", "new kubernetes", () => go("create")); }
  act("sun", "Switch theme", "dark light mode", flip);
  return out;
}
function Palette({ close }: { close: () => void }) {
  const { tick } = useStore(), [q, setQ] = useState(""), [at, setAt] = useState(0), box = useRef<HTMLDivElement>(null);
  useTrap(box, true);
  // The list is taken again with each refresh, so names stay current while it is open.
  const all = useMemo(everything, [tick]), find = q.trim().toLowerCase(), words = find.split(/\s+/).filter(Boolean);
  const hits = useMemo(() => {
    let l = all.filter((i) => { const h = `${i.title} ${i.sub} ${i.keys}`.toLowerCase(); return words.every((w) => h.includes(w)); });
    if (find) {
      const rank = (i: Hit): number => { const t = i.title.toLowerCase(); return t.startsWith(find) ? 0 : t.includes(find) ? 1 : 2; }, seen: Record<string, number> = {};
      l = l.map((i, n) => [i, n] as const).sort((a, b) => rank(a[0]) - rank(b[0]) || a[1] - b[1]).map((x) => x[0]).filter((i) => (seen[i.group] = (seen[i.group] ?? 0) + 1) <= 8).slice(0, 40);
    }
    const order = [...new Set(l.map((i) => i.group))];
    return order.flatMap((g) => l.filter((i) => i.group === g));
  }, [all, find]);
  const pos = Math.min(at, Math.max(0, hits.length - 1)), pick = (h: Hit | undefined): void => { if (h) { close(); closeModal(); h.run(); } };
  useEffect(() => { document.getElementById(`pal-${pos}`)?.scrollIntoView({ block: "nearest" }); }, [pos]);
  return (
    <><div className="pal-scrim on" onClick={close} />
      <div className="pal on" ref={box} role="dialog" aria-modal="true" aria-label="Search" onKeyDown={(e) => {
        if ((e.key === "ArrowDown" || e.key === "ArrowUp") && hits.length) { e.preventDefault(); setAt((pos + (e.key === "ArrowDown" ? 1 : hits.length - 1)) % hits.length); }
        else if (e.key === "Enter") { e.preventDefault(); pick(hits[pos]); }
      }}>
        <div className="pal-in"><Icon n="find" className="i" /><input type="text" autoFocus value={q} onChange={(e) => { setQ(e.target.value); setAt(0); }} placeholder="Search nodes, VMs, clusters and actions" autoComplete="off" spellCheck={false} role="combobox" aria-expanded aria-controls="pal-list" aria-activedescendant={hits.length ? `pal-${pos}` : undefined} aria-label="Search" /><kbd>esc</kbd></div>
        <div className="pal-list" id="pal-list" role="listbox">{hits.map((i, n) => <div key={`${i.group}${i.title}${i.sub}${n}`} style={{ display: "contents" }}>{i.group !== hits[n - 1]?.group && <div className="grp">{i.group}</div>}<div className={cx("pal-it", n === pos && "on")} role="option" id={`pal-${n}`} aria-selected={n === pos} onClick={() => pick(i)} onMouseMove={() => { if (n !== pos) setAt(n); }}><Icon n={i.icon} className="i" /><b>{i.title}</b><span>{i.sub}</span></div></div>)}
          {!hits.length && <div className="empty" style={{ padding: "32px 16px" }}>Nothing matches "{q}".</div>}</div>
      </div></>
  );
}

export function Shell({ children }: { children: ReactNode }) {
  const s = useStore(), r = useRoute(), [nav, setNav] = useState(false), [pal, setPal] = useState(false), mac = /Mac|iPhone|iPad/.test(navigator.platform);
  useEffect(() => {
    const key = (e: KeyboardEvent): void => {
      const typing = /^(INPUT|TEXTAREA|SELECT)$/.test((e.target as HTMLElement).tagName);
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") { e.preventDefault(); setPal((v) => !v); setNav(false); }
      else if (e.key === "/" && !typing && !modalOpen()) { e.preventDefault(); setPal(true); }
      else if (e.key === "Escape") { if (pal) setPal(false); else if (modalOpen()) closeModal(); else if (nav) setNav(false); else closeDrawer(); }
    };
    document.addEventListener("keydown", key);
    return () => document.removeEventListener("keydown", key);
  }, [pal, nav]);
  useEffect(() => { document.body.classList.toggle("locked", pal || nav || !!r.drawer); return () => document.body.classList.remove("locked"); }, [pal, nav, r.drawer]);
  useEffect(() => { document.title = `${r.drawer?.kind === "node" ? machineOf(r.drawer.id)?.hostname ?? PAGE_NAME[r.page] : r.page === "cluster" ? r.name : PAGE_NAME[r.page]} · Fleet Console`; }, [r]);
  return (
    <div id="app-shell">
      <div className="app">
        <Sidebar on={nav} close={() => setNav(false)} />
        {nav && <div className="scrim nav-on" onClick={() => setNav(false)} />}
        <div className="pane-main">
          <header className="top">
            <button type="button" className="icb" id="menu-btn" aria-label="Open navigation" aria-expanded={nav} aria-controls="side" onClick={() => setNav(!nav)}><Icon n="menu" /></button>
            <Trail />
            {s.demo && <span className="pill" id="demo-chip" style={{ display: "inline-flex", paddingRight: 2 }}><span>Sample data</span><Btn tone="q" title="Leave the sample fleet" style={{ height: 16, padding: "0 5px", fontSize: 11.5, borderRadius: 3 }} onClick={signOut}>Exit<span className="xs-only">&nbsp;sample</span></Btn></span>}
            <Btn small icon="plus" className="act" edit onClick={() => go("media", { tab: "new" })}>Pair node</Btn><Btn small icon="vm" className="act" edit onClick={() => go("vms", { tab: "new" })}>Create VM</Btn>
            <Btn tone="q" small className="find" id="find-btn" aria-label="Search nodes, VMs and clusters" onClick={() => setPal(true)}><Icon n="find" /><kbd>{mac ? "⌘K" : "Ctrl K"}</kbd></Btn><ThemeBtn />
          </header>
          <main id="main" tabIndex={-1} style={{ outline: "none" }}>
            {s.error && <div className="banner" role="alert"><b>The controller is not answering</b><span>{s.error}. What you see is from the last refresh.</span></div>}
            {children}
          </main>
        </div>
      </div>
      {pal && <Palette close={() => setPal(false)} />}
    </div>
  );
}
export const Toast = () => { const { toast } = useStore(); return <div className={cx("toast", toast && "on")} role="status" aria-live="polite">{toast?.text}</div>; };

export function Gate() {
  const s = useStore(), [token, setToken] = useState(""), [err, setErr] = useState(""), [busy, setBusy] = useState(false), shown = err || s.gateError;
  const submit = (e: FormEvent): void => { e.preventDefault(); if (!token.trim()) { setErr("Paste the admin token first."); return; } setBusy(true); void signIn(token.trim()).then((x) => { setBusy(false); setErr(x); }); };
  return (
    <div id="auth-gate"><div className="auth-box">
      <div className="acts-row" style={{ justifyContent: "space-between", flexWrap: "nowrap" }}><div className="brand"><span className="badge"><KiriMark /></span><span>Kiri Linux</span></div><ThemeBtn /></div>
      <h2>Connect to your fleet</h2><p>Paste the admin token printed when the controller first started, or read it from <code>admin.token</code>. It is sent only to this controller.</p>
      {shown && <div className="banner" role="alert">{shown}</div>}
      <form className="form" style={{ gap: 16 }} onSubmit={submit}><div className="f"><label htmlFor="auth-tok">Admin token</label><input id="auth-tok" className="inp mono" type="password" autoFocus value={token} onChange={(e) => { setToken(e.target.value); setErr(""); }} placeholder="kfa_..." autoComplete="off" /><div className="help mono" style={{ fontSize: 12 }}>{location.host}</div></div>
        <Btn type="submit" tone="p" disabled={busy}>{busy ? "Connecting" : "Connect"}</Btn></form>
      <div className="auth-alt"><p>No controller to hand? Look around with sample data. Nothing is sent anywhere.</p><Btn onClick={() => void startDemo()}>Preview with sample fleet</Btn></div>
    </div></div>
  );
}
