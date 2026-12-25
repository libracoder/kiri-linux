import { useState, type FormEvent } from "react";
import { api, enc, errorText, get, query } from "../api/client";
import type { Certificate, KiriConfig, Role, StreamAnswer, TeamUser } from "../api/types";
import { confirm, Foot, openModal } from "../components/overlay";
import { Banner, Btn, CodeBlock, copyText, Field, IconBtn, Link, Mono, Muted, opts, Pager, Search, Select, St, Sub, Table, Tabs, usePaged } from "../components/ui";
import { realNodes } from "../lib/fleet";
import { cap, download, fmtAgo, fmtUntil, now, plural } from "../lib/format";
import { getRoute, go, navigate, openDrawer, setQuery, useRoute } from "../state/router";
import { change, isAdmin, S, toast, useStore } from "../state/store";
import { useApi } from "../state/useApi";
import { Sev } from "./observe";

const SOON = 14 * 86_400;
export function Access() {
  const s = useStore(), { tab, q } = useRoute(), t = now();
  return (
    <section className="page on" id="p-access" data-src={q.source ? "stream" : "fleet"}>
      <Tabs label="Access and audit sections" at={tab} onPick={(x) => navigate({ ...getRoute(), tab: x, q: {} })} items={[{ id: "team", label: "Team", n: isAdmin() ? s.users.length : null }, { id: "api", label: "API access", n: s.clusters.length + realNodes().length }, { id: "certs", label: "Certificates", n: s.certs.length, tone: s.certs.some((c) => c.notAfter !== null && c.notAfter - t < SOON) ? "warn" : "" }, { id: "audit", label: "Audit log", n: s.audit.length }]} />
      {tab === "api" ? <ApiAccess /> : tab === "certs" ? <Certs /> : tab === "audit" ? <Audit /> : <Team />}
    </section>
  );
}

/* ---- Team ---- */
function Team() {
  const s = useStore(), [name, setName] = useState(""), [email, setEmail] = useState(""), [role, setRole] = useState<Role>("operator"), [made, setMade] = useState<{ token: string; user: TeamUser } | null>(null), [err, setErr] = useState("");
  if (!isAdmin()) return <div className="card"><div className="card-h"><h3>Team</h3><span>Signed in as {s.me.name} ({s.me.role})</span></div><div className="card-b muted">Managing the team needs the admin role.</div></div>;
  const submit = async (e: FormEvent): Promise<void> => { e.preventDefault(); const bad = !name.trim() ? "Give the person's name." : email.trim() && !/^\S+@\S+\.\S+$/.test(email.trim()) ? "That is not an email address." : ""; setErr(bad); if (bad) return; if (await change("API key", async () => { const r = await api<{ token: string; user: TeamUser }>("POST", "/api/v1/users", { name: name.trim(), email: email.trim(), role }); setMade(r); return r; }, (r) => `API key made for ${r.user.name}`)) { setName(""); setEmail(""); } };
  const revoke = (u: TeamUser): void => confirm({ title: `Revoke ${u.name}'s key?`, text: "It stops working at once, everywhere it is used.", label: "Revoke key", run: () => change("Revoke", () => api("DELETE", `/api/v1/users/${enc(u.id)}`), () => `${u.name}'s key is revoked`) });
  return (
    <div className="card"><div className="card-h"><h3>New API key</h3><span>Signed in as {s.me.name} ({s.me.role})</span></div>
      {made && <Banner tone="okb" title={`API key for ${made.user.name} (${made.user.role}). Shown once.`} end={<><Btn small icon="copy" onClick={() => void copyText(made.token, "API key copied")}>Copy</Btn><IconBtn icon="x" label="Hide the key" onClick={() => setMade(null)} /></>}><span className="mono wrap">{made.token}</span></Banner>}
      <form className="card-b form" style={{ gap: 10 }} noValidate onSubmit={(e) => void submit(e)}><div className="row2 row4" style={{ alignItems: "end" }}><Field label="Name">{(id) => <input id={id} className="inp" maxLength={80} value={name} onChange={(e) => { setName(e.target.value); setErr(""); }} placeholder="Ada Lovelace" autoComplete="off" />}</Field><Field label="Email (optional)">{(id) => <input id={id} className="inp" type="email" value={email} onChange={(e) => { setEmail(e.target.value); setErr(""); }} placeholder="ada@example.com" autoComplete="off" />}</Field>
        <Field label="Role">{(id) => <Select id={id} label="Role" value={role} onChange={(v) => setRole(v as Role)} options={opts(["viewer", "Viewer (read only)"], ["operator", "Operator"], ["admin", "Admin"])} />}</Field><Btn type="submit" tone="p" icon="key" style={{ justifySelf: "start" }}>Create API key</Btn></div>
        {err && <div className="err" role="alert">{err}</div>}<div className="help">Keys are shown once. Viewers can only look, operators run nodes and clusters, admins also manage the team.</div></form>
      <Table cols={["Name", "Role", "~Key", "~Made", "Status", { label: "", right: true }]} empty="No team users yet. The bootstrap admin token always works.">{s.users.map((u) => <tr key={u.id}><td><b>{u.name}</b>{u.email && <Sub>{u.email}</Sub>}</td><td><span className="tag">{cap(u.role)}</span></td><td className="mono lo">{u.token_prefix}...</td><td className="lo nw">{fmtAgo(u.created_epoch_secs)}</td><td>{u.revoked ? <St tone="bad">Revoked</St> : <St tone="ok">Active</St>}</td><td className="r">{!u.revoked && <Btn small tone="d" icon="prohibit" onClick={() => revoke(u)}>Revoke</Btn>}</td></tr>)}</Table></div>
  );
}

/* ---- Credentials for the node and cluster APIs ---- */
async function exportNode(id: string): Promise<void> {
  try {
    const r = await get<KiriConfig>(`/api/v1/machines/${enc(id)}/kiri-config`), save = download;
    openModal(`Credentials: ${r.hostname}`, (close) => <><p style={{ margin: 0 }}>A new admin certificate signed by the fleet CA. Keep the three files together to connect with kirictl. The key is not stored here, so this is the only time you see it.</p>
      <CodeBlock label="Connect" text={`kirictl status --addr ${r.addr} --pki-dir <dir>`} /><CodeBlock label="kiri-config.toml" text={r.kiri_config_toml} file={{ name: `${r.hostname}-kiri.toml`, save }} />
      <Foot><Btn icon="download" onClick={() => save("ca.crt", r.ca_cert_pem)}>ca.crt</Btn><Btn icon="download" onClick={() => save("client.crt", r.client_cert_pem)}>client.crt</Btn><Btn icon="download" onClick={() => save("client.key", r.client_key_pem)}>client.key</Btn><Btn tone="p" onClick={close}>Done</Btn></Foot></>, true);
  } catch (e) { toast(`Export failed: ${errorText(e)}`); }
}
function ApiAccess() {
  const s = useStore(), { q } = useRoute(), find = (q.q ?? "").trim().toLowerCase();
  const all = [...s.clusters.map((c) => ({ key: `c${c.name}`, name: c.name, kind: "Kubernetes API", c, m: null })), ...realNodes().map((m) => ({ key: m.id, name: m.hostname, kind: "Node API", c: null, m }))].filter((x) => !find || `${x.name} ${x.kind} ${x.m?.mesh_ip ?? ""}`.toLowerCase().includes(find)), { shown, page, setPage } = usePaged(all, 20, find);
  return (
    <div className="card"><div className="toolbar"><Search value={q.q ?? ""} onChange={(v) => setQuery({ q: v })} placeholder="Filter by cluster or node" label="Filter API access" /></div>
      <Table cols={["Name", "~Address", "Credentials", { label: "", right: true }]} empty={find ? "Nothing matches your filter." : "No clusters or approved nodes yet."}>{shown.map(({ key, name, kind, c, m }) => <tr key={key}><td><b>{name}</b><Sub>{kind}</Sub></td><td className="lo mono">{m ? `${m.mesh_ip}:7443` : <Muted>In its kubeconfig</Muted>}</td><td>{m ? <St tone="ok">Signed on export</St> : !c!.k3s_enabled ? <St tone="off">Kubernetes is off</St> : c!.has_kubeconfig ? <St tone="ok">Ready</St> : <St tone="off">Waiting for control plane</St>}</td>
        <td className="r">{m ? <Btn small edit icon="download" onClick={() => void exportNode(m.id)}>Export</Btn> : <Btn small tone="q" icon="right" onClick={() => go("cluster", { name })}>Open cluster</Btn>}</td></tr>)}</Table><Pager page={page} per={20} total={all.length} noun="entries" onPage={setPage} /></div>
  );
}

/* ---- Certificates ---- */
const KIND: Record<Certificate["kind"], string> = { ca: "Fleet CA", control_plane: "Controller", node: "Node" }, RENEW: Record<string, ["warn" | "bad", string]> = { renewal_queued: ["warn", "Renewal queued"], renewing: ["warn", "Renewing"], renewal_failed: ["bad", "Renewal failed"] };
const certName = (c: Certificate): string => c.subject.replace(/^CN=/, "");
const rotate = (c: Certificate): void => confirm({ title: `Rotate ${certName(c)}?`, danger: false, label: "Rotate certificate", text: c.kind === "node" ? "The controller signs a new certificate and installs it when the node checks in. The current one stays in use until then." : "New connections get the new certificate right away. Nodes keep trusting the controller, because the fleet CA stays the same.", run: () => change("Rotate", () => api<{ status: string }>("POST", `/api/v1/certificates/${enc(c.id)}/rotate`), (r) => (r.status === "active" ? `${certName(c)} rotated` : `Renewal queued for ${certName(c)}`)) });
function Certs() {
  const s = useStore(), { q } = useRoute(), t = now(), find = (q.q ?? "").trim().toLowerCase(), all = s.certs.filter((c) => !find || `${c.subject} ${KIND[c.kind]} ${c.fingerprintSha256} ${S().machines.find((m) => m.id === c.machineId)?.hostname ?? ""}`.toLowerCase().includes(find)), { shown, page, setPage } = usePaged(all, 20, find);
  return (
    <div className="card" id="sec-certs"><div className="pane-h"><span>The fleet CA, the controller and one certificate for each node. Every node pins the fleet CA, so it cannot be rotated.</span></div><div className="toolbar"><Search value={q.q ?? ""} onChange={(v) => setQuery({ q: v })} placeholder="Filter by name or fingerprint" label="Filter certificates" /></div>
      <Table cols={["Certificate", "~SHA-256 fingerprint", "~Rotated", "Expires", { label: "", right: true }]} empty={find ? "Nothing matches your filter." : "No certificates yet."}>{shown.map((c) => { const st = RENEW[c.status]; return (
        <tr key={c.id}><td><b>{certName(c)}</b><Sub>{KIND[c.kind] ?? c.kind}</Sub></td><td className="lo">{c.fingerprintSha256 ? <button type="button" className="link mono" title={`Copy ${c.fingerprintSha256}`} onClick={() => void copyText(c.fingerprintSha256, "Fingerprint copied")}>{c.fingerprintSha256.slice(0, 24)}...</button> : <Muted>Not on record</Muted>}</td><td className="lo nw">{c.rotatedAt ? fmtAgo(c.rotatedAt) : <Muted>Not since it was issued</Muted>}</td>
          <td className="nw">{c.notAfter === null ? <Muted>Not on record</Muted> : <St tone={c.notAfter <= t ? "bad" : c.notAfter - t < SOON ? "warn" : "ok"}>{c.notAfter <= t ? "Expired" : fmtUntil(c.notAfter)}</St>}</td><td className="r"><span className="acts-row" style={{ justifyContent: "flex-end" }}>{st && <St tone={st[0]} title={c.detail}>{st[1]}</St>}{c.rotatable && <Btn small edit icon="refresh" onClick={() => rotate(c)}>Rotate</Btn>}</span></td></tr>); })}</Table><Pager page={page} per={20} total={all.length} noun="certificates" onPage={setPage} /></div>
  );
}

/* ---- Audit log: what people changed, what the syscall guard caught, or both ---- */
function Audit() {
  const { q } = useRoute(), src = q.source ?? "fleet";
  const pick = <Select label="Which events to show" value={src} onChange={(v) => navigate({ ...getRoute(), q: v === "fleet" ? {} : { source: v } }, true)} options={opts(["fleet", "Fleet changes"], ["security", "Runtime security"], ["all", "Both"])} />;
  return <div className="card">{src === "fleet" ? <FleetLog pick={pick} q={q} /> : <EventStream pick={pick} q={q} src={src} />}</div>;
}
const saveJson = (name: string, rows: unknown[]): void => { download(`${name}-${new Date().toISOString().slice(0, 10)}.json`, JSON.stringify(rows, null, 2)); toast(`Exported ${plural(rows.length, "event")}`); };
function FleetLog({ pick, q }: { pick: React.ReactNode; q: Record<string, string> }) {
  const { audit } = useStore(), [per, setPer] = useState(20), find = (q.q ?? "").trim().toLowerCase(), act = q.action ?? "", list = audit.filter((e) => (!act || e.action === act) && (!find || `${e.actor} ${e.action} ${e.target} ${e.detail}`.toLowerCase().includes(find))), { shown, page, setPage } = usePaged(list, per, find + act);
  return (
    <><div className="toolbar">{pick}<Search value={q.q ?? ""} onChange={(v) => setQuery({ q: v })} placeholder="Filter by actor, action, node or detail" label="Filter audit log" /><Select label="Filter by action" value={act} onChange={(v) => setQuery({ action: v })} options={[{ value: "", label: "All actions" }, ...opts(...[...new Set(audit.map((e) => e.action))].sort())]} /><Select label="Events per page" value={String(per)} onChange={(v) => setPer(Number(v))} options={opts(["20", "20 per page"], ["50", "50 per page"], ["100", "100 per page"])} />
      <span className="meta">{list.length === audit.length ? plural(audit.length, "event") : `${list.length} matching of ${audit.length}`}</span><Btn small icon="download" disabled={!list.length} onClick={() => saveJson("fleet-audit", list)}>Export JSON</Btn></div>
      {shown.length ? <div>{shown.map((e, i) => <div className="ev" key={`${e.epoch_secs}${e.action}${e.target}${i}`}><time title={new Date(e.epoch_secs * 1000).toLocaleString()}>{fmtAgo(e.epoch_secs)}</time><span><b>{e.actor}</b> <span className="tag">{e.action}</span> {e.detail}</span></div>)}</div> : <div className="card-b muted">{audit.length ? "No audit events match your search." : "No audit events recorded yet."}</div>}
      <Pager page={page} per={per} total={list.length} noun="events" onPage={setPage} /></>
  );
}
function EventStream({ pick, q, src }: { pick: React.ReactNode; q: Record<string, string>; src: string }) {
  const { data, error } = useApi<StreamAnswer>(`/api/v1/observe/audit${query({ source: src === "security" ? "runtime-security" : "", q: q.q, severity: q.severity, machine: q.on, limit: 200 })}`, 5000), rows = data?.entries ?? [], isSec = (x: string): boolean => /security/.test(x);
  return (
    <><div className="toolbar">{pick}<Search value={q.q ?? ""} onChange={(v) => setQuery({ q: v })} placeholder="Search actor, action, target, rule, detail..." label="Search events" /><Select label="Filter by severity" value={q.severity ?? ""} onChange={(v) => setQuery({ severity: v })} options={opts(["", "All severities"], ["critical", "Critical"], ["high", "High"], ["medium", "Medium"], ["low", "Low"], ["info", "Info"])} /><Select label="Filter by node" value={q.on ?? ""} onChange={(v) => setQuery({ on: v })} options={[{ value: "", label: "All nodes" }, ...realNodes().map((m) => ({ value: m.id, label: m.hostname }))]} />
      <span className="meta">{data && `${data.total_matched} matching, ${rows.length} shown`}</span><Btn small icon="download" disabled={!rows.length} onClick={() => saveJson("fleet-events", rows)}>Export JSON</Btn></div>
      <Table cols={["Time", "Source", "Severity", "~Actor", "Action", "~Target", "~Node", "~Detail"]} empty={error ? `Could not load events: ${error}` : data ? "No events match your search." : "Loading events..."}>{rows.map((e, i) => <tr key={e.id ?? i}><td className="muted nw" title={new Date(e.epoch_secs * 1000).toLocaleString()}>{fmtAgo(e.epoch_secs)}</td><td><span className={isSec(e.source) ? "src-pill src-security" : "src-pill"}>{isSec(e.source) ? "Security" : "Fleet"}</span></td><td><Sev s={e.severity} /></td><td className="lo"><b>{e.actor}</b></td><td><span className="tag">{e.action}</span></td><td className="lo"><Mono>{e.target}</Mono></td><td className="lo">{e.machine_id && S().machines.some((m) => m.id === e.machine_id) ? <Link onClick={() => openDrawer("node", e.machine_id!)}>{e.hostname || e.machine_id}</Link> : e.hostname || <Muted>None</Muted>}</td><td className="lo">{e.detail}</td></tr>)}</Table></>
  );
}
