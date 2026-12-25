import { useState, type FormEvent, type ReactNode } from "react";
import type { NodeConfig, Nic } from "../api/types";
import { editConfig } from "../components/configEdit";
import { Flows } from "../components/Flows";
import { linkUp } from "../components/hardware";
import { FirstNode, NodeLink } from "../components/node";
import { Banner, Btn, IconBtn, Link, Mono, Muted, opts, Pager, Search, Seg, Select, SetRow, St, Sub, Table, Tabs, usePaged } from "../components/ui";
import { hostOf, realNodes, tele } from "../lib/fleet";
import { fmtBytes, plural } from "../lib/format";
import { addRule, isToml, readFirewall, removeRule, setFirewall, type Direction, type Rule } from "../lib/nodeConfig";
import { getRoute, navigate, openDrawer, setQuery, useRoute } from "../state/router";
import { canEdit, useStore } from "../state/store";
import { useApi } from "../state/useApi";
import { machinePath } from "./nodes";

export function Network() {
  useStore();
  const { tab, q } = useRoute(), nics = realNodes().reduce((n, m) => n + (tele(m)?.nics.length ?? 0), 0);
  if (!realNodes().length) return <section className="page on" id="p-netcfg"><div className="card"><FirstNode /></div></section>;
  return <section className="page on" id="p-netcfg"><Tabs label="Network sections" at={tab} onPick={(t) => navigate({ ...getRoute(), tab: t, q: {} })} items={[{ id: "map", label: "Traffic map" }, { id: "firewall", label: "Firewall" }, { id: "interfaces", label: "Interfaces", n: nics }]} />{tab === "firewall" ? <Firewall q={q} /> : tab === "interfaces" ? <Interfaces q={q} /> : <Flows q={q} />}</section>;
}

/* Firewall rules are part of a node's config. Each change is shown as a difference before it is sent, and the node undoes it on its own if it loses the controller. */
function Firewall({ q }: { q: Record<string, string> }) {
  const nodes = realNodes(), id = nodes.some((m) => m.id === q.on) ? q.on! : nodes[0]!.id, dir: Direction = q.dir === "egress" ? "egress" : "ingress", { data: c, error, reload } = useApi<NodeConfig>(`${machinePath(id)}/config`, 10_000), toml = !!c && isToml(c.configYaml), fw = c && toml ? readFirewall(c.configYaml) : null, host = hostOf(id);
  const edit = (title: string, f: (t: string) => string): void => editConfig(id, title, f, reload), rules = fw?.[dir] ?? [], base = dir === "ingress" ? fw?.defaultInput : fw?.defaultOutput, port = (r: Rule): ReactNode => (r.port ? <Mono>{r.port}{r.port_end ? `-${r.port_end}` : ""}</Mono> : <Muted>Any</Muted>);
  return (
    <div className="card"><div className="toolbar"><Select label="Node" value={id} onChange={(v) => setQuery({ on: v })} options={nodes.map((m) => ({ value: m.id, label: m.hostname }))} /><Seg label="Direction" at={dir} onPick={(d) => setQuery({ dir: d === "ingress" ? "" : d })} items={[{ id: "ingress", label: `Incoming ${fw?.ingress.length ?? ""}`, icon: "arrowDown" }, { id: "egress", label: `Outgoing ${fw?.egress.length ?? ""}`, icon: "arrowUp" }]} /><span className="meta">{fw && (fw.present ? <St tone={fw.enabled ? "ok" : "off"}>{fw.enabled ? "Firewall on" : "Firewall off"}</St> : <St tone="off">No firewall set up</St>)}</span></div>
      {error && !c ? <Banner title="Could not load this node's config">{error}</Banner> : !c ? <div className="card-b muted">Loading rules...</div> : !fw ? <Banner tone="warnb" title={c.configYaml.trim() ? "This config is written as YAML" : `${host} has no config of its own yet`} end={<Btn small onClick={() => openDrawer("node", id, "config")}>Open its config</Btn>}>{c.configYaml.trim() ? "Its firewall rules can be changed in the Config tab." : "Send it one first, then its firewall shows here."}</Banner> : <>
        <SetRow title="Firewall" text="Kiri's own control traffic is always let through while the node allows it."><Seg label="Firewall" disabled={!canEdit()} at={fw.enabled ? "on" : "off"} onPick={(v) => v !== (fw.enabled ? "on" : "off") && edit(`Turn the firewall ${v} on ${host}?`, (t) => setFirewall(t, "enabled", v === "on"))} items={[{ id: "on", label: "On" }, { id: "off", label: "Off" }]} /></SetRow>
        <SetRow title={dir === "ingress" ? "Anything else coming in" : "Anything else going out"} text="What happens to traffic no rule below matches."><Seg label="Everything else" disabled={!canEdit()} at={base === "accept" ? "accept" : "drop"} onPick={(v) => v !== base && edit(`Change what ${host} does with other ${dir === "ingress" ? "incoming" : "outgoing"} traffic?`, (t) => setFirewall(t, dir === "ingress" ? "default_input" : "default_output", v))} items={[{ id: "accept", label: "Allow" }, { id: "drop", label: "Drop" }]} /></SetRow>
        <Table cols={["Rule", "Action", "Protocol", "Port", dir === "ingress" ? "From" : "To", "~Interface", { label: "", right: true }]} empty={`No rules for ${dir === "ingress" ? "incoming" : "outgoing"} traffic.`}>{rules.map((r, i) => <tr key={i}><td><b>{r.name || `Rule ${i + 1}`}</b></td><td><St tone={r.action === "accept" ? "ok" : "bad"}>{r.action === "accept" ? "Allow" : r.action === "drop" ? "Drop" : "Refuse"}</St></td><td>{r.protocol === "any" ? "Any" : r.protocol.toUpperCase()}</td><td>{port(r)}</td><td>{r.cidr ? <Mono>{r.cidr}</Mono> : <Muted>Anywhere</Muted>}</td><td className="lo">{r.interface ? <Mono>{r.interface}</Mono> : <Muted>All</Muted>}</td><td className="r"><IconBtn edit icon="trash" label={`Remove ${r.name || `rule ${i + 1}`}`} onClick={() => edit(`Remove ${r.name || `rule ${i + 1}`} from ${host}?`, (t) => removeRule(t, dir, i))} /></td></tr>)}</Table>
        {canEdit() && <AddRule key={id + dir} dir={dir} onAdd={(r) => edit(`Add a rule on ${host}?`, (t) => addRule(t, dir, r))} />}
        <div className="pane-h"><span>These are lines in the node's config. <Link onClick={() => openDrawer("node", id, "config")}>See the whole config</Link></span></div></>}</div>
  );
}
function AddRule({ dir, onAdd }: { dir: Direction; onAdd: (r: Rule) => void }) {
  const [f, setF] = useState({ name: "", action: "accept", proto: "tcp", port: "", cidr: "" }), [err, setErr] = useState(""), up = (p: Partial<typeof f>): void => { setF({ ...f, ...p }); setErr(""); };
  const submit = (e: FormEvent): void => {
    e.preventDefault();
    const m = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(f.port.trim()), a = Number(m?.[1]), b = m?.[2] ? Number(m[2]) : undefined, ported = f.proto === "tcp" || f.proto === "udp", cidr = f.cidr.trim();
    const bad = ported && f.port.trim() && (!m || a < 1 || a > 65_535 || (b !== undefined && (b <= a || b > 65_535))) ? "Write a port like 443, or a range like 8000-8100." : cidr && !/^(\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?|[0-9a-f:]+(\/\d{1,3})?)$/i.test(cidr) ? "Write an address like 10.0.0.0/8." : !f.port.trim() && !cidr && f.action === "accept" && dir === "ingress" ? "Give a port or an address. Without either, this would let everything in." : "";
    setErr(bad);
    if (bad) return;
    onAdd({ name: f.name.trim() || undefined, action: f.action as Rule["action"], protocol: f.proto as Rule["protocol"], port: ported && m ? a : undefined, port_end: ported ? b : undefined, cidr: cidr || undefined });
  };
  return <form className="card-b" noValidate onSubmit={submit}><b style={{ fontSize: 13, fontWeight: 500 }}>Add a rule</b><div className="fwadd"><Select label="Action" value={f.action} onChange={(v) => up({ action: v })} options={opts(["accept", "Allow"], ["drop", "Drop"], ["reject", "Refuse"])} /><Select label="Protocol" value={f.proto} onChange={(v) => up({ proto: v })} options={opts(["tcp", "TCP"], ["udp", "UDP"], ["icmp", "ICMP"], ["any", "Any"])} />{(f.proto === "tcp" || f.proto === "udp") && <input className="inp mono" aria-label="Port" value={f.port} onChange={(e) => up({ port: e.target.value })} placeholder="Port, 443" autoComplete="off" />}<input className="inp mono" aria-label={dir === "ingress" ? "From" : "To"} value={f.cidr} onChange={(e) => up({ cidr: e.target.value })} placeholder={dir === "ingress" ? "From anywhere" : "To anywhere"} autoComplete="off" spellCheck={false} /><input className="inp" aria-label="Name" maxLength={48} value={f.name} onChange={(e) => up({ name: e.target.value })} placeholder="Name (optional)" autoComplete="off" /><Btn small type="submit" icon="plus">Review and add</Btn></div>{err && <div className="err" role="alert" style={{ marginTop: 8 }}>{err}</div>}</form>;
}

function Interfaces({ q }: { q: Record<string, string> }) {
  const find = (q.q ?? "").trim().toLowerCase(), all = realNodes().flatMap((m) => (tele(m)?.nics ?? []).map((n) => ({ m, n }))), state = q.link ?? "all", rows = all.filter(({ m, n }) => (state === "all" || (state === "up") === linkUp(n)) && (!find || `${m.hostname} ${n.name} ${n.model ?? ""} ${n.driver ?? ""} ${n.mac ?? ""}`.toLowerCase().includes(find))), { shown, page, setPage } = usePaged(rows, 15, find + state), speed = (n: Nic): string => (n.speed === null ? "Not reported" : n.speed >= 1000 ? `${n.speed / 1000} Gb/s` : `${n.speed} Mb/s`);
  return <div className="card"><div className="toolbar"><Search value={q.q ?? ""} onChange={(v) => setQuery({ q: v })} placeholder="Filter by node, name, model or MAC" label="Filter interfaces" /><Seg label="Link" at={state} onPick={(v) => setQuery({ link: v === "all" ? "" : v })} items={[{ id: "all", label: "All" }, { id: "up", label: "Linked" }, { id: "down", label: "No link" }]} /><span className="meta">{rows.length === all.length ? plural(all.length, "interface") : `${rows.length} of ${all.length}`}</span></div>
    <Table cols={["Interface", "Node", "Link", "Speed", "~MAC", "~Received", "~Sent"]} empty={find || state !== "all" ? "No interfaces match your filter." : "No node has reported its interfaces yet."}>{shown.map(({ m, n }) => <tr key={m.id + n.name}><td><b className="mono">{n.name}</b><Sub>{[n.model, n.driver].filter(Boolean).join(", ")}</Sub></td><td><NodeLink id={m.id} /></td><td>{linkUp(n) ? <St tone="ok">Up</St> : <St tone="off">No link</St>}</td><td className="nw">{linkUp(n) ? speed(n) : <Muted>None</Muted>}</td><td className="lo mono">{n.mac ?? <Muted>Not reported</Muted>}</td><td className="lo mono nw">{n.rxBytes === null ? <Muted>n/a</Muted> : fmtBytes(n.rxBytes)}</td><td className="lo mono nw">{n.txBytes === null ? <Muted>n/a</Muted> : fmtBytes(n.txBytes)}</td></tr>)}</Table><Pager page={page} per={15} total={rows.length} noun="interfaces" onPage={setPage} /></div>;
}
