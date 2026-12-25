import { useState, type FormEvent, type ReactNode } from "react";
import { api, enc, errorText, get } from "../api/client";
import type { Cluster, CreateClusterRequest, EtcdSnapshot, Machine, NodeRole, Rollout, RolloutNodeStatus } from "../api/types";
import { Icon, KiriMark } from "../components/icons";
import { FirstNode, Slots } from "../components/node";
import { confirm, Foot, openModal } from "../components/overlay";
import { Banner, Btn, Callout, copyText, cx, Empty, Field, IconBtn, Link, Meter, Muted, NodeState, opts, Pager, Pill, Row, Search, Seg, Select, St, Sub, Table, Tabs, usePaged } from "../components/ui";
import { capacity, clusterFacts, cordoned, cpuPct, isUp, level, memPct, nodePlace, online, realNodes, roleName, stateTone, type ClusterFacts } from "../lib/fleet";
import { download, fmtAgo, fmtBytes, fmtMem, fmtUptime, nextImage, plural, shortImage, sum } from "../lib/format";
import { getRoute, go, navigate, openDrawer, setQuery, useRoute } from "../state/router";
import { canEdit, change, S, toast, useStore } from "../state/store";
import { useLoad } from "../state/useApi";

const path = (c: string): string => `/api/v1/clusters/${enc(c)}`;
const runtimeName = (c: Cluster): string => (c.runtime_engine === "containerd" ? "containerd" : c.runtime_engine === "auto" ? "auto" : c.k3s_enabled ? "Kiri CRI" : "Kiri CRI + Docker");
const busyRollout = (c: Cluster): boolean => c.rollout?.status === "running" || c.rollout?.status === "paused";
const doneIn = (r: Rollout): number => r.nodes.filter((n) => n.status === "done").length;
const runningOn = (m: Machine): number => m.containers.filter((x) => x.state === "running").length;
const spareText = (c: Cluster, F: ClusterFacts): string => (!c.k3s_enabled ? "Kubernetes is off" : !F.quorum ? "Quorum lost" : F.spare ? `Can lose ${F.spare} more` : "Cannot lose another");
const lastSnap = (name: string): number => S().audit.filter((a) => a.action === "etcd.snapshot" && a.target === name).reduce((a, x) => Math.max(a, x.epoch_secs), 0);

function Health({ c }: { c: Cluster }) {
  if (c.rollout?.status === "paused") return <Pill tone="bad">Needs you</Pill>;
  if (c.rollout?.status === "running") return <Pill tone="warn">Upgrading</Pill>;
  const { down, busy } = clusterFacts(c);
  return down.length ? <Pill tone="warn">{plural(down.length, "node")} down</Pill> : busy.length ? <Pill tone="warn">{plural(busy.length, "node")} changing</Pill> : <Pill tone="ok">Healthy</Pill>;
}
function ClusterCallout({ c, F }: { c: Cluster; F: ClusterFacts }) {
  const { down, busy, members } = F, names = (a: Machine[]): string => a.slice(0, 3).map((m) => m.hostname).join(", ") + (a.length > 3 ? ` and ${a.length - 3} more` : ""), one = (a: Machine[]) => (a.length === 1 ? { action: "Open the node", onClick: () => openDrawer("node", a[0]!.id) } : {});
  const cp = !c.k3s_enabled ? "Kubernetes is off on this cluster." : !F.quorum ? "The control plane has lost its majority: nothing new can be scheduled." : F.cps.length >= 3 ? (F.spare ? `The control plane can lose ${F.spare} more of its ${F.cps.length} nodes.` : "The control plane has no spare left: one more of its nodes down and it stops.") : "One control plane node, so no spare if it stops.";
  if (c.k3s_enabled && !F.quorum) return <Callout tone="crit" icon="xCircle" title="The control plane is down" text={`${F.cpUp} of ${F.cps.length} control plane nodes are up and it needs ${F.need}.${down.length ? ` Down: ${names(down)}.` : ""}`} {...one(down)} />;
  if (down.length) return <Callout tone="warn" icon="xCircle" title={`${plural(down.length, "node")} ${down.length === 1 ? "is" : "are"} down`} text={`${names(down)} ${down.length === 1 ? "does" : "do"} not answer. ${cp}`} {...one(down)} />;
  if (busy.length) return <Callout tone="warn" icon="refresh" title={`${plural(busy.length, "node")} ${busy.length === 1 ? "is" : "are"} changing`} text={`${names(busy)}: ${[...new Set(busy.map((m) => m.state.replace("-", " ")))].join(", ")}. ${cp}`} {...one(busy)} />;
  return <Callout tone="ok" icon="ok" title={`All ${plural(members.length, "node")} are ready`} text={cp} />;
}

/* ---- The page and its tabs ---- */
export function Kubernetes() {
  const s = useStore(), { tab } = useRoute(), busy = s.clusters.filter(busyRollout);
  if (!realNodes().length) return <section className="page on" id="p-clusters"><div className="card"><FirstNode /></div></section>;
  return (
    <section className="page on" id="p-clusters">
      <Tabs label="Kubernetes sections" at={tab} onPick={(t) => navigate({ ...getRoute(), tab: t, q: {} })} items={[{ id: "list", label: "Clusters", n: s.clusters.length }, { id: "upgrades", label: "Upgrades", n: busy.length || null, tone: busy.some((c) => c.rollout?.status === "paused") ? "bad" : "warn" }, { id: "backups", label: "etcd backups" }]}
        end={s.clusters.length > 0 && tab === "list" && <span className="end"><Btn tone="p" small edit icon="plus" onClick={() => go("create")}>Create cluster</Btn></span>} />
      {tab === "upgrades" ? <Upgrades busy={busy} /> : tab === "backups" ? <EtcdBackups /> : <div id="crows"><ClusterList /></div>}
    </section>
  );
}
function ClusterList() {
  const s = useStore(), free = s.machines.some((m) => m.state === "free");
  if (!s.clusters.length) return <div className="card"><Empty icon="kube" title="No clusters yet" text={free ? "Pick free nodes and Kiri Linux wires them into a private mesh with Kubernetes on top." : "A cluster is made from free nodes, and there are none yet. Pair a node first."}>{free ? <Btn tone="p" edit icon="plus" onClick={() => go("create")}>Create cluster</Btn> : <Btn icon="pair" onClick={() => go("media", { tab: "new" })}>Pair a node</Btn>}</Empty></div>;
  const use = (v: number | null): ReactNode => (v === null ? <Muted>n/a</Muted> : <Meter value={v} />);
  return (
    <div className="card" style={{ padding: 0, overflow: "hidden" }}>
      <Table cols={["Cluster", "Status", "~Kubernetes", "Nodes ready", "~Control plane", "~Workloads", "CPU", "~Memory", "~etcd", "~Kiri Linux"]}>{s.clusters.map((c) => {
        const F = clusterFacts(c), cap = capacity(F.members), up = F.members.filter(isUp).length, target = shortImage(c.desired_image), behind = F.members.filter((m) => shortImage(m.os_image) !== target).length, snap = lastSnap(c.name);
        return (
          <Row key={c.name} onOpen={() => go("cluster", { name: c.name })}><td><b className="nlink">{c.name}</b><Sub>{runtimeName(c)}</Sub></td><td><Health c={c} /></td><td className="lo mono nw">{c.k3s_enabled ? c.k3s_version : <Muted>Off</Muted>}</td><td className="nw"><b className="mono">{up}</b> <Muted>of {F.members.length}</Muted></td>
            <td className="lo lo2 nw"><b className="mono">{F.cpUp}</b> <Muted>of {F.cps.length}</Muted><Sub>{spareText(c, F)}</Sub></td><td className="lo lo2 mono">{sum(F.members, runningOn)}</td><td>{use(cap.cpu)}</td><td className="lo">{use(cap.mem)}</td>
            <td className="lo lo2 nw"><St tone={!c.k3s_enabled ? "off" : F.quorum ? "ok" : "bad"}>{!c.k3s_enabled ? "No datastore" : F.quorum ? "Healthy" : "Quorum lost"}</St>{c.k3s_enabled && <Sub>{snap ? `Snapshot ${fmtAgo(snap)}` : "No snapshot yet"}</Sub>}</td>
            <td className="lo nw"><span className="mono">{busyRollout(c) ? `${shortImage(c.rollout!.from_image)} to ${shortImage(c.rollout!.target_image)}` : target}</span><Sub>{behind ? `${behind} of ${F.members.length} behind` : "All nodes match"}</Sub></td></Row>
        ); })}</Table>
      <div className="ktf"><span>{plural(s.clusters.length, "cluster")}. Open one for its nodes, kubeconfig and upgrades.</span></div></div>
  );
}

/* ---- One cluster ---- */
type Key = "name" | "status" | "role" | "cpu" | "mem" | "work" | "os" | "up";
const bySt = (m: Machine): number => ({ bad: 0, high: 1, warn: 2, ok: 3 })[stateTone(m)];
const COLS: Record<Key, [string, (a: Machine, b: Machine) => number]> = {
  name: ["Node", (a, b) => a.hostname.localeCompare(b.hostname, undefined, { numeric: true })], status: ["Status", (a, b) => bySt(a) - bySt(b)], role: ["Role", (a, b) => Number(a.role !== "control-plane") - Number(b.role !== "control-plane")],
  cpu: ["CPU usage", (a, b) => (isUp(a) ? cpuPct(a) : -1) - (isUp(b) ? cpuPct(b) : -1)], mem: ["Memory usage", (a, b) => (isUp(a) ? memPct(a) : -1) - (isUp(b) ? memPct(b) : -1)], work: ["Containers", (a, b) => runningOn(a) - runningOn(b)],
  os: ["Kiri Linux", (a, b) => shortImage(a.os_image).localeCompare(shortImage(b.os_image))], up: ["Uptime", (a, b) => (isUp(a) ? a.uptime_secs : -1) - (isUp(b) ? b.uptime_secs : -1)],
};
const Use = ({ m, p, amount, unit }: { m: Machine; p: number; amount: number; unit: string }) => { if (!isUp(m)) return <span className="muted" title="The node is not reporting">n/a</span>; const v = Math.round(p), t = level(v); return <span className="ug v"><span className="q">{amount >= 10 ? amount.toFixed(0) : amount.toFixed(1)}<small>{unit}</small></span><span className={cx("bar", t)}><i style={{ width: `${v}%` }} /></span><span className={cx("pc", t === "bad" ? "t-crit" : t === "warn" && "t-warn")}>{v}%</span></span>; };
async function kubeconfig(name: string, how: "save" | "copy"): Promise<void> {
  try { const k = await get<unknown>(`${path(name)}/kubeconfig`), text = typeof k === "string" ? k : JSON.stringify(k, null, 2); if (how === "copy") await copyText(text, "Kubeconfig copied"); else { download(`${name}-kubeconfig.yaml`, text); toast(`Downloaded kubeconfig for ${name}`); } }
  catch (e) { toast(`Kubeconfig failed: ${errorText(e)}`); }
}
const removeCluster = (name: string): void => confirm({ title: `Delete ${name}?`, text: "Its nodes become free again and everything running on the cluster stops. This cannot be undone.", label: "Delete cluster", run: async () => { if (await change("Delete", () => api("DELETE", path(name)), () => "Cluster deleted")) go("clusters"); } });
const joinCluster = (c: string, m: Machine, role: NodeRole): unknown => change("Join", () => api("POST", `${path(c)}/join`, { machine_id: m.id, role }), () => `${m.hostname} is joining ${c} as a ${roleName(role).toLowerCase()}`);

export function ClusterPage() {
  const s = useStore(), { name, q } = useRoute(), c = s.clusters.find((x) => x.name === name), [sort, setSort] = useState<{ k: Key; dir: 1 | -1 }>({ k: "status", dir: 1 }), [adding, setAdding] = useState(false);
  const F = c ? clusterFacts(c) : null, role = q.role ?? "all", find = (q.q ?? "").trim().toLowerCase();
  const list = (F?.members ?? []).filter((m) => (role === "all" || (role === "cp") === (m.role === "control-plane")) && (!find || `${m.hostname} ${m.id} ${m.state.replace("-", " ")} ${m.mesh_ip} ${m.lan_ip ?? ""} ${shortImage(m.os_image)}`.toLowerCase().includes(find))).sort((a, b) => sort.dir * COLS[sort.k][1](a, b) || COLS.status[1](a, b) || COLS.role[1](a, b) || COLS.name[1](a, b));
  const { shown, page, setPage } = usePaged(list, 12, `${name}${role}${find}`);
  if (!c || !F) return <section className="page on" id="p-cluster"><div className="card"><Empty icon="kube" title="Cluster not found" text="It may have been deleted."><Btn onClick={() => go("clusters")}>Back to Kubernetes</Btn></Empty></div></section>;
  const cap = capacity(F.members), up = F.members.filter(isUp).length, target = shortImage(c.desired_image), on = F.members.filter((m) => shortImage(m.os_image) === target).length, snap = lastSnap(c.name), ready = F.members.length ? (up / F.members.length) * 100 : 0, kc = c.k3s_enabled && c.has_kubeconfig, why = kc ? undefined : c.k3s_enabled ? "Ready once the control plane reports in." : "Kubernetes is off for this cluster.", free = s.machines.filter((m) => m.state === "free" && !m.cluster), ro = c.rollout;
  const bar = (v: number | null, tone = level(v ?? 0) as string): ReactNode => v !== null && <span className={cx("bar", tone)}><i style={{ width: `${Math.round(v)}%` }} /></span>, pct = (v: number | null): string => (v === null ? "n/a" : `${Math.round(v)}%`);
  const th = (k: Key, cls?: string): ReactNode => <th key={k} className={cls} aria-sort={sort.k === k ? (sort.dir > 0 ? "ascending" : "descending") : undefined}><button type="button" className={cx("ths", sort.k === k && "on")} title={`Sort by ${COLS[k][0].toLowerCase()}`} onClick={() => setSort({ k, dir: sort.k === k ? (-sort.dir as 1 | -1) : ["cpu", "mem", "work", "up"].includes(k) ? -1 : 1 })}>{COLS[k][0]}<Icon n={sort.k === k && sort.dir > 0 ? "arrowUp" : "arrowDown"} /></button></th>;
  const remove = (m: Machine): void => confirm({ title: `Remove ${m.hostname} from ${c.name}?`, text: m.role === "control-plane" && F.cps.length <= 3 ? "It is a control plane node, so the cluster has less room for failures without it. Its pods move elsewhere and it becomes a free node." : "Its pods move to other nodes and it becomes a free node.", label: "Remove node", run: () => change("Remove", () => api("DELETE", `${path(c.name)}/machines/${enc(m.id)}`), () => `${m.hostname} is leaving ${c.name}`) });
  return (
    <section className="page on" id="p-cluster">
      <div className="toolbar kd"><h2>{c.name}</h2><Health c={c} /><Muted>{c.k3s_enabled ? `Kubernetes ${c.k3s_version}` : "No Kubernetes"} on {plural(F.members.length, "node")}, {runtimeName(c)} runtime</Muted>
        <span className="end acts-row"><Btn small icon="download" disabled={!kc} title={why} onClick={() => void kubeconfig(c.name, "save")}>kubeconfig</Btn><Btn small icon="copy" disabled={!kc} title={why} onClick={() => void kubeconfig(c.name, "copy")}>Copy kubeconfig</Btn><Btn small edit icon="up" disabled={busyRollout(c)} onClick={() => openUpgrade(c)}>Upgrade</Btn><Btn small edit tone="d" icon="trash" onClick={() => removeCluster(c.name)}>Delete</Btn></span></div>
      <div className="kd-b">{ro && busyRollout(c) ? <Callout tone={ro.status === "paused" ? "crit" : "warn"} icon={ro.status === "paused" ? "pause" : "up"} title={ro.status === "paused" ? "Rollout paused" : "Upgrading"} text={`${doneIn(ro)} of ${ro.nodes.length} nodes are on ${shortImage(ro.target_image)}.`} action="View upgrade" onClick={() => go("clusters", { tab: "upgrades" })} /> : <ClusterCallout c={c} F={F} />}</div>
      <div className="kt">
        <div><small><Icon n="node" />Nodes ready</small><b>{up}<i>of {F.members.length}</i></b>{bar(ready, up === F.members.length ? "ok" : ready < 90 ? "bad" : "warn")}</div>
        <div><small><Icon n="kube" />Control plane</small><b>{F.cpUp}<i>of {F.cps.length}</i></b><span>{spareText(c, F)}</span></div>
        <div><small><Icon n="ctr" />Workloads</small><b>{sum(F.members, runningOn)}</b><span>containers running</span></div>
        <div><small><Icon n="cpu" />CPU</small><b>{pct(cap.cpu)}</b>{bar(cap.cpu)}</div><div><small><Icon n="mem" />Memory</small><b>{pct(cap.mem)}</b>{bar(cap.mem)}</div>
        <div><small><Icon n="storage" />etcd</small><b className="tx"><St tone={!c.k3s_enabled ? "off" : F.quorum ? "ok" : "bad"}>{!c.k3s_enabled ? "No datastore" : F.quorum ? "Healthy" : "Quorum lost"}</St></b>{c.k3s_enabled && <span><Link onClick={() => go("clusters", { tab: "backups" })}>{snap ? `Last snapshot ${fmtAgo(snap)}` : "No snapshot yet"}</Link></span>}</div>
        <div><small><Icon n="undo" />Kiri Linux</small><b className="tx mono">{target}</b><span>{on === F.members.length ? `All ${F.members.length} nodes match` : `${F.members.length - on} of ${F.members.length} behind`}</span></div></div>
      <div className="card">
        <div className="toolbar"><Search value={q.q ?? ""} onChange={(v) => setQuery({ q: v })} placeholder="Filter by name, IP or status" label="Filter this cluster's nodes" />
          <Seg label="Role" at={role} onPick={(r) => setQuery({ role: r === "all" ? "" : r })} items={[{ id: "all", icon: "node", label: `All ${F.members.length}` }, { id: "cp", icon: "kube", label: `Control plane ${F.cps.length}` }, { id: "wk", icon: "ctr", label: `Workers ${F.workers.length}` }]} />
          <span className="meta">{list.length === F.members.length ? "" : `${list.length} of ${F.members.length} shown`}</span><Btn small edit icon="plus" aria-expanded={adding} onClick={() => setAdding(!adding)}>Add nodes</Btn></div>
        {adding && <div className="kmadd"><div className="kmadd-h"><b>Add nodes to {c.name}</b><span>{free.length ? `${plural(free.length, "free node")}. Pick what each one does.` : "There are no free nodes. Approve a waiting machine or add a new one first."}</span>{free.length ? null : <Link onClick={() => go("media", { tab: "new" })}>Add a node</Link>}<Link onClick={() => setAdding(false)}>Done</Link></div>
          {free.length > 0 && <div className="tw"><table><tbody>{free.map((m) => <tr key={m.id}><td><b>{m.hostname}</b><Sub>{nodePlace(m)}</Sub></td><td className="lo nw">{plural(m.cpu_cores, "core")}, {fmtMem(m.mem_total_kib)}</td><td className="r"><span className="acts-row"><Btn small edit icon="ctr" onClick={() => joinCluster(c.name, m, "worker")}>Add as worker</Btn><Btn small edit icon="kube" onClick={() => joinCluster(c.name, m, "control-plane")}>Add as control plane</Btn></span></td></tr>)}</tbody></table></div>}</div>}
        <div className="tw"><table><thead><tr>{th("name")}{th("status")}{th("role", "lo")}{th("cpu")}{th("mem")}{th("work", "lo")}{th("os", "lo")}<th className="lo w2">Mesh IP</th>{th("up", "lo w2")}<th /></tr></thead>
          <tbody id="kn-rows">{shown.length ? shown.map((m) => <Row key={m.id} onOpen={() => openDrawer("node", m.id)}><td><span className="nlink">{m.hostname}</span><Sub>{nodePlace(m)}</Sub></td><td><NodeState state={m.state} />{cordoned(m) && <Sub>Cordoned</Sub>}</td><td className="lo">{roleName(m.role)}</td>
            <td><Use m={m} p={cpuPct(m)} amount={(cpuPct(m) * m.cpu_cores) / 100} unit="cores" /></td><td><Use m={m} p={memPct(m)} amount={Math.max(0, m.mem_total_kib - m.mem_available_kib) / 1_048_576} unit="GB" /></td><td className="lo mono">{online(m) ? runningOn(m) : <Muted>n/a</Muted>}</td><td className="lo nw"><span className="mono">{shortImage(m.os_image)}</span> &nbsp;<Slots m={m} /></td>
            <td className="lo w2 mono">{m.mesh_ip}</td><td className="lo w2 muted nw">{isUp(m) ? fmtUptime(m.uptime_secs) : `Seen ${fmtAgo(m.last_seen_epoch_secs)}`}</td><td className="r" onClick={(e) => e.stopPropagation()}><IconBtn edit icon="xCircle" label={`Remove ${m.hostname} from this cluster`} onClick={() => remove(m)} /></td></Row>) : <tr><td colSpan={10} className="muted">No nodes match your filter.</td></tr>}</tbody></table></div>
        <Pager page={page} per={12} total={list.length} noun="nodes" onPage={setPage} /></div>
    </section>
  );
}

/* ---- Creating ---- */
const K3S = "v1.31.4+k3s1";
export function CreateCluster() {
  const s = useStore(), free = s.machines.filter((m) => m.state === "free" && !m.cluster), [name, setName] = useState(""), [rt, setRt] = useState<"kiri" | "containerd">("kiri"), [ver, setVer] = useState(K3S), [secs, setSecs] = useState(90), [roles, setRoles] = useState<Record<string, NodeRole | "out">>({}), [err, setErr] = useState(""), [busy, setBusy] = useState(false);
  const roleOf = (m: Machine): NodeRole | "out" => roles[m.id] ?? (free[0]?.id === m.id ? "control-plane" : "out"), cps = free.filter((m) => roleOf(m) === "control-plane"), workers = free.filter((m) => roleOf(m) === "worker"), called = name.trim();
  const submit = async (e: FormEvent): Promise<void> => {
    e.preventDefault();
    const bad = !/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(called) ? "Use lowercase letters, numbers and hyphens in the name." : s.clusters.some((c) => c.name === called) ? `There is already a cluster called ${called}.` : !cps.length ? "Pick at least one control plane node." : cps.length === 2 ? "Two control plane nodes cannot survive losing one. Use one, three or five." : !/^v\d+\.\d+\.\d+\+k3s\d+$/.test(ver.trim()) ? `Write the version like ${K3S}.` : "";
    setErr(bad);
    if (bad) return;
    const body: CreateClusterRequest = { name: called, control_plane: cps.map((m) => m.id), workers: workers.map((m) => m.id), containers_enabled: true, k3s_enabled: true, k3s_version: ver.trim(), rollback_timeout_secs: secs, runtime_engine: rt, ha_enabled: cps.length >= 3 };
    setBusy(true);
    const ok = await change("Create cluster", async () => { try { return await api("POST", "/api/v1/clusters", body); } catch (x) { setErr(errorText(x)); throw x; } }, () => `${called} created. Its nodes pick up their config when they check in`);
    setBusy(false);
    if (ok) go("cluster", { name: called });
  };
  return (
    <section className="page on" id="p-create"><div className="card" style={{ maxWidth: 760 }}><form className="card-b form" noValidate onSubmit={(e) => void submit(e)}>
      <Field label="Name">{(id) => <input id={id} className="inp" autoFocus maxLength={63} value={name} onChange={(e) => { setName(e.target.value); setErr(""); }} placeholder="edge-west" autoComplete="off" spellCheck={false} />}</Field>
      <div className="f"><span className="lbl">Container runtime</span><div className="seg" role="group" aria-label="Container runtime">{([["kiri", "Kiri CRI (default)", "Kiri Engine serves the CRI and Docker APIs"], ["containerd", "containerd", "Upstream containerd runtime"]] as const).map(([id, t, d]) => <button type="button" key={id} className={rt === id ? "on" : ""} aria-pressed={rt === id} onClick={() => setRt(id)}>{id === "kiri" ? <span className="badge si"><KiriMark /></span> : <Icon n="ctr" className="si" />}<span>{t}<small>{d}</small></span></button>)}</div><div className="help">A cluster here runs Kubernetes. To run containers without it, use <Link onClick={() => go("ctrs")}>Containers</Link>: no cluster needed.</div></div>
      <Field label="k3s version">{(id) => <input id={id} className="inp mono" value={ver} onChange={(e) => { setVer(e.target.value); setErr(""); }} autoComplete="off" spellCheck={false} />}</Field>
      <div className="f"><span className="lbl">Free nodes {cps.length >= 3 && <span className="tag ha" style={{ marginLeft: 8 }}>HA etcd ({cps.length} control planes)</span>}</span><div style={{ border: "1px solid var(--line-strong)", borderRadius: "var(--r)" }}><Table cols={["Node", "~Size", "Role"]} empty="No free nodes. Approve a waiting one first.">{free.map((m) => <tr key={m.id}><td><b>{m.hostname}</b><Sub>{nodePlace(m)}</Sub></td><td className="lo nw">{plural(m.cpu_cores, "core")}, {fmtMem(m.mem_total_kib)}</td>
        <td><span className="role" role="group" aria-label={`Role of ${m.hostname}`}>{([["control-plane", "Control plane", "kube"], ["worker", "Worker", "ctr"], ["out", "Leave out", "x"]] as const).map(([r, t, icon]) => <button type="button" key={r} aria-pressed={roleOf(m) === r} className={roleOf(m) === r ? "on" : ""} onClick={() => { setRoles({ ...Object.fromEntries(free.map((x) => [x.id, roleOf(x)])), [m.id]: r }); setErr(""); }}><Icon n={icon} />{t}</button>)}</span></td></tr>)}</Table></div><div className="help">One control plane is fine for a trial. Use three for anything that must stay up.</div></div>
      <div className="f"><span className="lbl">If an upgrade or change fails</span><div className="seg" role="group" aria-label="If an upgrade or change fails">{([[90, "Roll back in 90 s", "Default watchdog timeout", "undo"], [180, "Roll back in 180 s", "Slower hardware / cold pulls", "clock"]] as const).map(([n, t, d, icon]) => <button type="button" key={n} className={secs === n ? "on" : ""} aria-pressed={secs === n} onClick={() => setSecs(n)}><Icon n={icon} /><span>{t}<small>{d}</small></span></button>)}</div></div>
      {err && <div className="err" role="alert">{err}</div>}<div className="acts-row"><Btn type="submit" tone="p" edit icon="plus" disabled={busy || !free.length}>Create cluster</Btn><Btn onClick={() => go("clusters")}>Cancel</Btn></div><p className="note" style={{ margin: 0 }}>No node reboots needed. WireGuard mesh peers stay isolated to this cluster.</p></form></div></section>
  );
}

/* ---- Upgrades: one node at a time, each checked before the next ---- */
function openUpgrade(c: Cluster): void { openModal(`Upgrade ${c.name}`, (close) => <UpgradeForm c={c} close={close} />); }
function UpgradeForm({ c, close }: { c: Cluster; close: () => void }) {
  const latest = S().overview?.latest_image, [to, setTo] = useState(latest && latest !== c.desired_image ? latest : nextImage(c.desired_image)), [err, setErr] = useState(""), [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent): Promise<void> => { e.preventDefault(); const target = to.trim(), bad = !target ? "Give the version to move to." : target === c.desired_image ? "The cluster already runs that version." : ""; setErr(bad); if (bad) return; setBusy(true); const ok = await change("Upgrade", () => api("POST", `${path(c.name)}/upgrade`, { target_image: target, started_by: S().me.name }), () => `Rollout started on ${c.name}`); setBusy(false); if (ok) { close(); go("clusters", { tab: "upgrades" }); } };
  return <form className="form" onSubmit={(e) => void submit(e)}><Field label="Target image" error={err} help={`Running ${shortImage(c.desired_image)} now. Control plane first, one node at a time. A node that is not healthy within ${c.rollback_timeout_secs} s goes back to its previous slot, and the rollout pauses.`}>{(id) => <input id={id} className="inp mono" style={{ maxWidth: "none" }} autoFocus value={to} onChange={(e) => { setTo(e.target.value); setErr(""); }} autoComplete="off" spellCheck={false} />}</Field><Foot><Btn onClick={close}>Cancel</Btn><Btn type="submit" tone="p" icon="play" disabled={busy}>Start rollout</Btn></Foot></form>;
}
const stopRollout = (c: string): void => confirm({ title: `Stop the rollout on ${c}?`, text: "Nodes already upgraded stay on the new version and the rest stay on the old one. You can start it again later.", label: "Stop rollout", run: () => change("Stop", () => api("POST", `${path(c)}/rollout/abort`), () => `Rollout on ${c} stopped`) });
const STEP: Record<RolloutNodeStatus, number> = { waiting: 0, staging: 1, verifying: 2, done: 4, "rolled-back": 2 };
const NTONE: Record<RolloutNodeStatus, "ok" | "bad" | "off" | "warn"> = { waiting: "off", staging: "warn", verifying: "warn", done: "ok", "rolled-back": "bad" };
function RolloutCard({ c, r }: { c: Cluster; r: Rollout }) {
  const failed = r.nodes.find((n) => n.status === "rolled-back"), stop = <Btn small edit tone="d" icon="stop" onClick={() => stopRollout(c.name)}>Stop rollout</Btn>;
  const cls = (s: RolloutNodeStatus, i: number): string => { const p = STEP[s]; return s === "rolled-back" ? (i < 2 ? "done" : i === 2 ? "fail" : "") : i < p ? "done" : i === p && p > 0 && r.status === "running" ? "now" : ""; };
  return (
    <div className="card"><div className="card-h"><h3>{c.name}: {r.status === "paused" ? "paused on the way to" : "upgrading to"} <span className="mono" style={{ fontSize: 13.5 }}>{shortImage(r.target_image)}</span></h3><span className="acts-row"><span>{doneIn(r)} of {r.nodes.length} nodes done</span>{r.status === "running" && stop}</span></div>
      {r.status === "paused" && <Banner end={<>{failed && <><Btn small onClick={() => openDrawer("node", failed.machine_id)}>See why</Btn><Btn small edit tone="p" onClick={() => void change("Retry", () => api("POST", `${path(c.name)}/rollout/retry/${enc(failed.machine_id)}`), () => `Trying ${failed.hostname} again`)}>Retry {failed.hostname}</Btn></>}{stop}</>}>{r.pause_reason ?? "A node rolled back automatically."}</Banner>}
      <div className="card-b">{r.nodes.map((n) => <div className="ro-row" key={n.machine_id}><div><b>{n.hostname}</b><Sub>{roleName(n.role)}</Sub></div><div className="steps">{["Queued", "Write slot", "Verify", "Done"].map((s, i) => <span key={s} className={cls(n.status, i)}>{s}</span>)}</div><St tone={NTONE[n.status] ?? "off"}>{n.detail || n.status}</St></div>)}<p className="note">A node that is not healthy within {c.rollback_timeout_secs || 90} s goes back to its previous slot and the rollout pauses.</p></div></div>
  );
}
function Upgrades({ busy }: { busy: Cluster[] }) {
  const s = useStore();
  const last = (c: Cluster): ReactNode => {
    const r = c.rollout, fin = s.audit.filter((a) => a.action === "rollout.complete" && a.target === c.name).sort((a, b) => b.epoch_secs - a.epoch_secs)[0];
    if (!r) return fin ? <><St tone="ok">Finished {fmtAgo(fin.epoch_secs)}</St><Sub>{fin.detail}</Sub></> : <Muted>Never upgraded from here</Muted>;
    const [tone, word] = ({ paused: ["bad", "Paused"], running: ["warn", `${doneIn(r)} of ${r.nodes.length} done`], aborted: ["off", "Stopped"], completed: ["ok", `Done on ${plural(doneIn(r), "node")}`] } as const)[r.status];
    return <><St tone={tone}>{word}</St><Sub className="mono">{shortImage(r.from_image)} to {shortImage(r.target_image)}</Sub></>;
  };
  return (
    <>{busy.length > 0 && <div className="stack">{busy.map((c) => <RolloutCard key={c.name} c={c} r={c.rollout!} />)}</div>}
      <div className="card"><div className="pane-h">Each rollout writes the new image to the idle slot, reboots one node at a time, and rolls back on its own if a node does not come back healthy.</div>
        <Table cols={["Cluster", "~Kiri Linux", "Last upgrade", "~Started", { label: "", right: true }]} empty="No clusters yet.">{s.clusters.map((c) => <tr key={c.name}><td><b>{c.name}</b><Sub>{plural(c.control_plane.length + c.workers.length, "node")}</Sub></td><td className="mono lo nw">{shortImage(c.desired_image)}</td><td>{last(c)}</td><td className="lo">{c.rollout && <>{fmtAgo(c.rollout.started_epoch_secs)}<Sub>by {c.rollout.started_by}</Sub></>}</td><td className="r"><Btn small edit icon="up" disabled={busyRollout(c)} title={busyRollout(c) ? "Finish or stop the current rollout first" : undefined} onClick={() => openUpgrade(c)}>Upgrade</Btn></td></tr>)}</Table></div></>
  );
}

/* ---- etcd backups. A control plane node takes and restores them when it checks in ---- */
const ETCD: Record<string, ["ok" | "warn" | "bad", string]> = { available: ["ok", "Available"], queued: ["warn", "Queued"], failed: ["bad", "Failed"], restore_queued: ["warn", "Restore queued"], restore_failed: ["bad", "Restore failed"] };
export function EtcdBackups() {
  const s = useStore(), names = s.clusters.filter((c) => c.k3s_enabled).map((c) => c.name);
  const { data, error, reload } = useLoad(names.length ? names.join() : null, async () => (await Promise.all(names.map((n) => get<EtcdSnapshot[]>(`${path(n)}/etcd/snapshots`)))).flat().sort((a, b) => b.createdAt - a.createdAt), 8000), all = data ?? [];
  const restore = (x: EtcdSnapshot): void => confirm({ title: `Restore ${x.clusterId}?`, text: `The cluster goes back to ${x.name}, taken ${fmtAgo(x.createdAt)}. Everything changed in Kubernetes since then is lost, and the API is down while it restores.`, label: "Restore cluster", run: async () => { if (await change("Restore", () => api<{ status: string }>("POST", `${path(x.clusterId)}/etcd/restore`, { snapshotId: x.id }), (r) => (r.status === "restore_queued" ? `Restore of ${x.clusterId} is queued` : `Restore of ${x.clusterId}: ${r.status}`))) reload(); } });
  return (
    <div className="card"><div className="pane-h"><span>Snapshots of each cluster's etcd database, kept on its first control plane node. Restoring takes the whole cluster back to that moment.</span><Btn small edit icon="snap" disabled={!names.length} onClick={() => openModal("Take an etcd snapshot", (close) => <SnapForm names={names} close={close} done={reload} />)}>Take snapshot</Btn></div>
      {error && <Banner title="Could not load backups">{error}</Banner>}
      <Table cols={["Snapshot", "Status", "~SHA-256", "~Size", "Taken", { label: "", right: true }]} empty={!names.length ? "No Kubernetes clusters yet." : data ? "No backups yet." : "Loading backups..."}>{all.map((x) => { const [tone, word] = ETCD[x.status] ?? ["off" as const, x.status], there = !["queued", "failed"].includes(x.status); return (
        <tr key={x.id}><td><b className="wrap">{x.name}</b><Sub>{x.clusterId}</Sub></td><td><St tone={tone}>{word}</St>{x.detail && <Sub className="wrap">{x.detail}</Sub>}</td><td className="lo mono" title={x.sha256 ?? ""}>{x.sha256 ? x.sha256.slice(0, 12) : <Muted>None yet</Muted>}</td><td className="lo nw">{x.sizeBytes === null ? "" : fmtBytes(x.sizeBytes)}</td><td className="nw">{there && fmtAgo(x.createdAt)}</td>
          <td className="r">{there && <Btn small edit tone="d" icon="undo" disabled={all.some((y) => y.clusterId === x.clusterId && /queued$/.test(y.status))} onClick={() => restore(x)}>Restore</Btn>}</td></tr>); })}</Table></div>
  );
}
function SnapForm({ names, close, done }: { names: string[]; close: () => void; done: () => void }) {
  const [c, setC] = useState(names[0] ?? ""), [name, setName] = useState(""), [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent): Promise<void> => { e.preventDefault(); if (!canEdit()) return; setBusy(true); const ok = await change("Snapshot", () => api<EtcdSnapshot>("POST", `${path(c)}/etcd/snapshots`, name.trim() ? { name: name.trim() } : {}), (r) => `Snapshot of ${c} is ${r.status}`); setBusy(false); if (ok) { close(); done(); } };
  return <form className="form" onSubmit={(e) => void submit(e)}><Field label="Cluster">{(id) => <Select id={id} autoFocus label="Cluster" value={c} onChange={setC} options={opts(...names)} />}</Field><Field label="Name">{(id) => <input id={id} className="inp" maxLength={128} value={name} onChange={(e) => setName(e.target.value)} placeholder="Leave empty to let the node name it" autoComplete="off" spellCheck={false} />}</Field><Foot><Btn onClick={close}>Cancel</Btn><Btn type="submit" tone="p" icon="snap" disabled={busy}>Take snapshot</Btn></Foot></form>;
}
