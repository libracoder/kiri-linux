import type { Drive, Machine, VmBackup } from "../api/types";
import { Icon } from "../components/icons";
import { FirstNode, NodeLink } from "../components/node";
import { isNvme } from "../components/hardware";
import { cx, Link, Meter, Muted, Pager, Row, Search, Seg, St, Sub, Table, Tabs, usePaged } from "../components/ui";
import { hostOf, level, realNodes, tele, vmsOn } from "../lib/fleet";
import { fmtGb, plural, sum } from "../lib/format";
import { getRoute, navigate, openDrawer, setQuery, useRoute } from "../state/router";
import { S, useStore } from "../state/store";
import { useVmBackups } from "./backups";

/* Storage on Kiri Linux is what each node keeps on its own drives. Everything here comes from what the nodes report. */
interface Disk { m: Machine; d: Drive }
const drives = (): Disk[] => realNodes().flatMap((m) => (tele(m)?.drives ?? []).map((d) => ({ m, d })));
const health = (d: Drive): { tone: "ok" | "warn" | "bad" | "off"; word: string } => (d.life === null ? { tone: "off", word: "Not reported" } : d.life < 10 ? { tone: "bad", word: "Replace soon" } : d.life < 30 ? { tone: "warn", word: "Wearing out" } : { tone: "ok", word: "Healthy" });

export function Storage() {
  useStore();
  const { tab, q } = useRoute(), nodes = realNodes(), all = drives(), pools = nodes.map((m) => ({ m, t: tele(m) })).filter((p) => p.t?.diskTotalGb), total = sum(pools, (p) => p.t!.diskTotalGb!), used = sum(pools, (p) => p.t!.diskUsedGb ?? 0), pct = total ? (used / total) * 100 : 0, full = pools.filter((p) => level(((p.t!.diskUsedGb ?? 0) / p.t!.diskTotalGb!) * 100) === "bad"), worn = all.filter((x) => ["bad", "warn"].includes(health(x.d).tone));
  if (!nodes.length) return <section className="page on" id="p-storage"><div className="card"><FirstNode /></div></section>;
  const [n = "", unit = ""] = fmtGb(total).split(" ");
  return (
    <section className="page on" id="p-storage">
      <div className="grid g4" id="st-stats"><div className="card stat"><small><Icon n="storage" />Capacity</small><b>{n} <em>{unit}</em></b><i>across {plural(pools.length, "node")}</i></div><div className="card stat"><small><Icon n="disk" />Used</small><b>{Math.round(pct)}<em>%</em></b><span className={cx("bar", level(pct))} style={{ marginTop: 8 }}><i style={{ width: `${pct}%` }} /></span></div><div className="card stat"><small><Icon n="vmdisk" />Given to VM disks</small><b>{fmtGb(sum(S().vms, (v) => v.diskGb)).split(" ")[0]} <em>{fmtGb(sum(S().vms, (v) => v.diskGb)).split(" ")[1]}</em></b><i>in {plural(S().vms.length, "disk")}, counted at full size</i></div><div className="card stat"><small><Icon n="alert" />Need a look</small><b>{full.length + worn.length}</b><i>{full.length + worn.length ? [full.length && `${plural(full.length, "node")} nearly full`, worn.length && `${plural(worn.length, "drive")} wearing out`].filter(Boolean).join(", ") : "Every drive has room and life left"}</i></div></div>
      <Tabs label="Storage sections" at={tab} onPick={(t) => navigate({ ...getRoute(), tab: t, q: {} })} items={[{ id: "pools", label: "Pools", n: pools.length }, { id: "disks", label: "Disks", n: all.length }, { id: "content", label: "Content" }]} />
      {tab === "disks" ? <Disks all={all} q={q} /> : tab === "content" ? <Content q={q} /> : <Pools pools={pools.map((p) => ({ m: p.m, total: p.t!.diskTotalGb!, used: p.t!.diskUsedGb ?? 0, n: p.t!.drives.length }))} q={q} />}
    </section>
  );
}
function Pools({ pools, q }: { pools: { m: Machine; total: number; used: number; n: number }[]; q: Record<string, string> }) {
  const find = (q.q ?? "").trim().toLowerCase(), rows = pools.filter((p) => !find || p.m.hostname.toLowerCase().includes(find)).sort((a, b) => b.used / b.total - a.used / a.total), { shown, page, setPage } = usePaged(rows, 15, find);
  return <div className="card"><div className="toolbar"><Search value={q.q ?? ""} onChange={(v) => setQuery({ q: v })} placeholder="Filter by node" label="Filter pools" /><span className="meta">Each node keeps its own. Fullest first.</span></div>
    <Table cols={["Node", "~Drives", "~VM disks", "Used", "Free", "Status"]} empty={find ? "No nodes match your filter." : "No node has reported its drives yet."}>{shown.map(({ m, total, used, n }) => { const p = (used / total) * 100, l = level(p), vms = vmsOn(m.id); return <Row key={m.id} onOpen={() => openDrawer("node", m.id, "network")}><td><b>{m.hostname}</b><Sub className="mono">/var</Sub></td><td className="lo">{n}</td><td className="lo nw">{vms.length ? `${vms.length}, ${fmtGb(sum(vms, (v) => v.diskGb))}` : <Muted>None</Muted>}</td><td><Meter value={p} /><Sub>{fmtGb(used)} of {fmtGb(total)}</Sub></td><td className="mono nw">{fmtGb(Math.max(0, total - used))}</td><td>{l === "bad" ? <St tone="bad">Nearly full</St> : l === "warn" ? <St tone="warn">Filling up</St> : <St tone="ok">Has room</St>}</td></Row>; })}</Table><Pager page={page} per={15} total={rows.length} noun="nodes" onPage={setPage} /></div>;
}
function Disks({ all, q }: { all: Disk[]; q: Record<string, string> }) {
  const find = (q.q ?? "").trim().toLowerCase(), rows = all.filter(({ m, d }) => !find || `${m.hostname} ${d.name} ${d.model ?? ""} ${health(d).word}`.toLowerCase().includes(find)).sort((a, b) => (a.d.life ?? 101) - (b.d.life ?? 101)), { shown, page, setPage } = usePaged(rows, 15, find);
  return <div className="card"><div className="toolbar"><Search value={q.q ?? ""} onChange={(v) => setQuery({ q: v })} placeholder="Filter by node, model or health" label="Filter disks" /><span className="meta">{rows.length === all.length ? plural(all.length, "disk") : `${rows.length} of ${all.length}`}</span></div>
    <Table cols={["Disk", "Node", "~Kind", "Size", "~Used", "~Heat", "Health", "~Life left"]} empty={find ? "No disks match your filter." : "No node has reported its drives yet."}>{shown.map(({ m, d }) => { const h = health(d); return <tr key={m.id + d.name}><td><b className="mono">{d.name}</b><Sub>{d.model ?? "Model not reported"}</Sub></td><td><NodeLink id={m.id} /></td><td className="lo">{isNvme(d) ? "NVMe" : "SATA"}</td><td className="mono nw">{d.gb ? fmtGb(d.gb) : "n/a"}</td><td className="lo">{d.used === null ? <Muted>Not reported</Muted> : <Meter value={d.used} />}</td><td className={cx("lo mono", d.temp !== null && (d.temp >= 70 ? "t-crit" : d.temp >= 55 ? "t-warn" : ""))}>{d.temp === null ? <Muted>n/a</Muted> : `${d.temp}°C`}</td><td><St tone={h.tone}>{h.word}</St></td><td className="lo mono">{d.life === null ? <Muted>n/a</Muted> : `${d.life}%`}</td></tr>; })}</Table><Pager page={page} per={15} total={rows.length} noun="disks" onPage={setPage} /></div>;
}
function Content({ q }: { q: Record<string, string> }) {
  const vms = S().vms, { data } = useVmBackups(), kind = q.kind === "disk" || q.kind === "backup" ? q.kind : "all", find = (q.q ?? "").trim().toLowerCase();
  const items = [...vms.map((v) => ({ id: v.id, kind: "disk", name: `${v.name} disk`, vm: v.id, by: v.name, node: v.machineId, gb: v.diskGb as number | null })), ...(data ?? []).map((b: VmBackup) => ({ id: b.id, kind: "backup", name: b.name, vm: b.vmId, by: vms.find((v) => v.id === b.vmId)?.name ?? b.vmId, node: b.machineId, gb: b.sizeMb === null ? null : b.sizeMb / 1024 }))];
  const rows = items.filter((x) => (kind === "all" || x.kind === kind) && (!find || `${x.name} ${x.by} ${hostOf(x.node)}`.toLowerCase().includes(find))), { shown, page, setPage } = usePaged(rows, 15, find + kind);
  return <div className="card"><div className="toolbar"><Search value={q.q ?? ""} onChange={(v) => setQuery({ q: v })} placeholder="Filter by name, VM or node" label="Filter content" /><Seg label="Kind" at={kind} onPick={(k) => setQuery({ kind: k === "all" ? "" : k })} items={[{ id: "all", label: "All", icon: "table" }, { id: "disk", label: "VM disks", icon: "disk" }, { id: "backup", label: "Backups", icon: "backup" }]} /><span className="meta">{fmtGb(sum(rows, (x) => x.gb ?? 0))} in {plural(rows.length, "item")}</span></div>
    <Table cols={["Name", "Kind", "Node", "~Used by", "Size"]} empty={find ? "Nothing matches your filter." : "No VM disks or backups yet."}>{shown.map((x) => <tr key={x.kind + x.id}><td className="mono">{x.name}</td><td>{x.kind === "disk" ? "VM disk" : "Backup"}</td><td><NodeLink id={x.node} /></td><td className="lo"><Link onClick={() => openDrawer("vm", x.vm)}>{x.by}</Link></td><td className="mono nw">{x.gb === null ? <Muted>Not reported</Muted> : fmtGb(x.gb)}</td></tr>)}</Table><Pager page={page} per={15} total={rows.length} noun="items" onPage={setPage} /></div>;
}
