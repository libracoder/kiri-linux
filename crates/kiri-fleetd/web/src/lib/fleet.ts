import type { Cluster, ContainerInfo, Machine, NodeCommand, Telemetry, Vm } from "../api/types";
import { S } from "../state/store";
import { isNum, mean, plural, sum } from "./format";

/* Readings worked out from the fleet as last reported. Everything here is read from the store, so call it while rendering. */

export type Tone = "ok" | "warn" | "high" | "bad";

export const machineOf = (id: string | null | undefined): Machine | undefined => S().machines.find((m) => m.id === id);
export const hostOf = (id: string): string => machineOf(id)?.hostname ?? id;
export const tele = (m: Machine | undefined): Telemetry | undefined => (m ? S().tele[m.id] : undefined);
export const realNodes = (): Machine[] => S().machines.filter((m) => m.state !== "pending" && m.state !== "revoked");
export const online = (m: Machine): boolean => m.state !== "offline" && m.state !== "rebooting";
export const isUp = (m: Machine): boolean => ["running", "free", "rolled-back", "draining"].includes(m.state);
/** Machines new work can be placed on. */
export const hosts = (): Machine[] => realNodes().filter((m) => isUp(m)).sort((a, b) => a.hostname.localeCompare(b.hostname));

const pct = (v: number): number => Math.min(100, Math.max(0, v));
export const cpuPct = (m: Machine, last = false): number => ((!last && !online(m)) || !m.cpu_cores ? 0 : pct(((m.load_avg[0] ?? 0) / m.cpu_cores) * 100));
export const memPct = (m: Machine, last = false): number => ((!last && !online(m)) || !m.mem_total_kib ? 0 : pct(((m.mem_total_kib - (m.mem_available_kib || 0)) / m.mem_total_kib) * 100));
export const tempOf = (m: Machine): number | null => { const c = tele(m)?.cpuTempC; return online(m) && isNum(c) ? Math.round(c) : null; };
export const level = (p: number): "" | "warn" | "bad" => (p >= S().prefs.critAt ? "bad" : p >= S().prefs.warnAt ? "warn" : "");
export const tempTone = (c: number): string => (c >= 75 ? "t-crit" : c >= 60 ? "t-warn" : "t-ok");
export const stateTone = (m: Machine): Tone => (({ running: "ok", free: "ok", upgrading: "warn", rebooting: "warn", draining: "warn", "rolled-back": "high" }) as Record<string, Tone>)[m.state] ?? "bad";
export const roleName = (r: string | null): string => (r === "control-plane" ? "Control plane" : r === "worker" ? "Worker" : "Node");

export function nodePlace(m: Machine): string {
  const l = m.labels, place = [l.region, l.rack ? `rack ${l.rack}` : ""].filter(Boolean).join(", ");
  return place || Object.entries(l).map(([k, v]) => `${k}=${v}`).join(", ") || m.mesh_ip || m.id;
}
export function rateOf(m: Machine): { rx: number; tx: number } | null {
  if (!online(m)) return { rx: 0, tx: 0 };
  const w = S().wire[m.id] ?? [], a = w[0], b = w[w.length - 1];
  if (!a || !b || b.at - a.at <= (S().demo ? 1 : 3)) return null;
  return { rx: (b.rx - a.rx) / (b.at - a.at), tx: (b.tx - a.tx) / (b.at - a.at) };
}
export function meshRate(): { rx: number; tx: number } | null {
  const all = realNodes().map(rateOf).filter((r) => r !== null);
  return all.length ? { rx: sum(all, (r) => r.rx), tx: sum(all, (r) => r.tx) } : null;
}

export interface PlainContainer extends ContainerInfo { node: Machine }
/** Containers outside Kubernetes. */
export const plainCtrs = (): PlainContainer[] => realNodes().flatMap((node) => node.containers.filter((c) => !c.pod && !c.namespace).map((c) => ({ ...c, node })));
export const vmsOn = (id: string): Vm[] => S().vms.filter((v) => v.machineId === id);

export const isOpen = (a: NodeCommand): boolean => a.status === "queued" || a.status === "running";
export const cordoned = (m: Machine): boolean => !!tele(m)?.cordoned;
export const signedBoot = (s: string | undefined): boolean => /^(attested|measured|verified|sealed|ok)$/i.test(s ?? "");

/* Nodes in groups for the rack drawing: by rack label, else region, site, zone or provider, else cluster. A big group is split into views of at most eight. */
export interface RackFrame { rack: string; name: string; region: string; total: number; from: number; nodes: Machine[] }
export function rackGroups(nodes: Machine[]): { key: string; rack: string; name: string; region: string; nodes: Machine[] }[] {
  const map = new Map<string, { key: string; rack: string; name: string; region: string; nodes: Machine[] }>();
  for (const m of nodes) {
    const l = m.labels, place = l.region || l.site || l.zone || l.provider || "", key = l.rack ? `0${l.rack}` : place ? `1${place}` : m.cluster ? `2${m.cluster}` : "3";
    if (!map.has(key)) map.set(key, { key, rack: l.rack ?? "", name: l.rack ? "" : place || m.cluster || "", region: l.rack ? l.region ?? "" : "", nodes: [] });
    map.get(key)!.nodes.push(m);
  }
  return [...map.values()].sort((a, b) => a.key.localeCompare(b.key, undefined, { numeric: true }));
}
export const rackFrames = (nodes: Machine[]): RackFrame[] => rackGroups(nodes).flatMap((g) => {
  const views = Math.ceil(g.nodes.length / 8), per = Math.ceil(g.nodes.length / views);
  return Array.from({ length: views }, (_, i) => ({ rack: g.rack, name: g.name, region: g.region, total: g.nodes.length, from: i * per, nodes: g.nodes.slice(i * per, i * per + per) }));
});

export interface ClusterFacts { members: Machine[]; cps: Machine[]; workers: Machine[]; cpUp: number; need: number; quorum: boolean; spare: number; down: Machine[]; busy: Machine[] }
export function clusterFacts(c: Cluster): ClusterFacts {
  const members = S().machines.filter((m) => m.cluster === c.name), cps = members.filter((m) => m.role === "control-plane"), cpUp = cps.filter(isUp).length, need = Math.floor(cps.length / 2) + 1;
  return {
    members, cps, workers: members.filter((m) => m.role !== "control-plane"), cpUp, need, quorum: cpUp >= need, spare: Math.max(0, cpUp - need),
    down: members.filter((m) => m.state === "offline"), busy: members.filter((m) => m.state !== "offline" && !["running", "free"].includes(m.state)),
  };
}
export const controlPlane = (): { up: number; all: number; lost: number } => {
  const f = S().clusters.filter((c) => c.k3s_enabled).map(clusterFacts);
  return { up: sum(f, (x) => x.cpUp), all: sum(f, (x) => x.cps.length), lost: f.filter((x) => !x.quorum).length };
};

/** Load, memory and disk of the nodes given, weighted by their size. Null where nothing was reported. */
export function capacity(nodes: Machine[]) {
  const up = nodes.filter(online), cores = sum(up, (m) => m.cpu_cores), memTotal = sum(up, (m) => m.mem_total_kib), memUsed = sum(up, (m) => (m.mem_total_kib * memPct(m)) / 100);
  const disks = nodes.map(tele).filter((t) => t?.diskTotalGb && t.diskUsedGb != null), diskTotal = sum(disks, (t) => t!.diskTotalGb!), diskUsed = sum(disks, (t) => t!.diskUsedGb!);
  const reps = nodes.filter(online).map(tele).filter((t) => t !== undefined), board = reps.map((r) => r.cpuTempC).filter(isNum), drive = reps.flatMap((r) => r.drives.map((d) => d.temp)).filter(isNum), watts = reps.map((r) => r.powerWatts).filter(isNum);
  return {
    up: up.length, cores, coresUsed: sum(up, (m) => (cpuPct(m) / 100) * m.cpu_cores), cpu: cores ? sum(up, (m) => cpuPct(m) * m.cpu_cores) / cores : null, memTotal, memUsed, mem: memTotal ? (memUsed / memTotal) * 100 : null,
    diskTotal, diskUsed, disk: diskTotal ? (diskUsed / diskTotal) * 100 : null, disks: disks.length,
    temp: mean(board.length ? board : drive), tempOf: board.length ? `Average temperature of the ${plural(board.length, "node")} that report it` : "Average drive temperature",
    watts: watts.length ? sum(watts, (x) => x) : null, wattsFrom: watts.length,
  };
}
