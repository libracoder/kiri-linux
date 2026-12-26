import type { Flow } from "../api/types";
import type { IconName } from "../components/icons";
import { S } from "../state/store";

/* Who talks to whom. Every node and every outside address appears once, and a line joins each pair that exchanged traffic.
   A destination that belongs to another node (its mesh or LAN address, or a pod address seen leaving it) is drawn as that node.
   However big the fleet, at most 12 nodes and 10 outside addresses are drawn: the busiest and anything dropped. The rest fold into one entry each. */

export const isDrop = (f: Flow): boolean => f.verdict.toLowerCase() === "drop" || f.dropped_packets > 0;
export const flowKey = (f: Flow): string => [f.machine_id, f.src_ip, f.src_port, f.dst_ip, f.dst_port, f.proto, f.direction].join("|");

const toInt = (ip: string): number | null => { const p = ip.split("."); if (p.length !== 4) return null; let n = 0; for (const x of p) { const v = Number(x); if (!Number.isInteger(v) || v < 0 || v > 255) return null; n = n * 256 + v; } return n; };
function inCidr(ip: string, cidr: string): boolean {
  const [base = "", b] = cidr.split("/"), a = toInt(ip), c = toInt(base), bits = Number(b);
  if (a === null || c === null || !(bits >= 0 && bits <= 32)) return false;
  const size = 2 ** (32 - bits);
  return Math.floor(a / size) === Math.floor(c / size);
}
export function placeOf(ip: string): { label: string; icon: IconName } {
  if (!ip) return { label: "Not reported", icon: "net" };
  if (inCidr(ip, S().overview?.mesh_cidr ?? "100.88.0.0/16") || inCidr(ip, "100.64.0.0/10")) return { label: "Mesh", icon: "network" };
  if (inCidr(ip, "10.42.0.0/16") || S().machines.some((m) => m.containers.some((c) => c.ip === ip))) return { label: "Pod network", icon: "ctr" };
  if (["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"].some((c) => inCidr(ip, c)) || ip === "::1" || /^(fc|fd|fe[89ab])/i.test(ip)) return { label: "Private network", icon: "net" };
  return { label: "Outside fleet", icon: "ext" };
}

export interface Vertex { id: string; side: "in" | "out"; name: string; icon: IconName; kind: string; bytes: number; procs: Set<string>; dropped: number; drop: boolean; keep: boolean; fold: number; into: Vertex | null; x: number; y: number; inc: Edge[] }
export interface Edge { id: string; a: Vertex; b: Vertex; bytes: number; drop: boolean; udp: boolean; items: Flow[]; w: number; d: string }
export interface FlowMap { left: Vertex[]; right: Vertex[]; edges: Edge[]; H: number; capL: number; capR: number; nodes: number; outside: number; total: number; dropFlows: number; dropPackets: number; folded: boolean }
export const R = 13;
const px = (n: number): string => n.toFixed(1);

export function layout(flows: Flow[], W: number): FlowMap {
  const { machines, vms } = S(), byId = new Map(machines.map((m) => [m.id, m])), owner = new Map<string, string>();
  machines.forEach((m) => { [m.mesh_ip, m.lan_ip].forEach((ip) => ip && owner.set(ip, m.id)); m.containers.forEach((c) => c.ip && owner.set(c.ip, m.id)); });
  vms.forEach((v) => v.ipAddress && owner.set(v.ipAddress.split("/")[0]!, v.machineId));
  flows.forEach((f) => f.src_ip && f.direction !== "ingress" && owner.set(f.src_ip, f.machine_id));

  const V = new Map<string, Vertex>();
  const vert = (id: string, side: "in" | "out", name: string, icon: IconName, kind = ""): Vertex => { let v = V.get(id); if (!v) V.set(id, (v = { id, side, name, icon, kind, bytes: 0, procs: new Set(), dropped: 0, drop: false, keep: false, fold: 0, into: null, x: 0, y: 0, inc: [] })); return v; };
  const nodeV = (id: string, name?: string): Vertex => vert(`n:${id}`, "in", byId.get(id)?.hostname ?? name ?? id, "node");
  let total = 0, dropFlows = 0, dropPackets = 0;
  const raw = [...flows].sort((a, b) => b.bytes - a.bytes).map((f) => {
    const own = nodeV(f.machine_id, f.hostname), toId = owner.get(f.dst_ip), place = placeOf(f.dst_ip), drop = isDrop(f), b = toId && toId !== f.machine_id ? nodeV(toId) : vert(`x:${f.dst_ip}:${f.dst_port}`, "out", f.dst_ip ? `${f.dst_ip}:${f.dst_port}` : "Not reported", place.icon, toId ? "On the same node" : place.label);
    own.bytes += f.bytes; b.bytes += f.bytes; total += f.bytes;
    if (f.process_name) own.procs.add(f.process_name);
    if (drop) { dropFlows++; dropPackets += f.dropped_packets; own.keep = b.keep = true; b.dropped += f.dropped_packets; b.drop = b.side === "out"; }
    return { a: own, b, f, drop };
  });
  const fold = (side: "in" | "out", max: number, word: string): Vertex[] => {
    const all = [...V.values()].filter((v) => v.side === side).sort((x, y) => y.bytes - x.bytes), keep = all.filter((v, i) => i < max - 1 || v.keep), rest = all.filter((v) => !keep.includes(v));
    if (all.length <= max || rest.length < 2) return all;
    const f = vert(`f:${side}`, side, `${rest.length} ${word}`, side === "in" ? "node" : "ext");
    f.fold = rest.length;
    rest.forEach((v) => { v.into = f; f.bytes += v.bytes; });
    return [...keep, f];
  };
  const nodes = [...V.values()].filter((v) => v.side === "in").length, outside = V.size - nodes, left = fold("in", 12, "quieter nodes"), right = fold("out", 10, "other addresses"), L = new Map<string, Edge>();
  for (const r of raw) {
    const a = r.a.into ?? r.a, b = r.b.into ?? r.b, id = `${a.id}>${b.id}`;
    if (a === b) continue;
    let e = L.get(id);
    if (!e) L.set(id, (e = { id, a, b, bytes: 0, drop: false, udp: true, items: [], w: 1, d: "" }));
    e.bytes += r.f.bytes; e.drop ||= r.drop; e.items.push(r.f);
    if (r.f.proto.toLowerCase() !== "udp") e.udp = false;
  }
  const edges = [...L.values()], at = new Map(left.map((v, i) => [v.id, i])), bary = (v: Vertex): number => { const x = edges.filter((e) => e.b === v).map((e) => at.get(e.a.id) ?? 0); return x.length ? x.reduce((p, n) => p + n, 0) / x.length : 99; };
  right.sort((x, y) => Number(!!x.fold) - Number(!!y.fold) || bary(x) - bary(y));

  const H = Math.max(280, Math.max(left.length, right.length) * 52 + 50), cy = H / 2 + 12, ry = H / 2 - 30, cx = W / 2, rx = Math.min(W * 0.27, 360);
  const place = (list: Vertex[], dir: number): void => list.forEach((v, i) => { const half = Math.min(0.86, 0.16 * (list.length - 1) + 0.1); v.y = list.length === 1 ? cy : cy + ry * (-half + (i * 2 * half) / (list.length - 1)); v.x = cx + dir * rx * (0.82 + 0.18 * Math.sqrt(Math.max(0, 1 - ((v.y - cy) / ry) ** 2))); });
  place(left, -1); place(right, 1);
  edges.forEach((e) => e.b.inc.push(e));
  const lg = edges.map((e) => Math.log10(e.bytes + 1)), lo = Math.min(...lg), hi = Math.max(...lg);
  for (const e of edges) {
    const { a, b } = e, gap = b.inc.length > 1 ? 30 : 0;
    e.w = Math.round((1 + 2.6 * (hi > lo ? (Math.log10(e.bytes + 1) - lo) / (hi - lo) : 0.4)) * 2) / 2;
    if (b.side === "out") e.d = `M${px(a.x + R + 3)},${px(a.y)} C${px(cx)},${px(a.y)} ${px(cx)},${px(b.y)} ${px(b.x - R - 7 - gap)},${px(b.y)}`;
    else { const bulge = Math.max(44, Math.min(cx - Math.max(a.x, b.x) - R - 24, 56 + Math.abs(b.y - a.y) * 0.62)) + (a.y > b.y ? 14 : 0); e.d = `M${px(a.x + R + 3)},${px(a.y)} C${px(a.x + R + bulge)},${px(a.y)} ${px(b.x + R + gap + bulge)},${px(b.y)} ${px(b.x + R + 7 + gap)},${px(b.y)}`; }
  }
  edges.sort((x, y) => Number(x.drop) - Number(y.drop));
  return { left, right, edges, H, capL: W - cx + rx + R, capR: cx + rx + R, nodes, outside, total, dropFlows, dropPackets, folded: left.some((v) => v.fold) || right.some((v) => v.fold) };
}
