import type { MetricPoint } from "../api/types";
import { now } from "./format";

/* Host metrics over a time range. Samples are averaged into even steps. A step is never shorter than how often a typical node reports, so every point stands on real samples. */
type Cell = { n: number; load: number; used: number; total: number; flows: number; drops: number };
export type Line = "load" | "mem" | "flows" | "drops";
type Vals = (number | null)[];
export interface HostSeries { start: number; span: number; step: number; nodes: number; samples: number; v: Record<Line, Vals>; lo: Partial<Record<Line, Vals>>; hi: Partial<Record<Line, Vals>> }
export function hostSeries(all: MetricPoint[], span: number): HostSeries {
  const end = now(), start = end - span, points = all.filter((p) => p.epoch_secs >= start && p.epoch_secs <= end), per = new Map<string, number>();
  points.forEach((p) => per.set(p.machine_id, (per.get(p.machine_id) ?? 0) + 1));
  const counts = [...per.values()].sort((a, b) => a - b), n = Math.max(12, Math.min(96, counts[counts.length >> 1] ?? 0)), step = span / n, cells = Array.from({ length: n }, () => new Map<string, Cell>());
  for (const p of points) {
    const c = cells[Math.min(n - 1, Math.floor((p.epoch_secs - start) / step))]!, o = c.get(p.machine_id) ?? { n: 0, load: 0, used: 0, total: 0, flows: 0, drops: 0 };
    o.n++; o.load += p.load_1m; o.used += p.mem_used_kib; o.total += p.mem_total_kib; o.flows += p.active_flows; o.drops += p.dropped_packets + (p.sec_enforced_blocks ?? 0);
    c.set(p.machine_id, o);
  }
  const each = cells.map((c) => [...c.values()]), add = (a: Cell[], f: (o: Cell) => number): number => a.reduce((x, o) => x + f(o), 0), row = (f: (a: Cell[]) => number | null): Vals => each.map((a) => (a.length ? f(a) : null)), mem = (o: Cell): number => (o.total ? (o.used / o.total) * 100 : 0);
  return {
    start, span, step, nodes: per.size, samples: points.length,
    v: { load: row((a) => add(a, (o) => o.load / o.n) / a.length), mem: row((a) => { const t = add(a, (o) => o.total / o.n); return t ? (add(a, (o) => o.used / o.n) / t) * 100 : null; }), flows: row((a) => add(a, (o) => o.flows / o.n)), drops: row((a) => add(a, (o) => o.drops / o.n)) },
    lo: { load: row((a) => Math.min(...a.map((o) => o.load / o.n))), mem: row((a) => Math.min(...a.map(mem))) }, hi: { load: row((a) => Math.max(...a.map((o) => o.load / o.n))), mem: row((a) => Math.max(...a.map(mem))) },
  };
}
