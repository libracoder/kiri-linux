import { metrics } from "../api/client";
import type { AuditEvent, Machine, MetricPoint } from "../api/types";
import { useStore, S } from "../state/store";
import { useLoad } from "../state/useApi";
import { now } from "./format";
import { realNodes } from "./fleet";

/* History for the overview and the node cards, worked out from the samples the nodes send. */

export const TREND_DAYS = 30;
const SLOT = 21_600;
const PER_DAY = 4;

export interface TrendRow { cpu: number | null; mem: number | null; lo: number | null; hi: number | null }
export interface Trend { days: boolean; span: number; first: number; start: number; step: number; rows: TrendRow[] }
export interface HealthDayRow { share: number | null; missed: number; ids: string[]; nodes: number; mid: number }
export interface History { trend: Trend; health: { days: HealthDayRow[]; share: number | null }; hours: (number | null)[]; nodes: Series }

/* A controller with under two days of samples gets an axis that fits them, not a mostly empty month. */
function trendOf(points: MetricPoint[], machines: Machine[]): Trend {
  const t = now(), first = points.reduce((a, p) => Math.min(a, p.epoch_secs), t), days = t - first >= 172_800, span = days ? TREND_DAYS * 86_400 : Math.max(3600, t - first), step = span / TREND_DAYS;
  const cores = new Map(machines.map((m) => [m.id, m.cpu_cores]));
  const cells = Array.from({ length: TREND_DAYS }, () => ({ cpu: 0, n: 0, used: 0, total: 0, by: new Map<string, [number, number]>() }));
  for (const p of points) {
    const c = cells[Math.min(TREND_DAYS - 1, Math.max(0, Math.floor((p.epoch_secs - (t - span)) / step)))]!, k = cores.get(p.machine_id);
    if (k) {
      const v = Math.min(100, (p.load_1m / k) * 100), o = c.by.get(p.machine_id) ?? [0, 0];
      c.cpu += v; c.n++; o[0] += v; o[1]++;
      c.by.set(p.machine_id, o);
    }
    c.used += p.mem_used_kib || 0;
    c.total += p.mem_total_kib || 0;
  }
  return {
    days, span, first, start: t - span, step,
    rows: cells.map((c) => {
      const each = [...c.by.values()].map((o) => o[0] / o[1]), many = each.length > 1;
      return { cpu: c.n ? c.cpu / c.n : null, mem: c.total ? (c.used / c.total) * 100 : null, lo: many ? Math.min(...each) : null, hi: many ? Math.max(...each) : null };
    }),
  };
}

/* The share of nodes that reported in each 6-hour window. A window in which nothing arrived at all is missing data, not an outage. */
function healthOf(points: MetricPoint[], nodes: Machine[]): History["health"] {
  const t = now(), slots = TREND_DAYS * PER_DAY, ids = new Set(nodes.map((m) => m.id)), seen = Array.from({ length: slots }, () => new Set<string>()), first = new Map<string, number>();
  for (const p of points) {
    const s = Math.floor((t - p.epoch_secs) / SLOT);
    if (s < 0 || s >= slots || !ids.has(p.machine_id)) continue;
    seen[s]!.add(p.machine_id);
    if (!((first.get(p.machine_id) ?? -1) >= s)) first.set(p.machine_id, s);
  }
  let upAll = 0, dueAll = 0;
  const days = Array.from({ length: TREND_DAYS }, (_, d): HealthDayRow => {
    const newest = (TREND_DAYS - 1 - d) * PER_DAY, missed = new Set<string>();
    let up = 0, due = 0, known = 0;
    first.forEach((f) => { if (f >= newest) known++; });
    for (let s = newest; s < newest + PER_DAY; s++) {
      const here = seen[s]!;
      if (!here.size) continue;
      first.forEach((f, id) => { if (f < s) return; due++; if (here.has(id)) up++; else missed.add(id); });
    }
    upAll += up;
    dueAll += due;
    return { share: due ? up / due : null, missed: missed.size, ids: [...missed], nodes: known, mid: t - (TREND_DAYS - 1 - d) * 86_400 - 43_200 };
  });
  return { days, share: dueAll ? upAll / dueAll : null };
}
function hoursOf(points: MetricPoint[], nodes: number): (number | null)[] {
  const t = now(), seen = Array.from({ length: 24 }, () => new Set<string>());
  for (const p of points) seen[23 - Math.floor((t - p.epoch_secs) / 3600)]?.add(p.machine_id);
  return seen.map((s) => (s.size && nodes ? Math.min(1, s.size / nodes) : null));
}

/* Per-node history behind the tick bars. */
export const SERIES_N = 48;
export type Reading = "cpu" | "mem" | "rx" | "tx";
export interface Series { span: number; by: Record<string, { ebpf: boolean } & Record<Reading, (number | null)[]>> }
function seriesOf(points: MetricPoint[], machines: Machine[]): Series {
  const t = now(), recent = points.filter((p) => p.epoch_secs >= t - 14 * 86_400).sort((a, b) => a.epoch_secs - b.epoch_secs), first = recent[0]?.epoch_secs ?? t;
  const span = Math.min(14 * 86_400, Math.max(3600, t - first)), start = t - span, cores = new Map(machines.map((m) => [m.id, m.cpu_cores]));
  const sums = new Map<string, { ebpf: boolean; s: Record<Reading, [number, number][]> }>(), prev = new Map<string, MetricPoint>();
  for (const p of recent) {
    const at = Math.min(SERIES_N - 1, Math.floor(((p.epoch_secs - start) / span) * SERIES_N));
    if (at < 0) continue;
    let o = sums.get(p.machine_id);
    if (!o) sums.set(p.machine_id, (o = { ebpf: false, s: { cpu: [], mem: [], rx: [], tx: [] } }));
    const cells = o.s, add = (k: Reading, v: number): void => { const c = (cells[k][at] ??= [0, 0]); c[0] += v; c[1]++; };
    o.ebpf = p.ebpf_active;
    const k = cores.get(p.machine_id), was = prev.get(p.machine_id);
    if (k) add("cpu", Math.min(100, (p.load_1m / k) * 100));
    if (p.mem_total_kib) add("mem", (p.mem_used_kib / p.mem_total_kib) * 100);
    // A counter that went backwards is a reboot, so that pair is skipped.
    if (was && p.epoch_secs > was.epoch_secs) {
      const secs = p.epoch_secs - was.epoch_secs, rx = p.rx_bytes - was.rx_bytes, tx = p.tx_bytes - was.tx_bytes;
      if (rx >= 0) add("rx", rx / secs);
      if (tx >= 0) add("tx", tx / secs);
    }
    prev.set(p.machine_id, p);
  }
  const by: Series["by"] = {};
  const flat = (a: [number, number][]): (number | null)[] => Array.from({ length: SERIES_N }, (_, i) => { const c = a[i]; return c ? c[0] / c[1] : null; });
  sums.forEach((o, id) => { by[id] = { ebpf: o.ebpf, cpu: flat(o.s.cpu), mem: flat(o.s.mem), rx: flat(o.s.rx), tx: flat(o.s.tx) }; });
  return { span, by };
}
/** A node's history of one reading, with the live value as its last tick. */
export function ticks(h: History | null, id: string, k: Reading, live: number | null | undefined): (number | null)[] {
  const a = h?.nodes.by[id]?.[k].slice() ?? new Array<number | null>(SERIES_N).fill(null);
  if (live != null) a[a.length - 1] = live;
  return a;
}
export const peak = (a: (number | null)[]): number => a.reduce<number>((x, v) => (v != null && v > x ? v : x), 0);
export const spanWord = (secs: number | undefined): string => (!secs ? "No history yet" : secs >= 172_800 ? `Last ${Math.round(secs / 86_400)} days` : secs < 5400 ? "Last hour" : `Last ${Math.round(secs / 3600)} hours`);

let kept: { sig: string; at: number; h: History } | null = null;
/** The last 30 days, loaded at most once a minute and shared between the pages that draw it. */
export function useHistory(): { history: History | null; error: string } {
  const { machines, demo } = useStore(), sig = `${demo}:${machines.map((m) => m.id).join()}`;
  const got = useLoad<History>(machines.length ? sig : null, async () => {
    if (kept?.sig === sig && Date.now() - kept.at < 60_000) return kept.h;
    const all = S().machines, nodes = realNodes();
    // One answer holds 5000 raw samples at most, so a controller that cannot average is asked for the last day on its own.
    const [month, day] = await Promise.all([
      metrics({ since: now() - TREND_DAYS * 86_400, step: SLOT, limit: 400_000 }),
      metrics({ since: now() - 86_400, step: 3600, limit: 400_000 }),
    ]);
    const h: History = { trend: trendOf(month, all), health: healthOf(month, nodes), hours: hoursOf(day, nodes.length), nodes: seriesOf(month, all) };
    kept = { sig, at: Date.now(), h };
    return h;
  }, 60_000);
  return { history: got.data ?? kept?.h ?? null, error: got.error };
}
/** What the audit log says happened on each of the last 30 days, as far as it could explain missing reports. */
export function healthEvents(audit: AuditEvent[]): Record<number, AuditEvent[]> {
  const t = now(), by: Record<number, AuditEvent[]> = {};
  for (const a of audit) {
    if (!/rollout|rollback|upgrade|offline|revoke|drain|reboot/i.test(a.action)) continue;
    const d = TREND_DAYS - 1 - Math.floor((t - a.epoch_secs) / 86_400);
    if (d >= 0 && d < TREND_DAYS) (by[d] ??= []).push(a);
  }
  Object.values(by).forEach((l) => l.sort((p, q) => p.epoch_secs - q.epoch_secs));
  return by;
}

