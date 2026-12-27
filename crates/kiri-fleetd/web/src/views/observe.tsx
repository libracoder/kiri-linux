import { Fragment, useMemo, useState, type ReactNode } from "react";
import { api, enc, metrics, query } from "../api/client";
import type { AlertAnswer, Gpu, GpuAnswer, MetricPoint, SecAlert, Severity } from "../api/types";
import { Flows, nodeOptions } from "../components/Flows";
import { Icon, type IconName } from "../components/icons";
import { NodeLink } from "../components/node";
import { Banner, Btn, Callout, Check, cx, Empty, IconBtn, Link, Meter, Mono, Muted, opts, Pager, Row, Search, Seg, Select, St, Sub, Table, Tabs, usePaged } from "../components/ui";
import { level, machineOf } from "../lib/fleet";
import { fmtAgo, fmtClock, fmtDay, fmtTime, now, plural, sum } from "../lib/format";
import { hostSeries, type HostSeries, type Line } from "../lib/hostSeries";
import { fleetNeeds } from "../lib/needs";
import { getRoute, go, navigate, openDrawer, setQuery, useRoute } from "../state/router";
import { change, refresh, useStore } from "../state/store";
import { useApi, useLoad } from "../state/useApi";

export const Sev = ({ s }: { s: Severity }) => <span className={`sev sev-${s || "info"}`}>{s || "info"}</span>;
const ACT: Record<string, [string, IconName, string]> = { killed: ["act-killed", "xCircle", "The process was killed"], blocked: ["act-blocked", "prohibit", "The call was refused and the process kept running"], alerted: ["act-alerted", "bell", "Nothing was stopped, an alert was raised"] };
const Act = ({ a }: { a: string }) => { const [c, i, t] = ACT[a.toLowerCase()] ?? ACT.alerted!; return <span className={`act-pill ${c}`} title={t}><Icon n={i} />{a}</span>; };

export function Observe() {
  const { obs: o, prefs } = useStore(), { tab, q } = useRoute(), node = q.node ?? "", keep = (t: string): void => go("observe", { tab: t, q: node ? { node } : {} });
  const tile = (t: string, label: string, big: ReactNode, small: ReactNode): ReactNode => <button type="button" className="card stat go-tile" key={t} onClick={() => keep(t)}><span className="go-arr"><Icon n="right" /></span><small>{label}</small><b>{big}</b><i>{small}</i></button>;
  return (
    <section className="page on" id="p-observe">
      {o && <div className="grid g4" id="obs-kpis">
        {tile("metrics", "Nodes reporting", <>{o.ebpf_active_machines} <em>/ {o.total_machines}</em></>, `${o.enforcing_machines} enforcing the syscall guard`)}{tile("flows", "Active flows", o.active_flows, o.dropped_packets ? <span className="t-crit">{o.dropped_packets.toLocaleString("en-US")} dropped packets</span> : "0 dropped packets")}
        {tile("gpus", "GPUs", o.total_gpus, o.total_gpus ? `${o.total_gpu_power_watts.toFixed(0)} W${o.avg_gpu_temp_celsius === null ? "" : `, ${o.avg_gpu_temp_celsius.toFixed(0)}°C on average`}` : "No GPUs reported")}{tile("alerts", "Runtime alerts", <>{o.open_alerts} <em>open</em></>, `${o.critical_alerts} critical, ${o.high_alerts} high, ${o.total_blocked_anomalies} blocked`)}</div>}
      <Tabs label="Observability sections" at={tab} onPick={keep} items={[{ id: "metrics", label: "Metrics" }, { id: "flows", label: "Network flows", n: o?.active_flows }, { id: "alerts", label: "Runtime alerts", n: o?.open_alerts, tone: o?.open_alerts ? "bad" : "" }, { id: "rules", label: "Security rules" }, { id: "gpus", label: "GPUs", n: o?.total_gpus }]}
        end={<span className="end" id="obs-acts"><span className="muted" style={{ fontSize: 12.5 }}>{prefs.poll < 0 ? "Paused" : "Live"}</span><Btn small icon="refresh" onClick={() => void refresh()}>Refresh</Btn></span>} />
      {tab === "flows" ? <Flows q={q} /> : tab === "alerts" ? <Alerts q={q} /> : tab === "rules" ? <Rules /> : tab === "gpus" ? <Gpus q={q} /> : <Metrics q={q} />}
    </section>
  );
}
const NodePick = ({ q, label }: { q: Record<string, string>; label: string }) => <Select label={label} value={q.node ?? ""} onChange={(v) => setQuery({ node: v })} options={nodeOptions()} />;

/* ---- Host metrics: one time range for all four charts, real axes, a shared crosshair, and any chart opens large ---- */
const RANGES = [["1h", 3600], ["6h", 21_600], ["24h", 86_400], ["7d", 604_800], ["30d", 2_592_000]] as const;
interface Chart { k: Line; name: string; note: string; color: string; pct?: boolean; fmt: (v: number) => string }
const CHARTS: Chart[] = [
  { k: "load", name: "Load average, 1 min", note: "Mean across the nodes shown", color: "var(--s1)", fmt: (v) => v.toFixed(2) }, { k: "mem", name: "Memory in use", note: "Of all memory on the nodes shown", color: "var(--c2)", pct: true, fmt: (v) => `${v.toFixed(1)}%` },
  { k: "flows", name: "Active flows", note: "Added up across the nodes shown", color: "var(--s2)", fmt: (v) => String(Math.round(v)) }, { k: "drops", name: "Dropped packets and blocks", note: "Added up across the nodes shown", color: "var(--crit)", fmt: (v) => String(Math.round(v)) },
];
const nice = (v: number): number => { if (!(v > 0)) return 1; const p = 10 ** Math.floor(Math.log10(v)), f = v / p; return (f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10) * p; };
function HostChart({ c, s, at, onAt, big, onBig }: { c: Chart; s: HostSeries; at: number | null; onAt: (i: number | null) => void; big: boolean; onBig: () => void }) {
  const v = s.v[c.k], n = v.length, known = v.filter((x) => x !== null), last = known[known.length - 1] ?? null, cur = at === null ? null : v[at] ?? null;
  // The axis fits the line, as a monitoring tool does: a fleet that sits at 50% all day still shows its ups and downs.
  const min = known.length ? Math.min(...known) : 0, max = known.length ? Math.max(...known) : 1, pad = Math.max((max - min) * 0.18, max === min && max >= 5 ? Math.ceil(max * 0.1) : max * 0.01, 1e-6), tick = max > 0 ? nice((max - min + 2 * pad) / 4) : 1, ints = !c.pct && known.length > 0 && known.every(Number.isInteger);
  const lo0 = Math.max(0, Math.floor((min - pad) / tick) * tick), hi0 = Math.max(lo0 + tick, c.pct ? Math.min(100, Math.ceil((max + pad) / tick) * tick) : Math.ceil((max + pad) / tick) * tick), lo = ints ? Math.floor(lo0) : lo0, hi = ints ? lo + Math.max(4, Math.ceil((hi0 - lo) / 4) * 4) : hi0;
  const x = (i: number): number => ((i + 0.5) / n) * 100, y = (q: number): number => 100 - Math.max(0, Math.min(100, ((q - lo) / (hi - lo)) * 100));
  // Neighbouring samples are joined; a hole longer than four steps stays a hole.
  const runs: number[][] = [];
  v.forEach((q, i) => { if (q === null) return; const r = runs[runs.length - 1]; if (r && i - r[r.length - 1]! <= 4) r.push(i); else runs.push([i]); });
  const path = (r: number[]): string => r.map((i, j) => `${j ? "L" : "M"}${x(i).toFixed(2)} ${y(v[i]!).toFixed(2)}`).join(""), fill = runs.filter((r) => r.length > 1).map((r) => `${path(r)}L${x(r[r.length - 1]!).toFixed(2)} 100L${x(r[0]!).toFixed(2)} 100Z`).join("");
  const color = c.k === "drops" && !known.some((q) => q > 0) ? "var(--fg-faint)" : c.color, avg = known.length ? sum(known, (q) => q) / known.length : 0, edge = at !== null && cur !== null ? at : v.lastIndexOf(last), many = s.nodes > 1 ? { lo: s.lo[c.k]?.[edge], hi: s.hi[c.k]?.[edge] } : null, stat = (k: string, q: number): ReactNode => <span>{k}<b>{c.fmt(q)}</b></span>;
  const label = (f: number): string => (lo + (hi - lo) * f).toFixed(ints || tick >= 2 ? 0 : tick >= 0.2 ? 1 : 2) + (c.pct ? "%" : ""), when = (f: number): string => { const e = s.start + s.span * f; return s.span <= 86_400 ? fmtTime(e) : fmtDay(e); };
  return (
    <div className={cx("spark-card oc", big && "big")}><div className="spark-head"><small title={c.note}>{c.name}</small><b>{cur !== null ? c.fmt(cur) : last !== null ? c.fmt(last) : "n/a"}</b><IconBtn icon={big ? "collapse" : "expand"} label={big ? "Back to the small charts" : `Open ${c.name} large`} onClick={onBig} /></div>
      {big && last !== null && <div className="oc-stats">{stat("Min", min)}{stat("Average", avg)}{stat("Max", max)}{stat("Latest", last)}{many?.hi != null && stat("Busiest node", many.hi)}{many?.lo != null && stat("Quietest node", many.lo)}<span>{c.note}</span></div>}
      <div className="oc-plot" onPointerMove={(e) => { const r = e.currentTarget.getBoundingClientRect(); onAt(Math.max(0, Math.min(n - 1, Math.floor(((e.clientX - r.left) / r.width) * n)))); }}>
        {(big ? [1, 0.75, 0.5, 0.25, 0] : [1, 0.5, 0]).map((f) => <Fragment key={f}><hr style={{ top: `${(1 - f) * 100}%` }} />{(big || f !== 0.5) && <span className="y" style={{ top: `${(1 - f) * 100}%`, position: "absolute" }}>{label(f)}</span>}</Fragment>)}
        {known.length ? <svg viewBox="0 0 100 100" preserveAspectRatio="none" role="img" aria-label={`${c.name}: average ${c.fmt(avg)}, highest ${c.fmt(max)}`}><path d={fill} fill={color} opacity="0.1" /><path d={runs.map(path).join("")} fill="none" stroke={color} strokeWidth="1.6" strokeLinejoin="round" strokeLinecap="round" vectorEffect="non-scaling-stroke" /></svg> : <span className="none">No samples in this range</span>}
        {at !== null && cur !== null && <><i className="cur" style={{ left: `${x(at)}%` }} /><i className="dot" style={{ left: `${x(at)}%`, top: `${y(cur)}%`, background: color }} /></>}
        {(big ? [0, 0.25, 0.5, 0.75, 1] : [0, 0.5, 1]).map((f) => <span key={f} className="x" style={f === 1 ? { right: 0 } : { left: `${f * 100}%`, transform: f ? "translateX(-50%)" : undefined }}>{when(f)}</span>)}</div>
      {!big && last !== null && <div className="spark-foot"><span>avg {c.fmt(avg)}</span><span>max {c.fmt(max)}</span></div>}</div>
  );
}
function Metrics({ q }: { q: Record<string, string> }) {
  const span = RANGES.find((r) => r[0] === q.range)?.[1] ?? 3600, [at, setAt] = useState<number | null>(null), [big, setBig] = useState<Line | "">(""), node = q.node ?? "";
  const { data, error } = useLoad(`${node}|${span}`, () => metrics({ machine: node || undefined, since: now() - span, step: span > 86_400 ? Math.round(span / 96) : undefined }), span > 21_600 ? 30_000 : 4000), s = useMemo(() => (data ? hostSeries(data, span) : null), [data, span]);
  const latest = useMemo(() => { const m = new Map<string, MetricPoint>(); (data ?? []).forEach((p) => { if ((m.get(p.machine_id)?.epoch_secs ?? 0) <= p.epoch_secs) m.set(p.machine_id, p); }); return [...m.values()]; }, [data]), cpu = (p: MetricPoint): number | null => { const c = machineOf(p.machine_id)?.cpu_cores; return c ? Math.min(100, (p.load_1m / c) * 100) : null; }, mem = (p: MetricPoint): number => (p.mem_total_kib ? (p.mem_used_kib / p.mem_total_kib) * 100 : 0);
  const rows = node ? [...(data ?? [])].sort((a, b) => b.epoch_secs - a.epoch_secs).slice(0, 12) : [...latest].sort((a, b) => (cpu(b) ?? 0) - (cpu(a) ?? 0)).slice(0, 10), t = s && at !== null ? s.start + (at + 0.5) * s.step : null, every = s ? (s.step < 90 ? `${Math.round(s.step)} seconds` : s.step < 5400 ? `${Math.round(s.step / 60)} minutes` : `${+(s.step / 3600).toFixed(1)} hours`) : "", end = s ? s.start + s.span : 0;
  return (
    <><div className="card"><div className="card-h"><h3>Host metrics</h3><span id="obs-when">{t ? `${fmtDay(t)}, ${fmtTime(t)}` : s && (span <= 86_400 ? `${fmtDay(s.start)}, ${fmtTime(s.start)} to ${fmtDay(s.start) === fmtDay(end) ? "" : `${fmtDay(end)}, `}${fmtTime(end)}` : `${fmtDay(s.start)} to ${fmtDay(end)}`)}</span><span className="fv-end"><span id="obs-step">{s && s.samples > 0 && `Each point averages ${every} across ${plural(s.nodes, "node")}`}</span><NodePick q={q} label="Show metrics for" /><Seg label="Time range" at={q.range ?? "1h"} onPick={(r) => setQuery({ range: r === "1h" ? "" : r })} items={RANGES.map(([id]) => ({ id: id as string, label: id }))} /></span></div></div>
      {error && !data && <Banner title="Could not load the metrics">{error}</Banner>}
      <div className={cx("spark-grid", big && "has-big")} id="obs-metrics-sparks" onPointerLeave={() => setAt(null)}>{s ? CHARTS.map((c) => <HostChart key={c.k} c={c} s={s} at={at} onAt={setAt} big={big === c.k} onBig={() => setBig(big === c.k ? "" : c.k)} />) : <div className="spark-card muted">{error ? "No metrics" : "Loading host metrics"}</div>}</div>
      <div className="card"><div className="card-h"><h3>{node ? "Latest samples" : "Busiest nodes right now"}</h3><span>{node ? `Newest ${rows.length} of ${data?.length ?? 0} samples` : <>Top {rows.length} of {latest.length} by CPU load · <Link onClick={() => go("machines")}>All nodes</Link></>}</span></div>
        <Table cols={["Node", "CPU load", "Memory", "~Flows", "~Dropped", "~Blocked", "~eBPF", "~Read at"]} empty={data ? "No samples in this range yet. Nodes send one about every 30 seconds." : "Loading samples..."}>{rows.map((p) => { const c = cpu(p); return <Row key={p.machine_id + p.epoch_secs} onOpen={() => openDrawer("node", p.machine_id)}><td><b>{p.hostname || p.machine_id}</b></td><td title={`Load ${p.load_1m.toFixed(2)}`}>{c === null ? <Mono>{p.load_1m.toFixed(2)}</Mono> : <Meter value={c} />}</td><td><Meter value={mem(p)} /></td><td className="lo mono">{p.active_flows}</td><td className={cx("lo mono", p.dropped_packets > 0 && "t-crit")}>{p.dropped_packets}</td><td className="lo mono">{p.sec_enforced_blocks ?? 0}</td><td className="lo">{p.ebpf_active ? <St tone="ok">Active</St> : <St tone="off">Fallback</St>}</td><td className="lo muted nw">{fmtClock(p.epoch_secs)}</td></Row>; })}</Table></div></>
  );
}

/* ---- Runtime alerts ---- */
function Alerts({ q }: { q: Record<string, string> }) {
  const { data, error, reload } = useApi<AlertAnswer>(`/api/v1/observe/alerts${query({ machine: q.node, severity: q.severity, rule: q.rule, unacked: q.open === "1", limit: 200 })}`, 4000), rows = data?.alerts ?? [];
  const fleetIssues = fleetNeeds().filter((n) => n.icon !== "access" && n.tone !== "done");
  const [allIssues, setAllIssues] = useState(false);
  const [per, setPer] = useState(15);
  const { page, setPage, shown } = usePaged(rows, per, `${q.node ?? ""}|${q.severity ?? ""}|${q.rule ?? ""}|${q.open ?? ""}|${per}`);
  const ack = async (a: SecAlert): Promise<void> => { if (await change("Acknowledge", () => api("POST", `/api/v1/observe/alerts/${enc(a.id)}/ack`), () => `${a.rule_id} on ${a.hostname} acknowledged`)) reload(); };
  return (
    <>
      {fleetIssues.length > 0 && (
        <div className="card">
          <div className="card-h">
            <span className="bn-h">
              <h3>Fleet issues</h3>
              <span className="bn-cnt">{fleetIssues.length > 2 && !allIssues ? `Showing 2 of ${fleetIssues.length}` : `${plural(fleetIssues.length, "item")} needing attention`}</span>
            </span>
            {fleetIssues.length > 2 && (
              <button type="button" className="bn-toggle" aria-expanded={allIssues} onClick={() => setAllIssues(!allIssues)}>
                {allIssues ? "Show top 2" : `Show all ${fleetIssues.length}`}
              </button>
            )}
          </div>
          <div className="card-b"><div className="bn-grid">{(allIssues ? fleetIssues : fleetIssues.slice(0, 2)).map((n) => <Callout key={n.title} tone={n.tone} icon={n.icon} title={n.title} text={n.text} action={n.action} onClick={n.run} />)}</div></div>
        </div>
      )}
      <div className="card"><div className="card-h"><h3>What the guard caught</h3><span>{data && `${data.total_open} open · ${data.total_blocked} blocked · ${rows.length} shown`}</span></div>
        <div className="toolbar"><NodePick q={q} label="Filter alerts by node" /><Select label="Filter alerts by severity" value={q.severity ?? ""} onChange={(v) => setQuery({ severity: v })} options={opts(["", "All severities"], ["critical", "Critical"], ["high", "High"], ["medium", "Medium"], ["low", "Low"])} /><Search value={q.rule ?? ""} onChange={(v) => setQuery({ rule: v })} placeholder="Filter by rule" label="Filter by rule" /><Check checked={q.open === "1"} onChange={(v) => setQuery({ open: v ? "1" : "" })}>Unacknowledged only</Check></div>
        <Table cols={["Severity", "~Action", "Rule", "~Node", "~Process", "What happened", "~When", { label: "", right: true }]} empty={error ? `Could not load alerts: ${error}` : data ? "No alerts match this filter." : "Loading runtime security alerts..."}>{shown.map((a) => (
          <tr key={a.id}><td><Sev s={a.severity} /></td><td className="lo"><Act a={a.action} /></td><td><b className="mono nw">{a.rule_id}</b><Sub>{a.syscall}</Sub></td><td className="lo"><NodeLink id={a.machine_id} name={a.hostname} />{a.container_id && <Sub className="mono">{a.container_id.slice(0, 18)}</Sub>}</td><td className="lo"><b>{a.comm}</b> <Muted>pid {a.pid}, uid {a.uid}</Muted>{(a.cmdline || a.exe) && <span className="muted mono cmd-cell" style={{ fontSize: 12 }} title={a.cmdline || a.exe}>{a.cmdline || a.exe}</span>}</td><td>{a.detail}{a.target_path && <Sub className="mono wrap">{a.target_path}</Sub>}</td><td className="lo muted nw" title={new Date(a.epoch_secs * 1000).toLocaleString()}>{fmtAgo(a.epoch_secs)}</td><td className="r">{a.acknowledged ? <span className="tag">Acknowledged</span> : <Btn small edit icon="check" onClick={() => void ack(a)}>Acknowledge</Btn>}</td></tr>))}</Table>
        <div className="pgfoot"><Select value={String(per)} onChange={(v) => setPer(Number(v))} label="Alerts per page" options={opts(["15", "15 per page"], ["25", "25 per page"], ["50", "50 per page"], ["100", "100 per page"])} /><Pager page={page} per={per} total={rows.length} noun="alerts" onPage={setPage} /></div></div>
    </>
  );
}

/* ---- The rules built into Kiri Linux. Each node's config says whether they alert or block ---- */
const RULES: [string, Severity, string, string][] = [
  ["KIRI-SEC-001", "critical", "execve", "An interactive shell starts inside a container"], ["KIRI-SEC-002", "critical", "openat", "A process other than PID 1 opens a credential or kernel memory file"], ["KIRI-SEC-003", "critical", "finit_module", "A process other than PID 1 runs a kernel module tool"], ["KIRI-SEC-004", "high", "ptrace", "A debugger or memory injection attaches to a process"],
  ["KIRI-SEC-005", "high", "execve", "A command matches a cryptominer or reverse shell"], ["KIRI-SEC-006", "medium", "connect", "A container connects to a high-risk port or the cloud metadata address"], ["KIRI-SEC-007", "high", "setuid", "A container process holds CAP_SYS_ADMIN or CAP_SYS_PTRACE"],
];
function Rules() {
  const { obs } = useStore(), { data } = useApi<AlertAnswer>("/api/v1/observe/alerts?limit=1000", 15_000), hits = (id: string): number | null => data && data.alerts.filter((a) => a.rule_id === id).length;
  return (
    <div className="card"><div className="card-h"><h3>Syscall guard</h3><span>{plural(RULES.length, "rule")} built into Kiri Linux{obs ? `, enforced on ${obs.enforcing_machines} of ${plural(obs.total_machines, "node")}` : ""}</span></div><div className="pane-h"><span>A node either records what a rule catches or stops it too. That choice, and any rules of your own, sit in the node's config under <Mono>[observe.runtime_security]</Mono>.</span></div>
      <Table cols={["Rule", "Severity", "~Watches", "When it fires", "Alerts"]}>{RULES.map(([id, s, call, what]) => { const n = hits(id); return <tr key={id}><td><b className="mono nw">{id}</b></td><td><Sev s={s} /></td><td className="lo"><span className="tag mono">{call}</span></td><td>{what}</td><td className="mono">{n === null ? "" : n ? <Link onClick={() => go("observe", { tab: "alerts", q: { rule: id } })}>{n}</Link> : "0"}</td></tr>; })}</Table></div>
  );
}

/* ---- GPUs ---- */
const share = (a: number | null, b: number | null): number | null => (a === null || !b ? null : Math.min(100, (a / b) * 100)), heat = (t: number | null): string => (t === null ? "therm-off" : t >= 85 ? "therm-bad" : t >= 70 ? "therm-warn" : "therm-ok");
const Heat = ({ g }: { g: Gpu }) => <span className={`therm-pill ${heat(g.temp_celsius)}`}>{g.temp_celsius === null ? "n/a" : `${g.temp_celsius.toFixed(0)}°C`}</span>;
const amount = (a: number | null, b: number | null, unit: string, d = 0): string => (a === null ? "n/a" : `${a.toLocaleString("en-US", { maximumFractionDigits: d })}${b ? ` / ${b.toLocaleString("en-US", { maximumFractionDigits: 0 })}` : ""} ${unit}`);
function Gpus({ q }: { q: Record<string, string> }) {
  const { data, error } = useApi<GpuAnswer>(`/api/v1/observe/gpus${query({ machine: q.node })}`, 4000), g = data?.gpus ?? [], table = q.view !== "cards", watts = sum(g, (x) => x.power_watts ?? 0), bar = (v: number | null): ReactNode => (v === null ? <Muted>n/a</Muted> : <Meter value={v} />);
  const row = (label: string, text: string, v: number | null): ReactNode => <div className="gc-m"><div><span>{label}</span><b>{text}</b></div><div className={cx("bar", level(v ?? 0))}><i style={{ width: `${v ?? 0}%` }} /></div></div>;
  return (
    <><div className="card"><div className="toolbar" style={{ borderBottom: 0 }}><NodePick q={q} label="Show GPUs on" /><span className="meta">{g.length ? `${plural(g.length, "GPU")} · ${watts.toFixed(0)} W total` : "0 GPUs"}</span><Seg label="View" at={table ? "table" : "cards"} onPick={(v) => navigate({ ...getRoute(), q: { ...q, view: v === "table" ? "" : v } }, true)} items={[{ id: "table", label: "Table", icon: "table" }, { id: "cards", label: "Cards", icon: "grid" }]} /></div></div>
      {!g.length ? <div className="card">{data ? <Empty icon="gpu" title={q.node ? "No GPU on this node" : "No GPUs reported yet"} text="Nodes with an NVIDIA, AMD or Intel card send its power, heat and memory on their own."/> : <div className="card-b muted">{error ? `Could not load GPUs: ${error}` : "Loading GPU telemetry..."}</div>}</div>
        : table ? <div className="card"><Table cols={["GPU", "Node", "~Driver", "Temperature", "~Power", "VRAM", "Compute", "~Fan"]}>{g.map((x) => <Row key={x.machine_id + x.bdf} onOpen={() => openDrawer("node", x.machine_id, "network")}><td><b>{x.model}</b><Sub className="mono">{x.bdf}</Sub></td><td>{x.hostname}</td><td className="lo"><span className="tag">{x.driver || "unbound"}</span></td><td><Heat g={x} /></td><td className="lo">{bar(share(x.power_watts, x.power_limit_watts))}<Sub className="mono">{amount(x.power_watts, x.power_limit_watts, "W")}</Sub></td><td>{bar(share(x.vram_used_mib, x.vram_total_mib))}<Sub className="mono">{amount(x.vram_used_mib, x.vram_total_mib, "MiB")}</Sub></td><td>{bar(x.utilization_pct)}</td><td className="lo mono">{x.fan_pct === null ? <Muted>n/a</Muted> : `${x.fan_pct}%`}</td></Row>)}</Table></div>
          : <div className="gcards">{g.map((x) => <article className="gcard" key={x.machine_id + x.bdf} tabIndex={0} title={`Open ${x.hostname}`} onClick={() => openDrawer("node", x.machine_id, "network")} onKeyDown={(e) => { if (e.key === "Enter") openDrawer("node", x.machine_id, "network"); }}><header><span className="gc-ic"><Icon n="gpu" /></span><div><b>{x.model}</b><small>{x.hostname} · <span className="mono">{x.bdf}</span></small></div><Heat g={x} /></header>
            <div className="gc-big"><b>{x.utilization_pct === null ? "n/a" : <>{Math.round(x.utilization_pct)}<i>%</i></>}</b><span>compute in use</span><div className={cx("bar", level(x.utilization_pct ?? 0))}><i style={{ width: `${x.utilization_pct ?? 0}%` }} /></div></div>{row("VRAM", amount(x.vram_used_mib, x.vram_total_mib, "MiB"), share(x.vram_used_mib, x.vram_total_mib))}{row("Power", amount(x.power_watts, x.power_limit_watts, "W"), share(x.power_watts, x.power_limit_watts))}<footer><span className="tag">{x.vendor}</span><span className="tag" title="Driver">{x.driver || "unbound"}</span><span className="gc-fan">{x.fan_pct === null ? "No fan reading" : `Fan ${x.fan_pct}%`}</span></footer></article>)}</div>}</>
  );
}
