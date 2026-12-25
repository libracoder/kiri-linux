import { useEffect, useRef, useState, type ReactNode } from "react";
import type { AuditEvent, Machine } from "../api/types";
import { RackArt, RigArt, linkUp } from "../components/hardware";
import { Icon, type IconName } from "../components/icons";
import { Blade, bladeScale, FirstNode, Traffic } from "../components/node";
import { Callout, cx, IconBtn, Link, Mono, Muted, NodeState, Seg, Table, Tabs, Two } from "../components/ui";
import { capacity, controlPlane, cpuPct, isUp, machineOf, memPct, meshRate, online, plainCtrs, rackFrames, rackGroups, realNodes, signedBoot, stateTone, tele, tempOf, vmsOn } from "../lib/fleet";
import { fmtAgo, fmtBytes, fmtClock, fmtDay, fmtGb, fmtMs, fmtRate, fmtTime, fmtUptime, mean, now, plural, shortImage, sum } from "../lib/format";
import { fleetNeeds } from "../lib/needs";
import { healthEvents, TREND_DAYS, useHistory, type History, type Trend } from "../lib/series";
import type { RackFinish } from "../state/prefs";
import { getRoute, go, navigate, openDrawer, setQuery, useRoute } from "../state/router";
import { S, setRackFinish, useStore, watchNode } from "../state/store";

export function Overview() {
  const s = useStore(), { tab, q } = useRoute(), { history, error } = useHistory(), nodes = realNodes(), sel = nodes.find((m) => m.id === q.sel), [all, setAll] = useState(false), needs = fleetNeeds();
  const rough = nodes.filter((m) => stateTone(m) !== "ok"), side = useRef<HTMLElement>(null);
  const pick = (id: string): void => {
    const next = getRoute().q.sel === id ? "" : id;
    setQuery({ sel: next });
    if (next && matchMedia("(max-width:940px)").matches) side.current?.scrollIntoView({ block: "start" });
  };
  return (
    <section className="page on" id="p-home">
      <div className="cockpit">
        <div className="ck-main">
          {nodes.length > 0 && <Kpis nodes={nodes} />}
          {needs.length > 0 && (
            <div className={cx("needs", needs.length > 1 && !all && "stacked")} role="group" aria-label="Needs attention">
              {needs.length > 1 && !all ? (
                <>
                  <div className={cx("bn-deck", needs.length > 2 && "has3")}>
                    <Callout key={needs[0]!.title} tone={needs[0]!.tone} icon={needs[0]!.icon} title={needs[0]!.title} text={needs[0]!.text} action={needs[0]!.action} onClick={needs[0]!.run} />
                    <button type="button" className={cx("bn-peek", "p1", needs[1]!.tone)} aria-label={`Expand ${needs.length} notifications`} onClick={() => setAll(true)} />
                    {needs.length > 2 && <button type="button" className={cx("bn-peek", "p2", needs[2]!.tone)} aria-label={`Expand ${needs.length} notifications`} onClick={() => setAll(true)} />}
                  </div>
                  <div className="bn-bar">
                    <span className="bn-cnt">1 of {needs.length} notifications</span>
                    <button type="button" className="bn-toggle" aria-expanded={false} onClick={() => setAll(true)}>Show all {needs.length}<Icon n="down" /></button>
                  </div>
                </>
              ) : (
                <>
                  {needs.length > 1 && (
                    <div className="bn-bar">
                      <span className="bn-cnt">{needs.length} notifications</span>
                      <button type="button" className="bn-toggle" aria-expanded={true} onClick={() => setAll(false)}>Collapse<Icon n="up" /></button>
                    </div>
                  )}
                  {needs.map((n) => <Callout key={n.title} tone={n.tone} icon={n.icon} title={n.title} text={n.text} action={n.action} onClick={n.run} />)}
                </>
              )}
            </div>
          )}
          <Health history={history} error={error} audit={s.audit} />
          <section className="hv" aria-label="Fleet details">
            <div id="tabs-home"><Tabs label="Fleet details" at={tab} onPick={(t) => navigate({ ...getRoute(), tab: t })} items={[{ id: "look", label: "Nodes", n: rough.length || null, tone: rough.some((m) => stateTone(m) === "bad") ? "bad" : "warn" }, { id: "capacity", label: "Capacity" }, { id: "usage", label: "Usage" }, { id: "activity", label: "Activity" }]} /></div>
            <div className="hv-box">
              {tab === "look" && <Look nodes={nodes} rough={rough} history={history} sel={sel?.id ?? null} onPick={pick} />}
              {tab === "capacity" && (nodes.length ? <div className="ck-2"><Allocation nodes={nodes} /><Allocation nodes={nodes} disk /></div> : <Muted>Capacity shows once a node has joined.</Muted>)}
              {tab === "usage" && <section id="home-usage" aria-label="Usage history"><UsageChart trend={history?.trend ?? null} error={error} /></section>}
              {tab === "activity" && <Activity />}
            </div>
          </section>
        </div>
        <aside className="insp" id="inspector" ref={side} aria-label="Fleet and hardware inspector">{sel ? <Inspector m={sel} history={history} /> : <FleetPanel history={history} onPick={pick} />}</aside>
      </div>
    </section>
  );
}

/* The fleet in one line of figures. */
function Kpis({ nodes }: { nodes: Machine[] }) {
  const s = useStore(), c = capacity(nodes), alerts = s.obs?.open_alerts ?? 0, vms = s.vms.filter((v) => !v.isTemplate), up = vms.filter((v) => v.status === "running").length, pods = sum(nodes, (m) => m.containers.filter((x) => x.pod || x.namespace).length), plain = plainCtrs().length, crit = s.obs?.critical_alerts ?? 0;
  const pct = (v: number | null): string => (v === null ? "n/a" : `${Math.round(v)}%`);
  const items: [string, ReactNode, string, () => void, boolean?, string?][] = [
    ["Nodes up", <>{c.up}<small>/{nodes.length}</small></>, nodes.length === c.up ? "All reporting" : `${nodes.length - c.up} not reporting`, () => go("machines"), c.up < nodes.length],
    ["CPU", pct(c.cpu), `${Math.round(c.coresUsed)} of ${c.cores} cores`, () => go("home", { tab: "usage" })],
    ["Memory", pct(c.mem), `${fmtGb(c.memUsed / 1_048_576)} of ${fmtGb(c.memTotal / 1_048_576)}`, () => go("home", { tab: "usage" })],
    ["Workloads", String(pods + plain + up), pods ? `${pods} in Kubernetes` : `${plural(plain, "container")}, ${plural(up, "VM")}`, () => go("ctrs"), false, `${plural(pods, "pod")}, ${plural(plain, "container")}, ${plural(up, "running VM")}`],
    ["Open alerts", String(alerts), alerts ? `${crit} critical` : "Nothing to review", () => go("observe", { tab: "alerts" }), alerts > 0],
  ];
  return <div className="kpis" role="group" aria-label="Fleet at a glance">{items.map(([k, v, note, run, hot, tip]) => <button type="button" key={k} title={tip} className={hot ? "hot" : ""} onClick={run}><span>{k}</span><b>{v}</b><small>{note}</small></button>)}</div>;
}

/* ---- Fleet health: one bar a day, a dot over the days something happened ---- */
function Health({ history, error, audit }: { history: History | null; error: string; audit: AuditEvent[] }) {
  const [at, setAt] = useState<number | null>(null), box = useRef<HTMLDivElement>(null), bars = useRef<HTMLDivElement>(null);
  const H = history?.health, days = H?.days ?? Array.from({ length: TREND_DAYS }, () => ({ share: null, missed: 0, ids: [] as string[], nodes: 0, mid: now() })), ev = H ? healthEvents(audit) : {};
  const full = (v: number): boolean => v >= 0.9995, pc = (v: number | null): string => (v === null ? "n/a" : `${full(v) ? "100" : (v * 100).toFixed(v >= 0.99 ? 2 : 1)}%`), tone = (v: number | null): string => (v === null ? "none" : full(v) ? "ok" : v >= 0.97 ? "warn" : "bad");
  const any = days.some((d) => d.share !== null), rough = days.filter((d) => d.share !== null && !full(d.share)).length, when = (i: number): string => (i === TREND_DAYS - 1 ? "Today" : fmtDay(days[i]!.mid));
  const last = days.reduce((a, d, i) => (d.share !== null && !full(d.share) ? i : a), -1), d = days[last], hover = at === null ? null : days[at]!;
  const what = (i: number): string => { const l = ev[i]; return l ? `  ·  ${l.slice(0, 2).map((a) => a.detail || a.action).join("; ")}${l.length > 2 ? `, ${l.length - 2} more` : ""}` : ""; };
  const cell = at === null ? null : (bars.current?.children[at] as HTMLElement | undefined);
  const left = cell && box.current ? Math.max(8, Math.min(box.current.clientWidth - 288, cell.offsetLeft + cell.offsetWidth / 2 - 140)) : 8, names = hover?.ids.map((id) => machineOf(id)?.hostname ?? id) ?? [], happened = at === null ? undefined : ev[at];
  return (
    <section id="home-chart" aria-label="Fleet health" onPointerLeave={() => setAt(null)}>
      <div className="ck-h"><h3>Fleet health</h3><span>Nodes reporting, last 30 days</span>{any && H && <span className="end hd-sum" title="A node counts as up for a 6-hour window when it reported in it"><b className={tone(H.share)}>{pc(H.share)}</b>of node time up<span className="dt">·</span>{rough ? `${plural(rough, "day")} with trouble` : "no trouble"}</span>}</div>
      <div className="hd" ref={box}>
        <div className="hd-bars" ref={bars} role="img" aria-label={any && H ? `${pc(H.share)} of node time up over 30 days, ${plural(rough, "day")} with trouble` : "No health history yet"}>
          {days.map((x, i) => <span key={i} className={cx("d", tone(x.share), i === at && "at")} onPointerEnter={() => setAt(i)}>{ev[i] && <em />}<i>{x.ids.length > 0 && <><span>{x.ids[0]!.slice(-3)}</span>{x.ids.length > 1 && <span>+{x.ids.length - 1}</span>}</>}</i></span>)}
        </div>
        <div className="hd-x">{any && <><span>{when(0)}</span><span>{when(TREND_DAYS >> 1)}</span><span>Today</span></>}</div>
        <p className="hd-say">{error && !history ? `Could not load history: ${error}` : !history ? "Loading history" : !any ? "No reports yet. The strip fills in as nodes report." : !d ? `Every node reported in every window.${what(TREND_DAYS - 1)}` : <><b>Last trouble: {when(last)}</b>{pc(d.share)} up, {d.missed ? `${d.missed} of ${plural(d.nodes, "node")} missed reports` : `all ${plural(d.nodes, "node")} reported`}{what(last)}</>}</p>
        {hover && at !== null && <div className="hd-tip on" role="status" style={{ left }}>
          <h4>{at === TREND_DAYS - 1 ? "Today, last 24 hours" : new Date(hover.mid * 1000).toLocaleDateString("en-US", { weekday: "long", month: "short", day: "numeric" })}</h4>
          <div className={`big ${tone(hover.share)}`}>{hover.share === null ? "No reports" : `${pc(hover.share)} up`}</div>
          {hover.share === null ? <Muted>Nothing arrived from any node, so this day cannot be judged.</Muted> : <dl><dt>Nodes reporting</dt><dd>{hover.nodes - hover.missed} of {hover.nodes}</dd>{hover.missed > 0 && <><dt>Missed reports</dt><dd title={names.join(", ")}>{names.slice(0, 2).join(", ")}{names.length > 2 && ` and ${names.length - 2} more`}</dd></>}</dl>}
          {happened ? <ul>{happened.slice(0, 3).map((a, i) => <li key={i}><time>{fmtTime(a.epoch_secs)}</time><span>{a.detail || a.action}</span></li>)}{happened.length > 3 && <li><time /><Muted>{happened.length - 3} more in the audit log</Muted></li>}</ul> : hover.share !== null && !full(hover.share) && <ul><li><Muted>Nothing in the audit log explains it.</Muted></li></ul>}
        </div>}
      </div>
    </section>
  );
}

/* ---- Nodes: the ones that need a look as cards, then every node by rack ---- */
function Look({ nodes, rough, history, sel, onPick }: { nodes: Machine[]; rough: Machine[]; history: History | null; sel: string | null; onPick: (id: string) => void }) {
  const [metric, setMetric] = useState<"load" | "net">("load"), net = metric === "net", order = { bad: 0, high: 1, warn: 2, ok: 3 };
  if (!nodes.length) return <FirstNode />;
  const shown = nodes.length <= 4 ? nodes : rough.length ? [...rough].sort((a, b) => order[stateTone(a)] - order[stateTone(b)]).slice(0, 4) : [...nodes].sort((a, b) => cpuPct(b) - cpuPct(a)).slice(0, 2), max = net ? 0 : bladeScale(shown, history);
  const peakRate = Math.max(1, ...nodes.map((m) => { const w = S().wire[m.id]; const a = w?.[0], b = w?.[w.length - 1]; return a && b && b.at > a.at ? (b.rx - a.rx + b.tx - a.tx) / (b.at - a.at) : 0; }));
  return (
    <div>
      <div className="ck-h"><span>{nodes.length === shown.length ? plural(nodes.length, "node") : rough.length ? `${rough.length} of ${nodes.length} need a look` : `All ${nodes.length} are healthy, the two busiest are shown`}</span>
        <span className="end"><Seg label="Reading on the cards" at={metric} onPick={setMetric} items={[{ id: "load", label: "CPU and RAM", icon: "cpu", iconOnly: true }, { id: "net", label: "Network", icon: "net", iconOnly: true }]} /></span></div>
      <div className="rack">{shown.map((m) => <Blade key={m.id} m={m} h={history} net={net} max={max} on={m.id === sel} onPick={() => onPick(m.id)} />)}</div>
      {nodes.length > shown.length && <>
        <div className="ck-h racks-h"><h3>Every node</h3><span>By rack. The bar is {net ? "live traffic against the busiest node" : "CPU in use"}</span><span className="end"><Link onClick={() => go("machines")}>Open the list</Link></span></div>
        <div className="racks">{rackGroups(nodes).map((g) => (
          <section key={g.key} aria-label={g.rack ? `Rack ${g.rack}` : g.name || "Nodes"}><h4><b>{g.rack || g.name || "Nodes"}</b><span>{g.region}</span></h4>
            {g.nodes.map((m) => {
              const w = S().wire[m.id], a = w?.[0], b = w?.[w.length - 1], rate = a && b && b.at > a.at && online(m) ? (b.rx - a.rx + b.tx - a.tx) / (b.at - a.at) : 0, v = net ? (rate / peakRate) * 100 : cpuPct(m);
              return <button type="button" key={m.id} className={cx("u1", stateTone(m), m.id === sel && "on")} aria-pressed={m.id === sel} title={`${m.hostname}, ${m.state.replace("-", " ")}, CPU ${Math.round(cpuPct(m))}%, memory ${Math.round(memPct(m))}%`} onClick={() => onPick(m.id)}><i className={`led ${stateTone(m)}`} /><span>{m.hostname}</span><em><i style={{ width: `${v}%` }} /></em><b>{!online(m) ? "off" : net ? fmtRate(rate) : `${Math.round(v)}%`}</b></button>;
            })}</section>))}</div>
      </>}
    </div>
  );
}

/* Where memory or disk goes. VMs count what they were given; whatever else is in use belongs to containers, services and the system. */
function Allocation({ nodes, disk }: { nodes: Machine[]; disk?: boolean }) {
  const up = nodes.filter(online), from = disk ? nodes : up, ids = new Set(from.map((m) => m.id)), c = capacity(nodes), total = disk ? c.diskTotal : c.memTotal / 1_048_576, used = disk ? c.diskUsed : c.memUsed / 1_048_576;
  const vms = S().vms.filter((v) => ids.has(v.machineId) && (disk || v.status === "running")), vm = Math.min(used, sum(vms, (v) => (disk ? v.diskGb : v.memoryMb / 1024))), pods = sum(nodes, (m) => m.containers.filter((x) => x.pod || x.namespace).length);
  const pct = (v: number): number => (total ? (v / total) * 100 : 0), word = (v: number): string => { const p = pct(v); return p > 0 && p < 1 ? `${p.toFixed(1)}%` : `${Math.round(p)}%`; };
  const rows: [string, IconName, string, string, number, () => void][] = [
    ["k8s", "ctr", "Workloads and system", `${plural(pods, "pod")}, ${plural(plainCtrs().length, "plain container")}, node services and the OS`, used - vm, () => (pods ? go("clusters") : go("ctrs"))],
    ["vm", "vm", "Virtual machines", disk ? `${plural(vms.length, "disk")} at full size` : `${vms.length} running`, vm, () => go("vms")],
    ["free", "node", "Free headroom", `${plural(up.length, "node")} online`, Math.max(0, total - used), () => go("machines")],
  ];
  return (
    <div><div className="ck-h"><h3>{disk ? "Storage" : "Memory"}</h3><span>{total ? `${fmtGb(used)} of ${fmtGb(total)} in use` : "Waiting for the first report"}</span></div>
      <div className="stk" role="img" aria-label={rows.map((r) => `${r[2]} ${word(r[4])}`).join(", ")}>{rows.map((r) => r[4] > 0 && <i key={r[0]} className={`c-${r[0]}`} style={{ flex: `${pct(r[4]).toFixed(2)} 0 0` }} />)}</div>
      <div className="rows">{rows.map(([k, icon, name, note, v, run]) => <button type="button" key={k} className={`al c-${k}`} onClick={run}><i /><Icon n={icon} /><span>{name}<em>{note}</em></span><span className="bar"><i style={{ width: `${pct(v).toFixed(1)}%` }} /></span><span className="q">{fmtGb(v)}</span><span className="p">{word(v)}</span><Icon n="down" /></button>)}</div></div>
  );
}

/* ---- Usage: filled areas for CPU and memory, with the spread between the quietest and the busiest node ---- */
function UsageChart({ trend: T, error }: { trend: Trend | null; error: string }) {
  const [at, setAt] = useState<number | null>(null), plot = useRef<HTMLDivElement>(null), c = capacity(realNodes()), rows = T?.rows ?? [], row = at === null ? undefined : rows[at];
  const x = (i: number): number => ((i + 0.5) / TREND_DAYS) * 100, pct = (v: number | null | undefined): string => (v == null ? "n/a" : `${Math.round(v)}%`), drawn = rows.some((r) => r.cpu !== null || r.mem !== null), wide = rows.some((r) => r.hi !== null);
  const runs = (ok: (r: Trend["rows"][number]) => boolean): number[][] => rows.reduce<number[][]>((out, r, i) => { if (!ok(r)) out.push([]); else out[out.length - 1]!.push(i); return out; }, [[]]).filter((r) => r.length);
  const line = (run: number[], k: "cpu" | "mem"): string => run.map((i, n) => `${n ? "L" : "M"}${x(i).toFixed(2)} ${(100 - rows[i]![k]!).toFixed(2)}`).join("");
  const area = (k: "cpu" | "mem"): string => runs((r) => r[k] !== null).filter((r) => r.length > 1).map((r) => `${line(r, k)}L${x(r[r.length - 1]!).toFixed(2)} 100L${x(r[0]!).toFixed(2)} 100Z`).join("");
  const band = runs((r) => r.hi !== null).filter((r) => r.length > 1).map((r) => `M${r.map((i) => `${x(i).toFixed(2)} ${(100 - rows[i]!.hi!).toFixed(2)}`).join("L")}L${[...r].reverse().map((i) => `${x(i).toFixed(2)} ${(100 - rows[i]!.lo!).toFixed(2)}`).join("L")}Z`).join("");
  const latest = (k: "cpu" | "mem" | "hi"): number => rows.reduce((a, r, i) => (r[k] !== null ? i : a), -1), spread = row?.hi != null ? row : rows[latest("hi")], label = (t: number): string => (T?.days ? fmtDay(t) : fmtTime(t));
  const over = !T || T.days ? "last 30 days" : `last ${T.span < 5400 ? "hour" : `${Math.round(T.span / 3600)} hours`}`;
  const series = [["mem", "var(--s2)", "Memory"], ["cpu", "var(--s1)", "CPU"]] as const;
  return (
    <>
      <div className="ck-h"><h3>Usage</h3><span>{T?.days ? "Daily average" : "Average"} CPU and memory, {over}</span>
        <span className="end lg"><span title="Load against cores"><i style={{ background: "var(--s1)" }} />CPU <b>{pct(row ? row.cpu : c.cpu)}</b></span>
          {wide && spread?.hi != null && <span title="CPU on the quietest and on the busiest node, shown as the band"><i style={{ background: "var(--s1)", opacity: 0.35, borderRadius: 2 }} />Node range <b>{Math.round(spread.lo!)} to {Math.round(spread.hi)}%</b></span>}
          <span title="Memory in use"><i style={{ background: "var(--s2)" }} />Memory <b>{pct(row ? row.mem : c.mem)}</b></span><span title={c.disks ? `Disk in use now on ${plural(c.disks, "node")}` : "No node has reported its disks"}><i style={{ background: "var(--fg-faint)" }} />Storage <b>{pct(c.disk)}</b></span></span></div>
      <div className="chart" onPointerLeave={() => setAt(null)} onPointerMove={(e) => { const r = plot.current!.getBoundingClientRect(), i = Math.floor(((e.clientX - r.left) / r.width) * TREND_DAYS), v = rows[i]; setAt(v && (v.cpu !== null || v.mem !== null) ? i : null); }}>
        <time>{T && at !== null ? label(T.start + (at + 0.5) * T.step) : "Now"}</time>
        <div className="ch" ref={plot} role="img" aria-label={`CPU ${pct(c.cpu)}, memory ${pct(c.mem)} and storage ${pct(c.disk)} in use now`}>
          {[100, 50, 0].map((v) => <hr key={v} style={{ top: `${100 - v}%` }} />)}{[100, 50, 0].map((v) => <span key={v} className="y" style={{ top: `${100 - v}%` }}>{v}%</span>)}
          {drawn ? <><svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true"><defs>{series.map(([k, col]) => <linearGradient key={k} id={`tg-${k}`} x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor={col} stopOpacity={k === "cpu" ? 0.3 : 0.16} /><stop offset="100%" stopColor={col} stopOpacity=".01" /></linearGradient>)}</defs>
            {band && <path d={band} fill="var(--s1)" opacity=".12" />}
            {series.map(([k, col]) => <g key={k}><path d={area(k)} fill={`url(#tg-${k})`} /><path d={runs((r) => r[k] !== null).map((r) => line(r, k)).join("")} fill="none" stroke={col} strokeWidth="1.65" strokeLinejoin="round" strokeLinecap="round" vectorEffect="non-scaling-stroke" /></g>)}</svg>
            {at !== null && <div className="cur" style={{ left: `${x(at)}%` }} />}
            {series.map(([k, col]) => { const i = at ?? latest(k), v = rows[i]?.[k]; return v == null ? null : <i key={k} className="dot" style={{ left: `${x(i)}%`, top: `${100 - v}%`, background: col }} />; })}</> : <span className="none">{error ? `Could not load history: ${error}` : !T ? "Loading history" : "No samples yet. The chart fills in as nodes report."}</span>}
          {T && <><span className="x" style={{ left: 0 }}>{label(T.start)}</span><span className="x" style={{ left: "50%", transform: "translateX(-50%)" }}>{label(T.start + T.span / 2)}</span><span className="x" style={{ right: 0 }}>{label(T.start + T.span)}</span></>}
        </div>
      </div>
    </>
  );
}

function Where({ target: t }: { target: string }) {
  const m = S().machines.find((x) => x.id === t || x.hostname === t), vm = S().vms.find((x) => x.name === t || x.id === t);
  if (m) return <Link onClick={() => (m.state === "pending" ? go("media") : openDrawer("node", m.id))}>{m.hostname}</Link>;
  if (vm) return <Link onClick={() => openDrawer("vm", vm.id)}>{vm.name}</Link>;
  return S().clusters.some((c) => c.name === t) ? <Link onClick={() => go("cluster", { name: t })}>{t}</Link> : <>{t}</>;
}
export const actorName = (a: string): string => (a === "kiri-fleetd" ? "Controller (automatic)" : a);
function Activity() {
  const recent = [...S().audit].sort((a, b) => b.epoch_secs - a.epoch_secs).slice(0, 10);
  return (
    <section id="home-activity" aria-label="Recent activity"><div className="ck-h"><span>What changed in the fleet, newest first</span><span className="end"><Link onClick={() => go("access", { tab: "audit" })}>Open the audit log</Link></span></div>
      <div className="hv-box"><Table cols={["When", "What happened", "~Where", "~Done by"]} empty="Nothing has changed yet.">
        {recent.map((e, i) => <tr key={i}><td className="muted nw" title={fmtClock(e.epoch_secs)}>{fmtAgo(e.epoch_secs)}</td><td>{e.detail || e.action}</td><td className="lo"><Where target={e.target} /></td><td className="muted nw lo">{actorName(e.actor)}</td></tr>)}
      </Table></div></section>
  );
}

/* ---- Right panel: the whole fleet as a rack, until a node is picked ---- */
const Spec = ({ rows }: { rows: [string, ReactNode, string?][] }) => <dl className="spec">{rows.map(([k, v, tip]) => <div key={k} title={tip}><dt>{k}</dt><dd>{v}</dd></div>)}</dl>;
const NONE = <Muted>Not reported</Muted>;
function Hours({ title, tip, segs, share, note, probes }: { title: string; tip: string; segs: string[]; share: number | null; note: string; probes: { name: string; ms: number | null; icon: IconName; tip: string }[] }) {
  return (
    <div className="hl"><div><span title={tip}>{title}<b className={share === null ? "" : share > 99 ? "t-ok" : share > 90 ? "t-warn" : "t-crit"}>{share === null ? "n/a" : `${share.toFixed(2)}%`}</b></span><span>{note}</span></div>
      <div className="seg24" aria-hidden="true">{segs.map((s, i) => <i key={i} className={s} />)}</div>
      <div className="rtt">{probes.map((p) => <div key={p.name} title={p.tip}><Icon n={p.icon} /><b className={p.ms === null ? "t-off" : p.ms > 250 ? "t-crit" : p.ms > 150 ? "t-warn" : "t-ok"}>{fmtMs(p.ms)}</b><span className="rn">{p.name === "ctrl" ? "controller" : p.name}</span></div>)}</div></div>
  );
}
const FinishDots = ({ at }: { at: RackFinish }) => (
  <span className="fin" role="group" aria-label="Rack finish">{(["black", "silver"] as const).map((id) => { const name = `${id === "black" ? "Black" : "Silver"} rack`; return <button type="button" key={id} className={id} aria-label={name} title={name} aria-pressed={at === id} onClick={() => setRackFinish(id)} />; })}</span>
);
function FleetPanel({ history, onPick }: { history: History | null; onPick: (id: string) => void }) {
  const s = useStore(), nodes = realNodes(), c = capacity(nodes), frames = rackFrames(nodes), [step, setStep] = useState(0), [tab, setTab] = useState<"mesh" | "k8s">("mesh");
  const at = frames.length ? ((step % frames.length) + frames.length) % frames.length : 0, fr = frames[at], rate = meshRate(), q = controlPlane(), alerts = s.obs?.open_alerts ?? 0, latest = s.overview?.latest_image;
  // The rack turns to the next view by itself, and stops once somebody uses the arrows.
  const [auto, setAuto] = useState(true);
  useEffect(() => { if (!auto || frames.length < 2) return; const t = setInterval(() => { if (!document.hidden) setStep((v) => v + 1); }, 9000); return () => clearInterval(t); }, [auto, frames.length]);
  const members = s.machines.filter((m) => m.cluster), wk = members.filter((m) => m.role === "worker"), snap = s.audit.filter((a) => a.action.startsWith("etcd.snapshot")).reduce((a, x) => Math.max(a, x.epoch_secs), 0), vers = [...new Set(s.clusters.map((x) => x.k3s_version).filter(Boolean))];
  const quorum = q.all ? <>{q.up}/{q.all} {q.lost ? <span className="t-crit">quorum lost</span> : "voters"}</> : <Muted>No clusters</Muted>;
  const hours = history?.hours ?? [], known = hours.filter((v) => v !== null), score = mean(known), back = nodes.filter((m) => m.state === "rolled-back").length;
  // Round trips are measured by the nodes, so these are the averages of what they report, and the browser's own to the controller.
  const probe = (name: string): number | null => mean(nodes.filter(online).map((m) => tele(m)?.rttProbes.find((p) => p.name === name)?.ms).filter((v) => v != null));
  const peers = mean(nodes.filter(online).flatMap((m) => tele(m)?.rttProbes.filter((p) => p.name.startsWith("peer")).map((p) => p.ms) ?? []).filter((v) => v !== null));
  const reps = nodes.map(tele).filter((t) => !!t), signed = reps.filter((r) => signedBoot(r.tpmStatus)).length, ebpf = s.obs?.ebpf_active_machines ?? 0, standby = nodes.filter((m) => m.standby_image).length, meshed = nodes.filter((m) => m.wg_peers).length;
  const caps: [boolean, IconName, string, () => void, string][] = [
    [standby > 0, "undo", "A/B rollback", () => go("clusters", { tab: "upgrades" }), `${standby} of ${nodes.length} nodes can roll back`], [meshed > 0, "pair", "WireGuard mesh", () => go("machines"), `${plural(meshed, "node")} with mesh peers`],
    [ebpf > 0, "observe", "eBPF Observe", () => go("observe"), `${ebpf} of ${nodes.length} nodes send kernel events`], [s.vms.length > 0, "vm", "KVM / VMs", () => go("vms"), plural(s.vms.length, "virtual machine")],
    [s.clusters.some((x) => x.k3s_enabled), "kube", "Kubernetes", () => go("clusters"), plural(s.clusters.length, "cluster")], [signed > 0, "seal", "Signed boot", () => go("access", { tab: "certs" }), `TPM attested on ${signed} of ${nodes.length} nodes`],
  ];
  const tb = (kib: number): number => kib / 1_048_576;
  return (
    <div id="fp">
      <div className="hero"><RackArt nodes={fr?.nodes ?? []} picked={null} racked={!!fr?.rack} finish={s.prefs.rackFinish} onPick={onPick} />
        {fr && frames.length > 1 && <div className="rack-nav"><button type="button" aria-label="Previous group" onClick={() => { setAuto(false); setStep(at - 1); }}><Icon n="left" /></button><span>{fr.rack ? <>Rack <b>{fr.rack}</b></> : <b>{fr.name || "All nodes"}</b>}{fr.total > 8 ? ` · ${fr.from + 1}-${fr.from + fr.nodes.length} of ${fr.total}` : `${fr.region ? ` · ${fr.region}` : ""} (${fr.total})`} · {at + 1}/{frames.length}</span><button type="button" aria-label="Next group" onClick={() => { setAuto(false); setStep(at + 1); }}><Icon n="right" /></button></div>}</div>
      <div className="up">{nodes.length ? <><span title="Longest-running node">Up <b>{fmtUptime(Math.max(0, ...nodes.filter(isUp).map((m) => m.uptime_secs)))}</b></span> · {c.up}/{nodes.length} online</> : "No nodes yet"}<FinishDots at={s.prefs.rackFinish} /></div>
      <div className="four"><button type="button" onClick={() => go("machines")}><b>{c.up}/{nodes.length}</b> nodes</button><button type="button" onClick={() => go("vms")}><b>{s.vms.length}</b> {s.vms.length === 1 ? "VM" : "VMs"}</button><button type="button" onClick={() => go("clusters")}><b>{s.clusters.length}</b> {s.clusters.length === 1 ? "cluster" : "clusters"}</button><button type="button" className={alerts ? "hot" : ""} onClick={() => go("observe", { tab: "alerts" })}><b>{alerts}</b> {alerts === 1 ? "alert" : "alerts"}</button></div>
      <Two at={tab} onPick={setTab} items={[{ id: "mesh", label: "Mesh and fleet" }, { id: "k8s", label: "Kubernetes" }]} />
      <div className="two-box">
      {tab === "mesh" ? <Spec rows={[
        ["Mesh CIDR", <Mono>{s.overview?.mesh_cidr ?? "n/a"}</Mono>], ["OS image", <Mono>{shortImage(latest)}</Mono>, `${nodes.filter((m) => m.os_image === latest).length} of ${nodes.length} nodes run it`],
        ["CPU / Memory", c.memTotal ? <>{Math.round(c.cpu ?? 0)}%<i>/</i>{tb(c.memTotal) >= 1024 ? `${(tb(c.memUsed) / 1024).toFixed(1)} of ${(tb(c.memTotal) / 1024).toFixed(1)} TB` : `${tb(c.memUsed).toFixed(0)} of ${tb(c.memTotal).toFixed(0)} GB`}</> : NONE, "Load against every core that is online, and memory in use"],
        ["Temp / Power", c.temp === null && c.watts === null ? NONE : <>{c.temp === null ? "n/a" : `${Math.round(c.temp)}°C`}<i>/</i>{c.watts === null ? "n/a" : c.watts >= 1000 ? `${(c.watts / 1000).toFixed(2)} kW` : `${Math.round(c.watts)} W`}</>, `${c.tempOf}. Power is the total of the ${plural(c.wattsFrom, "node")} that report it.`],
        ["Live mesh rate", rate ? <><span className="s2"><Icon n="arrowUp" /><Mono>{fmtRate(rate.tx)}</Mono></span>&ensp;<span className="s1"><Icon n="arrowDown" /><Mono>{fmtRate(rate.rx)}</Mono></span></> : <Muted>{nodes.length ? "Measuring" : "No nodes yet"}</Muted>, "WireGuard traffic across all nodes"], ["Control-plane quorum", quorum],
      ]} /> : <Spec rows={[
        ["Clusters", s.clusters.length ? s.clusters.map((x) => x.name).join(", ") : <Muted>None yet</Muted>], ["K3s version", vers.length ? <Mono>{vers.join(", ")}</Mono> : NONE], ["Control-plane quorum", quorum], ["Workers ready", wk.length ? `${wk.filter(isUp).length}/${wk.length}` : <Muted>None</Muted>],
        ["Pods running", String(sum(members, (m) => m.containers.filter((x) => x.state === "running").length))], ["Last etcd snapshot", snap ? fmtAgo(snap) : NONE],
      ]} />}
      </div>
      <Hours title="24h mesh health" tip="Share of nodes that reported in each of the last 24 hours" segs={hours.length ? hours.map((v) => (v === null ? "" : v >= 0.999 ? "ok" : v >= 0.5 ? "warn" : "bad")) : Array<string>(24).fill("")} share={score === null ? null : score * 100} note={plural(back, "rollback")}
        probes={[{ name: "ctrl", icon: "node", ms: probe("ctrl"), tip: "Average round trip from the nodes to the controller" }, { name: "peers", icon: "pair", ms: peers, tip: "Average round trip between mesh peers" }, { name: "etcd", icon: "disk", ms: probe("etcd"), tip: "Average round trip from the nodes to etcd" }, { name: "gw", icon: "net", ms: probe("gw"), tip: "Average round trip from the nodes to their gateway" }, { name: "api", icon: "term", ms: s.demo ? null : s.apiMs, tip: s.demo ? "The sample fleet has no controller to measure" : "Round trip from this browser to the controller" }]} />
      <div className="svc-h"><h3>Kiri OS, immutable</h3><span>{caps.filter((x) => x[0]).length} of {caps.length} in use</span></div>
      <div className="svc">{caps.map(([on, icon, name, run, tip]) => <button type="button" key={name} className={on ? "" : "off"} title={tip} onClick={run}><Icon n={icon} /><span>{name}</span><i className={cx("led", on && "ok")} /></button>)}</div>
    </div>
  );
}

/* ---- Right panel: the picked node ---- */
/* Hour by hour from the node's own uptime, last heartbeat and events. An hour it says nothing about stays blank. */
function health24(m: Machine): { segs: string[]; reboots: number; pct: number | null } {
  const t = now(), seen = m.last_seen_epoch_secs, boot = seen - m.uptime_secs, since = m.recent_events.reduce((a, e) => Math.min(a, e.epoch_secs), boot);
  const logged = m.recent_events.filter((e) => t - e.epoch_secs < 86_400 && /^reboot/i.test(e.summary)).length, reboots = Math.max(logged, t - boot < 86_400 && since < boot - 60 ? 1 : 0);
  const segs = Array.from({ length: 24 }, (_, i) => { const from = t - (24 - i) * 3600, to = from + 3600; return !online(m) && to > seen + 60 ? "bad" : boot > from && boot <= to && since < boot - 60 ? "warn" : to <= since ? "" : "ok"; });
  const known = segs.filter(Boolean).length;
  return { segs, reboots, pct: known ? (segs.filter((s) => s === "ok").length / known) * 100 : null };
}
function Segments({ name, value, text }: { name: string; value: number; text: string }) {
  const on = Math.round((value / 100) * 24), p = S().prefs;
  return <div className="segbar" title={text}><span>{name}</span><span className="sg" role="img" aria-label={`${name} ${Math.round(value)} percent`}>{Array.from({ length: 24 }, (_, i) => <i key={i} className={i < on ? ((i + 1) / 24 * 100 > p.critAt ? "bad" : (i + 1) / 24 * 100 > p.warnAt ? "warn" : "on") : ""} />)}</span><b>{Math.round(value)}%</b></div>;
}
function Inspector({ m, history }: { m: Machine; history: History | null }) {
  const [tab, setTab] = useState<"hw" | "drives" | "mesh">("hw"), t = tele(m), on = online(m), nics = t?.nics ?? [], drives = t?.drives ?? [], vms = vmsOn(m.id), temp = tempOf(m), H = health24(m), gb = (k: number): number => Math.round(k / 1_048_576);
  useEffect(() => watchNode(m.id), [m.id]);
  const icon: Record<string, IconName> = { ctrl: "node", etcd: "disk", gw: "net" }, probes = t?.rttProbes.length ? t.rttProbes.slice(0, 5) : ["ctrl", "peer-1", "peer-2", "etcd", "gw"].map((name) => ({ name, ms: null, to: null }));
  const k3s = m.workloads.find((w) => w.kind === "kubernetes" || w.name.startsWith("k3s")), life = drives.map((d) => d.life).filter((v) => v !== null), worst = life.length ? Math.min(...life) : null, ebpf = !!history?.nodes.by[m.id]?.ebpf, live = vms.filter((v) => v.status === "running").length;
  const services: [IconName, string, string, string][] = [
    ["kube", k3s?.name.includes("server") ? "Kubernetes server" : "Kubernetes agent", k3s && on ? "ok" : "", k3s?.detail ?? "Not in a cluster"], ["vm", "KVM / Qemu", live && on ? "ok" : "", live ? `${plural(live, "VM")} running` : "No VMs running"],
    ["pair", "WireGuard", m.wg_peers && on ? "ok" : "", plural(m.wg_peers, "peer")], ["observe", "eBPF Probe", ebpf && on ? "ok" : "", ebpf ? "Active" : "Not reported"],
    ["disk", "NVMe SMART", worst === null || !on ? "" : worst < 10 ? "bad" : worst < 25 ? "warn" : "ok", worst === null ? "Not reported" : `Worst drive has ${worst}% life left`], ["undo", "A/B Guard", m.standby_image && on ? "ok" : "", m.standby_image ? `Can roll back to ${shortImage(m.standby_image)}` : "No standby image"],
  ];
  const days = t?.healthHistory.slice(-30) ?? [], vmMem = sum(vms.filter((v) => v.status === "running"), (v) => v.memoryMb / 1024), memT = m.mem_total_kib / 1_048_576, memU = (memT * memPct(m)) / 100, vmShare = Math.min(memU, vmMem);
  return (
    <div id="np">
      <div className="insp-h"><IconBtn icon="back" label="Back to the fleet" onClick={() => setQuery({ sel: "" })} /><h2>{m.hostname}</h2><NodeState state={m.state} /></div>
      <RigArt m={m} />
      <div className="up">{on ? `Up ${fmtUptime(m.uptime_secs)}` : m.state === "rebooting" ? "Rebooting" : `Last seen ${fmtAgo(m.last_seen_epoch_secs)}`}</div>
      <div className="four">{nics.length ? <span><b>{nics.length}</b> NIC{nics.length === 1 ? "" : "s"}</span> : <span>NICs n/a</span>}<span><b>{vms.length}</b> VM{vms.length === 1 ? "" : "s"}</span><span><b>{m.containers.length}</b> container{m.containers.length === 1 ? "" : "s"}</span><span>Slot <b>{m.active_slot}</b></span></div>
      <div className="segbars"><Segments name="CPU" value={cpuPct(m)} text={`${m.cpu_cores} cores`} /><Segments name="RAM" value={memPct(m)} text={`${gb(m.mem_total_kib)} GB fitted`} />{t?.diskTotalGb ? <Segments name="Disk" value={((t.diskUsedGb ?? 0) / t.diskTotalGb) * 100} text={`${fmtGb(t.diskUsedGb ?? 0)} of ${fmtGb(t.diskTotalGb)}`} /> : null}</div>
      <div className="two three" role="group" aria-label="Details shown">{([["hw", "Hardware"], ["drives", "Drives and NICs"], ["mesh", "Mesh"]] as const).map(([id, label]) => <button type="button" key={id} aria-pressed={tab === id} onClick={() => setTab(id)}>{label}</button>)}</div>
      {tab === "hw" && <Spec rows={[
        ["IP / Mesh", <><Mono>{m.lan_ip ?? "unknown"}</Mono><i>/</i><Mono>{m.mesh_ip}</Mono></>], ["CPU / Memory", on ? <>{Math.round(cpuPct(m))}% of {m.cpu_cores}c<i>/</i>{gb((m.mem_total_kib * memPct(m)) / 100)} of {gb(m.mem_total_kib)} GB</> : <>{m.cpu_cores} cores<i>/</i>{gb(m.mem_total_kib)} GB</>],
        ["Temp / Power", temp === null && t?.powerWatts == null ? NONE : <>{temp === null ? "n/a" : `${temp}°C`}<i>/</i>{t?.powerWatts != null && on ? `${Math.round(t.powerWatts)} W` : "n/a"}</>], ["Image / Kernel", <><Mono>{shortImage(m.os_image)}</Mono><i>/</i><Mono>{t?.kernelVersion || m.kernel_version}</Mono></>], ["Live rate", <Traffic m={m} />],
        ["Storage", t?.diskTotalGb ? <>{fmtGb(t.diskUsedGb ?? 0)} of {fmtGb(t.diskTotalGb)}<i>·</i>{plural(drives.length, "drive")}</> : NONE],
      ]} />}
      {tab === "mesh" && <Spec rows={[
        ["Mesh IP", <Mono>{m.mesh_ip}/{S().overview?.mesh_cidr.split("/")[1] ?? "16"}</Mono>], ["Endpoint", <Mono>{m.endpoint ?? "pending"}</Mono>], ["Peers", <>{m.wg_peers}<i>·</i>UDP {m.wg_listen_port}</>], ["Live rate", <Traffic m={m} />], ["Received / sent", <><Mono>{fmtBytes(m.wg_rx_bytes)}</Mono><i>/</i><Mono>{fmtBytes(m.wg_tx_bytes)}</Mono></>],
        ["Fleet config", m.applied_fleet_rev === m.desired_fleet_rev ? `Revision ${m.applied_fleet_rev}` : `Revision ${m.applied_fleet_rev}, ${m.desired_fleet_rev} on its way`],
      ]} />}
      {tab === "drives" && <Spec rows={[...nics.slice(0, 4).map((n): [string, ReactNode] => [n.name, <>{linkUp(n) ? (n.speed ? `${n.speed / 1000} Gb/s` : "Up") : <Muted>No link</Muted>}<i>·</i><Mono>{n.driver ?? "n/a"}</Mono></>]), ...drives.slice(0, 4).map((d): [string, ReactNode, string] => [d.name, <>{d.gb ? fmtGb(d.gb) : "n/a"}<i>·</i>{d.temp === null ? "n/a" : <span className={d.temp >= 70 ? "t-crit" : d.temp >= 55 ? "t-warn" : ""}>{d.temp}°C</span>}<i>·</i>{d.life === null ? "n/a" : `${d.life}% life`}</>, d.model ?? ""]), ...(!nics.length && !drives.length ? [["Hardware", NONE] as [string, ReactNode]] : [])]} />}
      <div className="alloc1"><div className="svc-h"><h3>Memory allocation</h3><span>{gb((memT - memU) * 1_048_576)} GB free</span></div><div className="stk" role="img" aria-label={`Virtual machines ${Math.round(vmShare)} GB, everything else ${Math.round(memU - vmShare)} GB, free ${Math.round(memT - memU)} GB`}><i className="c-k8s" style={{ flex: `${memU - vmShare} 0 0` }} title="Containers, services and the OS" /><i className="c-vm" style={{ flex: `${vmShare} 0 0` }} title="Virtual machines" /><i className="c-free" style={{ flex: `${memT - memU} 0 0` }} title="Free" /></div></div>
      <Hours title="24h node health" tip="Hours with no reboot and no lost heartbeat" segs={H.segs} share={H.pct} note={plural(H.reboots, "reboot")} probes={probes.map((p) => ({ name: p.name, ms: on ? p.ms : null, icon: icon[p.name] ?? "pair", tip: `Round trip to ${p.name === "ctrl" ? "the controller" : p.name}${p.to ? `, ${p.to}` : ""}` }))} />
      {days.length > 0 && <div className="d30"><div className="svc-h"><h3>Last 30 days</h3><span>{plural(days.filter((d) => d.critSamples > 0).length, "bad day")}</span></div><div className="d30-b">{days.map((d) => <i key={d.dayUtc} className={d.critSamples ? "bad" : d.warnSamples ? "warn" : d.okSamples ? "ok" : ""} title={`${d.dayUtc}: CPU ${d.cpuAvgPct === null ? "n/a" : `${Math.round(d.cpuAvgPct)}%`}, memory ${d.memAvgPct === null ? "n/a" : `${Math.round(d.memAvgPct)}%`}`} />)}</div></div>}
      <div className="svc-h"><h3>Active node services</h3><span>{services.filter((x) => x[2]).length} of {services.length}</span></div>
      <div className="svc">{services.map(([ic, name, tone, tip]) => <div key={name} className={tone ? "" : "off"} title={tip}><Icon n={ic} /><span>{name}<span className="sr">: {tip}</span></span><i className={`led ${tone}`} /></div>)}</div>
      <div style={{ marginTop: 12 }}><Link onClick={() => openDrawer("node", m.id)}>Open full details</Link></div>
    </div>
  );
}

