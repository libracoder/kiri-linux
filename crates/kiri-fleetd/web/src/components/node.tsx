import type { ReactNode } from "react";
import type { Machine } from "../api/types";
import { cpuPct, level, memPct, nodePlace, online, rateOf, roleName, stateTone, tempOf, tempTone } from "../lib/fleet";
import { cap, fmtAgo, fmtRate, plural } from "../lib/format";
import { peak, spanWord, ticks, type History } from "../lib/series";
import { go, openDrawer } from "../state/router";
import { S } from "../state/store";
import { Sil1U } from "./hardware";
import { Icon, type IconName } from "./icons";
import { Btn, cx, Link } from "./ui";

export const Slots = ({ m }: { m: Machine }) => <span className="slots" title={`Slot ${m.active_slot} is running`}><span className={m.active_slot === "A" ? "run" : ""}>A</span><span className={m.active_slot === "B" ? "run" : ""}>B</span></span>;
export const EnvBadge = ({ m }: { m: Machine }) => m.labels?.environment === "docker" ? <span className="tag" style={{ marginLeft: 6, fontSize: 10, padding: "1px 5px" }} title="Running inside a Docker test container">Docker</span> : null;
export function Temp({ m, none = null }: { m: Machine; none?: ReactNode }) { const c = tempOf(m); return c === null ? <>{none}</> : <span className={`tc ${tempTone(c)}`}>{c}°C</span>; }
export const Traffic = ({ m }: { m: Machine }) => {
  const r = rateOf(m);
  return r ? <><span className="s2"><Icon n="arrowUp" /><span className="mono">{fmtRate(r.tx)}</span></span>&ensp;<span className="s1"><Icon n="arrowDown" /><span className="mono">{fmtRate(r.rx)}</span></span></> : <span className="muted">Measuring</span>;
};
export const NodeLink = ({ id, name }: { id: string; name?: string }) => { const m = S().machines.find((x) => x.id === id); return m ? <Link onClick={() => openDrawer("node", id)}>{m.hostname}</Link> : <>{name ?? id}</>; };

/* Outline of a series as a clip path over an even comb. Every bucket keeps a sliver, so an idle stretch still reads as a row of ticks. */
function comb(a: (number | null)[], max: number, down = false): string {
  const n = a.length - 1, pts = a.map((v, i) => { const h = Math.max(6, Math.min(100, ((v ?? 0) / (max || 1)) * 100)); return `${+((i / n) * 100).toFixed(1)}% ${+(down ? h : 100 - h).toFixed(1)}%`; });
  return `polygon(0 ${down ? 0 : 100}%,${pts.join(",")},100% ${down ? 0 : 100}%)`;
}
export const Comb = ({ up, down, max }: { up: (number | null)[]; down: (number | null)[]; max: number }) => <div className="tks" aria-hidden="true"><i className="s1" style={{ clipPath: comb(up, max) }} /><i className="s2" style={{ clipPath: comb(down, max, true) }} /></div>;
/* Traffic as a mirrored wave: download above the centre line, upload below it. */
export function Wave({ down, up, max }: { down: (number | null)[]; up: (number | null)[]; max: number }) {
  const n = Math.max(1, down.length - 1), top = max || 1;
  const d = (a: (number | null)[], dir: number): string => a.map((v, i) => `${i ? "L" : "M"}${((i / n) * 100).toFixed(1)} ${(50 - dir * Math.max(2, Math.min(47, ((v ?? 0) / top) * 47))).toFixed(1)}`).join("");
  return <svg className="wv" viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true"><path className="s1 f" d={`${d(down, 1)}L100 50L0 50Z`} /><path className="s1" d={d(down, 1)} /><path className="s2 f" d={`${d(up, -1)}L100 50L0 50Z`} /><path className="s2" d={d(up, -1)} /><path className="ax" d="M0 50H100" /></svg>;
}
export function MiniCell({ m, k, h }: { m: Machine; k: "cpu" | "mem"; h: History | null }) {
  const v = k === "cpu" ? cpuPct(m) : memPct(m), p = Math.round(v), t = level(p);
  return <span className="mc" title={spanWord(h?.nodes.span)}><span className={cx("mini", t === "bad" ? "t-crit" : t === "warn" ? "t-warn" : "s1")} style={{ clipPath: comb(ticks(h, m.id, k, v).slice(-18), 100) }} aria-hidden="true" /><b>{p}%</b></span>;
}

const readTone = (p: number, base: string): string => { const t = level(p); return t === "bad" ? "t-crit" : t === "warn" ? "t-warn" : base; };
/* CPU and memory share one scale across the cards, so a tall tick means the same on each. Traffic differs too much for that, so each card fills to its own peak. */
export const bladeScale = (nodes: Machine[], h: History | null): number => Math.max(40, ...nodes.map((m) => Math.max(peak(ticks(h, m.id, "cpu", cpuPct(m))), peak(ticks(h, m.id, "mem", memPct(m))))));
export function Blade({ m, h, net, max, on, onPick }: { m: Machine; h: History | null; net?: boolean; max: number; on?: boolean; onPick: () => void }) {
  const r = net ? rateOf(m) : null, cpu = Math.round(cpuPct(m)), mem = Math.round(memPct(m)), tone = stateTone(m), calm = m.state === "running" || m.state === "free";
  const a = net ? ticks(h, m.id, "rx", r?.rx) : ticks(h, m.id, "cpu", cpu), b = net ? ticks(h, m.id, "tx", r?.tx) : ticks(h, m.id, "mem", mem), top = Math.max(peak(a), peak(b)), l = m.labels;
  return (
    <article className={cx("blade", on && "on")}>
      <button type="button" className="blade-hit" aria-pressed={on} aria-label={`${m.hostname}, ${m.state}, CPU ${cpu}%, memory ${mem}%, slot ${m.active_slot}`} onClick={onPick} />
      <div className="blade-in">
        <div className={cx("bl1", !calm && "say")}><span className="nm">{m.hostname}<EnvBadge m={m} /></span><i className={`led ${tone}`} />{calm ? <Temp m={m} /> : <span className={`tc t-${tone === "bad" ? "crit" : tone}`}>{cap(m.state.replace("-", " "))}</span>}</div>
        <Sil1U tone={tone === "ok" ? "on" : tone === "warn" ? "warn" : "bad"} />
        <div className="bl2">{m.cluster ? `${m.cluster}, ${roleName(m.role).toLowerCase()}` : "Free"}<span className="dt">·</span>{l.rack ? <>{l.region && <span className="rg">{l.region}, </span>}rack {l.rack}</> : nodePlace(m)}</div>
        <div className="bl3">{!online(m) ? <span>Last seen {fmtAgo(m.last_seen_epoch_secs)}</span> : net ? (r ? <><span className="s1"><Icon n="arrowDown" /><b>{fmtRate(r.rx)}</b></span><span className="s2"><Icon n="arrowUp" /><b>{fmtRate(r.tx)}</b></span></> : <span>Measuring</span>)
          : <><span>CPU <b className={readTone(cpu, "s1")}>{cpu}%</b></span><span>RAM <b className={readTone(mem, "s2")}>{mem}%</b></span></>}<Slots m={m} /></div>
        {net ? <Wave down={a} up={b} max={top} /> : <Comb up={a} down={b} max={max} />}
        <div className="tkf"><span>Earlier</span><span>{net ? `Down above, up below · peak ${fmtRate(top)}` : `Peak ${Math.round(peak(a))}% CPU`}</span><span>Now</span></div>
      </div>
    </article>
  );
}

/** Nothing paired yet: say what to do, in order. */
export function FirstNode() {
  const waiting = S().machines.filter((m) => m.state === "pending").length;
  const steps: [IconName, string, string][] = [["key", "Make a join token", "A one-time password that lets a machine ask to join this fleet."], ["node", "Boot the machine with it", "From the cloud image, the installer disc or the network."], ["ok", "Approve it here", "Check the pairing code on its screen against the one shown here."]];
  return (
    <div className="firstnode"><h3>Pair your first node</h3><p>A node is any machine that boots Kiri Linux: bare metal, a cloud server or a VM.</p>
      <ol>{steps.map(([icon, t, d], i) => <li key={t}><span className="fn-n">{i + 1}</span><Icon n={icon} /><div><b>{t}</b><span>{d}</span></div></li>)}</ol>
      <div className="acts-row" style={{ justifyContent: "center" }}>{waiting ? <><Btn tone="p" onClick={() => go("media")}>{plural(waiting, "machine")} waiting for approval</Btn><Btn onClick={() => go("media", { tab: "new" })}>Add another</Btn></> : <Btn tone="p" icon="plus" onClick={() => go("media", { tab: "new" })}>Add a node</Btn>}</div></div>
  );
}
