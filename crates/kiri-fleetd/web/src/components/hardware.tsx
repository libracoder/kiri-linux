import type { Drive, Machine, Nic } from "../api/types";
import { isUp, online, tele } from "../lib/fleet";
import { plural } from "../lib/format";
import type { RackFinish } from "../state/prefs";

/* Drawings of the machines. Lamps, bays, slot lights and cables follow what each node reports. */

export const linkUp = (n: Nic): boolean => n.up !== false && !/^(down|no-carrier)$/i.test(n.state ?? "");
const lamp = (m: Machine): "ok" | "warn" | "bad" => (m.state === "offline" || m.state === "revoked" ? "bad" : isUp(m) && m.state !== "rolled-back" ? "ok" : "warn");
const LAMP = { ok: "#3CBC88", warn: "#EBA24A", bad: "#F0655A" };
const f = (v: number): string => v.toFixed(1);

/* The two metals the rack comes in. The lamps mean the same on both; on silver they sit in dark windows so they stay readable. */
type Stops = [offset: number, color: string][];
interface Finish {
  face: Record<"ok" | "warn" | "bad", Stops>; lid: Stops; caddy: Stops; caddyBad: Stops;
  /** Outlines: blades, the folds at the ears, drive bays, the lid. */
  edge: string; edgeBad: string; fold: string; bayEdge: string; lidEdge: string;
  /** Light catching the top of a blade and the back of the lid. */
  shine: string; shineBad: string; lidShine: string;
  screw: string; screwEdge?: string; bay: string; slits: string; mesh: string; vents: string; link: string;
  mark: string; markEyes: string;
  slot: Record<"on" | "off", { fill: string; edge: string; text: string }>;
  port: string; portEdge: string; plug: string; lampOff: string;
  /** Dark glass behind the lamps. */
  window?: string;
  /** Brushed grain and a soft sideways sheen over the metal. */
  brushed?: boolean;
}
const FINISH: Record<RackFinish, Finish> = {
  black: {
    face: { ok: [[0, "#3A3A3A"], [0.18, "#282828"], [1, "#1A1A1A"]], bad: [[0, "#DF5248"], [0.2, "#B5352C"], [1, "#82201A"]], warn: [[0, "#C98526"], [0.18, "#9F671A"], [1, "#6F4711"]] },
    lid: [[0, "#202020"], [1, "#363636"]], caddy: [[0, "#494949"], [1, "#2F2F2F"]], caddyBad: [[0, "#5C2E2B"], [1, "#3A1C1A"]],
    edge: "#090909", edgeBad: "#F0655A", fold: "#090909", bayEdge: "#080808", lidEdge: "#090909", shine: "#535353", shineBad: "#FF9B93", lidShine: "#636363",
    screw: "#737373", bay: "#141414", slits: "#0E0E0E", mesh: "#080808", vents: "#0E0E0E", link: "#8F8F8F",
    mark: "#F5F5F5", markEyes: "#2B2B2B",
    slot: { on: { fill: "#FFFFFF", edge: "#FFFFFF", text: "#000000" }, off: { fill: "#0D0D0D", edge: "#404040", text: "#858585" } },
    port: "#070707", portEdge: "#5F5F5F", plug: "#D4D4D4", lampOff: "#404040",
  },
  silver: {
    face: { ok: [[0, "#F2F3F4"], [0.18, "#D9DBDE"], [0.7, "#C3C6CA"], [1, "#A4A8AD"]], bad: [[0, "#D9574F"], [0.22, "#B9372F"], [0.75, "#942620"], [1, "#781C17"]], warn: [[0, "#F6CE8E"], [0.18, "#E5AA52"], [1, "#BD7F27"]] },
    lid: [[0, "#B9BCC0"], [1, "#E9EAEC"]], caddy: [[0, "#F4F5F6"], [0.5, "#DCDEE1"], [1, "#B9BCC1"]], caddyBad: [[0, "#E3C7C5"], [0.5, "#C7A3A0"], [1, "#9E7875"]],
    edge: "#666A6F", edgeBad: "#8E2620", fold: "#8D9196", bayEdge: "#6C7075", lidEdge: "#777B80", shine: "#FFFFFF", shineBad: "#F9B3AE", lidShine: "#FFFFFF",
    screw: "#B4B8BC", screwEdge: "#6C7075", bay: "#54585D", slits: "#5B5F64", mesh: "#36393D", vents: "#4B4F54", link: "#5F6368",
    mark: "#1D1F21", markEyes: "#E3E5E7",
    slot: { on: { fill: "#17191B", edge: "#17191B", text: "#FFFFFF" }, off: { fill: "#D3D5D8", edge: "#83878C", text: "#4A4E53" } },
    port: "#17191B", portEdge: "#6C7075", plug: "#E4E5E7", lampOff: "#6A6E73",
    window: "#1D1F21", brushed: true,
  },
};

function Blade({ m, i, y, H, picked, fin, onPick }: { m: Machine | undefined; i: number; y: number; H: number; picked: boolean; fin: Finish; onPick: (id: string) => void }) {
  const t = tele(m), tone = m ? lamp(m) : "ok", c = m ? LAMP[tone] : fin.lampOff, on = !!m && tone !== "bad", bad = !!m && tone === "bad", drives = t?.drives.length ?? 0, ports = portsOf(m);
  const bh = H - 0.8, ch = Math.max(10, H - 8.5), cy = y + (bh - ch) / 2, mid = y + bh / 2;
  const body = (
    <>
      <rect x="20" y={y} width="272" height={f(bh)} rx="1.6" fill={`url(#hw-face${m && tone !== "ok" ? `-${tone}` : ""})`} stroke={bad ? fin.edgeBad : fin.edge} strokeWidth={bad ? ".95" : ".8"} />
      {bad && fin.brushed && <>
        <rect x="20.4" y={f(y + 0.4)} width="9.6" height={f(bh - 0.8)} rx="1.2" fill="url(#hw-face)" />
        <rect x="282" y={f(y + 0.4)} width="9.6" height={f(bh - 0.8)} rx="1.2" fill="url(#hw-face)" />
      </>}
      {fin.brushed && <><rect x="20.4" y={f(y + 0.4)} width="271.2" height={f(bh - 0.8)} rx="1.3" fill="url(#hw-grain)" /><rect x="20.4" y={f(y + 0.4)} width="271.2" height={f(bh - 0.8)} rx="1.3" fill="url(#hw-sheen)" /></>}
      <path d={bad && fin.brushed ? `M30 ${f(y + 0.9)}h252` : `M21 ${f(y + 0.9)}h270`} stroke={bad ? fin.shineBad : fin.shine} strokeWidth=".7" />
      <path d={`M30 ${y + 1}v${f(H - 3)}M282 ${y + 1}v${f(H - 3)}`} stroke={fin.fold} />
      <circle cx="25" cy={f(mid)} r="1.8" fill={fin.screw} stroke={fin.screwEdge} strokeWidth={fin.screwEdge && ".6"} /><circle cx="287" cy={f(mid)} r="1.8" fill={fin.screw} stroke={fin.screwEdge} strokeWidth={fin.screwEdge && ".6"} />
      {fin.window && <circle cx="36.5" cy={mid} r="3.4" fill={fin.window} />}
      <circle cx="36.5" cy={mid} r={bad ? "5.2" : "4.32"} fill={bad ? "#FF6B60" : c} opacity={bad ? ".38" : ".22"} /><circle cx="36.5" cy={mid} r={bad ? "2.05" : "1.8"} fill={bad ? "#FF7A70" : c} />
      {[0, 1, 2, 3].map((k) => {
        const x = 43 + k * 25, full = k < drives;
        return (
          <g key={k}>
            <rect x={x} y={f(cy)} width="23" height={f(ch)} rx="1.2" fill={full ? (bad ? "url(#hw-cad-bad)" : "url(#hw-cad)") : fin.bay} stroke={fin.bayEdge} strokeWidth=".8" />
            {full && <><path d={`M${x + 3} ${f(cy + ch * 0.28)}h9M${x + 3} ${f(cy + ch * 0.52)}h9M${x + 3} ${f(cy + ch * 0.76)}h9`} stroke={fin.slits} strokeWidth=".85" />
              {fin.window && <circle cx={x + 18.6} cy={f(mid)} r="2" fill={fin.window} />}
              <circle cx={x + 18.6} cy={f(mid)} r="1.05" fill={on ? "#F5F5F5" : fin.lampOff} className={on ? "blink" : undefined} style={{ animationDelay: `-${((i * 7 + k * 5) % 17) / 10}s` }} /></>}
          </g>
        );
      })}
      <rect x="146" y={f(cy)} width="48" height={f(ch)} fill="url(#hw-mesh)" />
      {["A", "B"].map((s, k) => {
        const look = fin.slot[on && m?.active_slot === s ? "on" : "off"];
        return <g key={s}><rect x={200 + k * 11} y={f(mid - 5)} width="10" height="10" rx="1.5" fill={look.fill} stroke={look.edge} strokeWidth=".7" /><text x={205 + k * 11} y={f(mid + 2.6)} textAnchor="middle" fontSize="7.2" fontWeight="600" fill={look.text}>{s}</text></g>;
      })}
      {ports.map((p, k) => {
        const x = 229 + k * 15;
        return (
          <g key={k}>
            {fin.window && <rect x={x + 0.6} y={f(mid - 8.2)} width="10.8" height="2.8" rx="1.2" fill={fin.window} />}
            <rect x={x} y={f(mid - 4.8)} width="12" height="9.8" rx="1" fill={fin.port} stroke={fin.portEdge} strokeWidth=".8" />{p && <rect x={x + 2.6} y={f(mid - 1.8)} width="6.8" height="5.2" rx=".8" fill={fin.plug} />}
            <circle cx={x + 2.6} cy={f(mid - 6.8)} r="1" fill={p ? "#3CBC88" : fin.lampOff} /><circle cx={x + 9.4} cy={f(mid - 6.8)} r="1" fill={p ? "#F5F5F5" : fin.lampOff} className={p ? "blink" : undefined} style={{ animationDelay: `-${((i * 5 + k * 3) % 17) / 10}s` }} />
          </g>
        );
      })}
      <rect className="edge" x="20.5" y={f(y + 0.5)} width="271" height={f(H - 1.8)} rx="1.6" />
    </>
  );
  if (!m) return <g>{body}</g>;
  return (
    <g className={`rb ${tone}${picked ? " picked" : ""}`} role="button" tabIndex={0} aria-label={`${m.hostname}, ${plural(drives, "drive")}, slot ${m.active_slot}`} onClick={() => onPick(m.id)} onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onPick(m.id); } }}>
      <title>{`${m.hostname} (${plural(drives, "drive")}, slot ${m.active_slot}). Click to inspect this node`}</title>{body}
    </g>
  );
}
function portsOf(m: Machine | undefined): boolean[] {
  const nics = tele(m)?.nics ?? [], on = !!m && lamp(m) !== "bad";
  return [0, 1].map((k) => { const n = nics[k]; return on && (n ? linkUp(n) : k === 0); });
}

/** The fleet as one rack: a 1U blade for each node, up to eight. */
export function RackArt({ nodes, picked, racked, finish, onPick }: { nodes: Machine[]; picked: string | null; racked: boolean; finish: RackFinish; onPick: (id: string) => void }) {
  const show = nodes.slice(0, 8), n = Math.max(1, show.length), H = n > 6 ? 18 : 21, base = n > 6 ? 176 : 160, y0 = base - n * H, vh = n > 6 ? 214 : 200;
  const vents = Array.from({ length: 27 }, (_, i) => i).filter((i) => Math.abs(i - 13) > 3).map((i) => { const t = (i - 13) / 13; return `M${f(156 + t * 104)} ${y0 - 17}L${f(156 + t * 121)} ${y0 - 4}`; }).join("");
  const fin = FINISH[finish], grad = (id: string, stops: Stops) => <linearGradient id={id} x2="0" y2="1">{stops.map(([o, c]) => <stop key={o} offset={o} stopColor={c} />)}</linearGradient>;
  return (
    <svg viewBox={`0 0 312 ${vh}`} role="group" aria-label={plural(nodes.length, "node")}>
      <defs>
        {grad("hw-face", fin.face.ok)}{grad("hw-face-bad", fin.face.bad)}{grad("hw-face-warn", fin.face.warn)}{grad("hw-lid", fin.lid)}{grad("hw-cad", fin.caddy)}{grad("hw-cad-bad", fin.caddyBad)}
        {fin.brushed && <>
          <linearGradient id="hw-sheen"><stop stopColor="#fff" stopOpacity="0" /><stop offset=".3" stopColor="#fff" stopOpacity=".34" /><stop offset=".52" stopColor="#fff" stopOpacity="0" /><stop offset=".8" stopColor="#fff" stopOpacity=".26" /><stop offset="1" stopColor="#000" stopOpacity=".06" /></linearGradient>
          <pattern id="hw-grain" width="97" height="3.2" patternUnits="userSpaceOnUse"><path d="M0 .4h58M70 1.2h27M0 2h24M36 2.8h61" stroke="#000" strokeOpacity=".07" strokeWidth=".35" /><path d="M58 .4h39M0 1.2h64M30 2h67M0 2.8h30" stroke="#fff" strokeOpacity=".3" strokeWidth=".35" /></pattern>
        </>}
        <linearGradient id="hw-cable" gradientUnits="userSpaceOnUse" x1="0" y1="0" x2="0" y2={vh}><stop stopColor="#F5F5F5" /><stop offset=".82" stopColor="#BDBDBD" /><stop offset="1" stopColor="#BDBDBD" stopOpacity="0" /></linearGradient>
        <linearGradient id="hw-out" gradientUnits="userSpaceOnUse" x1="0" y1="0" x2="0" y2={vh}><stop stopColor="#fff" /><stop offset=".8" stopColor="#fff" /><stop offset=".97" stopColor="#000" /></linearGradient>
        <mask id="hw-fade" maskUnits="userSpaceOnUse" x="0" y="0" width="312" height={vh}><path fill="url(#hw-out)" d={`M0 0h312v${vh}H0z`} /></mask>
        <pattern id="hw-mesh" width="4" height="4" patternUnits="userSpaceOnUse"><circle cx="1" cy="1" r=".95" fill={fin.mesh} /><circle cx="3" cy="3" r=".95" fill={fin.mesh} /></pattern>
      </defs>
      <ellipse cx="156" cy={base + 3} rx="146" ry="6" fill="#000" opacity=".4" />
      <path d={`M44 ${y0 - 21}H268L292 ${y0}H20Z`} fill="url(#hw-lid)" stroke={fin.lidEdge} strokeWidth=".8" />{fin.brushed && <><path d={`M44 ${y0 - 21}H268L292 ${y0}H20Z`} fill="url(#hw-grain)" /><path d={`M44 ${y0 - 21}H268L292 ${y0}H20Z`} fill="url(#hw-sheen)" /></>}<path d={`M45 ${y0 - 20.3}H267`} stroke={fin.lidShine} strokeWidth=".8" /><path d={vents} stroke={fin.vents} strokeWidth="2.6" strokeLinecap="round" />
      <g transform={`translate(144.5 ${y0 - 19}) scale(.36 .27)`} opacity=".9">
        <g transform="translate(4 0) skewX(-8)"><rect x="12" y="10" width="44" height="34" rx="10" fill={fin.mark} /><rect x="22" y="20" width="24" height="13" rx="6.5" fill={fin.markEyes} /><circle cx="29.5" cy="26.5" r="2.8" fill={fin.mark} /><circle cx="38.5" cy="26.5" r="2.8" fill={fin.mark} /></g><rect x="13" y="50" width="36" height="5.5" rx="2.75" fill={fin.mark} />
      </g>
      <g fontFamily="JetBrains Mono,ui-monospace,monospace">{Array.from({ length: n }, (_, i) => <Blade key={show[i]?.id ?? i} m={show[i]} i={i} y={y0 + i * H} H={H} picked={!!show[i] && show[i]!.id === picked} fin={fin} onPick={onPick} />)}</g>
      <g fill="none" style={{ pointerEvents: "none" }}>
        {show.map((m, i) => {
          const ports = portsOf(m), mid = y0 + i * H + (H - 0.8) / 2, before = show[i - 1];
          if (!ports[0] && !ports[1]) return null;
          const k = ports[1] ? 1 : 0, x = 262 + (n - 1 - i) * 2.8, end = x + (n - 1 - i - (n - 1) / 2) * 5.2;
          const d = `M${235 + k * 15} ${f(mid + 1.2)}C${x - 2} ${f(mid + 1.2)} ${x} ${f(mid + 2.6)} ${x} ${f(mid + 12)}V${base + 2}C${x} ${base + 18} ${f(end)} ${base + 16} ${f(end)} ${vh}`;
          return (
            <g key={m.id}>
              <path d={d} stroke="#070707" strokeWidth="3.2" opacity=".55" mask="url(#hw-fade)" /><path d={d} stroke="url(#hw-cable)" strokeWidth="1.7" />
              <path d={d} stroke="#FFFFFF" strokeWidth="1.3" strokeLinecap="round" strokeDasharray="4 86" className="flowing" mask="url(#hw-fade)" style={{ animationDelay: `-${i * 0.43}s` }} />
              {racked && ports[0] && before && lamp(before) !== "bad" && <path d={`M235 ${f(mid - H + 1.2)}C225 ${f(mid - H + 4.5)} 225 ${f(mid - 2)} 235 ${f(mid + 1.2)}`} stroke={fin.link} strokeWidth="1.5" />}
            </g>
          );
        })}
      </g>
    </svg>
  );
}

/* The chassis of one node: lid in perspective above, rear panel below. The lid never changes, so it is worked out once. */
const LID = (() => {
  const at = (u: number, v: number): [number, number] => { const l = 34 - 27 * v, w = 220 + 54 * v; return [l + u * w, 5 + 35 * v]; };
  let vents = "";
  for (const [a, b] of [[0.05, 0.33], [0.67, 0.95]] as const) for (let r = 0; r < 6; r++) for (let c = 0; c < 9; c++) {
    const u = a + ((b - a) * c) / 9, v = 0.14 + r * 0.125, p = at(u, v), q = at(u + 0.021, v);
    vents += `M${f(p[0])} ${f(p[1])}L${f(q[0])} ${f(q[1])}`;
  }
  const fans = [0.42, 0.58].map((u) => {
    const [x, y] = at(u, 0.47);
    const blades = Array.from({ length: 9 }, (_, i) => { const t = (i / 9) * 6.283, q = t + 0.55; return `M${f(x + 4.6 * Math.cos(t))} ${f(y + 2.8 * Math.sin(t))}Q${f(x + 11 * Math.cos(t))} ${f(y + 6.6 * Math.sin(t))} ${f(x + 17 * Math.cos(q))} ${f(y + 10.3 * Math.sin(q))}`; }).join("");
    return { x, y, blades };
  });
  return { vents, fans };
})();
export function RigArt({ m }: { m: Machine }) {
  const nics = tele(m)?.nics ?? [], on = online(m);
  const eth = [0, 1, 2, 3].map((i) => { const n = nics[i], up = !!n && on && linkUp(n); return { x: 59 + i * 34, w: 29, label: `ETH${i}`, up, i, tip: n ? `${n.name}, ${n.model ?? "unknown card"}, ${up ? "link up" : "no link"}` : "Empty" }; });
  const ports = [...eth, { x: 200, w: 27, label: "IPMI", up: false, i: 4, tip: "Not reported" }];
  return (
    <svg className="rig" viewBox="0 0 288 128" role="img" aria-label={`Rear of ${m.hostname}: ${nics.length ? `${nics.filter(linkUp).length} of ${nics.length} network ports linked` : "network ports not reported"}, slot ${m.active_slot} active`}>
      <defs>
        <linearGradient id="rg-lid" x1="0" y1="0" x2="0" y2="1"><stop stopColor="#1F1F1F" /><stop offset="1" stopColor="#333333" /></linearGradient>
        <linearGradient id="rg-face" x1="0" y1="0" x2="0" y2="1"><stop stopColor="#2C2C2C" /><stop offset="1" stopColor="#1B1B1B" /></linearGradient>
        <linearGradient id="rg-out" x1="0" y1="80" x2="0" y2="128" gradientUnits="userSpaceOnUse"><stop stopColor="#fff" /><stop offset="1" stopColor="#fff" stopOpacity="0" /></linearGradient>
        <mask id="rg-fade" maskUnits="userSpaceOnUse" x="0" y="0" width="288" height="128"><path d="M0 0H288V128H0Z" fill="url(#rg-out)" /></mask>
      </defs>
      <path d="M34 5H254L281 40H7Z" fill="url(#rg-lid)" stroke="#424242" /><path d={LID.vents} stroke="#0C0C0C" strokeWidth="1.8" strokeLinecap="round" />
      {LID.fans.map(({ x, y, blades }) => (
        <g key={x}><ellipse cx={x} cy={y} rx="18" ry="11" fill="#0D0D0D" stroke="#424242" /><ellipse cx={x} cy={y} rx="12.5" ry="7.6" fill="none" stroke="#303030" /><ellipse cx={x} cy={y} rx="4.6" ry="2.8" fill="#292929" stroke="#505050" strokeWidth=".7" /><path d={blades} fill="none" stroke="#424242" strokeWidth=".9" /></g>
      ))}
      <path d="M8 40.5H280" stroke="#545454" /><rect x="7" y="40.5" width="274" height="43" rx="2.5" fill="url(#rg-face)" stroke="#424242" /><path d="M15.5 41v42M272.5 41v42" stroke="#424242" />
      {[[11.2, 48], [11.2, 76], [276.8, 48], [276.8, 76]].map(([x, y]) => <circle key={`${x}-${y}`} cx={x} cy={y} r="1.9" fill="#111111" stroke="#606060" strokeWidth=".7" />)}
      <text x="36" y="51">PSU</text><rect x="21" y="55" width="30" height="22" rx="3" fill="#0C0C0C" stroke="#3F3F3F" /><path d="M30 63v5M36 60v5M42 63v5" stroke="#717171" strokeWidth="1.6" />
      {ports.map(({ x, w, label, up, i, tip }) => {
        const c = x + w / 2;
        return (
          <g key={label}><title>{tip}</title><text x={c} y="51">{label}</text><rect x={x} y="55" width={w} height="22" rx="2" fill="#0C0C0C" stroke={up ? "#717171" : "#3F3F3F"} />
            <path d={`M${x + 4} 71V61H${x + 8}V58.5H${x + w - 8}V61H${x + w - 4}V71Z`} fill={up ? "#333333" : "#181818"} stroke="#424242" strokeWidth=".7" />
            {up ? <rect x={c - 4.5} y="62" width="9" height="12" rx="1.5" fill="#F5F5F5" fillOpacity=".85" /> : <path d={`M${c - 5} 60v3M${c - 2.5} 60v3M${c} 60v3M${c + 2.5} 60v3M${c + 5} 60v3`} stroke="#8A7327" strokeWidth=".9" />}
            <rect x={x + 1.8} y="72.6" width="5" height="3" rx=".8" className={up ? "glow" : ""} style={{ color: "#3CBC88" }} fill={up ? "#3CBC88" : "#2B2B2B"} /><rect x={x + w - 6.8} y="72.6" width="5" height="3" rx=".8" className={up ? "glow blk" : ""} style={{ color: "#A4A4A4", animationDelay: `-${i * 0.37}s` }} fill={up ? "#F5F5F5" : "#2B2B2B"} /></g>
        );
      })}
      <text x="251" y="51">SLOT</text>
      {([["A", 236], ["B", 253]] as const).map(([s, x]) => {
        const lit = on && m.active_slot === s;
        return <g key={s}><rect x={x} y="55" width="13" height="22" rx="2" fill={lit ? "#FFFFFF" : "#0C0C0C"} fillOpacity={lit ? 0.18 : 1} stroke={lit ? "#FFFFFF" : "#3F3F3F"} /><text x={x + 6.5} y="64.5" style={{ fill: lit ? "#FFFFFF" : "#868686" }}>{s}</text><rect x={x + 3.5} y="69" width="6" height="4" rx="1" className={lit ? "glow" : ""} style={{ color: "#FFFFFF" }} fill={lit ? "#FFFFFF" : "#2B2B2B"} /></g>;
      })}
      <g fill="none" mask="url(#rg-fade)"><path d="M36 70C36 96 21 102 19 128" stroke="#545454" strokeWidth="4.4" />
        {ports.filter((p) => p.up).map(({ x, w, label }) => { const c = x + w / 2, b = c + (c - 144) * 0.13; return <g key={label}><path d={`M${c} 74C${c} 96 ${b} 100 ${b} 128`} stroke="#F5F5F5" strokeWidth="3.4" /><path d={`M${c - 0.8} 74C${c - 0.8} 96 ${b - 0.8} 100 ${b - 0.8} 128`} stroke="#fff" strokeOpacity=".35" strokeWidth=".8" /></g>; })}</g>
    </svg>
  );
}

export const Sil1U = ({ tone }: { tone: string }) => (
  <svg className="sil" viewBox="0 0 116 24" fill="none" stroke="currentColor" aria-hidden="true"><rect x=".5" y=".5" width="115" height="23" rx="2.5" /><path d="M7.5 1v22M108.5 1v22" />
    {[0, 1, 2, 3].map((i) => <g key={i}><rect x={11.5 + i * 15} y="4.5" width="12" height="15" rx="1" /><path d={`M${14.5 + i * 15} 16.5h6`} opacity=".7" /></g>)}
    <path d="M75.5 6.5h20M75.5 9.5h20M75.5 12.5h20M75.5 15.5h20M75.5 18.5h20" strokeDasharray="2 1.5" opacity=".8" /><circle cx="102" cy="8" r="2.5" /><circle className={tone} cx="102" cy="16" r="2" /></svg>
);
export const isNvme = (d: Drive): boolean => /^nvme/i.test(d.name);
export const SilDrive = ({ d }: { d: Drive }) => isNvme(d) ? (
  <svg className="sil" viewBox="0 0 104 26" fill="none" stroke="currentColor" aria-hidden="true"><path d="M7 .5H101a2.5 2.5 0 0 1 2.5 2.5V10a3 3 0 0 0 0 6v7a2.5 2.5 0 0 1-2.5 2.5H7V18H4.5v-3H7V.5Z" /><path d="M1 3.5h5M1 6.5h5M1 9.5h5M1 12.5h5M1 20.5h5M1 23h5" opacity=".7" /><rect x="13" y="6" width="14" height="14" rx="1" /><rect x="32" y="8.5" width="9" height="9" rx="1" /><rect x="47" y="4.5" width="22" height="17" rx="1" /><rect x="74" y="4.5" width="22" height="17" rx="1" /></svg>
) : (
  <svg className="sil sq" viewBox="0 0 46 32" fill="none" stroke="currentColor" aria-hidden="true"><rect x=".5" y=".5" width="45" height="31" rx="3" /><rect x="6.5" y="5.5" width="26" height="15" rx="1" /><path d="M9.5 9h13M9.5 12h18M9.5 15h9" opacity=".7" /><path d="M8 27.5h12M23 27.5h15" strokeWidth="2.4" strokeDasharray="1.4 1" /><circle cx="39.5" cy="6.5" r="1.8" /></svg>
);
