import { useLayoutEffect, useMemo, useRef, useState } from "react";
import type { Flow } from "../api/types";
import { flowKey, layout, R, type Edge, type Vertex } from "../lib/flowMap";
import { fmtBytes } from "../lib/format";
import { Icon } from "./icons";
import { cx, Link } from "./ui";

/** The flow map. Point at a node to light its connections, press it to keep them lit, press a line for its details. */
export function TalkMap({ flows, sel, onSel, onTable }: { flows: Flow[]; sel: string; onSel: (key: string) => void; onTable: () => void }) {
  const box = useRef<HTMLDivElement>(null), [W, setW] = useState(0), [hover, setHover] = useState(""), [pin, setPin] = useState("");
  useLayoutEffect(() => {
    const el = box.current;
    if (!el) return;
    const read = (): void => { const s = getComputedStyle(el); setW(Math.max(620, el.clientWidth - parseFloat(s.paddingLeft) - parseFloat(s.paddingRight))); };
    read();
    const o = new ResizeObserver(read);
    o.observe(el);
    return () => o.disconnect();
  }, []);
  const map = useMemo(() => (flows.length && W ? layout(flows, W) : null), [flows, W]);
  if (!flows.length) return <div className="flow-map-wrap" id="obs-flow-map" ref={box}><div className="fm-empty">No flows match this filter. Flows appear here as nodes report in.</div></div>;
  const verts = map ? [...map.left, ...map.right] : [], pinned = verts.find((v) => v.id === pin), eff = hover || pinned?.id || "", has = (e: Edge): boolean => e.items.some((f) => flowKey(f) === sel), lit = new Set((map?.edges ?? []).filter((e) => (eff && (e.a.id === eff || e.b.id === eff)) || has(e)).map((e) => e.id)), near = new Set(eff ? [eff] : []);
  map?.edges.forEach((e) => { if (lit.has(e.id)) { near.add(e.a.id); near.add(e.b.id); } });
  const tip = (e: Edge): string => `${e.a.name} to ${e.b.name}\n${e.items.slice(0, 6).map((f) => `${f.process_name ?? "process not reported"} to ${f.dst_ip}:${f.dst_port}, ${f.proto.toUpperCase()}, ${fmtBytes(f.bytes)}${f.dropped_packets ? `, ${f.dropped_packets} dropped` : ""}`).join("\n")}${e.items.length > 6 ? `\nand ${e.items.length - 6} more` : ""}`;
  const pick = (e: Edge): void => onSel(has(e) ? "" : flowKey(e.items[0]!));
  const sub = (v: Vertex): React.ReactNode => { if (v.fold) return "Open the table to see them"; const p = [...v.procs]; return v.side === "in" ? `${p.length ? p.slice(0, 2).join(", ") + (p.length > 2 ? ` +${p.length - 2}` : "") : "Only receives"} · ${fmtBytes(v.bytes)}` : <>{v.kind} · {fmtBytes(v.bytes)}{v.dropped > 0 && <> · <span className="fm-drop-txt">{v.dropped} dropped</span></>}</>; };
  return (
    <div className="flow-map-wrap" id="obs-flow-map" ref={box}>{map && <>
      <div className="fm-summary"><span><strong>{flows.length}</strong> {flows.length === 1 ? "flow" : "flows"} between <strong>{map.nodes}</strong> {map.nodes === 1 ? "node" : "nodes"}{map.outside > 0 && <> and <strong>{map.outside}</strong> outside {map.outside === 1 ? "address" : "addresses"}</>}, <span className="mono">{fmtBytes(map.total)}</span>. {map.dropFlows ? <span className="fm-sum-drop">{map.dropFlows} dropped {map.dropFlows === 1 ? "flow" : "flows"} ({map.dropPackets.toLocaleString("en-US")} packets).</span> : "All allowed."}{map.folded && " The quietest are folded into one entry."}</span>
        <span className="fm-sum-hint">{pinned ? <>Showing what <b>{pinned.name}</b> talks to. <Link onClick={() => setPin("")}>Show everything</Link></> : "Click a node to keep its connections lit, or a line for its details."}</span></div>
      <div className={cx("tm", near.size > 0 && "dim")} style={{ height: map.H }} onPointerLeave={() => setHover("")}>
        <span className="tm-cap" style={{ right: map.capL }}>Nodes in this fleet</span>{map.right.length > 0 && <span className="tm-cap" style={{ left: map.capR }}>Outside the fleet</span>}
        <svg className="tm-l"><defs><marker id="tm-arr" markerUnits="userSpaceOnUse" markerWidth="8" markerHeight="8" refX="1" refY="4" orient="auto"><path d="M0,0.8 L7,4 L0,7.2 Z" fill="context-stroke" /></marker></defs>
          {map.edges.map((e) => { const t = tip(e); return <g key={e.id} className={cx("tm-g", e.drop ? "drop" : e.udp && "udp", lit.has(e.id) && "hi", has(e) && "sel")} tabIndex={0} role="button" aria-label={t.replace(/\n/g, ". ")} onClick={() => pick(e)} onKeyDown={(k) => { if (k.key === "Enter" || k.key === " ") { k.preventDefault(); pick(e); } }}><title>{t}</title><path className="tm-hit" d={e.d} /><path className="tm-ln" d={e.d} strokeWidth={e.w} markerEnd={e.b.inc.length > 1 ? undefined : "url(#tm-arr)"} /></g>; })}
          {verts.filter((v) => v.inc.length > 1).map((v) => { const s = v.side === "out" ? -1 : 1; return <path key={v.id} className={cx("tm-tr", v.inc.every((e) => e.drop) && "drop", v.inc.some((e) => lit.has(e.id)) && "hi")} d={`M${v.x + s * (R + 37)},${v.y} L${v.x + s * (R + 7)},${v.y}`} strokeWidth={Math.max(...v.inc.map((e) => e.w))} markerEnd="url(#tm-arr)" />; })}</svg>
        {verts.map((v) => { const l = v.side === "in"; return <button type="button" key={v.id} className={cx("tm-v", l ? "l" : "r", v.drop && "drop", v.fold > 0 && "fold", near.has(v.id) && "hi", v.id === pin && "pin")} aria-pressed={v.fold ? undefined : v.id === pin} style={{ top: v.y, ...(l ? { right: W - v.x - R, maxWidth: v.x + R } : { left: v.x - R, maxWidth: W - v.x + R }) }} title={v.fold ? "Open the table" : `Keep the connections of ${v.name} lit`} onPointerEnter={() => setHover(v.id)} onPointerLeave={() => setHover("")} onClick={() => (v.fold ? onTable() : setPin(v.id === pin ? "" : v.id))}><span className="tm-dot"><Icon n={v.icon} /></span><span className="tm-t"><b>{v.name}</b><small>{sub(v)}</small></span></button>; })}
      </div></>}</div>
  );
}
