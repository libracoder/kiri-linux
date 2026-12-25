import { query } from "../api/client";
import type { Flow, FlowAnswer } from "../api/types";
import { useMemo } from "react";
import { realNodes } from "../lib/fleet";
import { flowKey, isDrop } from "../lib/flowMap";
import { fmtAgo, fmtBytes } from "../lib/format";
import { setQuery } from "../state/router";
import { useApi } from "../state/useApi";
import { NodeLink } from "./node";
import { TalkMap } from "./TalkMap";
import { Btn, Muted, opts, Pager, Search, Seg, Select, St, Sub, Table, usePaged } from "./ui";

export const nodeOptions = () => [{ value: "", label: "All nodes" }, ...realNodes().map((m) => ({ value: m.id, label: m.hostname })).sort((a, b) => a.label.localeCompare(b.label, undefined, { numeric: true }))];
/** Network flows as a map or a table, with one set of filters kept in the address bar. */
export function Flows({ q }: { q: Record<string, string> }) {
  const { data, error } = useApi<FlowAnswer>(`/api/v1/observe/flows${query({ machine: q.node, proto: q.proto, verdict: q.verdict, q: q.q, limit: 500 })}`, 4000), flows = useMemo(() => data?.flows ?? [], [data]), table = q.view === "table", one = flows.find((f) => flowKey(f) === q.flow), { shown, page, setPage } = usePaged(flows, 25, `${q.node}${q.proto}${q.verdict}${q.q}`);
  return (
    <div className="card"><div className="card-h"><span>{data ? `${flows.length} flows · ${fmtBytes(data.total_bytes)} · ${data.total_packets.toLocaleString("en-US")} packets · ${data.total_dropped.toLocaleString("en-US")} dropped` : "Loading flows"}</span><span className="fv-end">{!table && <div className="flow-legend" aria-label="Flow line key"><span><i className="fl-tcp" />TCP</span><span><i className="fl-udp" />UDP</span><span><i className="fl-drop" />Dropped</span></div>}<Seg label="View" at={table ? "table" : "map"} onPick={(v) => setQuery({ view: v === "map" ? "" : v })} items={[{ id: "map", label: "Map", icon: "network" }, { id: "table", label: "Table", icon: "table" }]} /></span></div>
      <div className="toolbar"><Select label="Filter flows by node" value={q.node ?? ""} onChange={(v) => setQuery({ node: v })} options={nodeOptions()} /><Select label="Filter flows by protocol" value={q.proto ?? ""} onChange={(v) => setQuery({ proto: v })} options={opts(["", "All protocols"], ["tcp", "TCP"], ["udp", "UDP"], ["icmp", "ICMP"])} /><Select label="Filter flows by verdict" value={q.verdict ?? ""} onChange={(v) => setQuery({ verdict: v })} options={opts(["", "All verdicts"], ["allow", "Allowed"], ["drop", "Dropped"])} /><Search value={q.q ?? ""} onChange={(v) => setQuery({ q: v })} placeholder="Filter IP, port, process, container..." label="Filter flows" /></div>
      {one && <Detail f={one} />}{error && !data ? <div className="card-b muted">Could not load flows: {error}</div> : !data ? <div className="card-b muted">Loading network flows...</div> : table ? <>
        <Table cols={["Node", "Protocol", "~Source", "Destination", "~Process", "Traffic", "Verdict", "~Seen"]} empty="No flows match this filter.">{shown.map((f) => <tr key={flowKey(f)}><td><NodeLink id={f.machine_id} name={f.hostname} /></td><td className="nw"><span className="tag">{f.proto.toUpperCase()}</span><Muted>{f.direction === "ingress" ? "in" : "out"}</Muted></td><td className="mono lo">{f.src_ip}:{f.src_port}</td><td className="mono">{f.dst_ip}:{f.dst_port}</td><td className="lo">{f.process_name ? <b>{f.process_name}</b> : <Muted>Not reported</Muted>}{f.pid ? <Muted> pid {f.pid}</Muted> : null}{f.container_id && <Sub className="mono">{f.container_id.slice(0, 18)}</Sub>}</td><td className="mono nw">{fmtBytes(f.bytes)}<Sub>{f.packets.toLocaleString("en-US")} packets{f.dropped_packets > 0 && `, ${f.dropped_packets} dropped`}</Sub></td><td><Verdict f={f} /></td><td className="lo muted nw">{fmtAgo(f.last_seen_epoch_secs)}</td></tr>)}</Table><Pager page={page} per={25} total={flows.length} noun="flows" onPage={setPage} /></>
        : <TalkMap flows={flows} sel={one ? q.flow! : ""} onSel={(k) => setQuery({ flow: k })} onTable={() => setQuery({ view: "table" })} />}</div>
  );
}
const Verdict = ({ f }: { f: Flow }) => (isDrop(f) ? <St tone="bad">Dropped</St> : <St tone="ok">Allowed</St>);
const Detail = ({ f }: { f: Flow }) => <div className="flow-detail"><b><NodeLink id={f.machine_id} name={f.hostname} /></b><span className="mono">{f.src_ip}:{f.src_port} to {f.dst_ip}:{f.dst_port}</span><span className="tag">{f.proto.toUpperCase()}</span>{f.process_name && <span className="tag">{f.process_name}</span>}{f.container_id && <span className="tag mono">{f.container_id.slice(0, 14)}</span>}<span className="mono">{f.packets.toLocaleString("en-US")} packets, {fmtBytes(f.bytes)}{f.dropped_packets > 0 && `, ${f.dropped_packets.toLocaleString("en-US")} dropped`}</span><Verdict f={f} /><Btn small end onClick={() => setQuery({ flow: "" })}>Clear selection</Btn></div>;
