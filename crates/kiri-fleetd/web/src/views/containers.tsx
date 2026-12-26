import { useMemo, useState, type FormEvent } from "react";
import type { NodeConfig } from "../api/types";
import { editConfig } from "../components/configEdit";
import type { IconName } from "../components/icons";
import { emptyForm, RegistryFields } from "../components/registry";
import { FirstNode, NodeLink } from "../components/node";
import { SidePanel } from "../components/overlay";
import { Banner, Btn, cx, Empty, Field, Kv, Mono, Muted, opts, Pager, Row, RowMenu, Search, Sec, Seg, Select, St, Sub, Table, usePaged } from "../components/ui";
import { cordoned, hosts, nodePlace, plainCtrs, realNodes, type PlainContainer } from "../lib/fleet";
import { cap, fmtAgo, fmtMb, plural } from "../lib/format";
import { addContainer, readContainers, readRegistries, removeContainer, setRegistry, type ContainerSpec } from "../lib/nodeConfig";
import { resolve } from "../lib/registry";
import { closeDrawer, go, openDrawer, setQuery, useRoute } from "../state/router";
import { canEdit, useStore } from "../state/store";
import { useApi } from "../state/useApi";
import { machinePath } from "./nodes";

const State = ({ c }: { c: PlainContainer }) => <St tone={c.state === "running" ? "ok" : c.state === "exited" ? "off" : "warn"}>{c.state === "exited" ? "Stopped" : cap(c.state)}</St>;
const failing = (c: PlainContainer): boolean => /restarting|dead|failed/.test(c.state);
const remove = (c: PlainContainer): void => editConfig(c.node.id, `Remove ${c.name}?`, (t) => {
  if (!readContainers(t).some((x) => x.name === c.name)) throw new Error(`${c.name} is not in this node's config, so it was started another way, such as with the Docker API. Remove it the same way`);
  return removeContainer(t, c.name);
}, closeDrawer);

export function Containers() {
  useStore();
  const { tab, q } = useRoute(), all = plainCtrs();
  if (!realNodes().length) return <section className="page on" id="p-ctrs"><div className="card"><FirstNode /></div></section>;
  if (tab === "new") return <section className="page on" id="p-ctrs"><RunContainer /></section>;
  if (!all.length) return <section className="page on" id="p-ctrs"><div className="card"><Empty icon="ctr" title="Nothing runs outside Kubernetes yet" text="A node can run a container on its own, with no cluster. Give it an image and a node, and Kiri Linux keeps it running."><Btn tone="p" icon="plus" edit onClick={() => go("ctrs", { tab: "new" })}>Run a container</Btn></Empty></div></section>;
  return <section className="page on" id="p-ctrs"><List all={all} q={q} /></section>;
}
const IS: Record<string, (c: PlainContainer) => boolean> = { all: () => true, running: (c) => c.state === "running", stopped: (c) => c.state === "exited", failing };
function List({ all, q }: { all: PlainContainer[]; q: Record<string, string> }) {
  const st = q.state && IS[q.state] ? q.state : "all", find = (q.q ?? "").trim().toLowerCase(), on = [...new Map(all.map((c) => [c.node.id, c.node])).values()];
  const rows = all.filter((c) => IS[st]!(c) && (!q.on || c.node.id === q.on) && (!find || `${c.name} ${c.image} ${c.node.hostname} ${c.ip ?? ""}`.toLowerCase().includes(find))).sort((a, b) => Number(failing(b)) - Number(failing(a)) || a.name.localeCompare(b.name)), { shown, page, setPage } = usePaged(rows, 15, `${find}${st}${q.on ?? ""}`);
  const segs: [string, IconName, string][] = [["all", "ctr", "All"], ["running", "play", "Running"], ["stopped", "stop", "Stopped"], ["failing", "alert", "Failing"]];
  return (
    <div className="card"><div className="toolbar"><Search value={q.q ?? ""} onChange={(v) => setQuery({ q: v })} placeholder="Filter by name, image or node" label="Filter containers" />
      <Seg label="Filter by state" at={st} onPick={(v) => setQuery({ state: v === "all" ? "" : v })} items={segs.map(([id, icon, label]) => ({ id, icon, label: `${label} ${all.filter(IS[id]!).length}` }))} />
      <Select value={q.on ?? ""} onChange={(v) => setQuery({ on: v })} label="Filter by node" options={[{ value: "", label: "All nodes" }, ...on.map((m) => ({ value: m.id, label: m.hostname }))]} /><span className="meta">{rows.length === all.length ? `${plural(all.length, "container")} on ${plural(on.length, "node")}` : `${rows.length} of ${all.length}`}</span>
      <Btn small tone="p" icon="plus" edit onClick={() => go("ctrs", { tab: "new" })}>Run a container</Btn></div>
      <Table cols={["Name", "State", "~Node", "~Address", "~Since", { label: "", right: true }]} empty="No containers match your filter.">{shown.map((c) => (
        <Row key={c.id} onOpen={() => openDrawer("ctr", c.id)}><td><b>{c.name}</b><Sub className="mono wrap">{c.image}</Sub></td><td><State c={c} /></td><td className="lo nw">{c.node.hostname}<Sub>{nodePlace(c.node)}</Sub></td><td className="lo mono">{c.ip || <Muted>None</Muted>}</td><td className="lo muted nw">{c.started_epoch_secs ? fmtAgo(c.started_epoch_secs) : ""}</td>
          <td className="r"><RowMenu label={`Actions for ${c.name}`} items={[{ label: "Open", icon: "look", edit: false, run: () => openDrawer("ctr", c.id) }, { label: "Its node's logs", icon: "log", edit: false, run: () => openDrawer("node", c.node.id, "logs") }, { label: "Remove", icon: "trash", danger: true, run: () => remove(c) }]} /></td></Row>))}</Table>
      <Pager page={page} per={15} total={rows.length} noun="containers" onPage={setPage} /></div>
  );
}

export function ContainerDrawer({ id }: { id: string }) {
  useStore();
  const c = plainCtrs().find((x) => x.id === id), cfg = useApi<NodeConfig>(c ? `${machinePath(c.node.id)}/config` : null, 15_000).data, spec = useMemo(() => (cfg && c ? readContainers(cfg.configYaml).find((x) => x.name === c.name) : undefined), [cfg, c?.name]);
  if (!c) return <SidePanel title="Container" onClose={closeDrawer}><Muted>That container is no longer on any node.</Muted></SidePanel>;
  const none = <Muted>{cfg ? "Not in the node's config" : "Loading"}</Muted>;
  return (
    <SidePanel title={c.name} onClose={closeDrawer}>
      <div style={{ display: "grid", gap: 14 }}><div className="acts-row"><State c={c} /><Muted>Plain container, not part of a Kubernetes cluster</Muted></div>
        <div className="acts-row"><Btn small icon="log" onClick={() => openDrawer("node", c.node.id, "logs")}>Node logs</Btn><Btn small icon="pen" onClick={() => openDrawer("node", c.node.id, "config")}>Change in config</Btn><Btn small tone="d" icon="trash" edit onClick={() => remove(c)}>Remove</Btn></div>
        {failing(c) && <Banner tone="warnb" title="It keeps stopping">The node starts it again each time. Its last lines are in the node's logs, under kiri-agent.</Banner>}</div>
      <Sec title="Where it runs"><Kv rows={[["Node", <><NodeLink id={c.node.id} /><Sub>{nodePlace(c.node)}</Sub></>], ["Reach it at", spec?.ports.length ? spec.ports.map((p) => <div key={p}><Mono>{c.node.lan_ip ?? c.node.hostname}:{p.split(":")[0]}</Mono> <Muted>to {p.split(":").slice(1).join(":")} inside</Muted></div>) : spec ? "No port is opened" : none], ["Address inside the node", c.ip ? <Mono>{c.ip}</Mono> : <Muted>None</Muted>]]} /></Sec>
      <Sec title="How it is set up"><Kv rows={[["Image", <Mono>{c.image}</Mono>], ["Command", spec ? (spec.command.length ? <Mono>{spec.command.join(" ")}</Mono> : "The image's own") : none], ["If it stops", spec ? { always: "Start it again, always", "on-failure": "Start it again only after a failure", never: "Leave it stopped" }[spec.restart] ?? spec.restart : none], ["Started", c.started_epoch_secs ? fmtAgo(c.started_epoch_secs) : <Muted>Not reported</Muted>], ["ID", <Mono>{c.id}</Mono>]]} /></Sec>
    </SidePanel>
  );
}

/* Running a container is a change to the node's config, so the last step shows the exact lines that will be added. */
function RunContainer() {
  const free = hosts().filter((m) => m.state !== "draining" && !cordoned(m)), gb = (kib: number): number => Math.floor(kib / 1_048_576);
  const [f, setF] = useState({ name: "", host: "", ports: "", restart: "always" as ContainerSpec["restart"], cpu: "0", mem: "0", cmd: "", env: "" }), [err, setErr] = useState(""), up = (p: Partial<typeof f>): void => { setF({ ...f, ...p }); setErr(""); };
  const [reg, setReg] = useState(emptyForm);
  const host = free.find((m) => m.id === f.host) ?? [...free].sort((a, b) => b.mem_available_kib - a.mem_available_kib)[0];
  // What this node already has for the registry, so its mirror and login show here and are kept.
  const cfg = useApi<NodeConfig>(host ? `${machinePath(host.id)}/config` : null, 15_000).data, from = useMemo(() => resolve(reg, cfg ? readRegistries(cfg.configYaml) : []), [reg, cfg]);
  const name = f.name.trim() || (from.image.split("/").pop() ?? "").split(/[:@]/)[0]!.toLowerCase(), ports = f.ports.split(/[\s,]+/).filter(Boolean), env = f.env.split("\n").map((x) => x.trim()).filter(Boolean);
  const submit = (e: FormEvent): void => {
    e.preventDefault();
    const mapped = ports.map((p) => { const m = /^(\d{1,5})(?::(\d{1,5}))?(?:\/(tcp|udp))?$/.exec(p); return m && [m[1], m[2] ?? m[1]].every((n) => +n! >= 1 && +n! <= 65_535) ? `${m[1]}:${m[2] ?? m[1]}/${m[3] ?? "tcp"}` : null; });
    const bad = from.error ? from.error : !/^[a-z0-9][a-z0-9_.-]{0,62}$/.test(name) ? "Use lowercase letters, numbers, dots and hyphens in the name." : !host ? "No node can take a new container right now." : plainCtrs().some((c) => c.node.id === host.id && c.name === name) ? `${host.hostname} already runs a container called ${name}.` : mapped.includes(null) ? "Write ports as 8080:80 or 443, from 1 to 65535." : env.some((x) => !/^[A-Za-z_][\w.-]*=/.test(x)) ? "Write each setting as NAME=value." : "";
    if (bad || !host) { setErr(bad); return; }
    const spec: ContainerSpec = { name, image: from.image, command: f.cmd.trim() ? (f.cmd.match(/"[^"]*"|'[^']*'|\S+/g) ?? []).map((x) => x.replace(/^["']|["']$/g, "")) : [], ports: mapped as string[], env: Object.fromEntries(env.map((x) => [x.slice(0, x.indexOf("=")), x.slice(x.indexOf("=") + 1)])), restart: f.restart, memoryMib: Number(f.mem) || undefined, cpuPercent: Number(f.cpu) * 100 || undefined };
    editConfig(host.id, `Run ${name} on ${host.hostname}?`, (t) => { if (readContainers(t).some((x) => x.name === name)) throw new Error(`${host.hostname} already has a container called ${name} in its config`); return addContainer(from.edit ? setRegistry(t, from.edit) : t, spec); }, () => go("ctrs"));
  };
  return (
    <div className="grid g3"><div className="card"><form className="card-b form" noValidate onSubmit={submit}>
      <RegistryFields f={reg} r={from} onChange={(x) => { setReg(x); setErr(""); }} />
      <div className="row2"><Field label="Name">{(id) => <input id={id} className="inp" maxLength={63} value={f.name} onChange={(e) => up({ name: e.target.value })} placeholder="Taken from the image" autoComplete="off" spellCheck={false} />}</Field><Field label="Node">{(id) => <Select id={id} label="Node" value={f.host} onChange={(v) => up({ host: v })} options={[{ value: "", label: "Pick the emptiest" }, ...free.map((m) => ({ value: m.id, label: `${m.hostname}, ${m.cluster ? `in ${m.cluster}` : "no cluster"}, ${gb(m.mem_available_kib)} GB free` }))]} />}</Field></div>
      <Field label="Open ports" help="Port on the node, then the port inside the container. One number means the same on both. Leave empty to open nothing.">{(id) => <input id={id} className="inp mono" value={f.ports} onChange={(e) => up({ ports: e.target.value })} placeholder="8080:80, 443" autoComplete="off" spellCheck={false} />}</Field>
      <div className="f"><span className="lbl">If it stops, start it again</span><Seg label="If it stops, start it again" at={f.restart} onPick={(v) => up({ restart: v })} items={[{ id: "always", label: "Always" }, { id: "on-failure", label: "After a failure" }, { id: "never", label: "Never" }]} /></div>
      <div className="row2"><Field label="CPU limit">{(id) => <Select id={id} label="CPU limit" value={f.cpu} onChange={(v) => up({ cpu: v })} options={opts(["0", "No limit"], ["0.5", "Half a core"], ["1", "1 core"], ["2", "2 cores"], ["4", "4 cores"], ["8", "8 cores"])} />}</Field><Field label="Memory limit">{(id) => <Select id={id} label="Memory limit" value={f.mem} onChange={(v) => up({ mem: v })} options={opts(["0", "No limit"], ...[256, 512, 1024, 2048, 4096, 8192].map((n): [string, string] => [String(n), fmtMb(n)]))} />}</Field></div>
      <Field label="Command (optional)" help="Replaces the image's own start command.">{(id) => <input id={id} className="inp mono" value={f.cmd} onChange={(e) => up({ cmd: e.target.value })} placeholder="Leave empty to run what the image runs" autoComplete="off" spellCheck={false} />}</Field>
      <Field label="Settings to pass in" help="One NAME=value on each line. They are written into the node's config, so keep passwords elsewhere.">{(id) => <textarea id={id} className="inp mono" rows={4} spellCheck={false} value={f.env} onChange={(e) => up({ env: e.target.value })} placeholder="LOG_LEVEL=info" />}</Field>
      {err && <div className="err" role="alert">{err}</div>}<div className="acts-row"><Btn type="submit" tone="p" icon="look" disabled={!canEdit()}>Review the change</Btn><Btn onClick={() => go("ctrs")}>Cancel</Btn></div></form></div>
      <div className={cx("card")}><div className="card-h"><h3>What you get</h3></div><div className="card-b">{!host ? <Muted>No node can take a new container right now.</Muted> : <Kv rows={[
        ["Runs on", <>{host.hostname}<Sub>{f.host ? nodePlace(host) : "The node with the most free memory"}</Sub></>], ["Registry", from.label], ["Image", from.image ? <Mono>{from.image}</Mono> : <Muted>Not given yet</Muted>], ["Name", name || <Muted>Taken from the image</Muted>], ["Reach it at", ports.length ? ports.map((p) => <div key={p}><Mono>{host.lan_ip ?? host.hostname}:{p.split(/[:/]/)[0]}</Mono></div>) : "Nothing opened: only other containers on that node can talk to it"],
        ["If it stops", { always: "Kiri Linux starts it again, always", "on-failure": "Kiri Linux starts it again after a failure", never: "It stays stopped" }[f.restart]], ["Limits", [f.cpu !== "0" && `${f.cpu} CPU`, f.mem !== "0" && `${fmtMb(Number(f.mem))} memory`].filter(Boolean).join(", ") || "None: it can use what the node has free"], ["Settings passed in", env.length ? plural(env.length, "environment variable") : "None"],
        ["How it is sent", "As a change to the node's config. You see the exact lines first."]]} />}</div></div></div>
  );
}
