import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { api, enc, errorText, get, isDemo, isUnauthorized, stream } from "../api/client";
import type { AlertAnswer, ConfigDiff, Drive, GpuAnswer, LogLine, Machine, Nic, NodeCommand, NodeConfig } from "../api/types";
import { DiffNotes, DiffView, pushConfig } from "../components/configEdit";
import { isNvme, linkUp, SilDrive } from "../components/hardware";
import { Icon } from "../components/icons";
import { Blade, bladeScale, EnvBadge, FirstNode, MiniCell, Slots, Temp } from "../components/node";
import { SidePanel } from "../components/overlay";
import { Banner, Btn, cx, Kv, Li, Link, Meter, Mono, Muted, NodeState, opts, Pager, Pill, Row, Search, Sec, Seg, Select, St, Sub, Table, Tabs, Usage, usePaged } from "../components/ui";
import { actWord, bulkAct, nodeAct, revoke, type NodeAction } from "../lib/actions";
import { cordoned, cpuPct, isOpen, level, memPct, nodePlace, roleName, signedBoot, tele, tempTone, vmsOn } from "../lib/fleet";
import { cap, fmtAgo, fmtBytes, fmtClock, fmtGb, fmtMb, fmtMem, fmtSpeed, fmtUptime, plural, shortImage, sum } from "../lib/format";
import { readFirewall } from "../lib/nodeConfig";
import { useHistory } from "../lib/series";
import { closeDrawer, getRoute, go, navigate, openDrawer, setDrawerTab, setQuery, useRoute } from "../state/router";
import { S, toast, useStore, watchNode } from "../state/store";
import { useApi } from "../state/useApi";

export const machinePath = (id: string): string => `/api/v1/machines/${enc(id)}`;

/* ---- The list ---- */
const RANK: Record<string, number> = { offline: 0, "rolled-back": 1, upgrading: 2, rebooting: 2, draining: 3 };
type Group = "" | "region" | "rack" | "cluster";
export function Nodes() {
  const s = useStore(), { tab, q } = useRoute(), { history } = useHistory(), [per, setPer] = useState(15), [group, setGroup] = useState<Group>(""), [picked, setPicked] = useState<ReadonlySet<string>>(new Set());
  const all = s.machines.filter((m) => m.state !== "pending"), find = (q.q ?? "").trim().toLowerCase(), status = q.status ?? "", cards = tab === "cards";
  const hay = (m: Machine): string => `${m.hostname} ${m.id} ${m.state} ${m.cluster ?? ""} ${m.role ?? ""} ${m.mesh_ip} ${m.lan_ip ?? ""} ${m.os_image} ${Object.entries(m.labels).map(([k, v]) => `${k}=${v}`).join(" ")}`.toLowerCase();
  const groupOf = (m: Machine): string => group === "region" ? m.labels.region || "No region" : group === "rack" ? (m.labels.rack ? `${m.labels.region ? `${m.labels.region}, ` : ""}rack ${m.labels.rack}` : "No rack") : group === "cluster" ? m.cluster || "Free, in no cluster" : "";
  const list = all.filter((m) => (!status || m.state === status) && (!find || hay(m).includes(find))).sort((a, b) => (cards && group ? groupOf(a).localeCompare(groupOf(b), undefined, { numeric: true }) : 0) || (RANK[a.state] ?? 9) - (RANK[b.state] ?? 9));
  const { shown, page, setPage } = usePaged(list, per, `${find}|${status}|${group}|${cards}`), chosen = all.filter((m) => picked.has(m.id)), allOn = shown.length > 0 && shown.every((m) => picked.has(m.id));
  const toggle = (ids: string[], on: boolean): void => { const n = new Set(picked); ids.forEach((id) => (on ? n.add(id) : n.delete(id))); setPicked(n); };
  if (!all.length) return <section className="page on" id="p-machines"><div className="card"><FirstNode /></div></section>;
  const states = [...new Set([...all.map((m) => m.state), ...(status ? [status] : [])])].sort(), max = cards ? bladeScale(shown, history) : 0, bulk = (a: NodeAction, icon: "prohibit" | "ok" | "drain" | "refresh"): React.ReactNode => <Btn small edit icon={icon} onClick={() => bulkAct(chosen, a)}>{actWord(a)}</Btn>;
  const groups = cards && group ? [...new Set(shown.map(groupOf))] : [""];
  return (
    <section className="page on" id="p-machines"><div className="card">
      <div className="toolbar"><Search value={q.q ?? ""} onChange={(v) => setQuery({ q: v })} placeholder="Filter by name, IP, cluster or label" label="Filter nodes" />
        <Select value={status} onChange={(v) => setQuery({ status: v })} label="Filter by status" options={[{ value: "", label: "All statuses" }, ...states.map((x) => ({ value: x, label: cap(x.replace("-", " ")) }))]} />
        <span className="meta">{list.length === all.length ? plural(all.length, "node") : `${list.length} of ${all.length}`}</span>
        {cards && <Select value={group} onChange={(v) => setGroup(v as Group)} label="Group the cards" options={opts(["", "No grouping"], ["region", "Group by region"], ["rack", "Group by rack"], ["cluster", "Group by cluster"])} />}
        <Seg label="View" at={cards ? "cards" : "table"} onPick={(t) => navigate({ ...getRoute(), tab: t })} items={[{ id: "table", label: "Table", icon: "table", iconOnly: true }, { id: "cards", label: "Hardware cards", icon: "grid", iconOnly: true }]} /></div>
      {chosen.length > 0 && <div className="bulk"><b>{plural(chosen.length, "node")} selected</b>{bulk("cordon", "prohibit")}{bulk("uncordon", "ok")}{bulk("drain", "drain")}{bulk("reboot", "refresh")}<Link onClick={() => setPicked(new Set())}>Clear</Link></div>}
      {cards && list.length > 0 ? groups.map((g) => { const ms = shown.filter((m) => groupOf(m) === g); return <section key={g} className={g ? "rgrp" : undefined}>{g && <h4><b>{g}</b><span>{plural(list.filter((m) => groupOf(m) === g).length, "node")}</span></h4>}<div className="rack many">{ms.map((m) => <Blade key={m.id} m={m} h={history} max={max} onPick={() => openDrawer("node", m.id)} />)}</div></section>; })
        : <Table empty="No nodes match your filter." cols={[{ key: "sel", label: <input type="checkbox" checked={allOn} aria-label="Select every node on this page" onChange={(e) => toggle(shown.map((m) => m.id), e.target.checked)} /> }, "Node", "Status", "~Cluster", "~Image", "~CPU", "Memory", "~Temp", "~Seen"]}>
          {shown.map((m) => (
            <Row key={m.id} className={picked.has(m.id) ? "picked" : ""} onOpen={() => openDrawer("node", m.id)}>
              <td className="selc" onClick={(e) => e.stopPropagation()}><input type="checkbox" checked={picked.has(m.id)} aria-label={`Select ${m.hostname}`} onChange={(e) => toggle([m.id], e.target.checked)} /></td>
              <td><b>{m.hostname}</b><EnvBadge m={m} /><Sub>{nodePlace(m)}</Sub></td><td><NodeState state={m.state} />{cordoned(m) && <Sub>Cordoned</Sub>}</td><td className="lo">{m.cluster ? <>{m.cluster}<Sub>{roleName(m.role)}</Sub></> : <Muted>None</Muted>}</td>
              <td className="lo nw"><Mono>{shortImage(m.os_image)}</Mono> &nbsp;<Slots m={m} /></td><td className="lo"><MiniCell m={m} k="cpu" h={history} /></td><td><MiniCell m={m} k="mem" h={history} /></td><td className="lo tcell"><Temp m={m} none={<Muted>n/a</Muted>} /></td><td className="lo muted nw">{fmtAgo(m.last_seen_epoch_secs)}</td>
            </Row>))}
        </Table>}
      <div className="pgfoot"><Select value={String(per)} onChange={(v) => setPer(Number(v))} label="Nodes per page" options={opts(["15", "15 per page"], ["25", "25 per page"], ["50", "50 per page"], ["100", "100 per page"])} /><Pager page={page} per={per} total={list.length} noun="nodes" onPage={setPage} /></div>
    </div></section>
  );
}

/* ---- One node ---- */
const CMD: Record<string, ["ok" | "warn" | "bad", string]> = { queued: ["warn", "Queued"], running: ["warn", "In progress"], completed: ["ok", "Done"], failed: ["bad", "Failed"], expired: ["bad", "Not confirmed"] };
const CmdState = ({ a }: { a: NodeCommand }) => { const [tone, word] = CMD[a.status] ?? ["off" as const, a.status]; return <St tone={tone}>{word}</St>; };

export function NodeDrawer({ id, tab }: { id: string; tab: string }) {
  const s = useStore(), m = s.machines.find((x) => x.id === id);
  useEffect(() => watchNode(id), [id]);
  if (!m) return <SidePanel title="Node" onClose={closeDrawer}><Muted>There is no node {id} in this fleet. It may have been removed.</Muted></SidePanel>;
  if (m.state === "pending") return <SidePanel title={m.hostname} onClose={closeDrawer}><Banner tone="warnb" title="Waiting for approval" end={<Btn small onClick={() => go("media")}>Open Pairing</Btn>}>Its details show once you have checked its pairing code and approved it.</Banner></SidePanel>;
  const t = tele(m), acts = t?.actions ?? [], open = acts.filter(isOpen), down = ["offline", "rebooting", "upgrading", "revoked"].includes(m.state), last = acts[0], shown = [...open, ...(last && !isOpen(last) && last.status !== "completed" ? [last] : [])], events = m.recent_events.length + acts.length;
  const act = (a: NodeAction, icon: "prohibit" | "ok" | "drain" | "refresh" | "undo" | "power", off = down, danger = false): React.ReactNode => <Btn small edit icon={icon} tone={danger ? "d" : undefined} disabled={off || open.some((x) => x.action === a)} onClick={() => nodeAct(m, a)}>{actWord(a)}</Btn>;
  const tabs = [{ id: "overview", label: "Overview" }, { id: "network", label: "Network", more: "and drives" }, { id: "workloads", label: "Workloads", more: "and services", n: m.containers.length + m.workloads.length + vmsOn(m.id).length }, { id: "logs", label: "Logs" }, { id: "config", label: "Config" }, { id: "events", label: "Events", n: events }], at = tabs.some((x) => x.id === tab) ? tab : "overview";
  return (
    <SidePanel title={m.hostname} onClose={closeDrawer}>
      <div style={{ display: "grid", gap: 16 }}>
        <div className="acts-row"><NodeState state={m.state} />{m.labels?.environment === "docker" && <Pill tone="info">Docker</Pill>}{t?.cordoned && <Pill tone="warn">Cordoned</Pill>}<Muted>{nodePlace(m)}</Muted></div>
        {m.state !== "revoked" && <div className="acts-row">{t?.cordoned ? act("uncordon", "ok") : act("cordon", "prohibit")}{act("drain", "drain", down || m.state === "draining")}{act("reboot", "refresh")}{act("rollback", "undo", down, true)}{act("poweroff", "power", down, true)}<Btn small edit tone="d" icon="xCircle" onClick={() => revoke(m)}>Revoke</Btn></div>}
        {shown.length > 0 && <div className="lis">{shown.map((a) => <Li key={a.id} title={actWord(a.action)} sub={a.detail || "Waiting for the node to check in."}><CmdState a={a} /></Li>)}</div>}
        {m.state === "rolled-back" && m.rollback_reason && <Banner title="Rolled back" end={m.cluster && <Btn small onClick={() => go("clusters", { tab: "upgrades" })}>Open upgrades</Btn>}>{m.rollback_reason}</Banner>}
        {m.state === "offline" && <Banner tone="warnb" title="Offline">Last heartbeat was {fmtAgo(m.last_seen_epoch_secs)}. Everything below is from its last report.</Banner>}
        <OpenAlerts m={m} />
      </div>
      <Tabs label="Node details" items={tabs} at={at} onPick={setDrawerTab} />
      <div className="pane" role="tabpanel" key={at}>
        {at === "overview" && <NodeOverview m={m} down={down} />}{at === "network" && <NodeHardware m={m} />}{at === "workloads" && <NodeWorkloads m={m} />}{at === "logs" && <NodeLogs m={m} />}{at === "config" && <NodeConfigTab m={m} />}{at === "events" && <NodeEvents m={m} acts={acts} />}
      </div>
    </SidePanel>
  );
}
function OpenAlerts({ m }: { m: Machine }) {
  const { data } = useApi<AlertAnswer>(`/api/v1/observe/alerts?machine=${enc(m.id)}&unacked=true&limit=50`, 15_000), a = data?.alerts ?? [];
  if (!a.length) return null;
  return <Banner tone="warnb" title={plural(a.length, "open alert")} end={<Btn small icon="bell" onClick={() => go("observe", { tab: "alerts", q: { node: m.id } })}>See {a.length > 1 ? "them" : "it"}</Btn>}>{a[0]!.detail || a[0]!.rule_id}{a.length > 1 && ` and ${a.length - 1} more`}</Banner>;
}
function NodeOverview({ m, down }: { m: Machine; down: boolean }) {
  const t = tele(m), load = m.load_avg, hash = (t?.rootfsSha256 ?? "").replace(/^sha256:/, ""), tpm = t?.tpmStatus ?? "", back = t?.actions.find((a) => a.action === "rollback"), flipped = back?.status === "completed" && (back.finishedAt ?? 0) > m.last_seen_epoch_secs - m.uptime_secs, late = down ? ", at its last report" : "", none = <Muted>Not reported</Muted>;
  return (
    <>
      <div className="sec" style={{ gap: 18 }}>
        <Usage name="CPU" value={cpuPct(m, true)} text={`${plural(m.cpu_cores, "core")}, load ${load.map((x) => x.toFixed(2)).join(", ")}${late}`} /><Usage name="Memory" value={memPct(m, true)} text={`${fmtMem((m.mem_total_kib * memPct(m, true)) / 100)} of ${fmtMem(m.mem_total_kib)}${late}`} />
        {t?.diskTotalGb ? <Usage name="Disk" value={((t.diskUsedGb ?? 0) / t.diskTotalGb) * 100} text={`${fmtGb(t.diskUsedGb ?? 0)} of ${fmtGb(t.diskTotalGb)}`} /> : null}</div>
      <Sec title="Immutable root" note="Read-only, runs from memory">
        <div className="ab">{["A", "B"].map((x) => { const on = m.active_slot === x, img = on ? m.os_image : m.standby_image; return <div key={x} className={on ? "run" : ""}><small>Slot {x}<span>{on ? "Active" : img || t?.slotStaged === x ? "Staged" : "Not reported"}</span></small><b className="mono">{img ? shortImage(img) : "unknown"}</b></div>; })}</div>
        <Kv rows={[["Root hash", hash ? <Mono>sha256:{hash}</Mono> : none], flipped && ["Rollback", "Set. The node runs from the other slot after its next reboot."]]} /></Sec>
      <Sec title="Identity"><Kv rows={[
        ["TPM 2.0", !tpm || tpm === "unknown" ? none : <St tone={signedBoot(tpm) ? "ok" : /fail|mismatch|invalid|tamper/i.test(tpm) ? "bad" : "off"}>{cap(tpm)}</St>], ["SSH", "No daemon on this image"], ["Kernel", <Mono>{t?.kernelVersion || m.kernel_version || "unknown"}</Mono>], ["Processor", `${plural(m.cpu_cores, "core")}, ${m.arch}`], ["Node ID", <Mono>{m.id}</Mono>],
        ["Cluster", m.cluster ? <><Link onClick={() => go("cluster", { name: m.cluster! })}>{m.cluster}</Link>, {roleName(m.role).toLowerCase()}</> : "None"], ["Uptime", fmtUptime(m.uptime_secs)], ["Last seen", fmtAgo(m.last_seen_epoch_secs)], ["Fleet config", `Revision ${m.applied_fleet_rev} applied${m.applied_fleet_rev === m.desired_fleet_rev ? "" : `, ${m.desired_fleet_rev} on its way`}`],
        ["Labels", Object.keys(m.labels).length ? Object.entries(m.labels).map(([k, v]) => <span className="tag" key={k}>{k}={v}</span>) : "None"], ["Pairing code", <Mono>{m.pairing_code}</Mono>], ["Node API", <Link onClick={() => go("access", { tab: "api" })}>Credentials are in API access</Link>],
      ]} /></Sec>
      <Sec title="Look closer"><div className="acts-row"><Btn small icon="observe" onClick={() => go("observe", { q: { node: m.id } })}>Its metrics</Btn><Btn small icon="bell" onClick={() => go("observe", { tab: "alerts", q: { node: m.id } })}>Its alerts</Btn><Btn small icon="network" onClick={() => go("observe", { tab: "flows", q: { node: m.id } })}>Who it talks to</Btn></div></Sec>
    </>
  );
}

function Bay({ m, d, i }: { m: Machine; d: Drive; i: number }) {
  const io = S().driveRates[m.id]?.[d.name];
  return (
    <article className="blade bay"><div className="blade-in">
      <div className="bl1"><span className="nm">Bay {i + 1} / {isNvme(d) ? "NVMe" : "SATA"}</span><i className={cx("led", d.life !== null && (d.life < 10 ? "bad" : "ok"))} />{d.temp !== null && <span className={`tc ${d.temp >= 70 ? "t-crit" : d.temp >= 55 ? "t-warn" : "t-ok"}`}>{d.temp}°C</span>}</div><SilDrive d={d} />
      <div className="bl2">{[d.model, d.gb ? fmtGb(d.gb) : ""].filter(Boolean).join(", ") || "Model not reported"}</div><div className="bl2">{io ? <><span className="s1">R {fmtSpeed(io.read)}</span> &nbsp;<span className="s2">W {fmtSpeed(io.write)}</span></> : d.readSectors === null ? "Speed not reported" : "Measuring speed"}</div>
      <div className="bl3"><b>{d.used === null || !d.gb ? "Use not reported" : `${fmtGb((d.gb * d.used) / 100)} / ${fmtGb(d.gb)}`}</b>{d.used !== null && <Mono>{d.used.toFixed(1)}%</Mono>}</div><span className={cx("bar", level(d.used ?? 0))}><i style={{ width: `${d.used ?? 0}%` }} /></span>
      <div className="bay-f"><span>{d.life === null ? "SMART not reported" : `SMART: ${d.life}% life left`}</span><Mono>{d.mount ?? d.name}</Mono></div></div></article>
  );
}
const NicRow = ({ n }: { n: Nic }) => <Li title={<Mono>{n.name}</Mono>} sub={[n.model, n.driver, n.mac, n.rxBytes !== null && n.txBytes !== null ? `${fmtBytes(n.rxBytes)} in, ${fmtBytes(n.txBytes)} out` : ""].filter(Boolean).join(" · ")}><St tone={linkUp(n) ? "ok" : "off"}>{!linkUp(n) ? "No link" : n.speed === null ? "Up" : n.speed >= 1000 ? `${n.speed / 1000} Gb/s` : `${n.speed} Mb/s`}</St></Li>;
function NodeHardware({ m }: { m: Machine }) {
  const t = tele(m), drives = t?.drives ?? [], nics = t?.nics ?? [], known = drives.filter((d) => d.gb), total = sum(known, (d) => d.gb!), used = sum(known, (d) => (d.gb! * (d.used ?? 0)) / 100), vms = vmsOn(m.id), vm = Math.min(used, sum(vms, (v) => v.diskGb)), gpus = useApi<GpuAnswer>(`/api/v1/observe/gpus?machine=${enc(m.id)}`, 5000).data?.gpus ?? [], cfg = useApi<NodeConfig>(`${machinePath(m.id)}/config`, 20_000).data, fw = cfg ? readFirewall(cfg.configYaml) : null;
  const space: [string, string, "vm" | "ctr" | "node", number][] = [["c-vm", "Virtual machine disks", "vm", vm], ["c-k8s", "Images, containers and the system", "ctr", used - vm], ["c-free", "Free", "node", total - used]];
  return (
    <>
      <Sec title="Drive bays" note={total ? `${fmtGb(used)} of ${fmtGb(total)} in use` : ""}>{drives.length ? <div className="bays">{drives.map((d, i) => <Bay key={d.name} m={m} d={d} i={i} />)}</div> : <Muted>Not reported by this node.</Muted>}</Sec>
      {total > 0 && <Sec title="What is on its drives" note={`${plural(vms.length, "VM disk")}, counted at full size`}><div className="stk" aria-hidden="true">{space.map(([c, , , gb]) => gb > 0 && <i key={c} className={c} style={{ flex: `${gb} 0 0` }} />)}</div><div className="rows">{space.map(([c, name, icon, gb]) => <div key={c} className={`al sp ${c}`}><i /><Icon n={icon} /><span>{name}</span><span className="bar"><i style={{ width: `${(gb / total) * 100}%` }} /></span><span className="q">{fmtGb(gb)}</span><span className="p">{Math.round((gb / total) * 100)}%</span></div>)}</div></Sec>}
      {gpus.length > 0 && <Sec title="GPUs" note={gpus.length}><Table cols={["Card", "In use", "Memory", "Heat", "~Power"]}>{gpus.map((g) => <tr key={g.bdf}><td><b>{g.model}</b><Sub className="mono">{g.bdf} · {g.driver}</Sub></td><td>{g.utilization_pct === null ? <Muted>n/a</Muted> : <Meter value={g.utilization_pct} />}</td><td className="mono nw">{fmtMb(g.vram_used_mib)} of {fmtMb(g.vram_total_mib)}</td><td className={`mono ${g.temp_celsius === null ? "" : tempTone(g.temp_celsius)}`}>{g.temp_celsius === null ? "n/a" : `${Math.round(g.temp_celsius)}°C`}</td><td className="lo mono">{g.power_watts === null ? "n/a" : `${Math.round(g.power_watts)} W`}</td></tr>)}</Table></Sec>}
      <Sec title="Interfaces" note={nics.length || ""}>{nics.length ? <div className="lis">{nics.map((n) => <NicRow key={n.name} n={n} />)}</div> : <Muted>Not reported by this node.</Muted>}</Sec>
      <Sec title="Round trips" note="Measured by the node">{t?.rttProbes.length ? <Kv rows={t.rttProbes.map((p) => [p.name, <><Mono>{p.ms === null ? "n/a" : `${p.ms.toFixed(1)} ms`}</Mono>{p.to && <Muted> to {p.to}</Muted>}</>])} /> : <Muted>Not reported by this node.</Muted>}</Sec>
      <Sec title="Mesh and LAN"><Kv rows={[["Mesh IP", <Mono>{m.mesh_ip}/{S().overview?.mesh_cidr.split("/")[1] ?? "16"}</Mono>], ["Endpoint", <Mono>{m.endpoint ?? "pending"}</Mono>], ["LAN IP", <Mono>{m.lan_ip ?? "unknown"}</Mono>], ["WireGuard", `${plural(m.wg_peers, "peer")}, UDP ${m.wg_listen_port}`], ["Traffic", `${fmtBytes(m.wg_rx_bytes)} in, ${fmtBytes(m.wg_tx_bytes)} out`]]} /></Sec>
      <Sec title="Firewall" note={fw?.present ? (fw.enabled ? `On, ${plural(fw.ingress.length, "rule")} for incoming traffic` : "Off") : ""}><div className="acts-row"><Muted>{fw?.present ? `Incoming traffic is ${fw.defaultInput === "drop" ? "refused" : "allowed"} unless a rule says otherwise.` : "No firewall section in this node's config."}</Muted><Btn small end icon="wall" onClick={() => go("netcfg", { tab: "firewall", q: { on: m.id } })}>Open rules</Btn></div></Sec>
    </>
  );
}
function NodeWorkloads({ m }: { m: Machine }) {
  const vms = vmsOn(m.id), c = m.containers;
  return (
    <>
      <Table cols={["Name", "State", "~Address", "~Started"]} empty="Nothing reported yet.">{[...c.map((x) => { const plain = !x.pod && !x.namespace; return (
        <Row key={x.id} onOpen={plain ? () => go("ctrs", { drawer: { kind: "ctr", id: x.id, tab: "" } }) : undefined}><td><b>{x.pod || x.name || x.id}</b> <span className="tag">{plain ? "plain container" : x.namespace || "default"}</span><Sub className="mono wrap">{x.image}</Sub></td><td><St tone={x.state === "running" ? "ok" : x.state === "exited" ? "off" : "warn"}>{cap(x.state)}</St></td><td className="mono lo">{x.ip || "none"}</td><td className="lo muted nw">{x.started_epoch_secs ? fmtAgo(x.started_epoch_secs) : ""}</td></Row>); }),
        ...m.workloads.map((w) => <tr key={w.name}><td><b>{w.name}</b> <span className="tag">{w.kind}</span><Sub>{w.detail}</Sub></td><td><St tone={/^(running|active|healthy|ok)$/i.test(w.state) ? "ok" : "off"}>{cap(w.state)}</St></td><td className="lo" /><td className="lo" /></tr>)]}</Table>
      <Sec title="Virtual machines" note={vms.length || ""}>{vms.length ? <div className="lis">{vms.map((v) => <Li key={v.id} title={<Link onClick={() => go("vms", { drawer: { kind: "vm", id: v.id, tab: "" } })}>{v.name}</Link>} sub={`${v.vcpus} vCPU, ${fmtMb(v.memoryMb)}, ${v.guestOs}`}><St tone={v.status === "running" ? "ok" : v.status === "stopped" ? "off" : v.status === "failed" ? "bad" : "warn"}>{v.isTemplate ? "Template" : cap(v.status)}</St></Li>)}</div> : <Muted>None on this node.</Muted>}</Sec>
    </>
  );
}

/* Logs: the last lines first, then the live stream. A stream that ends is opened again after two seconds. */
const UNITS = ["dmesg", "kubelet", "kiri-agent", "hypervisor"];
function NodeLogs({ m }: { m: Machine }) {
  const [unit, setUnit] = useState(""), [follow, setFollow] = useState(true), [st, setSt] = useState<{ lines: LogLine[]; ready: boolean; err: string }>({ lines: [], ready: false, err: "" }), box = useRef<HTMLDivElement>(null), stick = useRef(true);
  useEffect(() => { setSt({ lines: [], ready: false, err: "" }); stick.current = true; }, [m.id, unit]);
  useEffect(() => {
    const ctl = new AbortController(), path = `${machinePath(m.id)}/logs`, u = unit ? `&unit=${enc(unit)}` : "";
    const add = (more: LogLine[]): void => setSt((s) => { const seen = new Set(s.lines.map((x) => x.id)), fresh = more.filter((x) => !seen.has(x.id)); return { lines: fresh.length ? [...s.lines, ...fresh].sort((a, b) => a.id - b.id).slice(-2000) : s.lines, ready: true, err: "" }; });
    (async () => {
      for (let first = true; !ctl.signal.aborted; first = false) {
        try {
          if (first || isDemo()) { const r = await get<{ lines?: LogLine[] }>(`${path}?limit=200${u}`); if (!ctl.signal.aborted) add(r.lines ?? []); }
          if (!follow) return;
          if (!isDemo()) await stream(`${path}/stream?limit=100${u}`, ctl.signal, (ev, data) => { if (ev === "log") try { add([JSON.parse(data) as LogLine]); } catch { /* skip a broken frame */ } });
        } catch (e) { if (ctl.signal.aborted || isUnauthorized(e)) return; setSt((s) => ({ ...s, ready: true, err: errorText(e) })); }
        await new Promise((r) => setTimeout(r, 2000));
      }
    })();
    return () => ctl.abort();
  }, [m.id, unit, follow]);
  useLayoutEffect(() => { if (stick.current && box.current) box.current.scrollTop = box.current.scrollHeight; }, [st.lines]);
  return (
    <div className="sec" style={{ gap: 14 }}>
      <Seg className="logseg" label="Which log to show" at={unit} onPick={setUnit} items={[{ id: "", label: "All" }, ...UNITS.map((x) => ({ id: x, label: x }))]} />
      <div className="logv" ref={box} tabIndex={0} role="log" aria-live="off" aria-label={`Log lines from ${m.hostname}`} onScroll={(e) => { const b = e.currentTarget; stick.current = b.scrollHeight - b.scrollTop - b.clientHeight < 40; }}>
        {st.lines.map((x) => { const tone = /^(err|error|crit|critical|fatal|emerg|alert)$/.test(x.level) ? "bad" : /^warn/.test(x.level) ? "warn" : ""; return <div key={x.id} className={tone}><time>{fmtClock(x.ts)}</time><span className="u">{x.unit}</span><span>{tone && <b>{x.level} </b>}{x.message}</span></div>; })}
        {!st.lines.length && <p className="muted">{st.ready ? "No lines yet. New ones appear here as the node sends them." : "Loading logs..."}</p>}</div>
      <div className="acts-row"><Muted>{st.err ? `Lost the log: ${st.err}. ${follow ? "Trying again." : ""}` : !st.ready ? "Loading" : follow ? "Following" : "Paused"}</Muted><Btn small end icon={follow ? "pause" : "play"} onClick={() => setFollow(!follow)}>{follow ? "Pause" : "Follow"}</Btn></div>
    </div>
  );
}

function NodeConfigTab({ m }: { m: Machine }) {
  const { data: c, error, reload } = useApi<NodeConfig>(`${machinePath(m.id)}/config`, 10_000), [text, setText] = useState<string | null>(null), [diff, setDiff] = useState<ConfigDiff | null>(null), [busy, setBusy] = useState(false);
  useEffect(() => { setText(null); setDiff(null); }, [m.id]);
  if (error && !c) return <Banner title="Could not load the config">{error}</Banner>;
  if (!c) return <Muted>Loading config...</Muted>;
  const now = text ?? c.configYaml, dirty = now !== c.configYaml, edit = (v: string | null): void => { setText(v); setDiff(null); }, count = (k: string): number => diff?.diffLines.filter((x) => x.kind === k).length ?? 0;
  const preview = async (): Promise<void> => { setBusy(true); try { setDiff(await api<ConfigDiff>("POST", `${machinePath(m.id)}/config/diff`, { configYaml: now })); } catch (e) { toast(`Preview failed: ${errorText(e)}`); } setBusy(false); };
  return (
    <>
      <div className="sec"><h4><label htmlFor="cfg-text" className="nw">Node config</label> <span>{m.applied_fleet_rev < m.desired_fleet_rev ? "Queued, sent when the node checks in" : m.desired_fleet_rev ? "Applied by the node" : "Nothing sent yet"}</span></h4>
        <div className="help">A kiri.node/v1 config, as TOML or YAML. Secrets show as &lt;redacted&gt; and are kept when you leave them that way.</div>
        <textarea id="cfg-text" className="inp" rows={16} spellCheck={false} readOnly={m.state === "revoked"} value={now} onChange={(e) => edit(e.target.value)} />
        <div className="acts-row"><Btn small icon="look" tone={diff ? undefined : "p"} disabled={!dirty || busy} onClick={() => void preview()}>Preview changes</Btn><Btn small icon="undo" disabled={!dirty} onClick={() => edit(null)}>Discard edits</Btn></div>
        {diff && <div style={{ display: "grid", gap: 14, gridTemplateColumns: "minmax(0,1fr)" }}><DiffNotes diff={diff} />{diff.valid && <><DiffView diff={diff} /><div className="acts-row"><Muted>{count("add")} added, {count("del")} removed</Muted><Btn small end edit tone="p" icon="send" disabled={busy} onClick={() => { setBusy(true); void pushConfig(m.id, now).then((ok) => { setBusy(false); if (ok) { edit(null); reload(); } }); }}>Send to node</Btn></div></>}</div>}</div>
      <Sec title="Revisions" note={c.revisions.length || ""}>{c.revisions.length ? <div className="lis">{c.revisions.slice(0, 10).map((r) => <Li key={r.id} title={`Revision ${r.revision}`} sub={`${fmtAgo(r.createdAt)} by ${r.actor}`}><Btn small icon="pen" onClick={() => edit(r.configYaml)}>Load into editor</Btn></Li>)}</div> : <Muted>This node has no config of its own yet. It runs the fleet config.</Muted>}</Sec>
    </>
  );
}
function NodeEvents({ m, acts }: { m: Machine; acts: NodeCommand[] }) {
  const all = [...m.recent_events.map((e) => ({ at: e.epoch_secs, t: e.summary, s: e.detail })), ...acts.map((a) => ({ at: a.createdAt, t: `${actWord(a.action)}: ${(CMD[a.status]?.[1] ?? a.status).toLowerCase()}`, s: `Asked for by ${a.actor}. ${a.detail}` }))].sort((a, b) => b.at - a.at);
  return all.length ? <div>{all.map((e, i) => <div className="ev" key={i}><time>{fmtClock(e.at)}</time><span><b>{e.t}</b><Sub>{e.s}</Sub></span></div>)}</div> : <Muted>No events recorded yet.</Muted>;
}
