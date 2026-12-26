import { useEffect, useState, type FormEvent } from "react";
import { api, enc, errorText } from "../api/client";
import type { ConsoleTicket, CreateVmRequest, Gpu, GpuAnswer, PatchVmRequest, Vm, VmBackup, VmSnapshot } from "../api/types";
import { Icon } from "../components/icons";
import { FirstNode, NodeLink } from "../components/node";
import { confirm, Foot, openModal, SidePanel } from "../components/overlay";
import { OsLogo } from "../components/OsLogo";
import { Banner, Btn, Check, copyText, Empty, Field, IconBtn, Kv, Li, Mono, Muted, opts, Pager, Row, RowMenu, Search, Sec, Seg, Select, St, Sub, Table, Tabs, usePaged, type TabItem } from "../components/ui";
import { vmAct, vmPath, vmSettled } from "../lib/actions";
import { cordoned, hostOf, hosts, nodePlace, realNodes } from "../lib/fleet";
import { archOf, GUESTS, imageFor, uefiFor, type Guest } from "../lib/guests";
import { cap, fmtAgo, fmtGb, fmtMb, now, plural, sum } from "../lib/format";
import { closeDrawer, getRoute, go, navigate, openDrawer, setDrawerTab, setQuery, useRoute } from "../state/router";
import { canEdit, change, S, toast, useStore } from "../state/store";
import { useApi } from "../state/useApi";

const WORD: Partial<Record<Vm["status"], string>> = { resizing: "Changing hardware", cloning: "Being cloned", restoring: "Restoring", queued: "Queued" };
export const VmState = ({ v }: { v: Vm }) => (v.isTemplate && v.status === "stopped" ? <St tone="off">Template</St> : <St tone={v.status === "running" ? "ok" : v.status === "stopped" ? "off" : v.status === "failed" ? "bad" : "warn"}>{WORD[v.status] ?? cap(v.status)}</St>);
const NAME = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const nameError = (n: string): string => (!n ? "Give it a name." : !NAME.test(n) ? "Use lowercase letters, numbers and hyphens in the name." : S().vms.some((v) => v.name === n) ? `There is already a VM called ${n}.` : "");
/** A bare IPv4 or IPv6 address, or one with a prefix: what the controller takes. The browser's own parser settles which IPv6 spellings are valid. */
const ipOk = (v: string): boolean => {
  const [ip = "", bits, more] = v.split("/"), six = ip.includes(":");
  if (more !== undefined || (bits !== undefined && !(/^\d{1,3}$/.test(bits) && Number(bits) <= (six ? 128 : 32)))) return false;
  if (!six) return /^\d+(\.\d+){3}$/.test(ip) && ip.split(".").every((n) => /^(0|[1-9]\d{0,2})$/.test(n) && Number(n) <= 255);
  if (!/^[0-9a-f:.]+$/i.test(ip)) return false;
  try { return !!new URL(`http://[${ip}]/`); } catch { return false; }
};
const byRoom = () => hosts().filter((m) => m.state !== "draining" && !cordoned(m)).sort((a, b) => b.mem_available_kib - a.mem_available_kib);
const freeGb = (kib: number): number => Math.floor(kib / 1_048_576);

export function Vms() {
  const s = useStore(), { tab, q } = useRoute();
  if (!realNodes().length) return <section className="page on" id="p-vms"><div className="card"><FirstNode /></div></section>;
  if (tab === "new") return <section className="page on" id="p-vms"><CreateVm key={q.from ?? ""} /></section>;
  const tpl = s.vms.filter((v) => v.isTemplate), vms = s.vms.filter((v) => !v.isTemplate), on = vms.filter((v) => v.status === "running");
  const stat = (k: string, v: string): React.ReactNode => { const [n, ...u] = v.split(" "); return <div className="card stat" key={k}><small>{k}</small><b>{n} <em>{u.join(" ")}</em></b></div>; };
  return (
    <section className="page on" id="p-vms">
      <Tabs label="Virtual machines" at={tab} onPick={(t) => navigate({ ...getRoute(), tab: t, q: {} })} items={[{ id: "list", label: "Virtual machines", n: vms.length }, { id: "templates", label: "Templates", n: tpl.length }]} />
      {tab === "templates" ? <Templates list={tpl} /> : <>
        {vms.length > 0 && <div className="grid g4">{stat("Running", `${on.length} / ${vms.length}`)}{stat("vCPU in use", String(sum(on, (v) => v.vcpus)))}{stat("Memory in use", on.length ? fmtMb(sum(on, (v) => v.memoryMb)) : "0 GB")}{stat("Disk provisioned", fmtGb(sum(vms, (v) => v.diskGb)))}</div>}
        <List vms={vms} q={q} /></>}
    </section>
  );
}
function List({ vms, q }: { vms: Vm[]; q: Record<string, string> }) {
  const find = (q.q ?? "").trim().toLowerCase(), st = q.state ?? "", on = [...new Set(vms.map((v) => v.machineId))];
  const rows = vms.filter((v) => (!st || (st === "busy" ? !vmSettled(v) && v.status !== "failed" : v.status === st)) && (!q.on || v.machineId === q.on) && (!find || `${v.name} ${v.guestOs} ${v.ipAddress} ${hostOf(v.machineId)}`.toLowerCase().includes(find))), { shown, page, setPage } = usePaged(rows, 15, `${find}${st}${q.on ?? ""}`);
  if (!vms.length) return <div className="card"><Empty icon="vm" title="No virtual machines yet" text="Run a Linux guest on one of your nodes, side by side with its containers."><Btn tone="p" icon="plus" edit onClick={() => go("vms", { tab: "new" })}>Create VM</Btn></Empty></div>;
  return (
    <div className="card"><div className="toolbar"><Search value={q.q ?? ""} onChange={(v) => setQuery({ q: v })} placeholder="Filter by name, guest or IP" label="Filter virtual machines" /><Select value={st} onChange={(v) => setQuery({ state: v })} label="Filter by state" options={opts(["", "All states"], ["running", "Running"], ["stopped", "Stopped"], ["busy", "Changing"], ["failed", "Failed"])} />
      <Select value={q.on ?? ""} onChange={(v) => setQuery({ on: v })} label="Filter by host" options={[{ value: "", label: "All hosts" }, ...on.map((id) => ({ value: id, label: hostOf(id) }))]} /><span className="meta">{rows.length === vms.length ? plural(vms.length, "VM") : `${rows.length} of ${vms.length}`}</span><Btn tone="p" icon="plus" edit onClick={() => go("vms", { tab: "new" })}>Create VM</Btn></div>
      <Table cols={["Name", "State", "~Host", "~Size", "~Disk", "~IP address", { label: "", right: true }]} empty="No virtual machines match your filter.">{shown.map((v) => { const run = v.status === "running", still = !vmSettled(v); return (
        <Row key={v.id} onOpen={() => openDrawer("vm", v.id)}><td><b>{v.name}</b><Sub>{v.guestOs}{v.gpuPciBdf && ", with a GPU"}</Sub></td><td><VmState v={v} /></td><td className="lo">{hostOf(v.machineId)}</td><td className="lo nw">{v.vcpus} vCPU, {fmtMb(v.memoryMb)}</td><td className="lo nw">{fmtGb(v.diskGb)}</td><td className="lo">{v.ipAddress ? <Mono>{v.ipAddress}</Mono> : <Muted>None</Muted>}</td>
          <td className="r" onClick={(e) => e.stopPropagation()}><span className="acts-row"><Btn small icon="term" disabled={!run} onClick={() => openDrawer("vm", v.id, "console")}><span>Console</span></Btn>{run ? <IconBtn edit icon="stop" label={`Stop ${v.name}`} onClick={() => vmAct(v, "stop")} /> : <IconBtn edit icon="play" label={`Start ${v.name}`} disabled={still} onClick={() => vmAct(v, "start")} />}
            <RowMenu label={`Actions for ${v.name}`} items={[{ label: "Reboot", icon: "refresh", off: !run, run: () => vmAct(v, "reboot") }, { label: "Change hardware", icon: "cpu", off: still, run: () => openDrawer("vm", v.id, "hw") }, { label: "Snapshots", icon: "snap", edit: false, run: () => openDrawer("vm", v.id, "snapshots") }, { label: "Backups", icon: "backup", edit: false, run: () => openDrawer("vm", v.id, "backups") }, { label: "Clone", icon: "copy", off: still, run: () => cloneVm(v) }, { label: "Delete", icon: "trash", danger: true, off: v.status !== "stopped" && v.status !== "failed", run: () => vmAct(v, "delete") }]} /></span></td></Row>); })}</Table>
      <Pager page={page} per={15} total={rows.length} noun="virtual machines" onPage={setPage} /></div>
  );
}
function Templates({ list }: { list: Vm[] }) {
  return (
    <div className="card"><div className="card-h"><h3>Templates</h3><span className="acts-row"><span>A VM that never runs. New VMs are cloned from it.</span><Btn small tone="p" icon="plus" edit onClick={() => go("vms", { tab: "new", q: { from: "template" } })}>New template</Btn></span></div>
      <Table cols={["Name", "~Host", "Size", "~Made from it", { label: "", right: true }]} empty="No templates yet. Make one here, or turn a stopped VM into one under its Hardware tab.">{list.map((v) => <Row key={v.id} onOpen={() => openDrawer("vm", v.id)}><td><b>{v.name}</b><Sub>{v.guestOs}</Sub></td><td className="lo">{hostOf(v.machineId)}</td><td className="nw">{v.vcpus} vCPU, {fmtMb(v.memoryMb)}, {fmtGb(v.diskGb)}</td><td className="lo">{plural(S().vms.filter((x) => x.templateId === v.id).length, "VM")}</td><td className="r" onClick={(e) => e.stopPropagation()}><Btn small icon="copy" edit disabled={!vmSettled(v)} onClick={() => cloneVm(v)}>New VM from this</Btn></td></Row>)}</Table></div>
  );
}

/* ---- Cloning ---- */
function cloneVm(v: Vm): void { openModal(v.isTemplate ? `New VM from ${v.name}` : `Clone ${v.name}`, (close) => <CloneForm v={v} close={close} />); }
function CloneForm({ v, close }: { v: Vm; close: () => void }) {
  const [name, setName] = useState(v.isTemplate ? "" : `${v.name}-copy`), [full, setFull] = useState(!v.isTemplate), [err, setErr] = useState(""), [busy, setBusy] = useState(false);
  const on = (useStore().vms.find((x) => x.id === v.id) ?? v).status !== "stopped";
  const submit = async (e: FormEvent): Promise<void> => { e.preventDefault(); const bad = nameError(name.trim()); setErr(bad); if (bad) return; setBusy(true); const ok = await change("Clone", () => api<Vm>("POST", `${vmPath(v.id)}/clone`, v.isTemplate ? { name: name.trim(), fullClone: full } : { name: name.trim(), fullClone: true }), (r) => `${r.name} is ${r.status} on ${hostOf(r.machineId)}`); setBusy(false); if (ok) { close(); go("vms"); } };
  return (
    <form className="form" onSubmit={(e) => void submit(e)}><Field label="Name" error={err} help={`It is made on ${hostOf(v.machineId)} with ${v.vcpus} vCPU, ${fmtMb(v.memoryMb)} and a ${fmtGb(v.diskGb)} disk.`}>{(id) => <input id={id} className="inp" autoFocus maxLength={63} value={name} onChange={(e) => { setName(e.target.value); setErr(""); }} autoComplete="off" spellCheck={false} />}</Field>
      {v.isTemplate ? <Check checked={full} onChange={setFull}>Copy the whole disk. Off, the new VM shares the template's disk and stores only what changes, so it is ready sooner.</Check> : <Muted>The whole disk is copied, so the two share nothing afterwards. A VM has to be stopped before it can be cloned. Only templates are cloned directly.</Muted>}
      {on && <div className="help t-warn">{v.isTemplate ? `${v.name} is not ready to clone yet.` : `Stop ${v.name} first, then clone it.`}</div>}
      <Foot><Btn onClick={close}>Cancel</Btn><Btn type="submit" tone="p" icon="copy" disabled={busy || on}>Clone</Btn></Foot></form>
  );
}

/* ---- One VM ---- */
export function VmDrawer({ id, tab }: { id: string; tab: string }) {
  const s = useStore(), v = s.vms.find((x) => x.id === id), snaps = useApi<VmSnapshot[]>(v ? `${vmPath(id)}/snapshots` : null), backups = useApi<VmBackup[]>(v ? `${vmPath(id)}/backups` : null);
  if (!v) return <SidePanel title="Virtual machine" onClose={closeDrawer}><Muted>That virtual machine is no longer in this fleet.</Muted></SidePanel>;
  const run = v.status === "running", still = !vmSettled(v), tabs: TabItem[] = [{ id: "overview", label: "Overview" }, { id: "hw", label: "Hardware" }, { id: "snapshots", label: "Snapshots", n: snaps.data?.length }, { id: "backups", label: "Backups", n: backups.data?.length }, ...(v.isTemplate ? [] : [{ id: "console", label: "Console" }])], at = tabs.some((t) => t.id === tab) ? tab : "overview";
  const doing: Partial<Record<Vm["status"], string>> = { resizing: "Its new hardware is being applied.", cloning: "Its disk is being copied. It can be started once that is done.", restoring: "Its disk is being put back from a backup. It cannot start until that is done." };
  return (
    <SidePanel title={v.name} onClose={closeDrawer}>
      <div style={{ display: "grid", gap: 16 }}><div className="acts-row"><VmState v={v} /><span className="muted osline"><OsLogo name={v.guestOs} />{v.guestOs}</span></div>
        <div className="acts-row">{!v.isTemplate && <>{run ? <Btn small edit icon="stop" onClick={() => vmAct(v, "stop")}>Stop</Btn> : <Btn small edit icon="play" disabled={still} onClick={() => vmAct(v, "start")}>Start</Btn>}<Btn small edit icon="refresh" disabled={!run} onClick={() => vmAct(v, "reboot")}>Reboot</Btn></>}<Btn small edit icon="copy" disabled={still} onClick={() => cloneVm(v)}>{v.isTemplate ? "New VM from this" : "Clone"}</Btn><Btn small edit tone="d" icon="trash" disabled={v.status !== "stopped" && v.status !== "failed"} title={run ? "Stop it first" : undefined} onClick={() => vmAct(v, "delete")}>Delete</Btn></div>
        {v.statusDetail ? <Banner tone={v.status === "failed" ? "" : "warnb"} title={v.status === "failed" ? "It failed" : "From its host"}>{v.statusDetail}</Banner> : still && v.status !== "failed" && <Banner tone="warnb" title={WORD[v.status] ?? cap(v.status)}>{doing[v.status] ? `${doing[v.status]} ` : ""}Waiting for {hostOf(v.machineId)} to confirm.</Banner>}</div>
      <Tabs label="Virtual machine details" items={tabs} at={at} onPick={setDrawerTab} />
      <div className="pane" role="tabpanel" key={at}>
        {at === "overview" && <><Sec title="Size"><Kv rows={[["vCPU", v.vcpus], ["Memory", fmtMb(v.memoryMb)], ["Disk", fmtGb(v.diskGb)], ["GPU", v.gpuPciBdf ? <Mono>{v.gpuPciBdf}</Mono> : "None"]]} /></Sec>
          <Sec title="Placement"><Kv rows={[["Host", <NodeLink id={v.machineId} />], ["IP address", v.ipAddress ? <Mono>{v.ipAddress}</Mono> : <Muted>None reported</Muted>], ["Bridge", v.networkBridge ? <Mono>{v.networkBridge}</Mono> : "The node's default"], ["VM ID", <Mono>{v.id}</Mono>], ["Created", fmtAgo(v.createdAt)], ["Last change", fmtAgo(v.updatedAt)]]} /></Sec>
          <Sec title="Made from"><Kv rows={[["Image", v.imageUrl ? <Mono>{v.imageUrl}</Mono> : <Muted>None given</Muted>], ["Installer disc", v.isoUrl ? <Mono>{v.isoUrl}</Mono> : "None"], v.templateId ? ["Template", S().vms.find((x) => x.id === v.templateId)?.name ?? <Mono>{v.templateId}</Mono>] : null, ["SSH key", v.sshPublicKey ? <Mono>{v.sshPublicKey.length > 60 ? `${v.sshPublicKey.slice(0, 28)}...${v.sshPublicKey.slice(-18)}` : v.sshPublicKey}</Mono> : "None"], ["Startup script", v.hasCloudInitUserData ? "Yes, not shown here" : "None"]]} /></Sec></>}
        {at === "hw" && <Hardware v={v} key={v.updatedAt} />}{at === "snapshots" && <Snapshots v={v} got={snaps} />}{at === "backups" && <Backups v={v} got={backups} />}{at === "console" && <Console v={v} />}
      </div>
    </SidePanel>
  );
}

const GpuPick = ({ id, host, value, onChange, note }: { id: string; host: string; value: string; onChange: (v: string) => void; note?: string }) => {
  const { data, loading } = useApi<GpuAnswer>(host ? `/api/v1/observe/gpus?machine=${enc(host)}` : null, 30_000), seen = new Map<string, Gpu>((data?.gpus ?? []).map((g) => [g.bdf, g])), taken = (b: string): Vm | undefined => S().vms.find((v) => v.machineId === host && v.gpuPciBdf === b && v.gpuPciBdf !== value);
  const list = [{ value: "", label: "None" }, ...[...seen.values()].filter((g) => !taken(g.bdf)).map((g) => ({ value: g.bdf, label: `${g.model}, slot ${g.bdf}` })), ...(value && !seen.has(value) ? [{ value, label: `Slot ${value}` }] : [])];
  return <><Select id={id} label="GPU" value={value} onChange={onChange} options={list} disabled={list.length === 1} />{list.length === 1 && <div className="help">{loading ? "Looking for cards" : seen.size ? "Every card on this host is taken by another VM." : "This host does not report a GPU."}</div>}{list.length > 1 && note && <div className="help">{note}</div>}</>;
};
const BRIDGE = /^[A-Za-z0-9_.-]{1,15}$/;
function Hardware({ v }: { v: Vm }) {
  const was = { vcpus: String(v.vcpus), mem: String(v.memoryMb / 1024), disk: String(v.diskGb), iso: v.isoUrl ?? "", bridge: v.networkBridge ?? "", gpu: v.gpuPciBdf ?? "", uefi: v.uefi, tpl: v.isTemplate }, [f, setF] = useState(was), [err, setErr] = useState(""), [busy, setBusy] = useState(false), up = (p: Partial<typeof f>): void => { setF({ ...f, ...p }); setErr(""); }, still = !vmSettled(v), run = v.status === "running", arm = archOf(S().machines.find((m) => m.id === v.machineId)) === "arm64";
  const body: PatchVmRequest = {};
  if (f.vcpus !== was.vcpus) body.vcpus = Number(f.vcpus);
  if (f.mem !== was.mem) body.memoryMb = Math.round(Number(f.mem) * 1024);
  if (f.disk !== was.disk) body.diskGb = Number(f.disk);
  if (f.iso.trim() !== was.iso) body.isoUrl = f.iso.trim() || null;
  if (f.bridge.trim() !== was.bridge) body.networkBridge = f.bridge.trim() || null;
  if (f.gpu !== was.gpu) body.gpuPciBdf = f.gpu || null;
  // arm64 has no BIOS, so there this only ever turns UEFI on, for a VM that was saved without it.
  if (arm ? v.uefi === false : f.uefi !== was.uefi) body.uefi = arm || f.uefi;
  if (f.tpl !== was.tpl) body.isTemplate = f.tpl;
  const dirty = Object.keys(body).length > 0;
  const save = (): void => {
    const cpu = Number(f.vcpus), mem = Number(f.mem) * 1024, disk = Number(f.disk);
    const bad = !Number.isInteger(cpu) || cpu < 1 || cpu > 128 ? "Give 1 to 128 vCPU." : !(mem >= 256 && mem <= 524_288) ? "Give 0.25 to 512 GB of memory." : !Number.isInteger(disk) || disk < v.diskGb || disk > 16_384 ? `The disk is ${v.diskGb} GB. It can grow, up to 16384 GB, but not shrink.` : f.iso.trim() && !/^https?:\/\/\S+$/.test(f.iso.trim()) ? "Give the disc's address, starting with https://." : f.bridge.trim() && !BRIDGE.test(f.bridge.trim()) ? "A bridge name is up to 15 letters and numbers, such as br0." : "";
    if (bad) { setErr(bad); return; }
    const send = (): void => { setBusy(true); void change("Change", () => api<Vm>("PATCH", vmPath(v.id), body), (r) => (r.status === v.status ? `Saved for ${v.name}` : `${v.name} is ${r.status}`)).then(() => setBusy(false)); };
    if (run && Object.keys(body).some((k) => k !== "diskGb")) confirm({ title: `Change ${v.name} while it runs?`, text: `It keeps running as it is now. The change takes effect when you next reboot it from this console.${body.diskGb === undefined ? "" : " The disk grows right away."}`, label: "Save the change", run: send, danger: false });
    else send();
  };
  const num = (label: string, k: "vcpus" | "mem" | "disk", min: number, help?: string): React.ReactNode => <Field label={label} help={help}>{(id) => <input id={id} className="inp mono" type="number" min={min} step={k === "mem" ? "any" : 1} inputMode="numeric" value={f[k]} disabled={still} onChange={(e) => up({ [k]: e.target.value })} />}</Field>;
  return (
    <div className="sec form"><div className="help">{v.isTemplate ? "Changes here apply to VMs cloned from it afterwards." : "vCPU, memory, installer disc, firmware, bridge and GPU changes take effect after the next VM reboot from this console, or at its next start. A bigger disk applies right away, and the guest then has to extend its file system."}</div><div className="row2 row3">{num("vCPU", "vcpus", 1)}{num("Memory, GB", "mem", 0.25)}{num("Disk, GB", "disk", v.diskGb, "Grows, never shrinks")}</div>
      <Field label="Installer disc" help={f.iso ? "Clear it to take the disc out." : "Nothing in the drive."}>{(id) => <input id={id} className="inp mono" type="url" value={f.iso} disabled={still} onChange={(e) => up({ iso: e.target.value })} placeholder="https://.../installer.iso" autoComplete="off" spellCheck={false} />}</Field>
      <div className="row2"><Field label="Network bridge" help="Leave empty for the node's default.">{(id) => <input id={id} className="inp mono" value={f.bridge} maxLength={15} disabled={still} onChange={(e) => up({ bridge: e.target.value })} placeholder="br0" autoComplete="off" spellCheck={false} />}</Field><Field label="GPU">{(id) => <GpuPick id={id} host={v.machineId} value={f.gpu} onChange={(gpu) => up({ gpu })} />}</Field></div>
      <div className="f"><span className="lbl">Firmware</span><Seg label="Firmware" disabled={still || arm} at={arm || f.uefi ? "uefi" : "bios"} onPick={(x) => up({ uefi: x === "uefi" })} items={[{ id: "uefi", label: "UEFI" }, { id: "bios", label: "BIOS" }]} /><div className="help">{arm ? `ARM64 guests require UEFI.${v.uefi === false ? " This one was saved with BIOS. Save hardware to correct it." : ""}` : "A guest that is already installed usually cannot start after this is switched."}</div></div>
      <Check checked={f.tpl} disabled={still || run} onChange={(tpl) => up({ tpl })}>Keep it as a template. It cannot be started, only cloned.{run && " Stop it first."}</Check>
      {err && <div className="err" role="alert">{err}</div>}<div className="acts-row"><Btn small edit tone="p" icon="check" disabled={!dirty || still || busy} onClick={save}>Save hardware</Btn><Btn small disabled={!dirty} onClick={() => { setF(was); setErr(""); }}>Discard</Btn>{still && <Muted>Waiting for its host before it takes another change.</Muted>}</div></div>
  );
}
type Got<T> = { data: T[] | null; error: string; reload: () => void };
const Rest = <T,>({ got, none }: { got: Got<T>; none: string }) => <Muted>{got.error ? `Could not load them: ${got.error}` : !got.data ? "Loading..." : none}</Muted>;
function Snapshots({ v, got }: { v: Vm; got: Got<VmSnapshot> }) {
  const [name, setName] = useState(""), list = got.data ?? [], say: Record<string, string> = { queued: "Queued, not taken yet", deleting: "Waiting for the host to delete it", failed: "The host did not take it" };
  const take = async (e: FormEvent): Promise<void> => { e.preventDefault(); if (await change("Snapshot", () => api<VmSnapshot>("POST", `${vmPath(v.id)}/snapshots`, { name: name.trim() || `snapshot-${new Date().toISOString().slice(0, 16).replace(/[:T]/g, "-")}` }), (r) => `Snapshot ${r.name} is ${r.status}`)) { setName(""); got.reload(); } };
  const del = (x: VmSnapshot): void => confirm({ title: `Delete ${x.name}?`, text: "This cannot be undone.", label: "Delete snapshot", run: async () => { if (await change("Delete", () => api<{ status: string }>("DELETE", `${vmPath(v.id)}/snapshots/${enc(x.id)}`), (r) => `${x.name} is ${r.status}`)) got.reload(); } });
  return <div className="sec"><form className="snapnew" onSubmit={(e) => void take(e)}><input className="inp" maxLength={48} value={name} onChange={(e) => setName(e.target.value)} placeholder="Name it, for example before-upgrade" aria-label="Snapshot name" autoComplete="off" spellCheck={false} /><Btn type="submit" edit icon="snap" disabled={!vmSettled(v)}>Take snapshot</Btn></form><div className="help">A snapshot keeps the disk as it is now, on the same node. To be able to go back, take a backup too: that is what can be restored from here.</div>
    {list.length ? <div className="lis">{list.map((x) => <Li key={x.id} title={x.name} sub={x.status === "ready" ? `${fmtAgo(x.createdAt)}${x.sizeMb === null ? "" : `, ${fmtMb(x.sizeMb)}`}` : say[x.status] ?? x.status}><IconBtn edit icon="trash" label={`Delete ${x.name}`} disabled={x.status === "deleting"} onClick={() => del(x)} /></Li>)}</div> : <Rest got={got} none="No snapshots yet." />}</div>;
}
export const BackupState = ({ b }: { b: VmBackup }) => <St tone={b.status === "ready" ? "ok" : b.status === "failed" ? "bad" : "warn"} title={b.detail}>{cap(b.status)}</St>;
export function restoreBackup(v: Vm, b: VmBackup, done?: () => void): void { confirm({ title: `Restore ${v.name}?`, text: `Its disk goes back to ${b.name}, taken ${fmtAgo(b.createdAt)}. Everything written since then is lost, and so are its snapshots. ${v.name} stays stopped afterwards, so you can check it before you start it.`, label: "Restore VM", run: async () => { if (await change("Restore", () => api<{ status: string }>("POST", `${vmPath(v.id)}/backups/${enc(b.id)}/restore`), (r) => `${v.name} is ${r.status}`)) done?.(); } }); }
export function deleteBackup(v: Vm, b: VmBackup, done?: () => void): void { confirm({ title: `Delete ${b.name}?`, text: `${v.name} can no longer be restored from it. This cannot be undone.`, label: "Delete backup", run: async () => { if (await change("Delete", () => api<{ status: string }>("DELETE", `${vmPath(v.id)}/backups/${enc(b.id)}`), (r) => `${b.name} is ${r.status}`)) done?.(); } }); }
export const takeBackup = (v: Vm, name = ""): Promise<boolean> => change("Backup", () => api<VmBackup>("POST", `${vmPath(v.id)}/backups`, { name: name.trim() || `backup-${new Date().toISOString().slice(0, 16).replace(/[:T]/g, "-")}` }), (r) => `Backup ${r.name} of ${v.name} is ${r.status}`);
function Backups({ v, got }: { v: Vm; got: Got<VmBackup> }) {
  const [name, setName] = useState(""), list = got.data ?? [], can = v.status === "stopped";
  return <div className="sec"><form className="snapnew" onSubmit={(e) => { e.preventDefault(); void takeBackup(v, name).then((ok) => { if (ok) { setName(""); got.reload(); } }); }}><input className="inp" maxLength={48} value={name} onChange={(e) => setName(e.target.value)} placeholder="Name it, or leave empty" aria-label="Backup name" autoComplete="off" spellCheck={false} /><Btn type="submit" edit icon="backup" disabled={!vmSettled(v)}>Back up now</Btn></form>
    <div className="help">Backups are stored on {hostOf(v.machineId)}, the node this VM runs on, so they do not survive losing that node. Restoring one leaves the VM stopped, so you can check it before you start it.{list.some((b) => b.status === "ready") && !can && " Stop the VM before restoring it."}</div>
    {list.length ? <div className="lis">{list.map((b) => <Li key={b.id} title={b.name} sub={<>{fmtAgo(b.createdAt)}{b.sizeMb !== null && `, ${fmtMb(b.sizeMb)}`}{b.sha256 && <> · <span className="mono" title={b.sha256}>sha256 {b.sha256.slice(0, 12)}</span></>}{b.detail && <> · {b.detail}</>}</>}><span className="acts-row"><BackupState b={b} /><Btn small edit icon="undo" disabled={b.status !== "ready" || !can} onClick={() => restoreBackup(v, b, got.reload)}>Restore</Btn><IconBtn edit icon="trash" label={`Delete ${b.name}`} disabled={!/ready|failed/.test(b.status)} onClick={() => deleteBackup(v, b, got.reload)} /></span></Li>)}</div> : <Rest got={got} none="No backups yet. One backup is enough to bring the VM back after a mistake." />}</div>;
}

/* Console: a ticket works once and lasts a minute. It opens in its own window, since the controller does not allow its pages inside another. */
function Console({ v }: { v: Vm }) {
  const [t, setT] = useState<ConsoleTicket | null>(null), [left, setLeft] = useState(0), [err, setErr] = useState(""), demo = S().demo;
  useEffect(() => { setLeft(t ? Math.max(0, Math.ceil(t.expiresAt - now())) : 0); if (!t) return; const i = setInterval(() => setLeft(Math.max(0, Math.ceil(t.expiresAt - Date.now() / 1000))), 500); return () => clearInterval(i); }, [t]);
  if (v.status !== "running") return <div className="sec"><Muted>Start this VM to open its console.</Muted></div>;
  const ask = async (): Promise<void> => { setErr(""); try { setT(await api<ConsoleTicket>("POST", `${vmPath(v.id)}/console-ticket`)); } catch (e) { setErr(errorText(e)); } }, url = t ? new URL(t.url, location.origin).href : "";
  return (
    <div className="sec"><div className="vcon"><div className="vcon-bar"><span className="muted"><Icon n="term" />{v.name}</span><span className="end">{t && left > 0 && <St tone="ok">Ticket good for {left} s</St>}</span></div>
      <div className="vcon-scr"><div className="vcon-msg">{t && left > 0 ? <><span>{demo ? "In a real fleet, this ticket opens the VM's console page in a new window. The sample fleet has no VM behind it." : "Your ticket is ready. It opens the console page once, in a new window."}</span>{!demo && <Btn small tone="p" icon="ext" onClick={() => { window.open(url, "_blank", "noopener"); setT(null); }}>Open the console page</Btn>}<Btn small icon="copy" onClick={() => void copyText(url, "Console link copied")}>Copy the console link</Btn></> : <><span>{t ? "That ticket has run out." : "The console page opens in a new window, with a ticket that works once and lasts a minute."}</span><Btn small edit tone="p" onClick={() => void ask()}>{t ? "Get another ticket" : "Get a console ticket"}</Btn></>}</div></div></div>
      <div className="help">The page goes on to Kiri Viewer, for the VM's screen and keyboard, when this controller has a Kiri Viewer address set. Without one it shows the VM's details and the host's log lines about it, not a live screen.</div>
      {err && <Banner title="No ticket">{err}</Banner>}{t && left > 0 && <Kv rows={[["Console link", <Mono>{url.replace(/(ticket=.{8}).*/, "$1...")}</Mono>], ["Works", t.singleUse ? "Once" : "Until it runs out"]]} />}</div>
  );
}

/* ---- Creating ---- */
function CreateVm() {
  const { q } = useRoute(), room = byRoom(), [f, setF] = useState({ name: "", os: GUESTS[0].os, src: "image" as "image" | "iso", image: GUESTS[0].image.amd64, iso: "", host: q.on ?? "", cpu: "2", ram: "4", disk: "40", bridge: "", ip: "", key: "", script: "", showScript: false, uefi: null as boolean | null, gpu: "", tpl: q.from === "template" }), [err, setErr] = useState(""), [busy, setBusy] = useState(false);
  const up = (p: Partial<typeof f>): void => { setF((x) => ({ ...x, ...p })); setErr(""); }, picked = room.find((m) => m.id === f.host), host = picked ?? room[0], iso = f.src === "iso", ram = Number(f.ram);
  // Worked out here, not stored: "Pick the emptiest" can move to a node with another processor at any time.
  const arch = archOf(host), image = imageFor(f.image, arch), uefi = uefiFor(f.os, arch, f.uefi);
  const guest = (g: Guest): void => up({ os: g.os, image: g.image[arch], src: "image", uefi: null });
  const submit = async (e: FormEvent): Promise<void> => {
    e.preventDefault();
    const name = f.name.trim(), cpu = Number(f.cpu), disk = Number(f.disk), key = f.key.trim(), url = (iso ? f.iso : image).trim();
    const bad = nameError(name) || (!host ? "No node can take a new VM right now." : ![cpu, disk].every((n) => Number.isInteger(n) && n >= 1) || !(ram >= 0.25) || disk < 4 ? "Give at least 1 vCPU, 0.25 GB of memory and a 4 GB disk." : !f.tpl && freeGb(host.mem_available_kib) < ram ? `${host.hostname} has ${freeGb(host.mem_available_kib)} GB free. Pick a smaller size or another host.` : !url ? (iso ? "Give the address of an installer disc." : "Give the address of a cloud image.") : !/^https?:\/\/\S+$/.test(url) ? "The address starts with https:// or http://." : f.bridge.trim() && !BRIDGE.test(f.bridge.trim()) ? "A bridge name is up to 15 letters and numbers, such as br0." : f.ip.trim() && !ipOk(f.ip.trim()) ? "Write an IPv4 or IPv6 address, with an optional prefix like 10.60.0.21/24 or fd00::10/64." : key && !/^(ssh-|ecdsa-|sk-)\S+ \S+/.test(key) ? "That does not look like a public SSH key. It starts with ssh-ed25519 or ssh-rsa." : "");
    if (bad || !host) { setErr(bad); return; }
    const body: CreateVmRequest = { name, machineId: host.id, guestOs: f.os, vcpus: cpu, memoryMb: Math.round(ram * 1024), diskGb: disk, uefi, isTemplate: f.tpl };
    if (iso) body.isoUrl = url; else body.imageUrl = url;
    if (f.ip.trim()) body.ipAddress = f.ip.trim();
    if (key && !iso) body.sshPublicKey = key;
    if (f.showScript && f.script.trim() && !iso) body.cloudInitUserData = f.script;
    if (f.bridge.trim()) body.networkBridge = f.bridge.trim();
    if (f.gpu) body.gpuPciBdf = f.gpu;
    if (!canEdit()) { toast("Viewers cannot create virtual machines"); return; }
    setBusy(true);
    const ok = await change("Create VM", async () => { try { return await api<Vm>("POST", "/api/v1/vms", body); } catch (x) { setErr(errorText(x)); throw x; } }, (v) => `${v.name} is ${v.status} on ${host.hostname}`);
    setBusy(false);
    if (ok) go("vms", { tab: f.tpl ? "templates" : "list" });
  };
  const num = (label: string, k: "cpu" | "ram" | "disk", list: number[]): React.ReactNode => <Field label={label}>{(id) => <><input id={id} className="inp mono" type="number" min={k === "disk" ? 4 : k === "ram" ? 0.25 : 1} step={k === "ram" ? "any" : 1} inputMode="numeric" list={`${id}l`} value={f[k]} onChange={(e) => up({ [k]: e.target.value })} /><datalist id={`${id}l`}>{list.map((n) => <option key={n} value={n} />)}</datalist></>}</Field>;
  return (
    <div className="grid g3" id="vm-new"><div className="card"><form className="card-b form" noValidate onSubmit={(e) => void submit(e)}>
      <Field label="Name">{(id) => <input id={id} className="inp" autoFocus maxLength={63} value={f.name} onChange={(e) => up({ name: e.target.value })} placeholder={f.tpl ? "ubuntu-golden" : "build-runner-02"} autoComplete="off" spellCheck={false} />}</Field>
      <div className="f"><span className="lbl">Guest</span><div className="osg" role="group" aria-label="Guest system">{GUESTS.map((g) => <button type="button" key={g.os} aria-pressed={f.os === g.os} onClick={() => guest(g)}><OsLogo name={g.os} /><span>{g.name}<small>{g.version}</small></span></button>)}</div></div>
      <div className="f"><span className="lbl">Install from</span><Seg label="Install from" at={f.src} onPick={(src) => up({ src })} items={[{ id: "image", label: "Cloud image", icon: "img" }, { id: "iso", label: "Installer disc (ISO)", icon: "disc" }]} />
        <input className="inp mono" style={{ marginTop: 8, maxWidth: "none" }} type="url" aria-label={iso ? "Address of the installer disc" : "Address of the cloud image"} value={iso ? f.iso : image} onChange={(e) => up(iso ? { iso: e.target.value } : { image: e.target.value })} placeholder={iso ? "https://.../installer.iso" : "https://.../cloud-image.qcow2"} autoComplete="off" spellCheck={false} /><span className="fh">{iso ? `The disc goes in the VM's CD drive. Installing by hand needs Kiri Viewer or VNC to reach the VM's screen, which this page does not show. For a setup that runs by itself, use a cloud image with your SSH key. The disc has to be made for ${arch}.` : `A ready-made system from its maker, for ${arch}. The host fetches it and starts from a copy.`}</span></div>
      <Field label="Host">{(id) => <Select id={id} label="Host" value={f.host} onChange={(v) => up({ host: v, gpu: "" })} options={[{ value: "", label: "Pick the emptiest" }, ...room.map((m) => ({ value: m.id, label: `${m.hostname}, ${archOf(m)}, ${freeGb(m.mem_available_kib)} GB free` }))]} />}</Field>
      <div className="row2 row3">{num("vCPU", "cpu", [1, 2, 4, 8, 16, 32])}{num("Memory, GB", "ram", [2, 4, 8, 16, 32, 64, 128])}{num("Disk, GB", "disk", [20, 40, 80, 160, 320, 640])}</div>
      <div className="row2"><Field label="Network bridge" help="Leave empty for the node's default.">{(id) => <input id={id} className="inp mono" maxLength={15} value={f.bridge} onChange={(e) => up({ bridge: e.target.value })} placeholder="br0" autoComplete="off" spellCheck={false} />}</Field><Field label="IP address" help="Leave empty to take one from the network.">{(id) => <input id={id} className="inp mono" value={f.ip} onChange={(e) => up({ ip: e.target.value })} placeholder="10.60.0.21/24 or fd00::10/64" autoComplete="off" spellCheck={false} />}</Field></div>
      {!iso && <div className="f"><label htmlFor="v-key">SSH key</label><input id="v-key" className="inp mono" value={f.key} onChange={(e) => up({ key: e.target.value })} placeholder="ssh-ed25519 AAAA... you@laptop" autoComplete="off" spellCheck={false} /><span className="fh">Given to the first user so you can sign in without a password. <button type="button" className="link" onClick={() => up({ showScript: !f.showScript })}>{f.showScript ? "Remove the startup script" : "Add a startup script"}</button></span>
        {f.showScript && <textarea className="inp mono" rows={6} style={{ marginTop: 8 }} spellCheck={false} aria-label="Startup script (cloud-init)" value={f.script} onChange={(e) => up({ script: e.target.value })} placeholder={"#cloud-config\npackages:\n  - nginx"} />}</div>}
      <div className="row2"><div className="f"><span className="lbl">Firmware</span><Seg label="Firmware" disabled={arch === "arm64"} at={uefi ? "uefi" : "bios"} onPick={(x) => up({ uefi: x === "uefi" })} items={[{ id: "uefi", label: "UEFI" }, { id: "bios", label: "BIOS" }]} />{arch === "arm64" && <div className="help">arm64 VMs start with UEFI only.</div>}</div><Field label="GPU">{(id) => <GpuPick id={id} note="Hands a whole card to this VM. Nothing else on the node can use it meanwhile." host={host?.id ?? ""} value={f.gpu} onChange={(gpu) => up({ gpu, host: host?.id ?? "" })} />}</Field></div>
      <Check checked={f.tpl} onChange={(tpl) => up({ tpl })}>Keep it as a template to clone from. It is made but never started.</Check>
      {err && <div className="err" role="alert">{err}</div>}<div className="acts-row"><Btn type="submit" tone="p" icon="plus" edit disabled={busy}>{f.tpl ? "Create template" : "Create VM"}</Btn><Btn onClick={() => go("vms")}>Cancel</Btn></div></form></div>
      <div className="card"><div className="card-h"><h3>What you get</h3></div><div className="card-b">{!host ? <Muted>No node can take a new VM right now.</Muted> : <Kv rows={[
        ["Runs on", <>{host.hostname}<Sub>{picked ? nodePlace(host) : "The node with the most free memory"}</Sub></>], ["Guest", <span className="osline"><OsLogo name={f.os} />{f.os} ({arch})</span>], ["Size", `${f.cpu || 0} vCPU, ${f.ram || 0} GB memory, ${f.disk || 0} GB disk`], ["Left on the node", `${Math.max(0, freeGb(host.mem_available_kib) - (f.tpl ? 0 : ram || 0))} GB of memory`], ["Firmware", uefi ? "UEFI" : "BIOS"], ["Network", `${f.bridge || "The node's default bridge"}, ${f.ip || "address from the network"}`],
        ["First sign-in", iso ? "You set it while installing" : f.key.trim() ? "With your SSH key" : f.showScript && f.script.trim() ? "As your startup script sets it" : <span className="t-warn">No SSH key given, so you may not be able to sign in</span>], ["GPU", f.gpu || "None"]]} />}</div></div></div>
  );
}
