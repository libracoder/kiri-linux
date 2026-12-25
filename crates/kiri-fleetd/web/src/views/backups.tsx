import { useState, type FormEvent } from "react";
import { get } from "../api/client";
import type { VmBackup } from "../api/types";
import { Icon } from "../components/icons";
import { FirstNode } from "../components/node";
import { Foot, openModal } from "../components/overlay";
import { Btn, Empty, Field, IconBtn, Link, Muted, Pager, Search, Select, St, Sub, Table, Tabs, usePaged } from "../components/ui";
import { vmPath, vmSettled } from "../lib/actions";
import { hostOf, realNodes } from "../lib/fleet";
import { fmtAgo, fmtGb, fmtMb, plural, sum } from "../lib/format";
import { getRoute, go, navigate, openDrawer, setQuery, useRoute } from "../state/router";
import { S, useStore } from "../state/store";
import { useLoad } from "../state/useApi";
import { EtcdBackups } from "./kubernetes";
import { BackupState, deleteBackup, restoreBackup, takeBackup } from "./vms";

/** The backups of every VM, newest first. */
export function useVmBackups() {
  const ids = useStore().vms.map((v) => v.id);
  return useLoad<VmBackup[]>(ids.length ? ids.join() : null, async () => (await Promise.all(ids.map((id) => get<VmBackup[]>(`${vmPath(id)}/backups`).catch(() => [])))).flat().sort((a, b) => b.createdAt - a.createdAt), 8000);
}
export function Backups() {
  const s = useStore(), { tab, q } = useRoute(), got = useVmBackups(), all = got.data ?? [], ready = all.filter((b) => b.status === "ready"), vms = s.vms.filter((v) => !v.isTemplate), covered = new Set(ready.map((b) => b.vmId)), bare = vms.filter((v) => !covered.has(v.id)), bad = all.filter((b) => b.status === "failed").length;
  if (!realNodes().length) return <section className="page on" id="p-backups"><div className="card"><FirstNode /></div></section>;
  const [n = "", u = ""] = fmtGb(sum(ready, (b) => b.sizeMb ?? 0) / 1024).split(" ");
  return (
    <section className="page on" id="p-backups">
      <div className="grid g4" id="bk-stats"><div className="card stat"><small><Icon n="backup" />Backups kept</small><b>{ready.length}</b><i>{ready[0] ? `newest ${fmtAgo(ready[0].createdAt)}` : "none yet"}</i></div><div className="card stat"><small><Icon n="storage" />Space they take</small><b>{n} <em>{u}</em></b><i>on the nodes their VMs run on</i></div><div className="card stat"><small><Icon n="vm" />VMs with a backup</small><b>{vms.length - bare.length} <em>/ {vms.length}</em></b><i>{bare.length ? `Without: ${bare.slice(0, 2).map((v) => v.name).join(", ")}${bare.length > 2 ? ` and ${bare.length - 2} more` : ""}` : "Every VM can be brought back"}</i></div><div className="card stat"><small><Icon n="alert" />Failed</small><b>{bad}</b><i>{bad ? "Open the list for the reason" : "Nothing went wrong"}</i></div></div>
      <Tabs label="Backup sections" at={tab} onPick={(t) => navigate({ ...getRoute(), tab: t, q: {} })} items={[{ id: "list", label: "Virtual machines", n: all.length }, { id: "etcd", label: "etcd" }]} end={tab === "list" && vms.length > 0 && <span className="end"><Btn small edit tone="p" icon="backup" onClick={() => openModal("Back up a VM", (close) => <NewBackup close={close} done={got.reload} />)}>Back up now</Btn></span>} />
      {tab === "etcd" ? <EtcdBackups /> : !vms.length ? <div className="card"><Empty icon="backup" title="Nothing to back up yet" text="Backups are taken of virtual machines. Create one first."><Btn icon="vm" onClick={() => go("vms")}>Open virtual machines</Btn></Empty></div> : <List all={all} loading={got.loading} q={q} done={got.reload} />}
    </section>
  );
}
function List({ all, loading, q, done }: { all: VmBackup[]; loading: boolean; q: Record<string, string>; done: () => void }) {
  const find = (q.q ?? "").trim().toLowerCase(), vm = (id: string) => S().vms.find((v) => v.id === id), rows = all.filter((b) => !find || `${b.name} ${vm(b.vmId)?.name ?? ""} ${hostOf(b.machineId)} ${b.status}`.toLowerCase().includes(find)), { shown, page, setPage } = usePaged(rows, 15, find);
  return <div className="card"><div className="toolbar"><Search value={q.q ?? ""} onChange={(v) => setQuery({ q: v })} placeholder="Filter by name, VM or node" label="Filter backups" /><span className="meta">{rows.length === all.length ? plural(all.length, "backup") : `${rows.length} of ${all.length}`}</span></div>
    <Table cols={["Backup", "Virtual machine", "~Node", "~Size", "~SHA-256", "Taken", "Status", { label: "", right: true }]} empty={find ? "No backups match your filter." : loading ? "Loading backups..." : "No backups yet."}>{shown.map((b) => { const v = vm(b.vmId), can = v?.status === "stopped"; return <tr key={b.id}><td><b>{b.name}</b>{b.detail && <Sub className="wrap">{b.detail}</Sub>}</td><td>{v ? <Link onClick={() => openDrawer("vm", v.id, "backups")}>{v.name}</Link> : b.vmId}</td><td className="lo">{hostOf(b.machineId)}</td><td className="lo mono nw">{b.sizeMb === null ? <Muted>None yet</Muted> : fmtMb(b.sizeMb)}</td><td className="lo mono" title={b.sha256 ?? ""}>{b.sha256 ? b.sha256.slice(0, 12) : <Muted>None yet</Muted>}</td><td className="nw">{fmtAgo(b.createdAt)}</td><td><BackupState b={b} /></td>
      <td className="r">{v && <span className="acts-row" style={{ justifyContent: "flex-end" }}><Btn small edit icon="undo" disabled={b.status !== "ready" || !can} title={can ? undefined : "Stop the VM first"} onClick={() => restoreBackup(v, b, done)}>Restore</Btn><IconBtn edit icon="trash" label={`Delete ${b.name}`} disabled={!/ready|failed/.test(b.status)} onClick={() => deleteBackup(v, b, done)} /></span>}</td></tr>; })}</Table><Pager page={page} per={15} total={rows.length} noun="backups" onPage={setPage} /></div>;
}
function NewBackup({ close, done }: { close: () => void; done: () => void }) {
  const vms = S().vms.filter((v) => !v.isTemplate), [id, setId] = useState(vms.find(vmSettled)?.id ?? ""), [name, setName] = useState(""), [busy, setBusy] = useState(false), v = vms.find((x) => x.id === id);
  const submit = async (e: FormEvent): Promise<void> => { e.preventDefault(); if (!v) return; setBusy(true); const ok = await takeBackup(v, name); setBusy(false); if (ok) { close(); done(); } };
  return <form className="form" onSubmit={(e) => void submit(e)}><Field label="Virtual machine">{(x) => <Select id={x} autoFocus label="Virtual machine" value={id} onChange={setId} options={vms.map((m) => ({ value: m.id, label: `${m.name}, on ${hostOf(m.machineId)}` }))} />}</Field><Field label="Name" help="The backup is made by the VM's host and kept there.">{(x) => <input id={x} className="inp" maxLength={48} value={name} onChange={(e) => setName(e.target.value)} placeholder="Leave empty to use the date" autoComplete="off" spellCheck={false} />}</Field>{v && !vmSettled(v) && <St tone="warn">Its host is still changing it. Wait for that first.</St>}<Foot><Btn onClick={close}>Cancel</Btn><Btn type="submit" tone="p" icon="backup" disabled={busy || !v || !vmSettled(v)}>Back up</Btn></Foot></form>;
}
