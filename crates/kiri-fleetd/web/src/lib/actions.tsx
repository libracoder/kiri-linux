import { api, enc } from "../api/client";
import type { Machine, NodeCommand, Vm } from "../api/types";
import { confirm } from "../components/overlay";
import { closeDrawer } from "../state/router";
import { change } from "../state/store";
import { cap, plural, shortImage } from "./format";
import { plainCtrs, vmsOn } from "./fleet";

export type NodeAction = "cordon" | "uncordon" | "drain" | "reboot" | "poweroff" | "rollback";
export const actWord = (a: string): string => ({ poweroff: "Power off", rollback: "Roll back" })[a] ?? cap(a);
const machinePath = (id: string): string => `/api/v1/machines/${enc(id)}`;
export const vmPath = (id: string): string => `/api/v1/vms/${enc(id)}`;

/** Asks where it can do harm, then queues the action. The node confirms it when it checks in. */
export function nodeAct(m: Machine, act: NodeAction): void {
  const run = (): unknown => change(actWord(act), () => api<NodeCommand>("POST", `${machinePath(m.id)}/actions`, { action: act }), (r) => `${actWord(act)} ${r.status} for ${m.hostname}`);
  const stays = plainCtrs().some((c) => c.node.id === m.id) || vmsOn(m.id).length > 0;
  const ask: Partial<Record<NodeAction, [string, string]>> = {
    drain: [`${m.cluster ? "Its pods move to other nodes and no new ones land here." : "This node is in no cluster, so there are no pods to move. No new work lands here."}${stays ? " Plain containers and virtual machines on it keep running: stop them yourself before a reboot." : ""} It stays cordoned until you uncordon it.`, "Drain node"],
    reboot: ["Everything running on the node stops until it is back. Drain it first to avoid that.", "Reboot node"],
    poweroff: ["Everything running on the node stops, and someone has to switch the machine on again.", "Power off node"],
    rollback: [`Slot ${m.active_slot === "A" ? "B" : "A"} becomes the active slot${m.standby_image ? `, with ${shortImage(m.standby_image)}` : ""}. The node keeps running as it is and switches when you reboot it. It refuses if the other slot is empty.`, "Roll back"],
  };
  const a = ask[act];
  if (a) confirm({ title: `${actWord(act)} ${m.hostname}?`, text: a[0], label: a[1], run, danger: act !== "drain" });
  else run();
}
export function bulkAct(ms: Machine[], act: NodeAction): void {
  const many = plural(ms.length, "node"), names = ms.slice(0, 3).map((m) => m.hostname).join(", ") + (ms.length > 3 ? ` and ${ms.length - 3} more` : "");
  const run = (): unknown => change(actWord(act), async () => { const r = await Promise.allSettled(ms.map((m) => api("POST", `${machinePath(m.id)}/actions`, { action: act }))); return r.filter((x) => x.status === "fulfilled").length; }, (n) => `${actWord(act)} queued for ${n} of ${many}`);
  if (act === "drain") confirm({ title: `Drain ${many}?`, text: `${names}. Each is cordoned and its workloads are asked to move elsewhere. They stay cordoned until you uncordon them.`, label: "Drain nodes", run, danger: false });
  else if (act === "reboot") confirm({ title: `Reboot ${many}?`, text: `${names}. Everything running on them stops until they are back. Drain them first to avoid that.`, label: "Reboot nodes", run });
  else run();
}
export const approve = (m: Machine): unknown => change("Approve", () => api("POST", `${machinePath(m.id)}/approve`), () => `${m.hostname} approved`);
export const reject = (m: Machine): void => confirm({ title: `Reject ${m.hostname}?`, text: "It is turned away and its join token use is spent. To add it later, boot it again with a join token.", label: "Reject", run: () => change("Reject", () => api("POST", `${machinePath(m.id)}/reject`), () => `${m.hostname} rejected`) });
export const revoke = (m: Machine): void => confirm({ title: `Revoke ${m.hostname}?`, text: "It leaves the mesh at once and its credentials stop working. To bring it back you pair it again.", label: "Revoke node", run: () => change("Revoke", () => api("POST", `${machinePath(m.id)}/revoke`), () => `${m.hostname} revoked and removed from the mesh`) });

/* A VM between states waits for its host, so it takes no new command. */
export const vmSettled = (v: Vm): boolean => v.status === "running" || v.status === "stopped";
export function vmAct(v: Vm, act: "start" | "stop" | "reboot" | "delete"): void {
  const send = (): unknown => change(cap(act), () => api<Vm>("POST", `${vmPath(v.id)}/actions`, { action: act }), (r) => `${v.name} is ${r.status}`);
  if (act === "start") send();
  else if (act === "stop") confirm({ title: `Stop ${v.name}?`, text: "Anything connected to it is cut off.", label: "Stop VM", run: send });
  else if (act === "reboot") confirm({ title: `Reboot ${v.name}?`, text: "Anything connected to it is cut off until it is back.", label: "Reboot VM", run: send });
  else confirm({ title: `Delete ${v.name}?`, text: "Its disk and snapshots are deleted too. This cannot be undone.", label: v.isTemplate ? "Delete template" : "Delete VM", run: async () => { if (await change("Delete", () => api<{ status: string }>("DELETE", vmPath(v.id)), (r) => (r.status === "deleted" ? `${v.name} removed` : `${v.name} is ${r.status}`))) closeDrawer(); } });
}
