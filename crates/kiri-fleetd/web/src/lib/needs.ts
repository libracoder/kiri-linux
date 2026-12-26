import { S } from "../state/store";
import { go, openDrawer } from "../state/router";
import type { IconName } from "../components/icons";
import { plural } from "./format";
import { realNodes } from "./fleet";

export interface Need { tone: "crit" | "high" | "warn" | "done"; icon: IconName; title: string; text: string; action: string; run: () => void }
/** Everything that wants a person, worst first. The overview lists it and the top bar counts it. */
export function fleetNeeds(): Need[] {
  const s = S(), nodes = realNodes(), waiting = s.overview?.pending_machines ?? 0, alerts = s.obs?.open_alerts ?? 0, out: Need[] = [];
  if (alerts) out.push({ tone: "crit", icon: "access", title: plural(alerts, "open security alert"), text: "Raised by the runtime syscall guard", action: "Review", run: () => go("observe", { tab: "alerts" }) });
  for (const c of s.clusters) if (c.rollout?.status === "paused") out.push({ tone: "crit", icon: "pause", title: `${c.name} rollout is paused`, text: c.rollout.pause_reason ?? "A node rolled back automatically.", action: "Open", run: () => go("clusters", { tab: "upgrades" }) });
  for (const m of nodes) if (m.state === "rolled-back") out.push({ tone: "high", icon: "undo", title: `${m.hostname} rolled back`, text: m.rollback_reason ?? "Health check failed on the new image", action: "See why", run: () => openDrawer("node", m.id) });
  const off = nodes.filter((m) => m.state === "offline"), only = off.length === 1 ? off[0] : undefined;
  if (off.length) out.push({ tone: "high", icon: "xCircle", title: `${plural(off.length, "node")} offline`, text: off.map((m) => m.hostname).join(", "), action: "Open", run: () => (only ? openDrawer("node", only.id) : go("machines", { q: { status: "offline" } })) });
  if (waiting) out.push({ tone: "warn", icon: "wait", title: `${waiting} node${waiting === 1 ? " is" : "s are"} waiting for approval`, text: "Check the code on each screen", action: "Review", run: () => go("media") });
  if (!nodes.length && !waiting) out.push({ tone: "done", icon: "plus", title: "No nodes yet", text: "Generate a join token, boot a machine with it and approve the pairing code.", action: "Pair a node", run: () => go("media", { tab: "new" }) });
  return out;
}
