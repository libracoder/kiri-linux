import { useSyncExternalStore } from "react";

/* The address bar is the one record of where you are: page, tab, open panel and filters. Refresh, Back and Forward all follow from that.
   #nodes, #nodes/cards, #pairing/<tab>, #kubernetes/<name>, #observe/gpus?node=<id>, and ?node=, ?vm=, ?ctr= or ?stack= (with &tab=) for an open panel. */

export type Page =
  | "home" | "machines" | "ctrs" | "stacks" | "vms" | "storage" | "backups" | "netcfg" | "clusters" | "cluster" | "create" | "media" | "observe" | "access" | "settings";
export type DrawerKind = "node" | "vm" | "ctr" | "stack";
export interface Drawer { kind: DrawerKind; id: string; tab: string }
export interface Route { page: Page; tab: string; name: string; drawer: Drawer | null; q: Record<string, string> }

export const SLUG: Record<Page, string> = {
  home: "overview", machines: "nodes", ctrs: "containers", stacks: "stacks", vms: "vms", storage: "storage", backups: "backups", netcfg: "network",
  clusters: "kubernetes", cluster: "kubernetes", create: "create-cluster", media: "pairing", observe: "observe", access: "access", settings: "settings",
};
export const PAGE_NAME: Record<Page, string> = {
  home: "Overview", machines: "Nodes", ctrs: "Containers", stacks: "Stacks", vms: "Virtual machines", storage: "Storage", backups: "Backups", netcfg: "Network",
  clusters: "Kubernetes", cluster: "Kubernetes", create: "Kubernetes", media: "Pairing", observe: "Observability", access: "Access and audit", settings: "Settings",
};
/* Page ids and earlier addresses are accepted beside the slugs, so old links keep working. */
const FROM: Record<string, Page> = {
  ...Object.fromEntries(Object.entries(SLUG).filter(([p]) => p !== "cluster").map(([p, s]) => [s, p as Page])),
  home: "home", machines: "machines", ctrs: "ctrs", "virtual-machines": "vms", clusters: "clusters", cluster: "clusters", create: "create", media: "media", enrollment: "media",
  netcfg: "netcfg", observability: "observe",
};
/* The first tab of a page is its bare address. */
export const TABS: Partial<Record<Page, readonly string[]>> = {
  home: ["look", "capacity", "usage", "activity"],
  machines: ["table", "cards"],
  ctrs: ["list", "new"],
  stacks: ["list", "deploy", "secrets", "routes"],
  vms: ["list", "templates", "new"],
  storage: ["pools", "disks", "content"],
  backups: ["list", "etcd"],
  netcfg: ["map", "firewall", "interfaces"],
  clusters: ["list", "upgrades", "backups"],
  media: ["waiting", "new", "tokens", "boot"],
  observe: ["metrics", "flows", "alerts", "rules", "gpus"],
  access: ["team", "api", "certs", "audit"],
  settings: ["appearance", "live", "account", "notify", "controller"],
};
const DRAWERS: DrawerKind[] = ["node", "vm", "ctr", "stack"];
const NODE_TAB: Record<string, string> = { pods: "workloads", services: "workloads", vms: "workloads", net: "network", drives: "network", hw: "network" };

const decode = (s: string): string => { try { return decodeURIComponent(s); } catch { return s; } };

function modern(seg: string[]): string[] {
  const [a = "", b, c] = seg;
  if (a === "upgrades" || (a === "kubernetes" && c === "rollout")) return ["kubernetes", "upgrades"];
  if (a === "audit" || a === "security") return ["access", b === "certs" ? "certs" : "audit"];
  if (a === "observe" && b === "audit") return ["access", "audit"];
  if (a === "observe" && b === "network") return ["observe", "flows"];
  if (a === "access" && (b === "clusters" || b === "nodes")) return ["access", "api"];
  if ((a === "access" || a === "settings") && b === "tokens") return ["pairing", "tokens"];
  if (a === "firewall") return ["network", "firewall"];
  if (a === "node" || a === "machine") return ["nodes"];
  return seg;
}

export function parse(hash: string): Route {
  const [path = "", search = ""] = hash.replace(/^#/, "").split("?");
  const raw = path.split("/"), seg = modern(raw);
  const q = Object.fromEntries(new URLSearchParams(search));
  let page: Page = FROM[seg[0] ?? ""] ?? "home";
  const arg = seg[1] ? decode(seg[1]) : "";
  let name = "", tab = TABS[page]?.includes(arg) ? arg : TABS[page]?.[0] ?? "";
  if (page === "clusters" && arg && !TABS.clusters?.includes(arg)) { page = "cluster"; name = arg; tab = ""; }
  if (raw[0] === "observe" && raw[1] === "audit") q.source ??= "all";
  if (raw[0] === "security" && raw[1] !== "certs") q.source ??= "security";
  if ((raw[0] === "node" || raw[0] === "machine") && raw[1]) { q.node = decode(raw[1]); if (raw[2]) q.tab = raw[2]; }
  if (q.console) { q.vm = q.console; q.tab = "console"; delete q.console; }
  let drawer: Drawer | null = null;
  // On the Observability page ?node= picks whose readings are shown; anywhere else it opens that node's panel.
  const kind = DRAWERS.find((k) => q[k] && !(page === "observe" && k === "node"));
  if (kind) {
    const t = q.tab ?? "";
    drawer = { kind, id: q[kind] ?? "", tab: (kind === "node" && NODE_TAB[t]) || t };
    delete q[kind];
    delete q.tab;
  }
  return { page, tab, name, drawer, q };
}

export function format(r: Route): string {
  let h = SLUG[r.page];
  if (r.page === "cluster") h += `/${encodeURIComponent(r.name)}`;
  else if (r.tab && r.tab !== TABS[r.page]?.[0]) h += `/${r.tab}`;
  const q = new URLSearchParams(Object.entries(r.q).filter(([, v]) => v));
  if (r.drawer) { q.set(r.drawer.kind, r.drawer.id); if (r.drawer.tab) q.set("tab", r.drawer.tab); }
  const s = q.toString();
  return `#${h}${s ? `?${s}` : ""}`;
}

let current = parse(location.hash);
let depth = 0;
const listeners = new Set<() => void>();
const emit = (): void => listeners.forEach((fn) => fn());

function onMove(): void { current = parse(location.hash); emit(); }
window.addEventListener("popstate", () => { depth = Math.max(0, depth - 1); onMove(); });
window.addEventListener("hashchange", () => { if (format(current) !== location.hash) onMove(); });

export const getRoute = (): Route => current;
export const canGoBack = (): boolean => depth > 0;
export function navigate(next: Route, replace = false): void {
  const h = format(next), same = h === (location.hash || "#overview"), samePage = next.page === current.page && next.tab === current.tab && next.name === current.name;
  current = next;
  if (!same) {
    // Keep ?demo=1 and any other search options in place while moving about.
    if (replace) history.replaceState(null, "", h);
    else { history.pushState(null, "", h); depth++; }
  }
  emit();
  if (!samePage) window.scrollTo({ top: 0 });
}
/** Go to a page. The open panel closes and filters start clean unless they are passed in. */
export const go = (page: Page, o: { tab?: string; name?: string; q?: Record<string, string>; drawer?: Drawer } = {}): void =>
  navigate({ page, tab: o.tab ?? TABS[page]?.[0] ?? "", name: o.name ?? "", q: o.q ?? {}, drawer: o.drawer ?? null });
export const openDrawer = (kind: DrawerKind, id: string, tab = ""): void => navigate({ ...current, drawer: { kind, id, tab } });
export const closeDrawer = (): void => { if (current.drawer) navigate({ ...current, drawer: null }); };
export const setDrawerTab = (tab: string): void => { if (current.drawer) navigate({ ...current, drawer: { ...current.drawer, tab } }, true); };
export const setQuery = (patch: Record<string, string>): void => navigate({ ...current, q: { ...current.q, ...patch } }, true);

export const useRoute = (): Route => useSyncExternalStore((fn) => { listeners.add(fn); return () => listeners.delete(fn); }, getRoute);
