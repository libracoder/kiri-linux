import { tidy } from "../lib/telemetry";
import { useSyncExternalStore } from "react";
import { api, errorText, get, getToken, isDemo, isUnauthorized, savedToken, setDemo, setToken, setUnauthorizedHandler } from "../api/client";
import type {
  AuditEvent, Capabilities, Certificate, Cluster, FleetOverview, JoinToken, Machine, ObsOverview, StacksListResponse, TeamUser, Telemetry, Vm, Whoami,
} from "../api/types";
import { applyTheme, loadPrefs, loadTheme, savePrefs, type Prefs, type RackFinish, type ThemePick } from "./prefs";

export interface WireSample { at: number; rx: number; tx: number }
export interface DriveRate { read: number; write: number }

export interface AppState {
  phase: "boot" | "gate" | "ready";
  demo: boolean;
  gateError: string;
  /** Set while the last refresh failed; the figures on screen are older than they look. */
  error: string;
  syncedAt: number;
  /** Counts refreshes, so views that load their own data know when to ask again. */
  tick: number;
  apiMs: number | null;
  me: Whoami;
  overview: FleetOverview | null;
  caps: Capabilities | null;
  machines: Machine[];
  clusters: Cluster[];
  tokens: JoinToken[];
  users: TeamUser[];
  audit: AuditEvent[];
  vms: Vm[];
  /** Null until a controller that runs Kiri Stacks has answered. */
  stacks: StacksListResponse | null;
  certs: Certificate[];
  obs: ObsOverview | null;
  tele: Record<string, Telemetry>;
  wire: Record<string, WireSample[]>;
  driveRates: Record<string, Record<string, DriveRate>>;
  prefs: Prefs;
  theme: ThemePick;
  toast: { text: string; id: number } | null;
}

const EMPTY = {
  error: "", syncedAt: 0, tick: 0, apiMs: null, overview: null, caps: null, machines: [], clusters: [], tokens: [], users: [], audit: [], vms: [], stacks: null, certs: [],
  obs: null, tele: {}, wire: {}, driveRates: {},
} satisfies Partial<AppState>;

let state: AppState = {
  ...EMPTY, phase: "boot", demo: false, gateError: "", me: { name: "", role: "viewer" }, prefs: loadPrefs(), theme: loadTheme(), toast: null,
};
const listeners = new Set<() => void>();
export const S = (): AppState => state;
export function set(patch: Partial<AppState>): void {
  state = { ...state, ...patch };
  listeners.forEach((fn) => fn());
}
const subscribe = (fn: () => void): (() => void) => { listeners.add(fn); return () => listeners.delete(fn); };
export const useStore = (): AppState => useSyncExternalStore(subscribe, S);

/* ---- Messages ---- */
let toastTimer = 0;
export function toast(text: string): void {
  clearTimeout(toastTimer);
  set({ toast: { text, id: Date.now() } });
  toastTimer = window.setTimeout(() => set({ toast: null }), 3600);
}

/* ---- Who may do what ---- */
export const canEdit = (): boolean => state.me.role !== "viewer";
export const isAdmin = (): boolean => state.me.role === "admin";

/* ---- Preferences ---- */
export function setPrefs(prefs: Prefs): void { savePrefs(prefs); set({ prefs }); schedule(); }
export const setRackFinish = (rackFinish: RackFinish): void => setPrefs({ ...state.prefs, rackFinish });
export function setTheme(theme: ThemePick): void { applyTheme(theme); set({ theme }); }
matchMedia("(prefers-color-scheme: light)").addEventListener("change", () => { if (state.theme === "system") setTheme("system"); });

/* ---- Refresh ---- */
let session = 0;
let timer = 0;
let busy = false;
let certsAt = 0;
const teleAt: Record<string, number> = {};
const TELE_EVERY = 30_000;
const TELE_BATCH = 12;
const watched = new Set<string>();
/** A node someone is looking at gets its telemetry on every refresh instead of every half minute. */
export function watchNode(id: string): () => void {
  watched.add(id);
  void loadTelemetry();
  return () => { watched.delete(id); };
}

function schedule(): void {
  clearInterval(timer);
  if (state.phase !== "ready" || state.prefs.poll < 0) return;
  timer = window.setInterval(() => { if (!document.hidden) void refresh(); }, state.prefs.poll || (state.demo ? 1500 : 4000));
}

export async function refresh(): Promise<void> {
  if (busy) return;
  busy = true;
  const mine = session;
  const soft = <T>(path: string, fallback: T): Promise<T> => get<T>(path).catch((e: unknown) => { if (isUnauthorized(e)) throw e; return fallback; });
  try {
    const began = performance.now();
    let apiMs = state.apiMs;
    const wantCerts = state.demo || Date.now() - certsAt > 15_000;
    const [overview, machines, clusters, tokens, audit, vms, stacks, obs, certs, users] = await Promise.all([
      get<FleetOverview>("/api/v1/overview").then((r) => { apiMs = performance.now() - began; return r; }),
      get<Machine[]>("/api/v1/machines"),
      get<Cluster[]>("/api/v1/clusters"),
      soft<JoinToken[]>("/api/v1/tokens", state.tokens),
      soft<AuditEvent[]>("/api/v1/audit", state.audit),
      soft<Vm[]>("/api/v1/vms", state.vms),
      soft<StacksListResponse | null>("/api/v1/stacks", state.stacks),
      soft<ObsOverview | null>("/api/v1/observe/overview", state.obs),
      wantCerts ? soft<Certificate[]>("/api/v1/certificates", state.certs) : state.certs,
      isAdmin() ? soft<TeamUser[]>("/api/v1/users", state.users) : state.users,
    ]);
    if (mine !== session) return;
    if (wantCerts) certsAt = Date.now();
    set({ overview, machines, clusters, tokens, audit, vms, stacks, obs, certs, users, apiMs, wire: noteWire(machines), error: "", syncedAt: Date.now() / 1000, tick: state.tick + 1 });
    void loadTelemetry();
  } catch (e) {
    if (mine === session && !isUnauthorized(e)) set({ error: errorText(e), tick: state.tick + 1 });
  } finally { busy = false; }
}

/* WireGuard counters over the last 20 seconds of refreshes: their slope is the live rate. */
function noteWire(machines: Machine[]): Record<string, WireSample[]> {
  const at = Date.now() / 1000, out: Record<string, WireSample[]> = {};
  for (const m of machines) {
    const next = { at, rx: m.wg_rx_bytes || 0, tx: m.wg_tx_bytes || 0 };
    let w = state.wire[m.id] ?? [];
    const last = w[w.length - 1];
    if (last && (next.rx < last.rx || next.tx < last.tx)) w = [];
    w = [...w, next];
    while (w.length > 2 && at - (w[0]?.at ?? at) > 20) w = w.slice(1);
    out[m.id] = w;
  }
  return out;
}

async function loadTelemetry(): Promise<void> {
  const now = Date.now(), mine = session;
  const due = state.machines
    .filter((m) => m.state !== "pending" && m.state !== "revoked" && (state.demo || now - (teleAt[m.id] ?? 0) > (watched.has(m.id) ? 3000 : TELE_EVERY)))
    .sort((a, b) => (teleAt[a.id] ?? 0) - (teleAt[b.id] ?? 0))
    .slice(0, state.demo ? undefined : TELE_BATCH);
  if (!due.length) return;
  due.forEach((m) => { teleAt[m.id] = now; });
  const got = await Promise.all(due.map((m) => get<Telemetry>(`/api/v1/machines/${encodeURIComponent(m.id)}/telemetry`).then(tidy).catch(() => null)));
  if (mine !== session) return;
  const tele = { ...state.tele }, driveRates = { ...state.driveRates };
  for (const t of got) {
    if (!t) continue;
    const was = tele[t.machineId], secs = was ? t.updatedAt - was.updatedAt : 0;
    if (was && secs > 0) {
      const rates: Record<string, DriveRate> = {};
      for (const d of t.drives) {
        const p = was.drives.find((x) => x.name === d.name);
        if (p?.readSectors == null || p.writeSectors == null || d.readSectors == null || d.writeSectors == null) continue;
        if (d.readSectors >= p.readSectors && d.writeSectors >= p.writeSectors) rates[d.name] = { read: (d.readSectors - p.readSectors) * 512 / secs, write: (d.writeSectors - p.writeSectors) * 512 / secs };
      }
      driveRates[t.machineId] = rates;
    }
    tele[t.machineId] = t;
  }
  set({ tele, driveRates });
}

/* ---- Doing things ---- */
/** Runs a change, says what happened in the controller's own words, and refreshes. Answers whether it was accepted. */
export async function change<T>(label: string, run: () => Promise<T>, said: (r: T) => string): Promise<boolean> {
  if (!canEdit()) { toast("You are signed in as a viewer, so you can look but not change this"); return false; }
  try {
    const r = await run();
    toast(said(r));
    if (state.demo) certsAt = 0;
    await refresh();
    return true;
  } catch (e) {
    if (!isUnauthorized(e)) toast(`${label} failed: ${errorText(e)}`);
    return false;
  }
}

/* ---- Signing in and out ---- */
const setSearch = (edit: (q: URLSearchParams) => void): void => {
  const u = new URL(location.href);
  edit(u.searchParams);
  history.replaceState(null, "", `${u.pathname}${u.search}${u.hash}`);
};

function reset(): void {
  session++;
  busy = false;
  certsAt = 0;
  clearInterval(timer);
  for (const k of Object.keys(teleAt)) delete teleAt[k];
}

export function showGate(message = ""): void {
  reset();
  set({ ...EMPTY, phase: "gate", demo: false, gateError: message, me: { name: "", role: "viewer" } });
}

/** Tries a token. The page opens only once the controller has said who it belongs to. */
export async function signIn(token: string, keep = true): Promise<string> {
  reset();
  const before = getToken();
  setToken(token, false);
  try {
    const me = await get<Whoami>("/api/v1/whoami");
    if (keep) setToken(token);
    set({ ...EMPTY, me, demo: false, gateError: "" });
    await refresh();
    set({ phase: "ready" });
    schedule();
    get<Capabilities>("/api/v1/capabilities").then((caps) => set({ caps }), () => {});
    return "";
  } catch (e) {
    setToken(isUnauthorized(e) ? "" : before, false);
    return isUnauthorized(e) ? "The controller did not accept this token. Check admin.token and try again." : `The controller did not answer: ${errorText(e)}`;
  }
}

export async function startDemo(): Promise<void> {
  reset();
  const { createDemo } = await import("../api/demo");
  const role = new URLSearchParams(location.search).get("role");
  const demo = createDemo(role === "viewer" || role === "operator" ? role : "admin");
  setDemo(demo.answer);
  setSearch((q) => q.set("demo", "1"));
  const me = await get<Whoami>("/api/v1/whoami");
  set({ ...EMPTY, demo: true, me, gateError: "" });
  await refresh();
  await loadTelemetry();
  set({ phase: "ready" });
  schedule();
  get<Capabilities>("/api/v1/capabilities").then((caps) => set({ caps }), () => {});
}

export function signOut(): void {
  if (isDemo()) { setDemo(null); setSearch((q) => { q.delete("demo"); q.delete("role"); }); }
  else setToken("");
  showGate();
}

let lastInput = Date.now();
for (const ev of ["pointerdown", "keydown"]) document.addEventListener(ev, () => { lastInput = Date.now(); }, true);
setInterval(() => {
  const { idle } = state.prefs;
  if (idle > 0 && state.phase === "ready" && !state.demo && Date.now() - lastInput > idle * 60_000) signOut();
}, 30_000);

let booted = false;
export async function boot(): Promise<void> {
  if (booted) return;
  booted = true;
  const q = new URLSearchParams(location.search), fromUrl = q.get("token");
  setUnauthorizedHandler((message) => { if (state.phase === "ready") { setToken(""); showGate(message); } });
  if (q.get("demo") === "1") return startDemo();
  // A token in the address is used once, kept in this browser, and taken out of the address bar.
  if (fromUrl) setSearch((p) => p.delete("token"));
  const error = await signIn(fromUrl ?? savedToken(), fromUrl !== null);
  if (error) showGate(fromUrl || savedToken() || !error.startsWith("The controller did not accept") ? error : "");
}

/** For one-off reads that a view shows in place. */
export { api, get };
