/* Choices that belong to the person, not the fleet. They live in this browser only. */
export type ThemePick = "dark" | "light" | "system";
/** The metal the rack drawing is made of. */
export type RackFinish = "black" | "silver";
export interface Prefs {
  density: "comfortable" | "compact";
  time: "ago" | "clock";
  /** Milliseconds between refreshes. 0 follows the live pace, -1 pauses. */
  poll: number;
  warnAt: number;
  critAt: number;
  /** Minutes without input before the session ends. 0 never does. */
  idle: number;
  rackFinish: RackFinish;
}
export const PREF_DEFAULTS: Prefs = { density: "comfortable", time: "ago", poll: 0, warnAt: 75, critAt: 90, idle: 0, rackFinish: "black" };
const PREF_KEY = "kiri_fleet_prefs";
const THEME_KEY = "kiri_fleet_theme";

export function loadPrefs(): Prefs {
  try {
    const saved = JSON.parse(localStorage.getItem(PREF_KEY) ?? "{}") as Partial<Prefs>;
    const out: Prefs = { ...PREF_DEFAULTS };
    for (const k of Object.keys(PREF_DEFAULTS) as (keyof Prefs)[]) if (typeof saved[k] === typeof PREF_DEFAULTS[k]) (out as unknown as Record<string, unknown>)[k] = saved[k];
    if (out.rackFinish !== "silver") out.rackFinish = "black";
    return out;
  } catch { return { ...PREF_DEFAULTS }; }
}
export function savePrefs(p: Prefs): void {
  try { localStorage.setItem(PREF_KEY, JSON.stringify(p)); } catch { /* storage blocked */ }
  document.documentElement.dataset.density = p.density;
}
/** Keeps amber below red, whichever of the two was just changed. */
export function withLevels(p: Prefs, k: "warnAt" | "critAt", v: number): Prefs {
  const n = Math.round(v) || PREF_DEFAULTS[k];
  if (k === "warnAt") { const warnAt = Math.min(98, Math.max(1, n)); return { ...p, warnAt, critAt: Math.max(p.critAt, warnAt + 1) }; }
  const critAt = Math.min(100, Math.max(2, n));
  return { ...p, critAt, warnAt: Math.min(p.warnAt, critAt - 1) };
}

export function loadTheme(): ThemePick {
  try {
    const t = localStorage.getItem(THEME_KEY);
    if (t === "light" || t === "dark" || t === "system") return t;
  } catch { /* storage blocked */ }
  return "dark";
}
export const resolveTheme = (t: ThemePick): "dark" | "light" => (t !== "system" ? t : matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");
export function applyTheme(t: ThemePick): void {
  document.documentElement.dataset.theme = resolveTheme(t);
  try { localStorage.setItem(THEME_KEY, t); } catch { /* storage blocked */ }
}
