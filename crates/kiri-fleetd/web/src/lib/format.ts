import { S } from "../state/store";

export const now = (): number => Math.floor(Date.now() / 1000);
export const plural = (n: number, w: string): string => `${n} ${w}${n === 1 ? "" : "s"}`;
export const cap = (s: string): string => s.charAt(0).toUpperCase() + s.slice(1);
export const sum = <T,>(a: readonly T[], f: (x: T) => number): number => a.reduce((t, x) => t + f(x), 0);
export const mean = (a: readonly number[]): number | null => (a.length ? sum(a, (x) => x) / a.length : null);
export const isNum = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v);

export function fmtMem(kib: number): string {
  if (!kib) return "0 GB";
  const gb = kib / 1_048_576;
  return gb >= 1 ? `${gb.toFixed(gb >= 10 ? 0 : 1)} GB` : `${Math.round(kib / 1024)} MB`;
}
export const fmtMb = (mb: number | null | undefined): string => (mb == null ? "n/a" : mb >= 1024 ? `${+(mb / 1024).toFixed(1)} GB` : `${Math.round(mb)} MB`);
export const fmtGb = (gb: number): string => (gb >= 1000 ? `${(gb / 1000).toFixed(2)} TB` : gb >= 100 ? `${Math.round(gb)} GB` : `${+gb.toFixed(1)} GB`);
export function fmtBytes(b: number): string {
  if (!b) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"], i = Math.min(units.length - 1, Math.floor(Math.log2(b) / 10));
  return `${(b / 1024 ** i).toFixed(i === 0 ? 0 : i < 3 ? 1 : 2)} ${units[i]}`;
}
export function fmtRate(bytesPerSec: number): string {
  const n = (bytesPerSec * 8) / 1e6;
  return n >= 1000 ? `${(n / 1000).toFixed(2)} Gbps` : n >= 100 ? `${Math.round(n)} Mbps` : n >= 1 ? `${n.toFixed(1)} Mbps` : `${Math.round(n * 1000)} Kbps`;
}
export const fmtSpeed = (bps: number): string => { const v = bps / 1e6; return v >= 1000 ? `${(v / 1000).toFixed(1)} GB/s` : v >= 10 ? `${Math.round(v)} MB/s` : `${v.toFixed(1)} MB/s`; };
export const fmtMs = (ms: number | null): string => (ms == null ? "n/a" : `${ms < 10 ? ms.toFixed(1) : Math.round(ms)}ms`);

export function fmtUptime(secs: number): string {
  if (!secs) return "n/a";
  const d = Math.floor(secs / 86_400), h = Math.floor((secs % 86_400) / 3600), m = Math.floor((secs % 3600) / 60);
  return d > 0 ? `${d}d ${h}h` : h > 0 ? `${h}h ${m}m` : m > 0 ? `${m}m` : `${secs}s`;
}
export function fmtClock(epoch: number): string {
  if (!epoch) return "--:--";
  const d = new Date(epoch * 1000), t = d.toTimeString().slice(0, 8);
  return d.toDateString() === new Date().toDateString() ? t : `${d.toLocaleDateString("en-US", { month: "short", day: "numeric" })} ${t.slice(0, 5)}`;
}
export function fmtAgo(epoch: number): string {
  if (!epoch) return "never";
  if (S().prefs.time === "clock") return fmtClock(epoch);
  const s = Math.max(0, now() - epoch);
  return s < 15 ? "now" : s < 60 ? `${s}s ago` : s < 3600 ? `${Math.floor(s / 60)}m ago` : s < 86_400 ? `${Math.floor(s / 3600)}h ago` : `${Math.floor(s / 86_400)}d ago`;
}
export function fmtUntil(epoch: number): string {
  const d = epoch - now();
  if (d <= 0) return "now";
  if (d < 3600) return `in ${Math.ceil(d / 60)} min`;
  if (d < 172_800) return `in ${Math.round(d / 3600)} h`;
  if (d < 86_400_000) return `in ${Math.round(d / 86_400)} days`;
  return `in ${Math.round(d / 31_557_600)} years`;
}
export const fmtDay = (epoch: number): string => new Date(epoch * 1000).toLocaleDateString("en-US", { month: "short", day: "numeric" });
export const fmtTime = (epoch: number): string => new Date(epoch * 1000).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });

/* "Kiri Linux 0.2.0" becomes "0.2.0", and "ghcr.io/example/linux:0.2.0" becomes "0.2.0". */
export function shortImage(img: string | null | undefined): string {
  if (!img) return "unknown";
  const m = /^Kiri Linux\s+(.+)$/i.exec(img);
  if (m) return m[1]!;
  const at = img.lastIndexOf(":");
  return at > 0 ? img.slice(at + 1) : img;
}
/** The next patch version, as a starting point for the upgrade form. */
export const nextImage = (img: string): string => img.replace(/(\d+)\.(\d+)\.(\d+)/, (_, a: string, b: string, c: string) => `${a}.${b}.${Number(c) + 1}`);

export function download(name: string, text: string): void {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 500);
}
