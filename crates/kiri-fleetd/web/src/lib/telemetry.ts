import type { Drive, Nic, RttProbe, Telemetry } from "../api/types";

/* The controller stores drives, network cards and round trips as the node sent them. A node on another version may leave fields out, so every
   field is checked once here and a missing one becomes null ("not reported"). */
type Loose = Record<string, unknown>;
const num = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null);
const text = (v: unknown): string | null => (typeof v === "string" && v !== "" ? v : null);
const list = (v: unknown): Loose[] => (Array.isArray(v) ? v.filter((x): x is Loose => typeof x === "object" && x !== null) : []);

const nic = (n: Loose): Nic => ({
  name: text(n.name) ?? "unnamed", mac: text(n.mac), model: text(n.model), driver: text(n.driver), speed: num(n.speed), state: text(n.state),
  up: typeof n.up === "boolean" ? n.up : null, rxBytes: num(n.rxBytes), txBytes: num(n.txBytes),
});
const drive = (d: Loose): Drive => ({
  name: text(d.name) ?? "unnamed", model: text(d.model), gb: num(d.gb), readSectors: num(d.readSectors), writeSectors: num(d.writeSectors),
  temp: num(d.temp), life: num(d.life), mount: text(d.mount), used: num(d.used),
});
const probe = (p: Loose): RttProbe => ({ name: text(p.name) ?? "unnamed", to: text(p.to), ms: num(p.ms) });

export const tidy = (t: Telemetry): Telemetry => ({
  ...t, nics: list(t.nics).map(nic), drives: list(t.drives).map(drive), rttProbes: list(t.rttProbes).map(probe),
  healthHistory: t.healthHistory ?? [], diskHistory: t.diskHistory ?? [], actions: t.actions ?? [],
});
