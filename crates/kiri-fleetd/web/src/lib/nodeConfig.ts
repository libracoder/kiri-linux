/* Reads and edits the parts of a kiri.node/v1 config that have their own screens: firewall rules and plain containers.
   Only the lines concerned are touched, so the rest of the file, comments included, stays as it was written. The controller checks the result and shows the difference before it is sent. */

interface Block { path: string[]; array: boolean; start: number; end: number }

const HEADER = /^\s*(\[\[?)\s*([^\[\]]+?)\s*\]\]?\s*(#.*)?$/;
const keyPath = (s: string): string[] => [...s.matchAll(/"([^"]*)"|'([^']*)'|([\w-]+)/g)].map((m) => m[1] ?? m[2] ?? m[3] ?? "");
const quoteKey = (k: string): string => (/^[\w-]+$/.test(k) ? k : JSON.stringify(k));

function blocks(lines: string[]): Block[] {
  const out: Block[] = [];
  let long = false;
  lines.forEach((l, i) => {
    if (!long) {
      const m = HEADER.exec(l);
      if (m) {
        const last = out[out.length - 1];
        if (last) last.end = i;
        out.push({ path: keyPath(m[2]!), array: m[1] === "[[", start: i, end: lines.length });
      }
    }
    if ((l.match(/"""|'''/g)?.length ?? 0) % 2) long = !long;
  });
  return out;
}
const same = (a: string[], b: string[]): boolean => a.length === b.length && a.every((x, i) => x === b[i]);
const within = (a: string[], b: string[]): boolean => a.length >= b.length && b.every((x, i) => x === a[i]);

type Scalar = string | number | boolean | string[];
/* The simple values of one table. Anything this does not understand is left out, never guessed. */
function values(lines: string[], b: Block): Record<string, Scalar> {
  const out: Record<string, Scalar> = {};
  for (let i = b.start + 1; i < b.end; i++) {
    const m = /^\s*("[^"]+"|[\w-]+)\s*=\s*(.*)$/.exec(lines[i]!);
    if (!m) continue;
    let v = m[2]!.trim();
    if (v.startsWith("[") && !v.includes("]")) while (++i < b.end) { v += ` ${lines[i]!.trim()}`; if (lines[i]!.includes("]")) break; }
    const key = m[1]!.replace(/"/g, ""), str = /^"((?:[^"\\]|\\.)*)"/.exec(v) ?? /^'([^']*)'/.exec(v);
    if (str) out[key] = str[1]!.replace(/\\(["\\])/g, "$1");
    else if (/^(true|false)\b/.test(v)) out[key] = v.startsWith("true");
    else if (/^-?[\d_]+(\.\d+)?/.test(v)) out[key] = Number(/^-?[\d_.]+/.exec(v)![0].replace(/_/g, ""));
    else if (v.startsWith("[")) out[key] = [...v.matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((x) => x[1]!);
  }
  return out;
}
const split = (t: string): string[] => t.replace(/\r\n/g, "\n").split("\n");
const join = (l: string[]): string => `${l.join("\n").replace(/\n{3,}/g, "\n\n").trimEnd()}\n`;

/** Only TOML can be edited here. A config written as YAML is changed in the node's Config tab. */
export const isToml = (t: string): boolean => split(t).some((l) => /^\s*(\[|schema\s*=)/.test(l));

export interface Rule { name?: string; action: "accept" | "drop" | "reject"; protocol: "tcp" | "udp" | "icmp" | "any"; port?: number; port_end?: number; cidr?: string; interface?: string }
export type Direction = "ingress" | "egress";
export interface Firewall { present: boolean; enabled: boolean; defaultInput: string; defaultOutput: string; allowControl: boolean; ingress: Rule[]; egress: Rule[] }
const FW = ["network", "firewall"];

export function readFirewall(text: string): Firewall {
  const lines = split(text), all = blocks(lines), top = all.find((b) => !b.array && same(b.path, FW)), v = top ? values(lines, top) : {};
  const rules = (d: Direction): Rule[] => all.filter((b) => b.array && same(b.path, [...FW, d])).map((b) => values(lines, b) as unknown as Rule).map((r) => ({ ...r, action: r.action ?? "accept", protocol: r.protocol ?? "any" }));
  return { present: !!top, enabled: v.enabled === true, defaultInput: String(v.default_input ?? "drop"), defaultOutput: String(v.default_output ?? "accept"), allowControl: v.allow_kiri_control !== false, ingress: rules("ingress"), egress: rules("egress") };
}
export function setFirewall(text: string, key: string, value: string | boolean): string {
  const lines = split(text), top = blocks(lines).find((b) => !b.array && same(b.path, FW)), row = `${key} = ${JSON.stringify(value)}`;
  if (!top) return join([...lines, "", `[${FW.join(".")}]`, row]);
  for (let i = top.start + 1; i < top.end; i++) if (new RegExp(`^\\s*${key}\\s*=`).test(lines[i]!)) { lines[i] = row; return join(lines); }
  lines.splice(top.start + 1, 0, row);
  return join(lines);
}
export function addRule(text: string, d: Direction, r: Rule): string {
  let lines = split(text);
  if (!blocks(lines).some((b) => !b.array && same(b.path, FW))) lines = [...lines, "", `[${FW.join(".")}]`, "enabled = true"];
  // An empty inline list and a list of tables cannot both be there.
  const top = blocks(lines).find((b) => !b.array && same(b.path, FW))!, inline = lines.findIndex((l, i) => i > top.start && i < top.end && new RegExp(`^\\s*${d}\\s*=\\s*\\[\\s*\\]`).test(l));
  if (inline >= 0) lines.splice(inline, 1);
  const block = [`[[${FW.join(".")}.${d}]]`, ...Object.entries(r).filter(([, v]) => v !== undefined && v !== "").map(([k, v]) => `${k} = ${JSON.stringify(v)}`)];
  const at = blocks(lines).filter((b) => within(b.path, FW)).reduce((a, b) => Math.max(a, b.end), 0);
  lines.splice(at, 0, "", ...block, "");
  return join(lines);
}
export function removeRule(text: string, d: Direction, index: number): string {
  const lines = split(text), b = blocks(lines).filter((x) => x.array && same(x.path, [...FW, d]))[index];
  if (b) lines.splice(b.start, b.end - b.start);
  return join(lines);
}

export interface ContainerSpec { name: string; image: string; command: string[]; ports: string[]; env: Record<string, string>; restart: "always" | "on-failure" | "never"; memoryMib?: number; cpuPercent?: number }
const CTR = ["workloads", "containers"];
export function readContainers(text: string): { name: string; image: string; ports: string[]; restart: string; command: string[] }[] {
  const lines = split(text);
  return blocks(lines).filter((b) => !b.array && b.path.length === 3 && within(b.path, CTR)).map((b) => {
    const v = values(lines, b), list = (x: Scalar | undefined): string[] => (Array.isArray(x) ? x : []);
    return { name: b.path[2]!, image: String(v.image ?? ""), ports: list(v.ports), restart: String(v.restart ?? "always"), command: list(v.command) };
  });
}
export function addContainer(text: string, c: ContainerSpec): string {
  const head = `${CTR.join(".")}.${quoteKey(c.name)}`, list = (a: string[]): string => `[${a.map((x) => JSON.stringify(x)).join(", ")}]`, out = [`[${head}]`, `image = ${JSON.stringify(c.image)}`];
  if (c.command.length) out.push(`command = ${list(c.command)}`);
  if (c.ports.length) out.push(`ports = ${list(c.ports)}`);
  out.push(`restart = "${c.restart}"`);
  if (c.memoryMib) out.push(`memory_mib = ${c.memoryMib}`);
  if (c.cpuPercent) out.push(`cpu_percent = ${c.cpuPercent}`);
  const env = Object.entries(c.env);
  if (env.length) out.push("", `[${head}.env]`, ...env.map(([k, v]) => `${quoteKey(k)} = ${JSON.stringify(v)}`));
  return join([...split(text), "", ...out]);
}
export function removeContainer(text: string, name: string): string {
  const lines = split(text);
  for (const b of blocks(lines).filter((x) => within(x.path, [...CTR, name])).reverse()) lines.splice(b.start, b.end - b.start);
  return join(lines);
}

/** One [[workloads.registries]] entry: where the node looks first for a registry's images, and how it signs in there. */
export interface Registry { host: string; kind: string; mirrors: string[]; username?: string; password?: string; ecr_region?: string; /** Lets the node use http:// addresses on other machines, unencrypted. */ allow_insecure_http?: boolean }
/** A change to one entry. A key left out keeps its value, and an empty mirror list removes the mirrors. */
export type RegistryEdit = Pick<Registry, "host" | "kind"> & Partial<Registry>;
const REG = ["workloads", "registries"], REG_KEYS = ["kind", "mirrors", "username", "password", "ecr_region", "allow_insecure_http"] as const;
// Docker Hub answers to several names, and the node treats them as one.
const regHost = (h: string): string => h.trim().toLowerCase().replace(/^(registry-1|index)\.docker\.io$/, "docker.io");
export const sameRegistry = (a: string, b: string): boolean => regHost(a) === regHost(b);

export function readRegistries(text: string): Registry[] {
  const lines = split(text);
  return blocks(lines).filter((b) => b.array && same(b.path, REG)).map((b) => {
    const v = values(lines, b), str = (x: Scalar | undefined): string | undefined => (typeof x === "string" && x ? x : undefined);
    return { host: str(v.host) ?? "", kind: str(v.kind) ?? "", mirrors: Array.isArray(v.mirrors) ? v.mirrors : [], username: str(v.username), password: str(v.password), ecr_region: str(v.ecr_region), allow_insecure_http: typeof v.allow_insecure_http === "boolean" ? v.allow_insecure_http : undefined };
  });
}
// An empty value is the same as none, so it is left out of the file.
const filled = (v: Registry[(typeof REG_KEYS)[number]]): boolean => (typeof v === "boolean" ? v : !!v?.length);
/** Changes the entry for this host where it stands, or adds one when the node has none. */
export function setRegistry(text: string, r: RegistryEdit): string {
  const lines = split(text), row = (k: (typeof REG_KEYS)[number]): string => { const v = r[k]; return `${k} = ${Array.isArray(v) ? `[${v.map((x) => JSON.stringify(x)).join(", ")}]` : JSON.stringify(v)}`; };
  const top = blocks(lines).find((b) => !b.array && same(b.path, ["workloads"])), inline = top ? lines.findIndex((l, i) => i > top.start && i < top.end && /^\s*registries\s*=/.test(l)) : -1;
  // An inline list and a list of tables cannot both be there. An empty one says nothing, so it can go.
  if (inline >= 0) {
    if (!/=\s*\[\s*\]/.test(lines[inline]!)) throw new Error("this node lists its registries on one line. Change them in the node's Config tab");
    lines.splice(inline, 1);
  }
  const all = blocks(lines).filter((b) => b.array && same(b.path, REG)), b = all.find((x) => sameRegistry(String(values(lines, x).host ?? ""), r.host));
  if (!b) {
    const block = ["[[workloads.registries]]", `host = ${JSON.stringify(r.host)}`, ...REG_KEYS.filter((k) => filled(r[k])).map(row)];
    lines.splice(all[all.length - 1]?.end ?? lines.length, 0, "", ...block, "");
    return join(lines);
  }
  const was = values(lines, b);
  let end = b.end;
  for (const k of REG_KEYS) {
    if (r[k] === undefined || (k === "kind" && was.kind) || JSON.stringify(was[k]) === JSON.stringify(r[k])) continue;
    let at = -1, n = 1;
    for (let i = b.start + 1; i < end; i++) if (new RegExp(`^\\s*${k}\\s*=`).test(lines[i]!)) { at = i; break; }
    if (at >= 0 && /=\s*\[[^\]]*$/.test(lines[at]!)) while (at + n < end && !lines[at + n - 1]!.includes("]")) n++;
    const put = filled(r[k]) ? [row(k)] : [];
    if (at < 0) { n = 0; at = end; while (at > b.start + 1 && /^\s*(#.*)?$/.test(lines[at - 1]!)) at--; }
    lines.splice(at, n, ...put);
    end += put.length - n;
  }
  return join(lines);
}
