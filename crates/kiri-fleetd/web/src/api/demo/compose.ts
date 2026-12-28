import { looksSecret } from "../../lib/stacks";
import type { ComposeInput, Diagnostic, DomainSpec, GpuRequirement, SecretCandidate, ServiceSpec, StackSpec, VolumeMount } from "../types";

/* A small stand-in for kiri-stacks-compose, so the sample fleet can read a Compose file. It knows the everyday keys and says so about the rest. */

type Yaml = string | null | Yaml[] | { [k: string]: Yaml };
type Dict = { [k: string]: Yaml };
const isDict = (v: Yaml | undefined): v is Dict => typeof v === "object" && v !== null && !Array.isArray(v);
const list = (v: Yaml | undefined): Yaml[] => (Array.isArray(v) ? v : v == null ? [] : [v]);
const text = (v: Yaml | undefined): string => (typeof v === "string" ? v : "");
const num = (v: Yaml | undefined): number | null => (/^\d+$/.test(text(v)) ? Number(v) : null);
const has = (o: object, k: string): boolean => Object.prototype.hasOwnProperty.call(o, k);

/* ---- YAML: block maps and lists, inline lists and maps, quotes and comments ---- */
export function parseYaml(src: string): Yaml {
  const lines: { n: number; in: number; s: string }[] = [];
  src.split("\n").forEach((raw, i) => {
    const s = uncomment(raw).trimEnd();
    if (!s.trim() || s.trim() === "---") return;
    if (/^ *\t/.test(s)) throw new Error(`line ${i + 1}: tabs cannot be used to indent YAML`);
    lines.push({ n: i + 1, in: s.length - s.trimStart().length, s: s.trim() });
  });
  let at = 0;
  const pair = (s: string): [string, string] | null => { const m = /^("[^"]*"|'[^']*'|[^\s"'[{][^:]*?(?::[^\s:][^:]*?)*)\s*:(?:\s+(.*))?$/.exec(s); return m ? [scalar(m[1]!) as string, m[2] ?? ""] : null; };
  function block(indent: number): Yaml {
    if (lines[at]!.s.startsWith("-") && /^-(\s|$)/.test(lines[at]!.s)) {
      const out: Yaml[] = [];
      while (at < lines.length && lines[at]!.in === indent && /^-(\s|$)/.test(lines[at]!.s)) {
        const l = lines[at]!, rest = l.s.slice(1).trimStart();
        if (!rest) { at++; out.push(below(indent)); }
        else if (!/^[[{"']/.test(rest) && pair(rest)) { l.in = indent + (l.s.length - rest.length); l.s = rest; out.push(block(l.in)); }
        else { at++; out.push(value(rest, l.n)); }
      }
      return out;
    }
    const out: Dict = Object.create(null) as Dict;
    while (at < lines.length && lines[at]!.in === indent) {
      const l = lines[at]!, kv = pair(l.s);
      if (!kv) throw new Error(`line ${l.n}: expected "key: value"`);
      if (has(out, kv[0])) throw new Error(`line ${l.n}: ${kv[0]} is written twice`);
      at++;
      if (kv[1]) out[kv[0]] = value(kv[1], l.n);
      // A list may sit at the same indent as the key it belongs to.
      else out[kv[0]] = at < lines.length && lines[at]!.in === indent && /^-(\s|$)/.test(lines[at]!.s) ? block(indent) : below(indent);
    }
    if (at < lines.length && lines[at]!.in > indent) throw new Error(`line ${lines[at]!.n}: unexpected indent`);
    return out;
  }
  const below = (indent: number): Yaml => (at < lines.length && lines[at]!.in > indent ? block(lines[at]!.in) : null);
  if (!lines.length) return null;
  const doc = block(lines[0]!.in);
  if (at < lines.length) throw new Error(`line ${lines[at]!.n}: unexpected indent`);
  return doc;
}
function uncomment(s: string): string {
  let q = "";
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    if (q) { if (c === q) q = ""; } else if ((c === '"' || c === "'") && /[\s[{,:-]|^$/.test(s[i - 1] ?? "")) q = c;
    else if (c === "#" && (i === 0 || /\s/.test(s[i - 1]!))) return s.slice(0, i);
  }
  return s;
}
function scalar(s: string): Yaml {
  const q = /^"((?:[^"\\]|\\.)*)"$|^'((?:[^']|'')*)'$/.exec(s);
  if (q) return q[1] !== undefined ? q[1].replace(/\\(.)/g, (_, c: string) => (c === "n" ? "\n" : c)) : q[2]!.replace(/''/g, "'");
  return s === "null" || s === "~" ? null : s;
}
function value(s: string, line: number): Yaml {
  if (!/^[[{]/.test(s)) {
    if (/^[|>&*]/.test(s)) throw new Error(`line ${line}: the sample fleet does not read ${s[0]} blocks`);
    return scalar(s);
  }
  const close = s[0] === "[" ? "]" : "}", parts: string[] = [];
  if (!s.endsWith(close)) throw new Error(`line ${line}: missing ${close}`);
  let depth = 0, q = "", cur = "";
  for (const c of s.slice(1, -1)) {
    if (q) { if (c === q) q = ""; } else if (c === '"' || c === "'") q = c;
    else if (c === "[" || c === "{") depth++;
    else if (c === "]" || c === "}") depth--;
    if (c === "," && !depth && !q) { parts.push(cur); cur = ""; } else cur += c;
  }
  if (cur.trim()) parts.push(cur);
  if (close === "]") return parts.map((p) => value(p.trim(), line));
  return Object.fromEntries(parts.map((p) => { const i = p.indexOf(":"); if (i < 0) throw new Error(`line ${line}: expected "key: value"`); return [scalar(p.slice(0, i).trim()) as string, value(p.slice(i + 1).trim(), line)]; }));
}

/* ---- Compose to a stack spec ---- */
export interface Report { spec: StackSpec | null; diagnostics: Diagnostic[]; secret_candidates: SecretCandidate[] }
export const deployable = (r: Report): boolean => r.spec !== null && !r.diagnostics.some((d) => d.severity === "error");
export const NAME = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const suggest = (key: string): string => key.toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 63) || "app_secret";
export const service = (image: string, more: Partial<ServiceSpec> = {}): ServiceSpec => ({
  image, entrypoint: [], command: [], env: {}, expose: [], secrets: [], volumes: [], tmpfs: [], extra_hosts: [], labels: {}, replicas: 1, domains: [], healthcheck: null, gpu: null, placement: { node: null, labels: {}, spread: null }, scale: null, schedule: null,
  update: { order: "start-first", parallelism: 1, monitor_secs: 30, drain_timeout_secs: 30, failure_action: "rollback" }, resources: { cpu_millicores: null, memory_mib: null, cpu_limit_millicores: null, memory_limit_mib: null }, arch: null, ...more,
});

export function translate(input: ComposeInput): Report {
  const diagnostics: Diagnostic[] = [], secret_candidates: SecretCandidate[] = [], env = input.env ?? {};
  const say = (severity: Diagnostic["severity"], path: string, code: string, message: string, hint: string | null = null): void => { diagnostics.push({ severity, path, code, message, hint }); };
  const stop = (): Report => ({ spec: null, diagnostics, secret_candidates });
  if (input.spec) return { spec: input.spec, diagnostics, secret_candidates };
  if (!input.compose_yaml?.trim()) { say("error", "<root>", "missing_input", "request must provide either `compose_yaml` or `spec`", "Paste a Compose file."); return stop(); }
  let root: Yaml;
  try { root = parseYaml(input.compose_yaml); } catch (e) { say("error", "<root>", "invalid_yaml", (e as Error).message, "Fix the YAML and try again."); return stop(); }
  if (!isDict(root) || !isDict(root.services) || !Object.keys(root.services).length) { say("error", "services", "missing_services", "compose file is missing required `services:` mapping", "Add a `services:` section with at least one service."); return stop(); }

  const fill = (s: string, path: string): string => s.replace(/\$\$|\$\{([A-Za-z_]\w*)(?::?-([^}]*))?\}|\$([A-Za-z_]\w*)/g, (all, a?: string, def?: string, b?: string) => {
    if (all === "$$") return "$";
    const k = (a ?? b)!;
    if (has(env, k)) return env[k]!;
    if (def === undefined) say("warning", path, "unset_variable", `variable ${k} is not set, so it is read as empty`, `Add ${k}=value to the .env box.`);
    return def ?? "";
  });
  const raw = input.stack_name?.trim() || fill(text(root.name), "name"), name = raw.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 63);
  if (!name) say("error", "name", "missing_stack_name", "the stack has no name", "Add `name:` to the file or fill in the stack name.");
  else if (name !== raw) say("info", "name", "stack_name_normalized", `stack name "${raw}" was normalized to "${name}"`);
  if (root.networks !== undefined) say("info", "networks", "networks_automatic", "Kiri Stacks automatically attaches all services in a stack to the Fleet mesh with private service DNS", "Custom top-level `networks:` definitions are not required in Phase 1.");
  for (const k of Object.keys(root)) if (!["name", "services", "volumes", "secrets", "networks", "version"].includes(k) && !k.startsWith("x-")) say("error", k, "unsupported_key", `top-level key "${k}" is not supported`, "Remove this key.");

  const volumes = isDict(root.volumes) ? Object.keys(root.volumes) : [], secrets = isDict(root.secrets) ? Object.keys(root.secrets) : [], services: StackSpec["services"] = {};
  for (const [n, s] of Object.entries(root.services)) {
    const at = `services.${n}`;
    if (!isDict(s)) { say("error", at, "invalid_service", "service must be a mapping", "Give the service at least an `image:`."); continue; }
    if (!NAME.test(n)) say("error", at, "invalid_service_name", `service name "${n}" must use lowercase letters, numbers and hyphens`, "Rename the service.");
    const needs = list(s.profiles).map(text);
    if (needs.length && !needs.some((p) => input.profiles?.includes(p) || input.profiles?.includes("*"))) { say("info", at, "profile_inactive", `left out because none of its profiles is active: ${needs.join(", ")}`); continue; }
    const out = service(fill(text(s.image), `${at}.image`)), xk = isDict(s["x-kiri"]) ? s["x-kiri"] : {}, dep = isDict(s.deploy) ? s.deploy : {};
    if (s.build !== undefined) say("error", `${at}.build`, "unsupported_build", "`build:` cannot run during multi-node stack deploy", "Build and push the image to a registry first, then name it with `image:`.");
    else if (!out.image) say("error", `${at}.image`, "missing_image", "service has no image", "Add `image:`.");
    if (s.privileged === "true") say("error", `${at}.privileged`, "unsupported_privileged", "privileged containers are not allowed in Kiri Stacks", "Remove `privileged` or set `privileged: false`.");
    if (s.depends_on !== undefined) say("info", `${at}.depends_on`, "depends_on_info", "`depends_on` startup ordering is not enforced across distributed nodes", "Configure readiness `healthcheck:` probes and retry connections on startup.");
    if (s.networks !== undefined) say("info", `${at}.networks`, "networks_automatic", "all services in the stack share Fleet mesh DNS automatically");
    out.command = typeof s.command === "string" ? s.command.split(/\s+/) : list(s.command).map(text);

    const pairs: [string, string][] = isDict(s.environment) ? Object.entries(s.environment).map(([k, v]) => [k, text(v)]) : list(s.environment).map((e) => { const x = text(e), i = x.indexOf("="); return i < 0 ? [x, env[x] ?? ""] : [x.slice(0, i), x.slice(i + 1)]; });
    for (const [k, v] of pairs) {
      const path = `${at}.environment.${k}`, val = fill(v, path);
      out.env[k] = val;
      if (!looksSecret(k, val)) continue;
      const suggested_secret = suggest(k);
      secret_candidates.push({ service: n, env_key: k, suggested_secret });
      say("warning", path, "plaintext_secret_env", `environment variable "${k}" looks like a plaintext credential`, `Migrate it to a Kiri secret (\`kirictl stack secret set ${suggested_secret} --from-stdin\`) and mount it via \`secrets: [${suggested_secret}]\`.`);
    }
    list(s.ports).forEach((p, i) => {
      const inside = Number((isDict(p) ? text(p.target) : fill(text(p), `${at}.ports[${i}]`)).split(":").pop()!.split("/")[0]);
      if (!inside || inside > 65_535) { say("error", `${at}.ports[${i}]`, "invalid_port", "port must be a number from 1 to 65535", "Write it as \"8080:80\"."); return; }
      if (!out.expose.includes(inside)) out.expose.push(inside);
      say("warning", `${at}.ports[${i}]`, "host_port_converted_to_expose", `host port mapping became private mesh port ${inside}`, `To expose this service publicly with auto-TLS, add \`x-kiri: { domains: ["app.example.com:${inside}"] }\`.`);
    });
    for (const p of list(s.expose)) { const v = num(p); if (v && !out.expose.includes(v)) out.expose.push(v); }
    list(s.volumes).forEach((v, i) => {
      const path = `${at}.volumes[${i}]`, [source = "", target = "", mode = ""] = isDict(v) ? [text(v.source), text(v.target), v.read_only === "true" ? "ro" : ""] : text(v).split(":");
      if (/^[./~]/.test(source)) { say("error", path, "bind_mount_unsupported", `host bind mount "${source}" is not portable across multi-node stacks`, "Declare a named persistent volume under top-level `volumes:` or bake read-only files into the container image."); return; }
      if (!volumes.includes(source)) { say("error", path, "undeclared_volume", `volume "${source}" is not declared under top-level \`volumes:\``, `Add \`${source}: {}\` under \`volumes:\`.`); return; }
      out.volumes.push({ volume: source, target, read_only: mode === "ro" } satisfies VolumeMount);
    });
    list(s.secrets).forEach((v, i) => {
      const x = isDict(v) ? text(v.source) : text(v);
      if (secrets.includes(x)) out.secrets.push(x);
      else say("error", `${at}.secrets[${i}]`, "undeclared_secret", `secret "${x}" is not declared under top-level \`secrets:\``, `Add \`${x}: { external: true }\` under \`secrets:\`.`);
    });

    out.replicas = num(dep.replicas) ?? 1;
    const place = isDict(dep.placement) ? list(dep.placement.constraints).map(text) : [];
    out.placement.node = text(xk.node) || (place.map((c) => /^node\.hostname\s*==\s*(\S+)$/.exec(c)?.[1]).find(Boolean) ?? null);
    for (const c of place) { const m = /^node\.labels\.(\S+)\s*==\s*(\S+)$/.exec(c); if (m) out.placement.labels[m[1]!] = m[2]!; }
    if (isDict(dep.update_config) && dep.update_config.order === "stop-first") out.update.order = "stop-first";
    if (out.volumes.some((v) => !v.read_only)) {
      if (!out.placement.node) say("error", at, "phase1_invariant_violation", "services with writable persistent volumes must pin placement.node in Phase 1", "Pin the stateful service to one node via `x-kiri: { node: worker-1 }`.");
      if (out.replicas > 1) say("error", `${at}.deploy.replicas`, "phase1_invariant_violation", "services with writable persistent volumes cannot run more than 1 replica in Phase 1", "Set `deploy.replicas: 1`.");
      if (out.update.order !== "stop-first") say("error", at, "phase1_invariant_violation", "services with writable persistent volumes must use update.order = stop-first", "Set `deploy.update_config.order: stop-first`.");
    }
    list(xk.domains).forEach((d, i) => {
      const [host = "", port = ""] = isDict(d) ? [text(d.host), text(d.port)] : fill(text(d), `${at}.x-kiri.domains[${i}]`).split(":");
      const p = Number(port) || out.expose[0] || 0;
      if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(host) || !p) say("error", `${at}.x-kiri.domains[${i}]`, "invalid_domain", `domain "${host}" needs a host name and a port`, "Use `domains: [\"api.example.com:8080\"]`.");
      else out.domains.push({ host, port: p, tls: isDict(d) && d.tls === "off" ? "off" : "auto", proxy_protocol: false } satisfies DomainSpec);
    });
    if (isDict(xk.gpu)) out.gpu = { vendor: (text(xk.gpu.vendor) || "nvidia") as GpuRequirement["vendor"], model: text(xk.gpu.model) || null, min_vram_mib: num(xk.gpu.min_vram_mib), count: num(xk.gpu.count) ?? 1 };
    if (isDict(xk.scale)) out.scale = { min: num(xk.scale.min) ?? 0, max: num(xk.scale.max) ?? out.replicas };
    const cron = isDict(xk.schedule) ? text(xk.schedule.cron) : text(xk.schedule);
    if (cron) out.schedule = { cron, concurrency: "forbid" };
    services[n] = out;
  }
  if (diagnostics.some((d) => d.severity === "error")) return stop();
  if (!Object.keys(services).length) { say("error", "services", "missing_services", "no service is left once profiles are applied", "Name an active profile."); return stop(); }
  return { spec: { name, services, volumes: volumes.sort(), secrets: secrets.sort() }, diagnostics, secret_candidates };
}

/** The normalized file, written the way render_compose_yaml writes it. */
export function render(spec: StackSpec): string {
  const o: string[] = [`name: ${JSON.stringify(spec.name)}`, "services:"], q = (s: string): string => JSON.stringify(s.replace(/\$/g, "$$$$"));
  const items = (key: string, a: string[]): void => { if (a.length) o.push(`    ${key}:`, ...a.map((x) => `      - ${x}`)); };
  for (const [n, s] of Object.entries(spec.services)) {
    o.push(`  ${n}:`, `    image: ${q(s.image)}`);
    items("command", s.command.map(q));
    if (Object.keys(s.env).length) o.push("    environment:", ...Object.entries(s.env).map(([k, v]) => `      ${k}: ${q(v)}`));
    items("expose", s.expose.map((p) => `"${p}"`));
    items("secrets", s.secrets.map(q));
    if (s.volumes.length) o.push("    volumes:", ...s.volumes.flatMap((v) => ["      - type: volume", `        source: ${q(v.volume)}`, `        target: ${q(v.target)}`, ...(v.read_only ? ["        read_only: true"] : [])]));
    const stop = s.update.order === "stop-first", places = [...(s.placement.node ? [`node.hostname == ${s.placement.node}`] : []), ...Object.entries(s.placement.labels).map(([k, v]) => `node.labels.${k} == ${v}`)];
    if (s.replicas !== 1 || places.length || stop) o.push("    deploy:", ...(s.replicas !== 1 ? [`      replicas: ${s.replicas}`] : []), ...(places.length ? ["      placement:", "        constraints:", ...places.map((p) => `          - ${q(p)}`)] : []), ...(stop ? ["      update_config:", '        order: "stop-first"'] : []));
    if (!s.domains.length && !s.gpu && !s.scale && !s.schedule) continue;
    o.push("    x-kiri:");
    if (s.domains.length) o.push("      domains:", ...s.domains.flatMap((d) => [`        - host: ${q(d.host)}`, `          port: ${d.port}`, ...(d.tls === "off" ? ['          tls: "off"'] : [])]));
    if (s.gpu) o.push("      gpu:", `        vendor: "${s.gpu.vendor}"`, ...(s.gpu.model ? [`        model: ${q(s.gpu.model)}`] : []), ...(s.gpu.min_vram_mib ? [`        min_vram_mib: ${s.gpu.min_vram_mib}`] : []), `        count: ${s.gpu.count}`);
    if (s.scale) o.push("      scale:", `        min: ${s.scale.min}`, `        max: ${s.scale.max}`);
    if (s.schedule) o.push("      schedule:", `        cron: ${q(s.schedule.cron)}`, `        concurrency: "${s.schedule.concurrency}"`);
  }
  if (spec.volumes.length) o.push("volumes:", ...spec.volumes.map((v) => `  ${v}: {}`));
  if (spec.secrets.length) o.push("secrets:", ...spec.secrets.flatMap((v) => [`  ${v}:`, "    external: true"]));
  return `${o.join("\n")}\n`;
}
