import { latestRevision, maxReplicas, shownRevision, wantedReplicas } from "../../lib/stacks";
import { ApiError, type Method } from "../client";
import type {
  ComposeInput, DeploymentEvent, Diagnostic, GpuDevice, NodeInfo, PublishedRoute, PublishedRouteTable, SecretMetadata, SecretRef, ServicePlanAction, StackActionResponse, StackDeployRequest, StackDeployResponse, StackDetailResponse, StackMigrateResponse,
  StackPlan, StackPlanResponse, StackRecord, StackRollbackRequest, StackScaleRequest, StackSpec, StacksListResponse, TaskRecord,
} from "../types";
import { deployable, NAME, render, service, translate } from "./compose";
import type { World } from "./seed";

/* Kiri Stacks for the sample fleet: three stacks, their secrets, routes and worker nodes. Rollouts move on as time passes. */

interface Deps { w: World; viewer: boolean; later: (secs: number, run: () => void) => void; log: (action: string, target: string, detail: string) => void }
export const STACK_ROOTS = ["stacks", "secrets", "stack-nodes", "stack-routes"];
const HOUR = 3_600_000;
const same = (a: unknown, b: unknown): boolean => JSON.stringify(a) === JSON.stringify(b);
const live = (t: TaskRecord): boolean => !["stopped", "failed", "lost"].includes(t.state);

export function createStacks({ w, viewer, later, log }: Deps): (method: Method, seg: string[], body: unknown) => unknown {
  const stacks: Record<string, StackRecord> = {}, retired: Record<string, number> = {}, secrets: Record<string, SecretMetadata & { digest: string }> = {}, nodes: NodeInfo[] = [];
  let tasks: TaskRecord[] = [], events: DeploymentEvent[] = [], routes: PublishedRoute[] = [], generation = 41, acked = 41, seq = 100, assigned = 300;
  const fail = (status: number, message: string): never => { throw new ApiError(message, status); };
  const stackOf = (name: string): StackRecord => stacks[name] ?? fail(404, `stack "${name}" not found`);
  const note = (stack: string, revision: number, kind: DeploymentEvent["kind"], message: string, more: Partial<DeploymentEvent> = {}): void => {
    events.push({ timestamp_ms: Date.now(), stack, service: null, revision, kind, message, exit_code: null, last_logs: [], ...more });
    events = events.slice(-256);
  };

  /* ---- Placing tasks ---- */
  const gpusHeld = (): Set<string> => new Set(tasks.filter(live).flatMap((t) => t.gpu_physical_ids));
  const fits = (g: GpuDevice, want: NonNullable<StackSpec["services"][string]["gpu"]>, held: Set<string>): boolean => g.vendor === want.vendor && !g.vfio_bound && g.hooks_free && !held.has(g.physical_id) && (g.vram_mib ?? 0) >= (want.min_vram_mib ?? 0) && (!want.model || g.model.toLowerCase().includes(want.model.toLowerCase()));
  function place(spec: StackSpec, svc: string, extra: Set<string> = new Set()): { node: NodeInfo; gpus: GpuDevice[] } {
    const s = spec.services[svc]!, held = new Set([...gpusHeld(), ...extra]), load = (n: NodeInfo): number => tasks.filter((t) => live(t) && t.machine_id === n.machine_id).length;
    const ok = nodes.filter((n) => n.approved && n.healthy && !n.cordoned && (!s.placement.node || [n.machine_id, w.machines.find((m) => m.id === n.machine_id)?.hostname].includes(s.placement.node)) && Object.entries(s.placement.labels).every(([k, v]) => n.labels[k] === v))
      .map((node) => ({ node, gpus: s.gpu ? node.gpus.filter((g) => fits(g, s.gpu!, held)).slice(0, s.gpu.count) : [] })).filter((x) => !s.gpu || x.gpus.length === s.gpu.count);
    return ok.sort((a, b) => load(a.node) - load(b.node))[0] ?? fail(409, `insufficient capacity to place ${spec.name}/${svc}: ${s.gpu ? "no eligible node has enough free GPUs" : "no eligible worker node"}`);
  }
  function add(rec: StackRecord, spec: StackSpec, revision: number, svc: string, more: Partial<TaskRecord> = {}): TaskRecord {
    const { node, gpus } = place(spec, svc), s = spec.services[svc]!, pins = rec.revision_secrets[revision] ?? {}, at = Date.now(), n = ++seq;
    const t: TaskRecord = {
      task_id: `task-${String(n).padStart(6, "0")}`, attempt_id: `attempt-${String(n).padStart(6, "0")}-1`, stack: spec.name, service: svc, revision, machine_id: node.machine_id, generation: ++assigned, cpu_millicores: s.resources.cpu_millicores ?? 0, memory_mib: s.resources.memory_mib ?? 0,
      gpu_physical_ids: gpus.map((g) => g.physical_id), gpu_cdi_ids: gpus.map((g) => g.cdi_id), writable_volumes: s.volumes.filter((v) => !v.read_only).map((v) => v.volume), pinned_secrets: s.secrets.flatMap((x) => (pins[x] ? [pins[x]] : [])), stateful: s.volumes.some((v) => !v.read_only),
      scheduled_run: false, created_at_ms: at, last_progress_at_ms: at, state: "assigned", health: "unknown", mesh_ip: null, stop_requested: false, stop_pending_drain: false, fenced: false, ...more,
    };
    tasks.push(t);
    return t;
  }
  const move = (t: TaskRecord, state: TaskRecord["state"]): void => { if (live(t)) { t.state = state; t.last_progress_at_ms = Date.now(); if (state === "running") { t.health = "healthy"; t.mesh_ip = `10.88.${nodes.findIndex((n) => n.machine_id === t.machine_id) + 1}.${Number(t.task_id.slice(5)) % 250 + 2}`; } } };
  const start = (t: TaskRecord): void => { later(1, () => move(t, "starting")); later(3, () => { if (!t.stop_requested) move(t, "running"); }); };
  function stop(gone: TaskRecord[]): void {
    for (const t of gone) { if (!live(t)) continue; t.stop_requested = true; move(t, "draining"); later(3, () => move(t, "stopped")); }
    const done = tasks.filter((t) => !live(t) && !t.scheduled_run);
    if (done.length > 30) tasks = tasks.filter((t) => !done.slice(0, done.length - 30).includes(t));
  }

  /* ---- Routes ---- */
  function table(): PublishedRoute[] {
    return Object.values(stacks).flatMap((r) => Object.entries(r.revisions[r.active_revision]?.services ?? {}).flatMap(([svc, s]) => s.domains.map((domain) => ({
      stack: r.name, service: svc, domain, backends: tasks.filter((t) => t.stack === r.name && t.service === svc && t.state === "running" && t.mesh_ip && !t.stop_requested).map((t) => ({ task_id: t.task_id, machine_id: t.machine_id, address: t.mesh_ip!, port: domain.port })),
    }))));
  }
  function publish(stack: string, revision: number): void {
    const next = table();
    if (same(next, routes)) return;
    routes = next;
    const g = ++generation;
    if (stacks[stack]) note(stack, revision, "routes-published", `published route generation ${g}`);
    later(2, () => { acked = Math.max(acked, g); });
  }

  /* ---- Revisions ---- */
  function precheck(spec: StackSpec): void {
    if (!NAME.test(spec.name)) fail(400, `invalid stack name "${spec.name}"`);
    for (const s of spec.secrets) if (!secrets[s]) fail(404, `secret "${s}" is not defined in this cluster`);
    for (const s of Object.values(spec.services)) for (const d of s.domains) { const own = Object.values(stacks).find((r) => r.name !== spec.name && Object.values(r.revisions[shownRevision(r)]?.services ?? {}).some((x) => x.domains.some((y) => y.host === d.host))); if (own) fail(409, `domain "${d.host}" is already claimed by stack "${own.name}"`); }
    const taken = new Set<string>();
    for (const [n, s] of Object.entries(spec.services)) if (!s.schedule) for (let i = 0; i < s.replicas; i++) place(spec, n, taken).gpus.forEach((g) => taken.add(g.physical_id));
  }
  function rollout(spec: StackSpec, pins?: Record<string, SecretRef>): number {
    precheck(spec);
    const was = stacks[spec.name], revision = (was ? latestRevision(was) : retired[spec.name] ?? 0) + 1, pinned = pins ?? Object.fromEntries(spec.secrets.map((s) => [s, { name: s, version: secrets[s]!.version, digest: secrets[s]!.digest }]));
    const rec: StackRecord = was ?? { name: spec.name, active_revision: 0, previous_revision: null, rolling_revision: null, status: "rolling-out", pending_route_generation: null, monitoring_until_ms: null, rollout_started_at_ms: null, revisions: {}, revision_secrets: {}, service_replica_overrides: {}, previous_replica_overrides: {}, rolling_replica_overrides: {} };
    stacks[spec.name] = rec;
    rec.revisions[revision] = spec;
    rec.revision_secrets[revision] = pinned;
    // Tasks of a rollout that this one replaces have never served, so they go first.
    stop(tasks.filter((t) => t.stack === spec.name && t.revision === rec.rolling_revision));
    Object.assign(rec, { rolling_revision: revision, status: "rolling-out", rollout_started_at_ms: Date.now(), rolling_replica_overrides: {} });
    note(spec.name, revision, "deploy-started", `starting deployment of "${spec.name}" revision ${revision}`);
    for (const [n, s] of Object.entries(spec.services)) if (!s.schedule) for (let i = 0; i < s.replicas; i++) start(add(rec, spec, revision, n));
    later(5, () => {
      if (stacks[spec.name] !== rec || rec.rolling_revision !== revision) return;
      Object.assign(rec, { previous_revision: rec.active_revision || null, active_revision: revision, rolling_revision: null, status: "steady", rollout_started_at_ms: null, previous_replica_overrides: rec.service_replica_overrides, service_replica_overrides: rec.rolling_replica_overrides, rolling_replica_overrides: {} });
      stop(tasks.filter((t) => t.stack === spec.name && t.revision !== revision && !t.scheduled_run));
      publish(spec.name, revision);
      note(spec.name, revision, "deploy-completed", `stack "${spec.name}" converged on revision ${revision}`);
    });
    return revision;
  }
  function scale(rec: StackRecord, { service: svc, replicas }: StackScaleRequest): void {
    const revision = shownRevision(rec), spec = rec.revisions[revision]!, s = spec.services[svc] ?? fail(404, `service "${svc}" not found in stack "${rec.name}"`);
    if (s.schedule) fail(400, `validation failed: invalid service "${svc}": scheduled jobs cannot be manually scaled`);
    if (!Number.isInteger(replicas) || replicas < 0) fail(400, "invalid scale payload: replicas must be a whole number");
    if (replicas && (replicas > maxReplicas(s) || replicas < (s.scale?.min ?? 0))) fail(400, `cannot scale ${rec.name}/${svc} to ${replicas}: allowed bounds are ${s.scale?.min ?? 0}..=${maxReplicas(s)} (or 0 to suspend)`);
    const on = tasks.filter((t) => live(t) && !t.stop_requested && t.stack === rec.name && t.service === svc && t.revision === revision), before = tasks;
    try { tasks = [...tasks]; for (let i = on.length; i < replicas; i++) start(add(rec, spec, revision, svc)); } catch (e) { tasks = before; throw e; }
    stop(on.slice(replicas));
    (rec.rolling_revision === revision ? rec.rolling_replica_overrides : rec.service_replica_overrides)[svc] = replicas;
    note(rec.name, revision, "service-scaled", `scaled ${svc} to ${replicas} replica(s)`, { service: svc });
    later(4, () => { if (stacks[rec.name] === rec) publish(rec.name, revision); });
  }
  function plan(input: ComposeInput): StackPlanResponse {
    const r = translate(input), diagnostics: Diagnostic[] = [...r.diagnostics];
    if (!deployable(r) || !r.spec) return { deployable: false, spec: null, plan: null, diagnostics, secret_candidates: r.secret_candidates };
    const rec = stacks[r.spec.name], cur = rec?.revisions[rec.active_revision], out: StackPlan = { stack: r.spec.name, current_revision: rec?.active_revision ?? 0, next_revision: (rec ? latestRevision(rec) : retired[r.spec.name] ?? 0) + 1, services: {} };
    for (const [n, s] of Object.entries(r.spec.services)) {
      const old = cur?.services[n], now = rec && old ? wantedReplicas(rec, rec.active_revision, n) : 0;
      let act: ServicePlanAction = !old ? "create" : same({ ...old, replicas: now }, s) ? "noop" : same({ ...old, replicas: s.replicas }, s) ? "scale" : "update";
      if ((act === "noop" || act === "scale") && s.secrets.some((x) => secrets[x] && rec!.revision_secrets[rec!.active_revision]?.[x]?.version !== secrets[x].version)) act = "update";
      out.services[n] = act;
    }
    for (const n of Object.keys(cur?.services ?? {})) out.services[n] ??= "remove";
    try { precheck(r.spec); } catch (e) {
      const message = (e as Error).message, id = /"([^"]+)"/.exec(message)?.[1] ?? "", [path, code, hint] = message.startsWith("secret") ? [`secrets.${id}`, "missing_secret", `Create the secret first with \`kirictl stack secret set ${id} --from-stdin\`.`] : message.startsWith("domain") ? [`domains.${id}`, "domain_conflict", "Choose a unique domain host or remove the conflicting stack first."] : ["<cluster>", "insufficient_capacity", "Approve healthy worker nodes with sufficient CPU, memory, GPUs, and matching labels."];
      diagnostics.push({ severity: "error", path: path!, code: code!, message, hint: hint! });
      return { deployable: false, spec: r.spec, plan: out, diagnostics, secret_candidates: r.secret_candidates };
    }
    return { deployable: true, spec: r.spec, plan: out, diagnostics, secret_candidates: r.secret_candidates };
  }

  /* ---- The sample stacks ---- */
  function seed(): void {
    const t = Date.now();
    const gpu = (machine: string, n: number, model: string, vram: number): GpuDevice[] => Array.from({ length: n }, (_, i) => ({ physical_id: `${machine}/0000:${["82", "a1", "c1", "e1"][i]}:00.0`, cdi_id: `nvidia.com/gpu=${i}`, vendor: "nvidia", model, vram_mib: vram, hooks_free: true, vfio_bound: false }));
    const free = w.machines.filter((m) => m.state === "free" && m.id !== "km-58c0e3");
    ([["km-e05f77", "apps", [], false], ["km-2ab96d", "gpu", gpu("km-2ab96d", 4, "NVIDIA H100 PCIe", 81_559), false], ["km-58c0e3", "gpu", gpu("km-58c0e3", 2, "NVIDIA L4", 23_034), false], [free[0]?.id, "apps", [], false], [free[1]?.id, "batch", [], true]] as const).forEach(([id, pool, gpus, cordoned]) => {
      const m = w.machines.find((x) => x.id === id);
      if (m) nodes.push({ machine_id: m.id, approved: true, cordoned, healthy: true, lease_expires_at_ms: t + 365 * 24 * HOUR, arch: "amd64", labels: { pool, ...m.labels }, cpu_millicores_total: m.cpu_cores * 1000, memory_mib_total: Math.round(m.mem_total_kib / 1024), gpus: [...gpus] });
    });
    ([["db_password", 2, 32, 26], ["stripe_key", 1, 107, 26 * 20], ["s3_backup_key", 3, 40, 24 * 9], ["old_smtp_token", 1, 24, 24 * 140]] as const).forEach(([name, version, byte_len, ago]) => { secrets[name] = { name, version, byte_len, digest: `sha256:${w.hex(64)}`, updated_at_ms: t - ago * HOUR }; });

    const res = (cpu: number, mem: number) => ({ cpu_millicores: cpu, memory_mib: mem, cpu_limit_millicores: cpu * 2, memory_limit_mib: mem * 2 }), http = (path: string, port: number) => ({ probe: { kind: "http" as const, path, port }, interval_secs: 5, timeout_secs: 2, retries: 3, start_period_secs: 10 }), on = (host: string, port: number) => ({ host, port, tls: "auto" as const, proxy_protocol: false });
    const shop = (tag: string): StackSpec => ({ name: "shop-api", volumes: [], secrets: ["db_password", "stripe_key"], services: {
      api: service(`ghcr.io/example/shop-api:${tag}`, { replicas: 3, expose: [8080], env: { LOG_LEVEL: "info", DATABASE_HOST: "10.60.0.20", DATABASE_USER: "shop" }, secrets: ["db_password", "stripe_key"], domains: [on("api.shop.example.com", 8080)], healthcheck: http("/healthz", 8080), resources: res(500, 512), scale: { min: 1, max: 12 } }),
      web: service(`ghcr.io/example/shop-web:${tag}`, { replicas: 2, expose: [3000], env: { API_URL: "http://api:8080" }, domains: [on("shop.example.com", 3000), on("www.shop.example.com", 3000)], healthcheck: http("/", 3000), resources: res(250, 256) }),
      cache: service("valkey/valkey:8.0", { expose: [6379], resources: res(250, 512) }),
    } });
    const ml: StackSpec = { name: "ml-inference", volumes: ["models"], secrets: [], services: {
      vllm: service("vllm/vllm-openai:v0.6.4", { replicas: 2, command: ["--model", "/models/example-8b", "--port", "8000"], expose: [8000], volumes: [{ volume: "models", target: "/models", read_only: true }], domains: [on("llm.example.com", 8000)], healthcheck: http("/health", 8000), gpu: { vendor: "nvidia", model: "H100", min_vram_mib: 40_000, count: 1 }, placement: { node: null, labels: { pool: "gpu" }, spread: null }, resources: res(4000, 32_768) }),
      gateway: service("envoyproxy/envoy:v1.32.2", { expose: [9000], resources: res(250, 256) }),
    } };
    const backup: StackSpec = { name: "nightly-backup", volumes: [], secrets: ["db_password", "s3_backup_key"], services: { dump: service("ghcr.io/example/pg-backup:1.6.0", { command: ["pg-backup", "--to", "s3://example-backups/shop"], secrets: ["db_password", "s3_backup_key"], schedule: { cron: "0 2 * * *", concurrency: "forbid" }, resources: res(500, 1024) }) } };
    const put = (specs: StackSpec[], ageH: number): StackRecord => {
      const name = specs[0]!.name, active = specs.length, pin = (rev: number): Record<string, SecretRef> => Object.fromEntries(specs[rev - 1]!.secrets.map((s) => [s, { name: s, version: rev === active ? secrets[s]!.version : 1, digest: rev === active ? secrets[s]!.digest : `sha256:${w.hex(64)}` }])), revs = specs.map((_, i) => i + 1);
      const rec: StackRecord = { name, active_revision: active, previous_revision: active > 1 ? active - 1 : null, rolling_revision: null, status: "steady", pending_route_generation: null, monitoring_until_ms: null, rollout_started_at_ms: null, revisions: Object.fromEntries(revs.map((r) => [r, specs[r - 1]!])), revision_secrets: Object.fromEntries(revs.map((r) => [r, pin(r)])), service_replica_overrides: {}, previous_replica_overrides: {}, rolling_replica_overrides: {} };
      stacks[name] = rec;
      const at = t - ageH * HOUR, spec = specs[active - 1]!;
      for (const [n, s] of Object.entries(spec.services)) if (!s.schedule) for (let i = 0; i < s.replicas; i++) Object.assign(add(rec, spec, active, n), { created_at_ms: at }).state = "running";
      tasks.filter((x) => x.stack === name && x.state === "running").forEach((x) => { move(x, "running"); x.last_progress_at_ms = at + 9000; });
      note(name, active, "deploy-started", `starting deployment of "${name}" revision ${active}`, { timestamp_ms: at });
      note(name, active, "deploy-completed", `stack "${name}" converged on revision ${active}`, { timestamp_ms: at + 14_000 });
      return rec;
    };
    put([shop("2.7.4"), shop("2.8.0"), shop("2.8.1")], 26);
    put([ml], 24 * 6);
    const nightly = put([backup], 24 * 9), midnight = new Date(t).setUTCHours(2, 0, 0, 0), last = midnight > t ? midnight - 24 * HOUR : midnight;
    [1, 0].forEach((d) => { const at = last - d * 24 * HOUR; add(nightly, backup, 1, "dump", { scheduled_run: true, state: "stopped", created_at_ms: at, last_progress_at_ms: at + 312_000 }); note("nightly-backup", 1, "scheduled-run-started", "dispatched scheduled run of dump", { service: "dump", timestamp_ms: at }); });
    note("shop-api", 3, "task-replaced", "steady-state task exited unexpectedly; reconciling replacement", { service: "api", timestamp_ms: t - 5 * HOUR, exit_code: 137, last_logs: ["GET /v1/orders 200 14ms", "connection pool exhausted, waiting", "Killed"] });
    routes = table();
  }
  seed();

  /* ---- Answers ---- */
  const list = (): StacksListResponse => ({
    stacks: Object.values(stacks).sort((a, b) => a.name.localeCompare(b.name)).map((r) => {
      const rev = shownRevision(r), svc = Object.entries(r.revisions[rev]?.services ?? {});
      return { name: r.name, active_revision: r.active_revision, latest_revision: latestRevision(r), rolling_revision: r.rolling_revision, status: r.status, services_count: svc.length, running_tasks: tasks.filter((t) => t.stack === r.name && t.state === "running" && !t.stop_requested).length, desired_replicas: svc.reduce((n, [k, s]) => n + (s.schedule ? 0 : wantedReplicas(r, rev, k)), 0), domains: [...new Set(svc.flatMap(([, s]) => s.domains.map((d) => d.host)))].sort() };
    }),
    route_generation: generation, acked_route_generation: acked, nodes_count: nodes.length, epoch: 7,
  });
  const routeTable = (name?: string): PublishedRouteTable => ({ generation, acked_generation: acked, routes: routes.filter((r) => !name || r.stack === name) });
  function detail(name: string): StackDetailResponse {
    const r = stackOf(name), out = structuredClone({ stack: r, active_spec: r.revisions[r.active_revision] ?? null, rolling_spec: r.rolling_revision === null ? null : r.revisions[r.rolling_revision] ?? null, tasks: tasks.filter((t) => t.stack === name), events: events.filter((e) => e.stack === name), routes: routeTable(name) });
    if (viewer) {
      Object.values(out.stack.revision_secrets).forEach((p) => Object.values(p).forEach((s) => { s.digest = ""; }));
      out.tasks.forEach((t) => t.pinned_secrets.forEach((s) => { s.digest = ""; }));
      for (const spec of [...Object.values(out.stack.revisions), out.active_spec, out.rolling_spec]) {
        if (!spec) continue;
        Object.values(spec.services).forEach((svc) => {
          Object.keys(svc.env).forEach((k) => { svc.env[k] = "[REDACTED]"; });
        });
      }
    }
    return out;
  }
  const done = (stack: StackRecord | null = null): StackActionResponse => ({ ok: true, stack, effects_count: 1 });
  function inUse(name: string): string | undefined {
    return Object.values(stacks).find((r) => Object.values(r.revisions).some((s) => s.secrets.includes(name)))?.name ?? tasks.find((t) => live(t) && t.pinned_secrets.some((s) => s.name === name))?.stack;
  }

  return (method, s, body) => {
    const [root, name = "", act] = s;
    if (root === "stack-routes") return routeTable();
    if (root === "stack-nodes") {
      if (!name) return nodes;
      const n = nodes.find((x) => x.machine_id === name) ?? fail(404, `node "${name}" not found`);
      if (act !== "cordon" && act !== "uncordon") return fail(404, "Not available in the sample fleet");
      n.cordoned = act === "cordon";
      log(`stack.node.${act}`, name, `cordoned=${n.cordoned}`);
      return done();
    }
    if (root === "secrets") {
      if (!name) return Object.values(secrets).sort((a, b) => a.name.localeCompare(b.name)).map(({ digest, ...m }) => (viewer ? m : { ...m, digest }));
      if (method === "DELETE") {
        if (!secrets[name]) fail(404, `secret "${name}" is not defined in this cluster`);
        const by = inUse(name);
        if (by) fail(409, `secret "${name}" is still referenced by stack "${by}"`);
        delete secrets[name];
        log("secret.delete", name, "deleted secret");
        return { ok: true };
      }
      if (!/^[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?$/.test(name)) fail(400, `invalid secret name "${name}"`);
      // Only the length is kept: the sample fleet has no use for the value.
      const byte_len = new TextEncoder().encode((body as { value?: string }).value ?? "").length;
      if (!byte_len) fail(400, "secret value must not be empty");
      secrets[name] = { name, version: (secrets[name]?.version ?? 0) + 1, byte_len, digest: `sha256:${w.hex(64)}`, updated_at_ms: Date.now() };
      log("secret.put", name, `version=${secrets[name].version}`);
      return secrets[name];
    }
    if (!name) {
      if (method === "GET") return list();
      const req = body as StackDeployRequest, r = translate(req);
      if (!deployable(r) || !r.spec) { const bad = r.diagnostics.filter((d) => d.severity === "error"); return fail(400, `compose translation failed with ${bad.length} blocking error(s): ${bad.slice(0, 5).map((d) => `${d.path} (${d.code}): ${d.message}`).join("; ")}`); }
      const was = stacks[r.spec.name], latest = was ? latestRevision(was) : retired[r.spec.name] ?? 0;
      if (req.expected_revision != null && req.expected_revision !== latest) fail(409, `revision conflict for stack "${r.spec.name}": expected ${req.expected_revision}, current is ${latest}`);
      const rev = rollout(r.spec);
      log("stack.deploy", r.spec.name, `latest_revision=${rev} status=RollingOut`);
      return { stack: stacks[r.spec.name]!, tasks: tasks.filter((t) => t.stack === r.spec!.name), diagnostics: r.diagnostics, secret_candidates: r.secret_candidates, effects_count: 1 } satisfies StackDeployResponse;
    }
    if (method === "POST" && !act && name === "plan") return plan(body as ComposeInput);
    if (method === "POST" && !act && name === "migrate") { const r = translate(body as ComposeInput); return { deployable: deployable(r), spec: r.spec, rendered_yaml: r.spec && render(r.spec), diagnostics: r.diagnostics, secret_candidates: r.secret_candidates } satisfies StackMigrateResponse; }
    const rec = stackOf(name);
    if (method === "GET") return detail(name);
    if (method === "DELETE") {
      retired[name] = latestRevision(rec);
      delete stacks[name];
      stop(tasks.filter((t) => t.stack === name));
      publish(name, retired[name]!);
      log("stack.remove", name, "removed stack");
      return done();
    }
    if (act === "scale") { const b = body as StackScaleRequest; scale(rec, b); log("stack.scale", name, `service=${b.service} replicas=${b.replicas}`); return done(rec); }
    if (act === "rollback") {
      const target = (body as StackRollbackRequest | undefined)?.target_revision ?? rec.previous_revision ?? rec.active_revision - 1, spec = rec.revisions[target] ?? fail(400, `stack "${name}" has no revision ${target} to roll back to`), from = rec.active_revision, rev = rollout(spec, rec.revision_secrets[target]);
      note(name, rev, "manual-rollback", `manual rollback from revision ${from} to spec of revision ${target} (new revision ${rev})`);
      log("stack.rollback", name, `target_revision=${target}`);
      return done(rec);
    }
    return fail(404, "Not available in the sample fleet");
  };
}
