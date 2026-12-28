import { shortImage } from "../../lib/format";
import type { Method } from "../client";
import type {
  AlertAnswer, BootProfile, BootProfileRequest, Cluster, ConfigDiff, CreateClusterRequest, CreateVmRequest, EtcdSnapshot, Flow, FlowAnswer, Gpu, HealthDay, LogLine, Machine, MetricPoint,
  MintTokenRequest, NodeCommand, NodeConfig, ObsOverview, PatchVmRequest, Role, RolloutNode, StreamAnswer, StreamEntry, Telemetry, Vm, VmBackup, VmStatus,
} from "../types";
import { createStacks, STACK_ROOTS } from "./stacks";
import { CONTROLLER, DAY, IMG, makeCert, makePoint, nowS, seedWorld, type World } from "./seed";

/* Answers the console's own API calls from memory. Shapes match kiri-fleetd, so every view runs the same code on sample and real data. */

const UP: Record<string, boolean> = { running: true, free: true, "rolled-back": true, draining: true };
const SETTLED: VmStatus[] = ["running", "stopped", "failed"];
const sum = <T>(a: T[], f: (x: T) => number): number => a.reduce((s, x) => s + f(x), 0);
function need<T>(x: T | null | undefined, what: string): T { if (x == null) throw new Error(`${what} not found`); return x; }

export function createDemo(role: Role): { answer: (method: Method, path: string, body?: unknown) => unknown } {
  const w: World = seedWorld();
  const later = (secs: number, run: () => void): void => { w.timers.push({ at: w.tick + secs, run }); };
  const log = (action: string, target: string, detail: string, actor = "you"): void => { w.audit.unshift({ epoch_secs: nowS(), actor, action, target, detail }); };
  const event = (m: Machine, summary: string, detail: string): void => { m.recent_events.unshift({ epoch_secs: nowS(), summary, detail }); };
  const machine = (id: string): Machine => need(w.machines.find((m) => m.id === id), "Node");
  const hostOf = (id: string): string => w.machines.find((m) => m.id === id)?.hostname ?? id;
  const vmsOn = (id: string): Vm[] => w.vms.filter((v) => v.machineId === id);

  const stacks = createStacks({ w, viewer: role === "viewer", later, log });

  /* The node that is mid-reboot in the sample comes back, as a real one would. */
  later(50, () => { const m = w.machines.find((x) => x.state === "rebooting"); if (m) { m.state = m.cluster ? "running" : "free"; m.online = true; m.uptime_secs = 4; event(m, "Rebooted", "back after a firmware update"); } });

  /* One step a second, taken when somebody asks. */
  function advance(): void {
    const t = nowS();
    for (let n = Math.min(120, t - w.at); n > 0; n--) step(t);
    w.at = t;
  }
  function step(t: number): void {
    w.tick++;
    const due = w.timers.filter((x) => x.at <= w.tick);
    w.timers = w.timers.filter((x) => x.at > w.tick);
    due.forEach((x) => x.run());
    const drift = (v: number, base: number, span: number): number => Math.max(1, Math.min(97, v + (base - v) * 0.2 + (w.rnd() - 0.5) * span));
    for (const m of w.machines) {
      if (["rebooting", "revoked", "offline"].includes(m.state)) continue;
      m.last_seen_epoch_secs = t;
      m.uptime_secs++;
      const h = w.hw[m.id];
      if (!h) continue;
      const sway = 0.86 + w.rnd() * 0.3;
      m.wg_rx_bytes += Math.round(h.rx * sway);
      m.wg_tx_bytes += Math.round(h.tx * sway);
      h.nics.forEach((n, i) => { if (n.up) { n.rxBytes = (n.rxBytes ?? 0) + Math.round(h.rx * sway / (i + 1)); n.txBytes = (n.txBytes ?? 0) + Math.round(h.tx * sway / (i + 1)); } });
      h.drives.forEach((d) => { const [r, wr] = h.io[d.name] ?? [0, 0]; d.readSectors = (d.readSectors ?? 0) + Math.round(r * sway / 512); d.writeSectors = (d.writeSectors ?? 0) + Math.round(wr * sway / 512); });
      if (w.tick % 4) continue;
      h.load = drift(h.load, h.base.load, 7);
      h.mem = drift(h.mem, h.base.mem, 1.6);
      const l = m.cpu_cores * h.load / 100;
      m.load_avg = [l, (m.load_avg[1] ?? l) * 0.9 + l * 0.1, (m.load_avg[2] ?? l) * 0.96 + l * 0.04];
      m.mem_available_kib = Math.round(m.mem_total_kib * (1 - h.mem / 100));
      if (w.tick % 32 === 0) w.history.push(makePoint(w, m, t, (w.rnd() - 0.5) * 6));
    }
    w.clusters.forEach(rolloutStep);
  }

  /* ---- Rollouts: the control plane one node at a time, then workers ---- */
  const rollTimers = new Map<RolloutNode, number>();
  function rolloutStep(c: Cluster): void {
    const ro = c.rollout;
    if (!ro || ro.status !== "running") return;
    const n = ro.nodes.find((x) => x.status !== "done");
    if (!n) {
      ro.status = "completed";
      c.desired_image = ro.target_image;
      log("rollout.complete", c.name, `Finished upgrading ${c.name} to ${shortImage(ro.target_image)} on ${ro.nodes.length} nodes`, "kiri-fleetd");
      return;
    }
    const m = w.machines.find((x) => x.id === n.machine_id), at = (rollTimers.get(n) ?? 0) + 1;
    rollTimers.set(n, at);
    if (!m) { n.status = "done"; return; }
    const to = m.active_slot === "A" ? "B" : "A";
    if (at === 1) { n.status = "staging"; n.detail = "Draining workloads"; m.state = "upgrading"; }
    else if (at === 3) { n.detail = `Writing slot ${to}`; m.standby_image = ro.target_image; }
    else if (at === 6) { n.status = "verifying"; n.detail = `Rebooting into slot ${to}`; }
    else if (at === 8) { m.standby_image = m.os_image; m.os_image = ro.target_image; m.active_slot = to; m.uptime_secs = 3; n.detail = "Checking health"; }
    else if (at >= 10) { n.status = "done"; n.detail = `Healthy on slot ${m.active_slot}`; m.state = "running"; event(m, `Upgraded to ${shortImage(ro.target_image)}`, `now running from slot ${m.active_slot}`); }
  }

  /* ---- Nodes ---- */
  function telemetry(m: Machine): Telemetry {
    const h = w.hw[m.id], on = UP[m.state] ?? false, t = nowS();
    const drives = h?.drives ?? [], total = sum(drives, (d) => d.gb ?? 0), used = sum(drives, (d) => (d.gb ?? 0) * (d.used ?? 0) / 100), hot = h ? (h.load - h.base.load) / 4 : 0;
    const cpu = on && h ? h.load : 0, mem = m.mem_total_kib - m.mem_available_kib;
    const history: HealthDay[] = !h ? [] : Array.from({ length: 30 }, (_, i) => {
      const at = t - (29 - i) * DAY, sway = Math.sin(i / 3 + m.cpu_cores) * 5, bad = m.state === "offline" && i === 29, warn = (i * 7 + m.cpu_cores + m.wg_listen_port + h.temp) % 23 === 0;
      return { dayUtc: new Date(at * 1000).toISOString().slice(0, 10), samples: 288, cpuAvgPct: Math.max(2, h.base.load + sway), memAvgPct: h.base.mem + sway / 3, diskAvgPct: total ? used / total * 100 - (29 - i) / 6 : null, okSamples: bad ? 180 : warn ? 262 : 288, warnSamples: warn ? 26 : 0, critSamples: bad ? 108 : 0 };
    });
    return {
      machineId: m.id, cpuPct: cpu, memUsedMb: Math.round(mem / 1024), memTotalMb: Math.round(m.mem_total_kib / 1024), diskUsedGb: h ? used : null, diskTotalGb: h ? total : null, slotActive: m.active_slot,
      slotStaged: m.standby_image ? (m.active_slot === "A" ? "B" : "A") : null, rootfsSha256: h?.roots[m.active_slot] ?? "", kernelVersion: m.kernel_version, tpmStatus: "attested", nics: h?.nics ?? [], drives,
      cpuTempC: h ? h.temp + hot : null, powerWatts: h ? h.watts * (1 + hot / 40) : null, rttProbes: (h?.rtt ?? []).map((p) => ({ ...p, ms: p.ms == null ? null : p.ms * (0.97 + ((w.tick + m.cpu_cores) % 7) / 100) })),
      diskUsedPct: total ? used / total * 100 : null, healthHistory: history, diskHistory: history.map((d) => ({ dayUtc: d.dayUtc, diskUsedPct: d.diskAvgPct ?? 0 })), cordoned: !!h?.cordoned, updatedAt: m.last_seen_epoch_secs, actions: (h?.acts ?? []).slice(0, 25),
    };
  }
  function nodeAction(m: Machine, action: string): NodeCommand {
    const h = need(w.hw[m.id], "Node"), back = m.cluster ? "running" : "free";
    if (h.acts.some((a) => a.action === action && (a.status === "queued" || a.status === "running"))) throw new Error(`${action} is already queued for ${m.hostname}`);
    const rec: NodeCommand = { id: `cmd_${w.hex(16)}`, machineId: m.id, action, status: "queued", detail: "", actor: "you", createdAt: nowS(), finishedAt: null };
    h.acts.unshift(rec);
    log(`machine.${action}`, m.hostname, `Queued ${action} for ${m.hostname}`);
    const done = (detail: string): void => { rec.status = "completed"; rec.detail = detail; rec.finishedAt = nowS(); };
    const begin = (detail: string): void => { rec.status = "running"; rec.detail = detail; };
    const steps: Record<string, () => void> = {
      cordon: () => { h.cordoned = true; done("No new pods are placed here."); },
      uncordon: () => { h.cordoned = false; done("Pods can be placed here again."); },
      drain: () => {
        h.cordoned = true; m.state = "draining"; begin("Moving pods away.");
        later(4, () => { m.containers = m.containers.filter((c) => !c.pod); h.base = { load: 3, mem: 9 }; h.load = 3; h.mem = 9; m.state = back; done("Pods evicted."); event(m, "Drained", "pods evicted; containers and virtual machines left running"); });
      },
      poweroff: () => { m.state = "offline"; m.online = false; vmsOn(m.id).forEach((v) => { v.status = "stopped"; }); done("The node shut down."); event(m, "Powered off", "asked for from the console"); },
      rollback: () => { h.flip = !h.flip; done(`The node will start from slot ${m.active_slot === "A" ? "B" : "A"} at its next reboot.`); },
      reboot: () => {
        const mine = vmsOn(m.id).filter((v) => v.status === "running");
        m.state = "rebooting"; begin("The node accepted the reboot. Waiting for it to check in again."); mine.forEach((v) => { v.status = "rebooting"; });
        later(6, () => {
          if (h.flip) { const was = m.os_image; m.os_image = m.standby_image ?? was; m.standby_image = was; m.active_slot = m.active_slot === "A" ? "B" : "A"; h.flip = false; }
          m.state = back; m.uptime_secs = 0; mine.forEach((v) => { v.status = "running"; }); done("The node restarted and checked in again."); event(m, "Rebooted", `running from slot ${m.active_slot}`);
        });
      },
    };
    later(3, need(steps[action], "Action"));
    return rec;
  }
  function logs(m: Machine, unit: string | null, limit: number): LogLine[] {
    const h = need(w.hw[m.id], "Log"), t = nowS();
    const add = (ts: number, u: string, level: string, message: string): void => { h.log.push({ id: ++w.line, machineId: m.id, unit: u, level, message, ts }); };
    if (!h.log.length) {
      ([[4000, "dmesg", "info", `Linux version 6.12-kiri, booted from slot ${m.active_slot}`], [3999, "kiri-agent", "info", "root image signature verified"], [3998, "dmesg", "info", "eno1: link up, 25 Gb/s"], [3996, "kiri-agent", "info", `wg0 up, ${m.wg_peers} peers`],
        [3994, "hypervisor", "info", "ready, KVM available"], [3990, "kiri-agent", "info", "connected to the fleet controller"], [3981, "kubelet", "info", "node is ready"], [2210, "kubelet", "warn", "image garbage collection freed 1.4 GB"], [940, "dmesg", "warn", "nvme1n1: temperature above 40 C"],
        [61, "hypervisor", "error", "guest agent did not answer in 5 s, trying again"], [55, "hypervisor", "info", "guest agent answered"]] as const).forEach(([ago, u, level, message]) => add(t - ago, u, level, message));
    } else if (UP[m.state] && t - (h.log[h.log.length - 1]?.ts ?? 0) >= 4) {
      const [u, message] = ([["kiri-agent", "check-in ok, no changes"], ["kubelet", `probe ok for ${m.containers.length} containers`], ["dmesg", "wg0: handshake with peer completed"], ["hypervisor", "balloon stats collected"]] as const)[h.log.length % 4]!;
      add(t, u, "info", message);
      if (h.log.length > 400) h.log.shift();
    }
    return h.log.filter((x) => !unit || x.unit === unit).slice(-limit);
  }
  function config(m: Machine): NodeConfig {
    const revisions = w.revisions[m.id] ?? [];
    return {
      machineId: m.id, revision: revisions[0]?.revision ?? 0, delivery: m.applied_fleet_rev < m.desired_fleet_rev ? "queued" : "applied", desiredFleetRev: m.desired_fleet_rev, appliedFleetRev: m.applied_fleet_rev,
      configYaml: revisions[0]?.configYaml ?? w.config[m.id] ?? "", revisions,
    };
  }
  function checkConfig(text: string): [boolean, string[]] {
    if (!text.trim()) return [false, ["configYaml must not be empty"]];
    const bad = text.split("\n").findIndex((l) => l.trim() && !/^\s*#/.test(l) && !/^ *(- .*|[^:]+:.*|---|\[\[?[\w.-]+\]\]?|[\w.-]+ *=.*)$/.test(l));
    if (bad >= 0) return [false, [`line ${bad + 1}: expected 'key: value', list item, or valid TOML`]];
    return [true, text.includes("hostname") ? [] : ["missing 'hostname' field in configuration"]];
  }
  function diff(was: string, now: string): ConfigDiff["diffLines"] {
    const a = was.trimEnd().split("\n"), b = now.trimEnd().split("\n"), dp = Array.from({ length: a.length + 1 }, () => new Array<number>(b.length + 1).fill(0)), out: ConfigDiff["diffLines"] = [];
    for (let i = a.length - 1; i >= 0; i--) for (let j = b.length - 1; j >= 0; j--) dp[i]![j] = a[i] === b[j] ? dp[i + 1]![j + 1]! + 1 : Math.max(dp[i + 1]![j]!, dp[i]![j + 1]!);
    for (let i = 0, j = 0; i < a.length || j < b.length;) {
      if (i < a.length && j < b.length && a[i] === b[j]) { out.push({ kind: "ctx", line: a[i++]! }); j++; }
      else if (i < a.length && (j >= b.length || dp[i + 1]![j]! >= dp[i]![j + 1]!)) out.push({ kind: "del", line: a[i++]! });
      else out.push({ kind: "add", line: b[j++]! });
    }
    return out;
  }
  /* What an applied config changes on the sample node: its plain containers follow [workloads.containers.*]. */
  function applyContainers(m: Machine, text: string): void {
    const want = new Map([...text.matchAll(/\[workloads\.containers\.([\w.-]+)\]([^[]*)/g)].map((x) => [x[1]!, /image *= *"([^"]+)"/.exec(x[2]!)?.[1] ?? ""]));
    m.containers = m.containers.filter((c) => c.pod || want.has(c.name));
    want.forEach((image, name) => {
      const c = m.containers.find((x) => !x.pod && x.name === name);
      if (c) { if (c.image !== image) { c.image = image; c.started_epoch_secs = nowS(); c.state = "running"; } }
      else m.containers.push({ id: w.hex(12), pod: "", name, namespace: "", image, state: "running", ip: `10.88.0.${2 + m.containers.length}`, started_epoch_secs: nowS() });
    });
  }

  function machines(method: Method, s: string[], q: URLSearchParams, body: unknown): unknown {
    if (!s[1]) return w.machines;
    const m = machine(s[1]), t = nowS();
    switch (s[2]) {
      case undefined: return m;
      case "approve":
        m.state = "free"; m.mesh_ip = `100.88.0.${60 + w.machines.filter((x) => x.state !== "pending").length}`; m.endpoint = `${m.lan_ip}:51820`; m.wg_peers = 53; m.applied_fleet_rev = m.desired_fleet_rev = 27;
        w.hw[m.id] = {
          base: { load: 3, mem: 6 }, load: 3, mem: 6, temp: 34, watts: 142, rx: 2e6, tx: 1e6, cordoned: false, roots: { A: w.hex(64) }, acts: [], log: [], flip: false, io: { nvme0n1: [2e6, 1e6] }, rtt: [{ name: "ctrl", ms: 88 }, { name: "gw", ms: 0.3 }],
          nics: [{ name: "eno1", mac: null, model: "Intel E810-XXV", driver: "ice", speed: 25_000, state: "up", up: true, rxBytes: 0, txBytes: 0 }], drives: [{ name: "nvme0n1", model: "Samsung PM9A3", gb: 3840, readSectors: 0, writeSectors: 0, used: 3, life: 100, temp: 34, mount: "/var/lib/kiri" }],
        };
        w.config[m.id] = `schema = "kiri.node/v1"\n\n[node]\nhostname = "${m.hostname}"\nimage = "${m.os_image}"\n`;
        w.revisions[m.id] = [];
        w.certs.push(makeCert(w, `cert-node-${m.id}`, m.hostname, "node", m.id, 0, 90));
        event(m, "Approved", "joined the fleet as a free node");
        log("machine.approve", m.hostname, `Approved ${m.hostname} after checking its pairing code`);
        return m;
      case "reject": w.machines = w.machines.filter((x) => x !== m); log("machine.reject", m.hostname, `Rejected ${m.hostname}`); return {};
      case "revoke":
        if (vmsOn(m.id).length) throw new Error("move or delete its virtual machines first");
        w.clusters.forEach((c) => { c.control_plane = c.control_plane.filter((x) => x !== m.id); c.workers = c.workers.filter((x) => x !== m.id); });
        Object.assign(m, { state: "revoked", cluster: null, role: null, online: false });
        w.certs = w.certs.filter((c) => c.machineId !== m.id);
        log("machine.revoke", m.hostname, `Revoked ${m.hostname} and removed it from the mesh`);
        return m;
      case "telemetry": return telemetry(m);
      case "actions": return nodeAction(m, (body as { action: string }).action);
      case "logs": return { machineId: m.id, streams: {}, lines: logs(m, q.get("unit"), Number(q.get("limit")) || 200) };
      case "kiri-config": {
        const pem = (k: string): string => `-----BEGIN ${k}-----\nsample data, not a real credential\n-----END ${k}-----\n`;
        return { hostname: m.hostname, addr: `${m.mesh_ip}:7443`, kiri_config_toml: `# Sample data\n[context]\nname = "${m.hostname}"\naddr = "${m.mesh_ip}:7443"\nrole = "admin"\n`, ca_cert_pem: pem("CERTIFICATE"), client_cert_pem: pem("CERTIFICATE"), client_key_pem: pem("SAMPLE KEY") };
      }
      case "config": {
        if (method === "GET") return config(m);
        const text = (body as { configYaml: string }).configYaml, [valid, warnings] = checkConfig(text), diffLines = valid ? diff(config(m).configYaml, text) : [];
        if (s[3] === "diff") return { valid, warnings: valid && diffLines.every((x) => x.kind === "ctx") ? [...warnings, "no changes detected relative to current config"] : warnings, diffLines };
        if (!valid) throw new Error(warnings[0]);
        const revision = config(m).revision + 1;
        m.desired_fleet_rev++;
        const rev = m.desired_fleet_rev;
        (w.revisions[m.id] ??= []).unshift({ id: revision, revision, configYaml: text, fleetRev: rev, actor: "you", createdAt: t });
        log("machine.config", m.hostname, `Queued config revision ${revision} for ${m.hostname}`);
        later(5, () => { m.applied_fleet_rev = Math.max(m.applied_fleet_rev, rev); if (rev === m.desired_fleet_rev) applyContainers(m, text); });
        return { machineId: m.id, revision, status: "queued", warnings };
      }
    }
    throw new Error("Not available in the sample fleet");
  }

  /* ---- Virtual machines ---- */
  function vms(method: Method, s: string[], body: unknown): unknown {
    const t = nowS();
    const during = (v: Vm, status: VmStatus, secs: number, then: () => void): void => { v.status = status; v.updatedAt = t; later(secs, () => { v.updatedAt = nowS(); then(); }); };
    const blank = (r: CreateVmRequest): Vm => ({
      id: `vm_${w.hex(16)}`, name: r.name, machineId: r.machineId, guestOs: r.guestOs, vcpus: r.vcpus, memoryMb: r.memoryMb, diskGb: r.diskGb, ipAddress: r.ipAddress ?? "", status: "queued", statusDetail: "", createdAt: t, updatedAt: t,
      imageUrl: r.imageUrl ?? null, isoUrl: r.isoUrl ?? null, sshPublicKey: r.sshPublicKey ?? null, hasCloudInitUserData: !!r.cloudInitUserData, networkBridge: r.networkBridge ?? null, uefi: r.uefi ?? true, gpuPciBdf: r.gpuPciBdf ?? null, isTemplate: !!r.isTemplate, templateId: null,
    });
    const put = (v: Vm): void => { w.vms.unshift(v); w.snaps[v.id] = []; w.backups[v.id] = []; };
    if (!s[1]) {
      if (method === "GET") return w.vms;
      const v = blank(body as CreateVmRequest);
      if (w.vms.some((x) => x.name === v.name)) throw new Error(`there is already a VM called ${v.name}`);
      put(v);
      log("vm.create", v.name, `Queued ${v.name} for ${hostOf(v.machineId)}`);
      later(3, () => { v.status = v.isTemplate ? "stopped" : "starting"; });
      if (!v.isTemplate) later(6, () => { v.status = "running"; v.updatedAt = nowS(); if (!v.ipAddress) v.ipAddress = `10.60.0.${60 + w.vms.length}`; });
      return v;
    }
    const v = need(w.vms.find((x) => x.id === s[1]), "VM");
    const settled = (): void => { if (!SETTLED.includes(v.status)) throw new Error(`${v.name} is ${v.status}; wait for its host to answer`); };
    if (!s[2]) {
      if (method === "GET") return v;
      settled();
      if (method === "DELETE") {
        if (v.status === "running") throw new Error("stop the VM before deleting it");
        during(v, "deleting", 4, () => { w.vms = w.vms.filter((x) => x !== v); });
        log("vm.delete", v.name, `Queued deleting ${v.name}`);
        return { id: v.id, status: "deleting" };
      }
      const p = body as PatchVmRequest, was = v.status;
      if (p.diskGb !== undefined && p.diskGb < v.diskGb) throw new Error("a disk can grow but not shrink");
      during(v, "resizing", 4, () => { Object.assign(v, p); v.status = was; });
      log("vm.resize", v.name, `Queued new hardware for ${v.name}`);
      return v;
    }
    if (s[2] === "clone") {
      settled();
      const { name } = body as { name: string };
      if (w.vms.some((x) => x.name === name)) throw new Error(`there is already a VM called ${name}`);
      const n: Vm = { ...v, id: `vm_${w.hex(16)}`, name, status: "cloning", ipAddress: "", isTemplate: false, templateId: v.isTemplate ? v.id : null, gpuPciBdf: null, createdAt: t, updatedAt: t };
      put(n);
      later(6, () => { n.status = "stopped"; n.updatedAt = nowS(); });
      log("vm.clone", v.name, `Queued cloning ${v.name} to ${name}`);
      return n;
    }
    if (s[2] === "actions") {
      settled();
      const { action } = body as { action: string }, mid = ({ start: "starting", stop: "stopping", reboot: "rebooting" } as Record<string, VmStatus>)[action];
      during(v, need(mid, "Action"), 4, () => { v.status = action === "stop" ? "stopped" : "running"; });
      log(`vm.${action}`, v.name, `Queued ${action} for ${v.name}`);
      return v;
    }
    if (s[2] === "console-ticket") {
      if (v.status !== "running") throw new Error("the VM is not running");
      const ticket = `kvt_${w.hex(32)}`;
      log("vm.console", v.name, `Issued a console ticket for ${v.name}`);
      return { ticket, vmId: v.id, url: `/console/${v.id}?ticket=${ticket}`, expiresAt: t + 60, singleUse: true };
    }
    const { name = "" } = (body ?? {}) as { name?: string };
    if (s[2] === "snapshots") {
      const list = (w.snaps[v.id] ??= []);
      if (method === "GET") return list;
      if (method === "POST") {
        const n = { id: `snap_${w.hex(16)}`, vmId: v.id, name: name || `snapshot-${t}`, status: "queued", sizeMb: null as number | null, createdAt: t };
        list.unshift(n);
        later(5, () => { n.status = "ready"; n.sizeMb = Math.round(v.diskGb * 51); });
        log("vm.snapshot", v.name, `Queued a snapshot of ${v.name}`);
        return n;
      }
      const x = need(list.find((y) => y.id === s[3]), "Snapshot");
      x.status = "deleting";
      later(4, () => { w.snaps[v.id] = (w.snaps[v.id] ?? []).filter((y) => y !== x); });
      log("vm.snapshot.delete", v.name, `Queued deleting a snapshot of ${v.name}`);
      return { id: x.id, status: "deleting" };
    }
    if (s[2] === "backups") {
      const list = (w.backups[v.id] ??= []);
      if (method === "GET") return list;
      if (method === "POST" && !s[3]) {
        const n: VmBackup = { id: `bk_${w.hex(16)}`, vmId: v.id, machineId: v.machineId, name: name || `backup-${new Date(t * 1000).toISOString().slice(0, 16).replace(/[:T]/g, "-")}`, status: "queued", sizeMb: null, sha256: null, createdAt: t, detail: "" };
        list.unshift(n);
        later(6, () => { Object.assign(n, { status: "ready", sizeMb: Math.round(v.diskGb * 112), sha256: w.hex(64) }); });
        log("vm.backup", v.name, `Queued a backup of ${v.name}`);
        return n;
      }
      const x = need(list.find((y) => y.id === s[3]), "Backup");
      if (method === "DELETE") { x.status = "deleting"; later(4, () => { w.backups[v.id] = (w.backups[v.id] ?? []).filter((y) => y !== x); }); log("vm.backup.delete", v.name, `Queued deleting backup ${x.name}`); return { id: x.id, status: "deleting" }; }
      settled();
      if (v.status === "running") throw new Error("stop the VM before restoring it");
      during(v, "restoring", 6, () => { v.status = "stopped"; });
      log("vm.restore", v.name, `Queued restoring ${v.name} from ${x.name}`);
      return v;
    }
    throw new Error("Not available in the sample fleet");
  }

  /* ---- Kubernetes ---- */
  function clusters(method: Method, s: string[], body: unknown): unknown {
    const t = nowS();
    if (!s[1]) {
      if (method === "GET") return w.clusters;
      const b = body as CreateClusterRequest;
      if (!/^[a-z0-9][a-z0-9-]*$/.test(b.name)) throw new Error("Use lowercase letters, numbers and hyphens in the name.");
      if (w.clusters.some((c) => c.name === b.name)) throw new Error(`There is already a cluster called ${b.name}.`);
      const c: Cluster = { name: b.name, control_plane: b.control_plane, workers: b.workers, containers_enabled: b.containers_enabled, k3s_enabled: b.k3s_enabled, k3s_version: b.k3s_version, runtime_engine: b.runtime_engine, desired_image: IMG, rollback_timeout_secs: b.rollback_timeout_secs, created_epoch_secs: t, has_kubeconfig: false, rollout: null };
      b.control_plane.forEach((id) => Object.assign(machine(id), { cluster: b.name, role: "control-plane", state: "running" }));
      b.workers.forEach((id) => Object.assign(machine(id), { cluster: b.name, role: "worker", state: "running" }));
      w.clusters.push(c);
      w.etcd[c.name] = [];
      later(5, () => { c.has_kubeconfig = c.k3s_enabled; });
      log("cluster.create", c.name, `Created cluster ${c.name}`);
      return c;
    }
    const c = need(w.clusters.find((x) => x.name === s[1]), "Cluster");
    const leave = (m: Machine): void => { c.control_plane = c.control_plane.filter((x) => x !== m.id); c.workers = c.workers.filter((x) => x !== m.id); Object.assign(m, { cluster: null, role: null, state: "free", containers: m.containers.filter((x) => !x.pod) }); };
    const snaps = (w.etcd[c.name] ??= []);
    switch (s[2]) {
      case undefined:
        if (method === "DELETE") { [...c.control_plane, ...c.workers].forEach((id) => leave(machine(id))); w.clusters = w.clusters.filter((x) => x !== c); log("cluster.delete", c.name, `Deleted cluster ${c.name}`); }
        return c;
      case "join": {
        const b = body as { machine_id: string; role: "control-plane" | "worker" }, m = machine(b.machine_id);
        if (m.cluster) throw new Error(`${m.hostname} is already in ${m.cluster}`);
        (b.role === "control-plane" ? c.control_plane : c.workers).push(m.id);
        Object.assign(m, { cluster: c.name, role: b.role, state: "running" });
        log("cluster.join", c.name, `Added ${m.hostname} to ${c.name}`);
        return c;
      }
      case "machines": {
        const m = machine(s[3] ?? "");
        if (m.role === "control-plane" && c.control_plane.length === 1) throw new Error("the last control plane node cannot leave; delete the cluster instead");
        leave(m);
        log("cluster.leave", c.name, `Removed ${m.hostname} from ${c.name}`);
        return c;
      }
      case "kubeconfig":
        log("cluster.kubeconfig", c.name, `Exported the kubeconfig for ${c.name}`);
        return `# Sample data from the Kiri Linux fleet preview. The credentials are placeholders.\napiVersion: v1\nkind: Config\nclusters:\n- name: ${c.name}\n  cluster:\n    server: https://${machine(c.control_plane[0] ?? "").mesh_ip}:6443\ncurrent-context: ${c.name}\n`;
      case "upgrade": {
        const { target_image } = body as { target_image: string };
        if (c.rollout && ["running", "paused"].includes(c.rollout.status)) throw new Error("a rollout is already running");
        if (target_image === c.desired_image) throw new Error("the cluster already runs that image");
        const node = (role: "control-plane" | "worker") => (id: string): RolloutNode => ({ machine_id: id, hostname: hostOf(id), role, status: "waiting", detail: "Waiting its turn" });
        c.rollout = { from_image: c.desired_image, target_image, started_by: "you", started_epoch_secs: t, status: "running", pause_reason: null, nodes: [...c.control_plane.map(node("control-plane")), ...c.workers.map(node("worker"))] };
        log("rollout.start", c.name, `Started upgrading ${c.name} to ${shortImage(target_image)}`);
        return c;
      }
      case "rollout": {
        const ro = need(c.rollout, "Rollout");
        if (s[3] === "abort") { ro.status = "aborted"; ro.nodes.forEach((n) => { const m = w.machines.find((x) => x.id === n.machine_id); if (m?.state === "upgrading") m.state = "running"; }); log("rollout.abort", c.name, `Stopped the rollout of ${c.name}`); }
        else ro.status = "running";
        return c;
      }
      case "etcd":
        if (method === "GET") return snaps;
        if (snaps.some((x) => /queued$/.test(x.status))) throw new Error(`another action is still waiting for the control plane of '${c.name}'`);
        if (s[3] === "restore") {
          const x = need(snaps.find((y) => y.id === (body as { snapshotId: string }).snapshotId), "Snapshot");
          x.status = "restore_queued";
          later(6, () => { x.status = "available"; });
          log("etcd.restore", c.name, `Queued restoring ${c.name} from ${x.name}`);
          return { clusterId: c.name, snapshotId: x.id, status: "restore_queued", requestedAt: t };
        }
        {
          const wanted = (body as { name?: string } | undefined)?.name, x: EtcdSnapshot = { id: `req_${w.hex(8)}`, clusterId: c.name, name: wanted || "Named by the control plane", status: "queued", detail: "", sizeBytes: null, sha256: null, createdAt: t };
          snaps.unshift(x);
          later(5, () => { const name = wanted || `etcd-${c.name}-${t}`; Object.assign(x, { id: name, name, status: "available", sizeBytes: 164 * 1_048_576, sha256: w.hex(64), createdAt: nowS() }); });
          log("etcd.snapshot", c.name, `Queued an etcd snapshot of ${c.name}`);
          return x;
        }
    }
    throw new Error("Not available in the sample fleet");
  }

  /* ---- Observability ---- */
  function flows(): Flow[] {
    const t = nowS(), M = w.machines, bad = M.findIndex((m) => m.id === "km-n04spec");
    const f = (i: number, src: string, sp: number, dst: string, dp: number, proto: string, proc: string, bytes: number, drop = 0): Flow => {
      const m = M[i]!;
      return { machine_id: m.id, hostname: m.hostname, src_ip: src, src_port: sp, dst_ip: dst, dst_port: dp, proto, direction: "egress", packets: Math.round(bytes / 900) + w.tick, bytes: bytes + w.tick * 2048, dropped_packets: drop, pid: 2100 + i * 37, process_name: proc, container_id: null, verdict: drop ? "drop" : "allow", last_seen_epoch_secs: t };
    };
    const mesh = (i: number): string => M[i]!.mesh_ip;
    return [
      f(9, "10.42.10.7", 43122, "10.42.13.12", 8080, "tcp", "envoy", 9.4e8), f(12, "10.42.13.12", 51344, "10.60.0.20", 5432, "tcp", "ledger-api", 6.1e8), f(1, mesh(1), 2380, mesh(2), 2380, "tcp", "etcd", 2.2e8),
      f(12, "10.42.13.15", 40210, "10.60.0.20", 5432, "tcp", "settlement", 1.7e8), f(0, "10.42.1.3", 53, "10.20.0.2", 53, "udp", "coredns", 3.1e7), f(Math.max(0, bad), "10.42.10.18", 38122, "203.0.113.40", 4444, "tcp", "sh", 4200, 38),
      ...[6, 9, 14, 20].map((i, k) => f(i, mesh(i), 41000 + i, mesh(0), 6443, "tcp", "kubelet", 4.4e7 - k * 6e6)), f(2, mesh(2), 2380, mesh(0), 2380, "tcp", "etcd", 1.9e8), f(4, mesh(4), 2380, mesh(1), 2380, "tcp", "etcd", 1.6e8),
      f(8, "10.42.14.4", 50122, "10.42.13.12", 8080, "tcp", "ledger-web", 3.3e8), f(7, "10.88.0.2", 53, "10.20.0.2", 53, "udp", "registry", 1.2e7), f(10, "10.42.11.6", 44310, "198.51.100.7", 443, "tcp", "containerd", 5.2e8),
    ];
  }
  function gpus(): Gpu[] {
    const out: Gpu[] = [];
    const add = (id: string, n: number, model: string, vram: number, limit: number, util: number): void => {
      const m = w.machines.find((x) => x.id === id);
      if (!m) return;
      for (let i = 0; i < n; i++) {
        const u = Math.max(0, Math.min(100, Math.round(util + i * 11 + Math.sin((w.tick + i * 9) / 11) * 6)));
        out.push({ epoch_secs: nowS(), machine_id: id, hostname: m.hostname, bdf: `0000:${["82", "a1", "c1", "e1"][i]}:00.0`, vendor: "NVIDIA", model, driver: "nvidia", temp_celsius: 44 + u / 4, fan_pct: null, power_watts: limit * (0.22 + u / 140), power_limit_watts: limit, vram_used_mib: Math.round(vram * Math.min(0.94, 0.2 + u / 130)), vram_total_mib: vram, utilization_pct: u });
      }
    };
    add("km-58c0e3", 2, "NVIDIA L4", 23_034, 72, 34);
    add("km-2ab96d", 4, "NVIDIA H100 PCIe", 81_559, 350, 52);
    return out;
  }
  function obsOverview(): ObsOverview {
    const nodes = w.machines.filter((m) => !["pending", "revoked"].includes(m.state)), open = w.alerts.filter((a) => !a.acknowledged), g = gpus(), fl = flows(), rep = nodes.filter((m) => !["offline", "rebooting"].includes(m.state)).length;
    return {
      total_machines: nodes.length, ebpf_active_machines: rep, enforcing_machines: rep, active_flows: fl.length, dropped_packets: sum(fl, (x) => x.dropped_packets), total_gpus: g.length, total_gpu_power_watts: sum(g, (x) => x.power_watts ?? 0),
      avg_gpu_temp_celsius: g.length ? sum(g, (x) => x.temp_celsius ?? 0) / g.length : null, total_vram_used_mib: sum(g, (x) => x.vram_used_mib ?? 0), total_vram_total_mib: sum(g, (x) => x.vram_total_mib ?? 0), open_alerts: open.length,
      critical_alerts: open.filter((a) => a.severity === "critical").length, high_alerts: open.filter((a) => a.severity === "high").length, total_blocked_anomalies: w.alerts.filter((a) => a.action !== "alerted").length, total_audit_entries: w.audit.length + w.alerts.length,
    };
  }
  function averages(q: URLSearchParams): MetricPoint[] {
    const since = Number(q.get("since")) || 0, stepS = Number(q.get("step")) || 0, id = q.get("machine");
    const pts = w.history.filter((p) => p.epoch_secs >= since && (!id || p.machine_id === id));
    if (!stepS) return pts;
    const cells = new Map<string, MetricPoint & { n: number }>();
    for (const p of pts) {
      const k = `${p.machine_id}:${Math.floor(p.epoch_secs / stepS)}`, c = cells.get(k);
      if (!c) { cells.set(k, { ...p, n: 1 }); continue; }
      c.n++;
      for (const f of ["load_1m", "mem_used_kib", "mem_available_kib"] as const) c[f] += (p[f] - c[f]) / c.n;
      Object.assign(c, { epoch_secs: p.epoch_secs, rx_bytes: p.rx_bytes, tx_bytes: p.tx_bytes, active_flows: p.active_flows, dropped_packets: p.dropped_packets, running_containers: p.running_containers });
    }
    return [...cells.values()];
  }
  function observe(method: Method, s: string[], q: URLSearchParams): unknown {
    const has = (v: string | null | undefined, f: string | null): boolean => !f || String(v ?? "").toLowerCase().includes(f.toLowerCase());
    const id = q.get("machine"), limit = Number(q.get("limit")) || 200;
    switch (s[1]) {
      case "overview": return obsOverview();
      case "metrics": return { points: averages(q) };
      case "gpus": return { gpus: gpus().filter((g) => !id || g.machine_id === id), history: [] };
      case "flows": {
        const list = flows().filter((f) => (!id || f.machine_id === id) && (!q.get("proto") || f.proto === q.get("proto")) && (!q.get("verdict") || f.verdict === q.get("verdict")) && has(`${f.src_ip}:${f.src_port} ${f.dst_ip}:${f.dst_port} ${f.process_name} ${f.hostname}`, q.get("q")));
        return { edges: [], flows: list, total_packets: sum(list, (f) => f.packets), total_bytes: sum(list, (f) => f.bytes), total_dropped: sum(list, (f) => f.dropped_packets) } satisfies FlowAnswer;
      }
      case "alerts": {
        if (method === "POST") {
          const a = need(w.alerts.find((x) => x.id === s[2]), "Alert");
          a.acknowledged = true;
          log("alert.ack", a.hostname, `Acknowledged ${a.rule_id} on ${a.hostname}`);
          return a;
        }
        const alerts = w.alerts.filter((a) => (!id || a.machine_id === id) && (!q.get("severity") || a.severity === q.get("severity")) && has(a.rule_id, q.get("rule")) && (q.get("unacked") !== "true" || !a.acknowledged));
        return { alerts: alerts.slice(0, limit), total_open: w.alerts.filter((a) => !a.acknowledged).length, total_blocked: w.alerts.filter((a) => a.action !== "alerted").length } satisfies AlertAnswer;
      }
      case "audit": {
        const src = q.get("source"), all: StreamEntry[] = [
          ...w.audit.map((a, i): StreamEntry => ({ id: `a${i}-${a.epoch_secs}`, epoch_secs: a.epoch_secs, source: "fleet", severity: "info", actor: a.actor, action: a.action, target: a.target, machine_id: null, hostname: null, detail: a.detail })),
          ...w.alerts.map((a): StreamEntry => ({ id: a.id, epoch_secs: a.epoch_secs, source: "runtime-security", severity: a.severity, actor: a.comm, action: a.action, target: a.rule_id, machine_id: a.machine_id, hostname: a.hostname, detail: a.detail })),
        ];
        const hit = all.filter((e) => (!src || e.source === src) && (!q.get("severity") || e.severity === q.get("severity")) && (!id || e.machine_id === id) && has(`${e.actor} ${e.action} ${e.target} ${e.detail} ${e.hostname ?? ""}`, q.get("q"))).sort((a, b) => b.epoch_secs - a.epoch_secs);
        return { entries: hit.slice(0, limit), total_matched: hit.length } satisfies StreamAnswer;
      }
    }
    throw new Error("Not available in the sample fleet");
  }

  function boot(b: BootProfileRequest): BootProfile {
    const arch = b.arch === "arm64" ? "arm64" : "x86_64", base = "http://fleet.example.internal:8080";
    const args = ["console=tty0", "console=ttyS0,115200n8", "kiri.slot=a", `kiri.fleet=${CONTROLLER}`, `kiri.ca_fp=${w.ca}`, `kiri.join=${b.token}`, b.hostname && `kiri.hostname=${b.hostname}`, b.installDisk && `kiri.install=${b.installDisk}`, b.staticIp && `kiri.ip=${b.staticIp}`, b.gateway && `kiri.gw=${b.gateway}`, b.vlanId && `kiri.vlan=${b.vlanId}`].filter(Boolean).join(" ");
    return {
      ipxeScript: `#!ipxe\nset base ${base}/netboot/${arch}\nkernel \${base}/vmlinuz initrd=initramfs.cpio.gz ${args}\ninitrd \${base}/initramfs.cpio.gz\nboot\n`, kernelCmdline: args, netbootBase: `${base}/netboot/${arch}`,
      userDataToml: `[fleet]\ncontroller = "${CONTROLLER}"\nca_fingerprint = "${w.ca}"\njoin_token = "${b.token}"\n${b.hostname ? `hostname = "${b.hostname}"\n` : ""}`,
      warnings: b.installDisk ? ["Installing copies the image from the Kiri Linux ISO or USB stick the machine booted from. A machine booted over the network also needs kiri.install_url and kiri.install_sha256."] : [],
    };
  }

  function answer(method: Method, path: string, body?: unknown): unknown {
    advance();
    const [p = "", qs = ""] = path.replace("/api/v1/", "").split("?");
    const s = p.split("/").map(decodeURIComponent), q = new URLSearchParams(qs), t = nowS();
    if (role === "viewer" && method !== "GET") throw new Error("your role can only look");
    if (STACK_ROOTS.includes(s[0] ?? "")) return stacks(method, s, body);
    switch (s[0]) {
      case "whoami": return { name: "Operator", role };
      case "capabilities": return { edition: "oss", version: "0.4.2", modules: [] };
      case "releases": return [];
      case "overview": {
        const c = (st: string): number => w.machines.filter((m) => m.state === st).length, r = (st: string): number => w.clusters.filter((x) => x.rollout?.status === st).length;
        return { fleet_name: "Sample fleet", controller_url: CONTROLLER, ca_fingerprint: w.ca, mesh_cidr: "100.88.0.0/16", total_machines: w.machines.length, pending_machines: c("pending"), free_machines: c("free"), cluster_machines: w.machines.filter((m) => m.cluster).length, rolled_back_machines: c("rolled-back"), offline_machines: c("offline"), total_clusters: w.clusters.length, active_rollouts: r("running"), paused_rollouts: r("paused"), latest_image: IMG };
      }
      case "audit": return w.audit;
      case "machines": return machines(method, s, q, body);
      case "vms": return vms(method, s, body);
      case "clusters": return clusters(method, s, body);
      case "observe": return observe(method, s, q);
      case "enrollment": return boot(body as BootProfileRequest);
      case "certificates": {
        if (method === "GET") return w.certs;
        const c = need(w.certs.find((x) => x.id === s[1]), "Certificate");
        if (!c.rotatable) throw new Error("the fleet root CA cannot be rotated: every node pins its fingerprint and would stop trusting this controller");
        const renew = (): void => { Object.assign(c, { fingerprintSha256: w.hex(64), notBefore: nowS(), rotatedAt: nowS(), notAfter: nowS() + DAY * 90, status: "active", rotatable: true }); };
        log("cert.rotate", c.subject.slice(3), `Asked for a new certificate for ${c.subject.slice(3)}`);
        if (c.kind !== "node") renew();
        else { Object.assign(c, { status: "renewal_queued", rotatable: false }); later(4, renew); }
        return c;
      }
      case "tokens": {
        if (method === "GET") return w.tokens;
        if (method === "DELETE") { const x = need(w.tokens.find((y) => y.id === s[1]), "Token"); x.revoked = true; log("token.revoke", x.label, `Revoked join token ${x.label}`); return x; }
        const b = body as MintTokenRequest, token = `kjt_${w.hex(32)}`;
        const summary = { id: `tok_${w.hex(8)}`, prefix: token.slice(0, 10), label: b.label, labels: b.labels, auto_approve: b.auto_approve, max_uses: b.max_uses, used_count: 0, created_epoch_secs: t, expires_epoch_secs: t + b.ttl_secs, revoked: false };
        w.tokens.unshift(summary);
        log("token.create", b.label, `Created join token ${b.label}`);
        const labels = Object.entries(b.labels).map(([k, v]) => `${k}=${v}`).join(",");
        return { summary, token, ca_fingerprint: w.ca, controller_url: CONTROLLER, kernel_cmdline: `kiri.fleet=${CONTROLLER} kiri.ca_fp=${w.ca} kiri.join=${token}${labels ? ` kiri.labels=${labels}` : ""}` };
      }
      case "users": {
        if (method === "GET") return w.users;
        if (method === "DELETE") { const u = need(w.users.find((y) => y.id === s[1]), "User"); u.revoked = true; log("user.revoke", u.name, `Revoked the API key for ${u.name}`); return u; }
        const b = body as { name: string; email?: string; role: Role }, token = `kfu_${w.hex(32)}`;
        const user = { id: `usr_${w.hex(6)}`, name: b.name, email: b.email ?? "", role: b.role, token_prefix: token.slice(0, 9), created_epoch_secs: t, revoked: false };
        w.users.push(user);
        log("user.create", b.name, `Created an API key for ${b.name}`);
        return { user, token };
      }
    }
    throw new Error("Not available in the sample fleet");
  }
  return { answer };
}
