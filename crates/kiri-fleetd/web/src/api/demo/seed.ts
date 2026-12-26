import type {
  AuditEvent, Certificate, Cluster, ConfigRevision, ContainerInfo, Drive, EtcdSnapshot, JoinToken, LogLine, Machine, MachineState, MetricPoint, Nic, NodeCommand,
  NodeRole, RttProbe, SecAlert, TeamUser, Vm, VmBackup, VmSnapshot,
} from "../types";

/* The sample fleet: 5 control plane nodes in high availability and 49 more, with VMs, containers, GPUs, flows, alerts and backups. */

export const IMG = "Kiri Linux v0.4.2-kiri";
export const IMG_PREV = "Kiri Linux v0.4.1-kiri";
export const CONTROLLER = "https://fleet.example.internal:8443";
export const DAY = 86_400;
export const nowS = (): number => Math.floor(Date.now() / 1000);
const GB = 1_048_576;

export interface Hardware {
  base: { load: number; mem: number };
  load: number;
  mem: number;
  temp: number;
  watts: number;
  rx: number;
  tx: number;
  nics: Nic[];
  drives: Drive[];
  io: Record<string, [number, number]>;
  rtt: RttProbe[];
  cordoned: boolean;
  roots: Record<string, string>;
  acts: NodeCommand[];
  log: LogLine[];
  flip: boolean;
}
export interface World {
  tick: number;
  at: number;
  rnd: () => number;
  hex: (n: number) => string;
  ca: string;
  machines: Machine[];
  hw: Record<string, Hardware>;
  clusters: Cluster[];
  etcd: Record<string, EtcdSnapshot[]>;
  vms: Vm[];
  snaps: Record<string, VmSnapshot[]>;
  backups: Record<string, VmBackup[]>;
  tokens: JoinToken[];
  users: TeamUser[];
  audit: AuditEvent[];
  alerts: SecAlert[];
  certs: Certificate[];
  config: Record<string, string>;
  revisions: Record<string, ConfigRevision[]>;
  history: MetricPoint[];
  timers: { at: number; run: () => void }[];
  line: number;
}

export function makeCert(w: Pick<World, "hex">, id: string, subject: string, kind: Certificate["kind"], machineId: string | null, ageDays: number, leftDays: number, fp?: string): Certificate {
  const t = nowS();
  return { id, subject: `CN=${subject}`, kind, machineId, fingerprintSha256: fp ?? w.hex(64), notBefore: t - DAY * ageDays, notAfter: t + DAY * leftDays, rotatedAt: null, status: "active", detail: "", rotatable: kind !== "ca" };
}

export function makePoint(w: World, m: Machine, at: number, sway: number): MetricPoint {
  const h = w.hw[m.id]!, load = m.cpu_cores * Math.max(1, h.base.load + sway) / 100, used = Math.round(m.mem_total_kib * Math.min(98, h.base.mem + sway / 4) / 100);
  return {
    machine_id: m.id, hostname: m.hostname, ebpf_active: true, sec_enforced_blocks: 0, epoch_secs: at, load_1m: load, load_5m: load * 0.97, load_15m: load * 0.94,
    mem_total_kib: m.mem_total_kib, mem_used_kib: used, mem_available_kib: m.mem_total_kib - used, rx_bytes: m.wg_rx_bytes, tx_bytes: m.wg_tx_bytes,
    active_flows: 1 + (m.cpu_cores + m.wg_peers) % 5, dropped_packets: m.id === "km-n04spec" ? 38 : 0, running_containers: m.containers.length, uptime_secs: m.uptime_secs,
  };
}

export function seedWorld(): World {
  let seed = 41;
  const rnd = (): number => (seed = (seed * 16807) % 2147483647) / 2147483647;
  const hex = (n: number): string => Array.from({ length: n }, () => Math.floor(rnd() * 16).toString(16)).join("");
  const mac = (): string => "02:4b:" + Array.from({ length: 4 }, () => hex(2)).join(":");
  const t = nowS();
  const w: World = {
    tick: 0, at: t, rnd, hex, ca: hex(64), machines: [], hw: {}, clusters: [], etcd: {}, vms: [], snaps: {}, backups: {}, tokens: [], users: [], audit: [], alerts: [], certs: [],
    config: {}, revisions: {}, history: [], timers: [], line: 0,
  };
  const rootA = hex(64), rootB = hex(64);
  const pod = (ns: string, name: string, image: string, ip: string): ContainerInfo =>
    ({ id: hex(12), pod: `${name}-${hex(5)}`, name, namespace: ns, image, state: "running", ip, started_epoch_secs: t - 400_000 - Math.floor(rnd() * 500_000) });

  const node = (id: string, hostname: string, region: string, rack: string, cores: number, gb: number, load: number, mem: number, disk: number, cluster: string | null, role: NodeRole | null, n: number, slot = "A"): void => {
    const eu = region === "eu-central-1", lan = `10.20.${eu ? 0 : 8}.${10 + n}`;
    const containers: ContainerInfo[] = !cluster ? [] : [
      pod("kube-system", "coredns", "registry.k8s.io/coredns:v1.11.3", `10.42.${n}.3`),
      pod("ingress", "envoy", "envoyproxy/envoy:v1.32.2", `10.42.${n}.7`),
      pod("payments", "ledger-api", "ghcr.io/example/ledger-api:4.18.2", `10.42.${n}.12`),
      ...(role === "worker" ? [pod("payments", "settlement", "ghcr.io/example/settlement:2.7.0", `10.42.${n}.15`), pod("search", "indexer", "ghcr.io/example/indexer:1.9.4", `10.42.${n}.18`)] : []),
    ];
    w.machines.push({
      id, hostname, pairing_code: `${hex(3).toUpperCase()}-${hex(3).toUpperCase()}`, arch: "x86_64", kernel_version: "6.12-kiri", os_image: IMG, active_slot: slot, standby_image: IMG_PREV,
      cpu_cores: cores, mem_total_kib: gb * GB, mem_available_kib: Math.round(gb * GB * (1 - mem / 100)), lan_ip: lan, mesh_ip: `100.88.0.${10 + n}`, endpoint: `${lan}:51820`,
      wg_public_key: "sample", wg_listen_port: 51820, labels: { region, rack }, state: cluster ? "running" : "free", cluster, role, config_revision: 0, applied_fleet_rev: 27, desired_fleet_rev: 27,
      last_seen_epoch_secs: t, rollback_reason: null, uptime_secs: DAY * (9 + n) + n * 3411, load_avg: [cores * load / 100, cores * load / 104, cores * load / 111],
      wg_rx_bytes: 8.1e10 + n * 3e9, wg_tx_bytes: 6.4e10 + n * 2e9, wg_peers: 53, online: true, containers,
      workloads: [{ name: "kiri-cri", kind: "runtime", state: "running", detail: "CRI and Docker APIs ready" }, ...(cluster ? [{ name: role === "worker" ? "k3s-agent" : "k3s-server", kind: "kubernetes", state: "running", detail: "Node ready" }] : [])],
      recent_events: [{ epoch_secs: t - DAY * 9, summary: "Upgraded to v0.4.2-kiri", detail: "health check passed after 11 s" }, { epoch_secs: t - 7200 * n, summary: "Certificate renewed", detail: "new client certificate from the fleet CA" }],
    });
    const nic = (name: string, model: string, driver: string, up: boolean): Nic =>
      ({ name, mac: mac(), model, driver, speed: 25_000, state: up ? "up" : "down", up, rxBytes: up ? 4e11 + n * 1e9 : 0, txBytes: up ? 2e11 + n * 1e9 : 0 });
    const drive = (name: string, model: string, size: number, used: number, life: number, temp: number, mount: string): Drive =>
      ({ name, model, gb: size, readSectors: 9e9 + n * 1e7, writeSectors: 6e9 + n * 1e7, temp, life, mount, used });
    const i = (n - 1) % 6, net = [[118, 20.7], [94, 31], [146, 42], [412, 186], [38, 12], [64, 9]][i]!;
    const drives = [
      drive("nvme0n1", "Samsung PM9A3", 3840, disk, 97 - (n % 12), 36 + (n % 11), "/var/lib/kiri"),
      drive("nvme1n1", "Samsung PM9A3", 3840, Math.max(6, disk - 11), n === 8 ? 9 : 98 - (n % 10), 35 + (n % 9), "/srv/vms"),
      ...(n % 4 === 0 ? [drive("sda", "Micron 5400 PRO", 7680, n % 8 === 0 ? 44 : 27, 94, 33, "/srv/backup")] : []),
    ];
    w.hw[id] = {
      base: { load, mem }, load, mem, temp: [40, 38, 43, 49, 37, 39][i]!, watts: [286, 271, 312, 468, 164, 228][i]!, rx: net[0]! * 125_000, tx: net[1]! * 125_000,
      nics: [nic("eno1", "Intel E810-XXV", "ice", true), nic("eno2", "Intel E810-XXV", "ice", n % 7 !== 0), ...(n % 5 === 0 ? [] : [nic("ens3f0", "NVIDIA ConnectX-6 Lx", "mlx5_core", true), nic("ens3f1", "NVIDIA ConnectX-6 Lx", "mlx5_core", n % 4 !== 0)])],
      drives, io: Object.fromEntries(drives.map((d, k) => [d.name, [(74 - k * 30 + (n % 9) * 9) * 1e6, (31 - k * 8 + (n % 7) * 4) * 1e6]])),
      rtt: eu
        ? [{ name: "ctrl", ms: 0.4 + (n % 9) / 10 }, { name: "peer-1", ms: 0.3 + (n % 7) / 20, to: "100.88.0.16:51820" }, { name: "peer-2", ms: 0.6 + (n % 7) / 20, to: "100.88.0.17:51820" }, { name: "etcd", ms: 0.7 + (n % 9) / 10 }, { name: "gw", ms: 0.2 }]
        : [{ name: "ctrl", ms: 88 + (n % 5) / 2 }, { name: "peer-1", ms: 0.4, to: "100.88.0.18:51820" }, { name: "peer-2", ms: 89, to: "100.88.0.11:51820" }, { name: "etcd", ms: cluster ? 0.5 : null }, { name: "gw", ms: 0.3 }],
      cordoned: false, roots: slot === "B" ? { A: rootA, B: rootB } : { A: rootB, B: rootA }, acts: [], log: [], flip: false,
    };
  };

  const cp: string[] = [], wk: string[] = [];
  ([["km-7f21ac", "fra-cp-01", "a1", 34, 52, 41, "A"], ["km-91be04", "fra-cp-02", "a1", 28, 47, 38, "A"], ["km-c3d812", "fra-cp-03", "a2", 41, 58, 44, "B"], ["km-4b82e1", "fra-cp-04", "a2", 31, 49, 39, "A"], ["km-6d19f0", "fra-cp-05", "a3", 36, 54, 42, "B"]] as const)
    .forEach(([id, host, rack, l, m, d, slot], i) => { node(id, host, "eu-central-1", rack, 48, 256, l, m, d, "prod-eu", "control-plane", i + 1, slot); cp.push(id); });
  node("km-e05f77", "fra-metal-01", "eu-central-1", "a2", 64, 512, 63, 78, 62, "prod-eu", "worker", 6);
  node("km-2ab96d", "fra-metal-02", "eu-central-1", "a2", 96, 512, 54, 67, 48, "prod-eu", "worker", 7);
  wk.push("km-e05f77", "km-2ab96d");
  node("km-58c0e3", "iad-spare-01", "us-east-1", "c4", 64, 512, 17, 31, 24, null, null, 8);
  const racksEu = ["a1", "a2", "a3", "a4", "b1", "b2", "b3", "b4"], racksUs = ["c1", "c2", "c3", "c4"];
  for (let i = 3; i <= 48; i++) {
    const spare = i >= 45, us = i > 32, rack = us ? racksUs[i % 4]! : racksEu[i % 8]!, id = i === 4 ? "km-n04spec" : `km-n${String(i).padStart(2, "0")}${hex(3)}`;
    const host = spare ? `iad-spare-0${i - 43}` : `${us ? "iad" : "fra"}-metal-${String(i).padStart(2, "0")}`;
    node(id, host, us ? "us-east-1" : "eu-central-1", rack, [64, 96, 128, 64, 48][i % 5]!, [256, 512, 768, 512, 256][i % 5]!, spare ? 12 + (i % 14) : 24 + (i * 17) % 62, spare ? 22 + (i % 15) : 34 + (i * 13) % 52,
      22 + (i * 11) % 64, spare ? null : "prod-eu", spare ? null : "worker", i + 6, i % 3 === 0 ? "B" : "A");
    if (!spare) wk.push(id);
  }
  const rough = (i: number, state: MachineState, more: Partial<Machine> = {}): void => { const m = w.machines[i]; if (m) Object.assign(m, { state }, more); };
  rough(14, "rolled-back", { rollback_reason: "kubelet readiness probe timed out after 90 s", os_image: IMG_PREV, standby_image: IMG });
  rough(29, "offline", { online: false, last_seen_epoch_secs: t - 420 });
  rough(22, "rebooting");
  rough(37, "draining");
  w.clusters.push({
    name: "prod-eu", control_plane: cp, workers: wk, containers_enabled: true, k3s_enabled: true, k3s_version: "v1.31.4+k3s1", runtime_engine: "kiri", desired_image: IMG, rollback_timeout_secs: 90,
    created_epoch_secs: t - DAY * 120, has_kubeconfig: true, rollout: null,
  });
  w.etcd["prod-eu"] = ([[2520, "nightly", 164], [DAY + 2520, "nightly", 163], [9 * DAY + 1200, "before-upgrade", 162]] as const).map(([ago, n, mb]) => {
    const id = `prod-eu-${n}-${new Date((t - ago) * 1000).toISOString().slice(0, 10)}`;
    return { id, clusterId: "prod-eu", name: id, status: "available", detail: "", sizeBytes: mb * 1_048_576, sha256: hex(64), createdAt: t - ago };
  });

  const vm = (name: string, guestOs: string, machineId: string, vcpus: number, gb: number, diskGb: number, status: Vm["status"], net: number, snaps: [string, number, number][] = [], more: Partial<Vm> = {}): void => {
    const id = `vm_${hex(16)}`, at = t - DAY * (2 + w.vms.length);
    w.vms.push({
      id, name, machineId, guestOs, vcpus, memoryMb: gb * 1024, diskGb, ipAddress: `10.60.${net}.${20 + w.vms.length}`, status, statusDetail: "", createdAt: at - DAY * 30, updatedAt: at,
      imageUrl: null, isoUrl: null, sshPublicKey: null, hasCloudInitUserData: false, networkBridge: "br0", uefi: true, gpuPciBdf: null, isTemplate: false, templateId: null, ...more,
    });
    w.snaps[id] = snaps.map(([n, h, sgb]) => ({ id: `snap_${hex(16)}`, vmId: id, name: n, status: "ready", sizeMb: Math.round(sgb * 1024), createdAt: t - h * 3600 }));
    w.backups[id] = [];
  };
  const cloud = "https://cloud-images.example.internal";
  vm("postgres-primary", "Debian 13", "km-e05f77", 16, 64, 640, "running", 0, [["nightly", 9, 38.4], ["before-17.2-upgrade", 218, 36.1]], { imageUrl: `${cloud}/debian-13-genericcloud-amd64.qcow2`, sshPublicKey: "ssh-ed25519 AAAAC3SampleKey ops", hasCloudInitUserData: true });
  vm("ad-controller-01", "Windows Server 2025", "km-7f21ac", 4, 16, 160, "running", 8, [["nightly", 9, 14.2]]);
  vm("build-runner-01", "Ubuntu Server 24.04", "km-58c0e3", 16, 32, 320, "running", 0, [], { imageUrl: `${cloud}/ubuntu-24.04-server-cloudimg-amd64.img`, gpuPciBdf: "0000:82:00.0", sshPublicKey: "ssh-ed25519 AAAAC3SampleKey ops" });
  vm("vpn-gateway", "Alpine Linux 3.23", "km-2ab96d", 2, 2, 20, "running", 8, [["known-good", 640, 0.4]], { uefi: false });
  vm("finance-desktop-04", "Windows 11 Enterprise", "km-58c0e3", 4, 16, 160, "running", 8);
  vm("staging-db", "Rocky Linux 10", "km-c3d812", 8, 32, 320, "stopped", 0, [["before-restore-test", 51, 9.8]]);
  vm("legacy-erp", "Windows Server 2025", "km-91be04", 8, 32, 640, "running", 8, [["nightly", 9, 52.7]]);
  vm("ubuntu-golden", "Ubuntu Server 24.04", "km-2ab96d", 2, 4, 40, "stopped", 0, [], { isTemplate: true, imageUrl: `${cloud}/ubuntu-24.04-server-cloudimg-amd64.img`, ipAddress: "" });
  vm("debian-golden", "Debian 13", "km-e05f77", 2, 4, 40, "stopped", 0, [], { isTemplate: true, imageUrl: `${cloud}/debian-13-genericcloud-amd64.qcow2`, ipAddress: "" });
  for (const v of w.vms) {
    if (!["postgres-primary", "ad-controller-01", "vpn-gateway", "staging-db", "legacy-erp"].includes(v.name)) continue;
    w.backups[v.id] = [0, 1, 2].map((i) => ({
      id: `bk_${hex(16)}`, vmId: v.id, machineId: v.machineId, name: i === 2 ? "before-upgrade" : `nightly-${new Date((t - (9 + 24 * i) * 3600) * 1000).toISOString().slice(0, 10)}`, status: "ready",
      sizeMb: Math.round(v.diskGb * (112 + 4 * i)), sha256: hex(64), createdAt: t - (9 + 24 * i) * 3600, detail: "",
    }));
  }
  const erp = w.vms.find((v) => v.name === "legacy-erp");
  if (erp) w.backups[erp.id]!.unshift({ id: `bk_${hex(16)}`, vmId: erp.id, machineId: erp.machineId, name: "weekly", status: "failed", sizeMb: null, sha256: null, createdAt: t - 3 * 3600, detail: "the backup folder had less room than this VM needs" });

  const pend = (id: string, hostname: string, lan: string): void => {
    w.machines.push({
      id, hostname, pairing_code: `${hex(3).toUpperCase()}-${hex(3).toUpperCase()}`, arch: "x86_64", kernel_version: "6.12-kiri", os_image: IMG, active_slot: "A", standby_image: null, cpu_cores: 32,
      mem_total_kib: 256 * GB, mem_available_kib: 249 * GB, lan_ip: lan, mesh_ip: "", endpoint: null, wg_public_key: "sample", wg_listen_port: 51820, labels: { region: "us-east-1", rack: "c5" }, state: "pending",
      cluster: null, role: null, config_revision: 0, applied_fleet_rev: 0, desired_fleet_rev: 0, last_seen_epoch_secs: t, rollback_reason: null, workloads: [], recent_events: [], uptime_secs: 64,
      load_avg: [0.2, 0.1, 0], wg_rx_bytes: 0, wg_tx_bytes: 0, wg_peers: 0, online: true, containers: [],
    });
  };
  pend("km-a4417b", "iad-metal-49", "10.20.8.121");
  pend("km-d90c5e", "iad-metal-50", "10.20.8.122");

  const free = w.machines.filter((m) => m.state === "free");
  ([
    [0, "registry-mirror", "registry:2.8.3", "running", ["5000:5000/tcp"]], [0, "ci-runner-1", "ghcr.io/example/ci-runner:3.4.1", "running", []], [1, "ci-runner-2", "ghcr.io/example/ci-runner:3.4.1", "running", []],
    [1, "grafana", "grafana/grafana:11.4.0", "running", ["3000:3000/tcp"]], [2, "prometheus", "prom/prometheus:v3.1.0", "running", ["9090:9090/tcp"]], [2, "syslog-relay", "ghcr.io/example/syslog-relay:2.1.0", "restarting", ["514:514/udp"]],
    [3, "pg-backup", "ghcr.io/example/pg-backup:1.6.0", "exited", []], [3, "nightly-report", "ghcr.io/example/report:0.9.2", "exited", []], [4, "wg-exporter", "ghcr.io/example/wg-exporter:0.4.0", "running", ["9586:9586/tcp"]],
  ] as const).forEach(([i, name, image, state, ports]) => {
    const m = free[i % free.length];
    if (!m) return;
    m.containers.push({ id: hex(12), pod: "", name, namespace: "", image, state, ip: `10.88.0.${2 + m.containers.length}`, started_epoch_secs: t - 3600 * (7 + m.containers.length * 31) - Math.floor(rnd() * 3000) });
    w.config[m.id] = (w.config[m.id] ?? "") + `\n[workloads.containers.${name}]\nimage = "${image}"\nports = [${ports.map((p) => `"${p}"`).join(", ")}]\nrestart = "always"\n`;
  });
  for (const m of w.machines) {
    if (m.state === "pending") continue;
    const own = w.config[m.id] ?? "";
    w.config[m.id] = `schema = "kiri.node/v1"

[node]
hostname = "${m.hostname}"
image = "${m.os_image}"
rollback_timeout_secs = 90

[network.interfaces.br0]
dhcp = false
addresses = ["${m.lan_ip}/24"]
gateway = "${(m.lan_ip ?? "").replace(/\d+$/, "1")}"

[network.firewall]
enabled = true
default_input = "drop"
default_output = "accept"
allow_kiri_control = true

[[network.firewall.ingress]]
name = "ingress"
action = "accept"
protocol = "tcp"
port = 443
${m.cluster ? `
[[network.firewall.ingress]]
name = "kubernetes api"
action = "accept"
protocol = "tcp"
port = 6443
cidr = "100.88.0.0/16"
` : ""}
[observe.runtime_security]
enabled = true
mode = "enforce"
builtin_rules = true

[workloads.kubernetes]
enabled = ${!!m.cluster}
${own}`;
    w.revisions[m.id] = [];
  }

  const token = (label: string, rack: string, region: string, max: number, used: number, ago: number, left: number): JoinToken =>
    ({ id: `tok_${hex(8)}`, prefix: `kjt_${hex(6)}`, label, labels: { region, rack }, auto_approve: false, max_uses: max, used_count: used, created_epoch_secs: t - ago, expires_epoch_secs: t + left, revoked: false });
  w.tokens.push(token("Rack c5 bring-up", "c5", "us-east-1", 4, 2, 5400, 16_200), token("Rack a2 spare", "a2", "eu-central-1", 1, 1, DAY * 9, -DAY * 8));
  const user = (id: string, name: string, email: string, role: TeamUser["role"], ago: number): TeamUser => ({ id, name, email, role, token_prefix: `kfu_${hex(5)}`, created_epoch_secs: t - DAY * ago, revoked: false });
  w.users.push(user("usr_1", "Platform on-call", "oncall@example.com", "operator", 60), user("usr_2", "Auditor", "audit@example.com", "viewer", 30), user("usr_3", "Release bot", "", "operator", 12));

  const steady = w.machines.filter((m) => m.state === "running"), outage = steady.slice(20, 26), rolled = steady.slice(4, 8), rebooted = steady[30]!;
  const log = (ago: number, actor: string, action: string, target: string, detail: string): void => { w.audit.push({ epoch_secs: t - ago, actor, action, target, detail }); };
  log(64, "kiri-fleetd", "machine.join", "km-d90c5e", "iad-metal-50 booted and is waiting for approval");
  log(131, "kiri-fleetd", "machine.join", "km-a4417b", "iad-metal-49 booted and is waiting for approval");
  log(2520, "oncall", "etcd.snapshot", "prod-eu", "Took an etcd snapshot of prod-eu");
  log(5400, "oncall", "token.create", "Rack c5 bring-up", "Created join token Rack c5 bring-up for 4 machines");
  log(9 * 3600, "oncall", "vm.snapshot", "postgres-primary", "Took the nightly snapshot of postgres-primary");
  log(14 * 3600, "kiri-fleetd", "cert.rotate", "fra-metal-02", "Rotated the client certificate for fra-metal-02");
  log(26 * 3600, "oncall", "cluster.kubeconfig", "prod-eu", "Exported the kubeconfig for prod-eu");
  log(51 * 3600, "oncall", "vm.stop", "staging-db", "Stopped staging-db");
  log(4 * DAY + 5 * 3600, "oncall", "machine.reboot", rebooted.id, `Rebooted ${rebooted.hostname} for a firmware update`);
  log(9 * DAY, "kiri-fleetd", "rollout.complete", "prod-eu", `Finished upgrading prod-eu to v0.4.2-kiri on ${cp.length + wk.length - 1} nodes; one rolled back`);
  log(9 * DAY + 900, "oncall", "rollout.start", "prod-eu", "Started upgrading prod-eu to v0.4.2-kiri");
  log(12 * DAY, "oncall", "machine.approve", "iad-spare-02", "Approved iad-spare-02 after checking its pairing code");
  log(17 * DAY + 7200, "kiri-fleetd", "machine.offline", outage[0]!.id, `${outage.length} nodes stopped reporting for 12 hours`);

  const alert = (ago: number, id: string, rule: string, severity: SecAlert["severity"], action: string, syscall: string, comm: string, cmdline: string, target: string | null, detail: string, acknowledged = false): void => {
    const m = w.machines.find((x) => x.id === id);
    if (!m) return;
    w.alerts.push({ id: `alrt-${hex(6)}`, epoch_secs: t - ago, machine_id: id, hostname: m.hostname, rule_id: rule, severity, action, syscall, pid: 1000 + Math.floor(rnd() * 40_000), ppid: 1, uid: 1000, comm, exe: `/usr/bin/${comm}`, cmdline, container_id: hex(12), target_path: target, detail, acknowledged });
  };
  alert(840, "km-n04spec", "KIRI-SEC-001", "critical", "blocked", "execve", "sh", "sh -i", null, "interactive shell 'sh' spawned inside a container");
  alert(910, "km-n04spec", "KIRI-SEC-006", "medium", "blocked", "connect", "sh", "sh -i", null, "outbound tcp connection to high-risk C2/mining port 203.0.113.40:4444");
  alert(7300, "km-2ab96d", "KIRI-SEC-004", "high", "alerted", "ptrace", "gdb", "gdb -p 812", "/proc/812/mem", "ptrace debugger attached to a monitored process");
  alert(93_000, "km-7f21ac", "KIRI-SEC-003", "critical", "killed", "finit_module", "insmod", "insmod probe.ko", "/tmp/probe.ko", "kernel module utility 'insmod' executed by non-PID1 process", true);
  alert(3 * DAY, "km-e05f77", "KIRI-SEC-007", "high", "alerted", "setuid", "fio", "fio --name=bench", null, "container process 'fio' holds privileged effective capabilities: CAP_SYS_ADMIN", true);

  w.certs = [
    makeCert(w, "cert-ca-root", "kiri-fleet-root-ca", "ca", null, 120, 1705, w.ca), makeCert(w, "cert-cp-server", "kiri-fleetd-control-plane", "control_plane", null, 21, 69),
    ...w.machines.filter((m) => m.state !== "pending").map((m, i) => makeCert(w, `cert-node-${m.id}`, m.hostname, "node", m.id, 80 - i % 70, 10 + i % 80)),
  ];
  const renewed = w.certs.find((c) => c.machineId === "km-2ab96d");
  if (renewed) renewed.rotatedAt = t - 14 * 3600;

  /* A month of samples: four a day from every node, then every ten minutes for the last day and every minute for the last six hours. */
  const nodes = w.machines.filter((m) => w.hw[m.id]);
  const sample = (at: number, dt: number, sway: (m: Machine) => number, skip: (m: Machine) => boolean): void => nodes.forEach((m) => {
    const h = w.hw[m.id]!, busyness = dt * Math.max(0.15, 0.8 + Math.sin(at / 9000 + m.cpu_cores) * 0.2 + (rnd() - 0.5) * 0.3);
    m.wg_rx_bytes += Math.round(h.rx * busyness);
    m.wg_tx_bytes += Math.round(h.tx * busyness);
    if (!skip(m)) w.history.push(makePoint(w, m, at, sway(m)));
  });
  const week = (at: number): number => { const d = new Date(at * 1000).getDay(); return d === 0 || d === 6 ? -9 : 0; };
  for (let k = 119; k > 4; k--) {
    const at = t - k * 21_600;
    sample(at, 21_600, () => week(at) + Math.sin(k / 9) * 4 - k / 24 + (rnd() - 0.5) * 9, (m) => ((k === 69 || k === 70) && outage.includes(m)) || (k === 37 && rolled.includes(m)) || (k === 17 && m === rebooted));
  }
  for (let at = t - DAY, dt = 600; at <= t; at += dt) {
    dt = at >= t - 21_600 ? 60 : 600;
    sample(at, dt, (m) => week(at) + Math.sin(at / DAY * 2 * Math.PI) * 5 + Math.sin(at / 1700 + m.cpu_cores) * 2.5 + (rnd() - 0.5) * 3, (m) => m.state === "offline" && at > m.last_seen_epoch_secs);
  }
  return w;
}
