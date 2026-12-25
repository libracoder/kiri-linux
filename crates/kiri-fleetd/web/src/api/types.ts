/* Shapes served by kiri-fleetd. Fleet records are snake_case; console records (telemetry, VMs, certificates, logs, config) are camelCase. */

export type Role = "viewer" | "operator" | "admin";
export interface Whoami { name: string; role: Role }
export interface Capabilities { edition: string; version: string; modules: string[] }

export interface FleetOverview {
  fleet_name: string;
  controller_url: string;
  ca_fingerprint: string;
  mesh_cidr: string;
  total_machines: number;
  pending_machines: number;
  free_machines: number;
  cluster_machines: number;
  rolled_back_machines: number;
  offline_machines: number;
  total_clusters: number;
  active_rollouts: number;
  paused_rollouts: number;
  latest_image: string;
}

export type MachineState =
  | "pending" | "free" | "running" | "upgrading" | "rebooting" | "draining" | "rolled-back" | "revoked" | "offline";
export type NodeRole = "control-plane" | "worker";

export interface ContainerInfo {
  id: string;
  pod?: string | null;
  name: string;
  namespace?: string | null;
  image: string;
  state: string;
  ip?: string | null;
  started_epoch_secs?: number | null;
}
export interface Workload { name: string; kind: string; state: string; detail: string }
export interface MachineEvent { epoch_secs: number; summary: string; detail: string }

export interface Machine {
  id: string;
  hostname: string;
  pairing_code: string;
  arch: string;
  kernel_version: string;
  os_image: string;
  active_slot: string;
  standby_image: string | null;
  cpu_cores: number;
  mem_total_kib: number;
  mem_available_kib: number;
  lan_ip: string | null;
  mesh_ip: string;
  endpoint: string | null;
  wg_public_key: string;
  wg_listen_port: number;
  labels: Record<string, string>;
  state: MachineState;
  cluster: string | null;
  role: NodeRole | null;
  config_revision: number;
  applied_fleet_rev: number;
  desired_fleet_rev: number;
  last_seen_epoch_secs: number;
  rollback_reason: string | null;
  workloads: Workload[];
  recent_events: MachineEvent[];
  uptime_secs: number;
  load_avg: number[];
  wg_rx_bytes: number;
  wg_tx_bytes: number;
  wg_peers: number;
  online: boolean;
  containers: ContainerInfo[];
}

export type RolloutNodeStatus = "waiting" | "staging" | "verifying" | "done" | "rolled-back";
export interface RolloutNode { machine_id: string; hostname: string; role: NodeRole; status: RolloutNodeStatus; detail: string }
export interface Rollout {
  from_image: string;
  target_image: string;
  started_by: string;
  started_epoch_secs: number;
  status: "running" | "paused" | "completed" | "aborted";
  pause_reason: string | null;
  nodes: RolloutNode[];
}
export interface Cluster {
  name: string;
  control_plane: string[];
  workers: string[];
  containers_enabled: boolean;
  k3s_enabled: boolean;
  k3s_version: string;
  runtime_engine: string;
  desired_image: string;
  rollback_timeout_secs: number;
  created_epoch_secs: number;
  has_kubeconfig: boolean;
  rollout: Rollout | null;
}
export interface CreateClusterRequest {
  name: string;
  control_plane: string[];
  workers: string[];
  containers_enabled: boolean;
  k3s_enabled: boolean;
  k3s_version: string;
  rollback_timeout_secs: number;
  runtime_engine: string;
  ha_enabled: boolean;
}

export interface JoinToken {
  id: string;
  prefix: string;
  label: string;
  labels: Record<string, string>;
  auto_approve: boolean;
  max_uses: number;
  used_count: number;
  created_epoch_secs: number;
  expires_epoch_secs: number;
  revoked: boolean;
}
export interface MintTokenRequest { label: string; labels: Record<string, string>; ttl_secs: number; max_uses: number; auto_approve: boolean }
export interface MintedToken { token: string; summary: JoinToken; ca_fingerprint: string; controller_url: string; kernel_cmdline: string }

export interface TeamUser {
  id: string;
  name: string;
  email: string;
  role: Role;
  token_prefix: string;
  created_epoch_secs: number;
  revoked: boolean;
}
export interface AuditEvent { epoch_secs: number; actor: string; action: string; target: string; detail: string }

/* Telemetry */
/* A field the node cannot read is null. Speed is in Mbps; byte and sector figures are running counters. */
export interface Nic {
  name: string;
  mac: string | null;
  model: string | null;
  driver: string | null;
  speed: number | null;
  state: string | null;
  up: boolean | null;
  rxBytes: number | null;
  txBytes: number | null;
}
export interface Drive {
  name: string;
  model: string | null;
  gb: number | null;
  readSectors: number | null;
  writeSectors: number | null;
  temp: number | null;
  life: number | null;
  mount: string | null;
  used: number | null;
}
export interface RttProbe { name: string; to?: string | null; ms: number | null }
export interface HealthDay {
  dayUtc: string;
  samples: number;
  cpuAvgPct: number | null;
  memAvgPct: number | null;
  diskAvgPct: number | null;
  okSamples: number;
  warnSamples: number;
  critSamples: number;
}
export type CommandStatus = "queued" | "running" | "completed" | "failed" | string;
export interface NodeCommand {
  id: string;
  machineId: string;
  action: string;
  status: CommandStatus;
  actor: string;
  createdAt: number;
  detail: string;
  finishedAt: number | null;
}
export interface Telemetry {
  machineId: string;
  cpuPct: number | null;
  memUsedMb: number;
  memTotalMb: number;
  diskUsedGb: number | null;
  diskTotalGb: number | null;
  slotActive: string;
  slotStaged: string | null;
  rootfsSha256: string;
  kernelVersion: string;
  tpmStatus: string;
  nics: Nic[];
  drives: Drive[];
  cpuTempC: number | null;
  powerWatts: number | null;
  rttProbes: RttProbe[];
  diskUsedPct: number | null;
  healthHistory: HealthDay[];
  diskHistory: { dayUtc: string; diskUsedPct: number }[];
  cordoned: boolean;
  updatedAt: number;
  actions: NodeCommand[];
}

/* Virtual machines */
export type VmStatus =
  | "queued" | "starting" | "running" | "stopping" | "stopped" | "rebooting" | "resizing" | "cloning" | "restoring" | "deleting" | "failed";
export interface Vm {
  id: string;
  name: string;
  machineId: string;
  guestOs: string;
  vcpus: number;
  memoryMb: number;
  diskGb: number;
  ipAddress: string;
  status: VmStatus;
  statusDetail: string;
  createdAt: number;
  updatedAt: number;
  imageUrl: string | null;
  isoUrl: string | null;
  sshPublicKey: string | null;
  hasCloudInitUserData: boolean;
  networkBridge: string | null;
  uefi: boolean;
  gpuPciBdf: string | null;
  isTemplate: boolean;
  templateId: string | null;
}
export interface CreateVmRequest {
  name: string;
  machineId: string;
  guestOs: string;
  vcpus: number;
  memoryMb: number;
  diskGb: number;
  ipAddress?: string;
  imageUrl?: string;
  isoUrl?: string;
  sshPublicKey?: string;
  cloudInitUserData?: string;
  networkBridge?: string;
  uefi?: boolean;
  gpuPciBdf?: string;
  isTemplate?: boolean;
}
export interface PatchVmRequest {
  vcpus?: number;
  memoryMb?: number;
  diskGb?: number;
  isoUrl?: string | null;
  networkBridge?: string | null;
  gpuPciBdf?: string | null;
  uefi?: boolean;
  isTemplate?: boolean;
}
export interface VmSnapshot { id: string; vmId: string; name: string; status: string; sizeMb: number | null; createdAt: number }
export interface VmBackup {
  id: string;
  vmId: string;
  machineId: string;
  name: string;
  status: "queued" | "ready" | "deleting" | "failed" | string;
  sizeMb: number | null;
  sha256: string | null;
  createdAt: number;
  detail: string;
}
export interface ConsoleTicket { ticket: string; vmId: string; url: string; expiresAt: number; singleUse: boolean }

export interface Certificate {
  id: string;
  subject: string;
  kind: "ca" | "control_plane" | "node";
  machineId: string | null;
  fingerprintSha256: string;
  notBefore: number | null;
  notAfter: number | null;
  rotatedAt: number | null;
  status: string;
  detail: string;
  rotatable: boolean;
}

export interface EtcdSnapshot {
  id: string;
  clusterId: string;
  name: string;
  status: string;
  detail: string;
  sizeBytes: number | null;
  sha256: string | null;
  createdAt: number;
}

export interface LogLine { id: number; machineId: string; unit: string; level: string; message: string; ts: number }
export interface ConfigRevision { id: number; revision: number; configYaml: string; fleetRev?: number; actor: string; createdAt: number }
export interface NodeConfig {
  machineId: string;
  revision: number;
  configYaml: string;
  delivery: "none" | "queued" | "applied";
  desiredFleetRev: number;
  appliedFleetRev: number;
  revisions: ConfigRevision[];
}
export interface ConfigDiff { valid: boolean; warnings: string[]; diffLines: { kind: "ctx" | "add" | "del"; line: string }[] }
export interface ConfigPushed { machineId: string; revision: number; status: string; warnings: string[] }
export interface KiriConfig { hostname: string; addr: string; kiri_config_toml: string; ca_cert_pem: string; client_cert_pem: string; client_key_pem: string }

export interface BootProfileRequest {
  token: string;
  hostname?: string;
  staticIp?: string;
  gateway?: string;
  vlanId?: number;
  installDisk?: string;
  arch?: string;
}
export interface BootProfile { ipxeScript: string; kernelCmdline: string; userDataToml: string; netbootBase: string; warnings: string[] }

/* Observability */
export interface ObsOverview {
  total_machines: number;
  ebpf_active_machines: number;
  enforcing_machines: number;
  active_flows: number;
  dropped_packets: number;
  total_gpus: number;
  total_gpu_power_watts: number;
  avg_gpu_temp_celsius: number | null;
  total_vram_used_mib: number;
  total_vram_total_mib: number;
  open_alerts: number;
  critical_alerts: number;
  high_alerts: number;
  total_blocked_anomalies: number;
  total_audit_entries: number;
}
export interface MetricPoint {
  machine_id: string;
  hostname: string;
  epoch_secs: number;
  load_1m: number;
  load_5m: number;
  load_15m: number;
  mem_total_kib: number;
  mem_used_kib: number;
  mem_available_kib: number;
  rx_bytes: number;
  tx_bytes: number;
  active_flows: number;
  dropped_packets: number;
  running_containers: number;
  uptime_secs: number;
  ebpf_active: boolean;
  sec_enforced_blocks?: number;
}
export interface Flow {
  machine_id: string;
  hostname: string;
  src_ip: string;
  src_port: number;
  dst_ip: string;
  dst_port: number;
  proto: string;
  direction: string;
  packets: number;
  bytes: number;
  dropped_packets: number;
  pid: number | null;
  process_name: string | null;
  container_id: string | null;
  verdict: string;
  last_seen_epoch_secs: number;
}
export interface FlowAnswer { edges?: unknown[]; flows: Flow[]; total_packets: number; total_bytes: number; total_dropped: number }
export type Severity = "critical" | "high" | "medium" | "low" | "info";
export interface SecAlert {
  id: string;
  epoch_secs: number;
  machine_id: string;
  hostname: string;
  rule_id: string;
  severity: Severity;
  action: string;
  syscall: string;
  pid: number;
  ppid: number;
  uid: number;
  comm: string;
  exe: string;
  cmdline: string;
  container_id: string | null;
  target_path: string | null;
  detail: string;
  acknowledged: boolean;
}
export interface AlertAnswer { alerts: SecAlert[]; total_open: number; total_blocked: number }
export interface Gpu {
  epoch_secs: number;
  machine_id: string;
  hostname: string;
  bdf: string;
  vendor: string;
  model: string;
  driver: string;
  temp_celsius: number | null;
  fan_pct: number | null;
  power_watts: number | null;
  power_limit_watts: number | null;
  vram_used_mib: number | null;
  vram_total_mib: number | null;
  utilization_pct: number | null;
}
export interface GpuAnswer { gpus: Gpu[]; history?: Gpu[] }
export interface StreamEntry {
  id?: string;
  epoch_secs: number;
  source: string;
  severity: Severity;
  actor: string;
  action: string;
  target: string;
  machine_id?: string | null;
  hostname?: string | null;
  detail: string;
}
export interface StreamAnswer { entries: StreamEntry[]; total_matched: number }
