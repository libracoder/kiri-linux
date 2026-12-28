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

/* ---- Kiri Stacks: field names are those of crates/kiri-fleetd/src/stacks.rs, kiri-stacks-core and kiri-stacks-proto ---- */
export type StackStatus = "steady" | "rolling-out" | "paused" | "rolled-back" | "failed";
export type TaskState = "assigned" | "starting" | "running" | "draining" | "stopped" | "failed" | "lost";
export type TaskHealth = "unknown" | "healthy" | "unhealthy";
export type GpuVendor = "nvidia" | "amd" | "intel";
export interface StackSummary {
  name: string;
  active_revision: number;
  latest_revision: number;
  rolling_revision: number | null;
  status: StackStatus;
  services_count: number;
  running_tasks: number;
  desired_replicas: number;
  domains: string[];
}
export interface StacksListResponse { stacks: StackSummary[]; route_generation: number; acked_route_generation: number; nodes_count: number; epoch: number }

export interface DomainSpec { host: string; port: number; tls: "auto" | "off"; proxy_protocol: boolean }
export interface VolumeMount { volume: string; target: string; read_only: boolean }
export type HealthProbe = { kind: "http"; path: string; port: number } | { kind: "tcp"; port: number } | { kind: "exec"; command: string[] };
export interface HealthcheckSpec { probe: HealthProbe; interval_secs: number; timeout_secs: number; retries: number; start_period_secs: number }
export interface GpuRequirement { vendor: GpuVendor; model: string | null; min_vram_mib: number | null; count: number }
export interface ServiceSpec {
  image: string;
  entrypoint: string[];
  command: string[];
  env: Record<string, string>;
  expose: number[];
  secrets: string[];
  volumes: VolumeMount[];
  tmpfs: string[];
  extra_hosts: string[];
  labels: Record<string, string>;
  replicas: number;
  domains: DomainSpec[];
  healthcheck: HealthcheckSpec | null;
  gpu: GpuRequirement | null;
  placement: { node: string | null; labels: Record<string, string>; spread: { by: "node" } | { by: "label"; key: string } | null };
  scale: { min: number; max: number } | null;
  schedule: { cron: string; concurrency: "forbid" | "replace" } | null;
  update: { order: "start-first" | "stop-first"; parallelism: number; monitor_secs: number; drain_timeout_secs: number; failure_action: "rollback" | "pause" };
  resources: { cpu_millicores: number | null; memory_mib: number | null; cpu_limit_millicores: number | null; memory_limit_mib: number | null };
  arch: string | null;
}
export interface StackSpec { name: string; services: Record<string, ServiceSpec>; volumes: string[]; secrets: string[] }
/** The digest is an empty string for a viewer. */
export interface SecretRef { name: string; version: number; digest: string }
export interface StackRecord {
  name: string;
  active_revision: number;
  previous_revision: number | null;
  rolling_revision: number | null;
  status: StackStatus;
  pending_route_generation: number | null;
  monitoring_until_ms: number | null;
  rollout_started_at_ms: number | null;
  revisions: Record<string, StackSpec>;
  revision_secrets: Record<string, Record<string, SecretRef>>;
  service_replica_overrides: Record<string, number>;
  previous_replica_overrides: Record<string, number>;
  rolling_replica_overrides: Record<string, number>;
}
export interface TaskRecord {
  task_id: string;
  attempt_id: string;
  stack: string;
  service: string;
  revision: number;
  machine_id: string;
  generation: number;
  cpu_millicores: number;
  memory_mib: number;
  gpu_physical_ids: string[];
  gpu_cdi_ids: string[];
  writable_volumes: string[];
  pinned_secrets: SecretRef[];
  stateful: boolean;
  scheduled_run: boolean;
  created_at_ms: number;
  last_progress_at_ms: number;
  state: TaskState;
  health: TaskHealth;
  mesh_ip: string | null;
  stop_requested: boolean;
  stop_pending_drain: boolean;
  fenced: boolean;
}
export type StackEventKind =
  | "deploy-started" | "routes-published" | "deploy-completed" | "deploy-failed" | "auto-rollback" | "rollout-paused" | "manual-rollback" | "service-scaled" | "task-replaced"
  | "scheduled-run-started" | "node-fenced" | "stack-removed";
export interface DeploymentEvent { timestamp_ms: number; stack: string; service: string | null; revision: number; kind: StackEventKind; message: string; exit_code: number | null; last_logs: string[] }
export interface RouteBackend { task_id: string; machine_id: string; address: string; port: number }
export interface PublishedRoute { stack: string; service: string; domain: DomainSpec; backends: RouteBackend[] }
export interface PublishedRouteTable { generation: number; acked_generation: number; routes: PublishedRoute[] }
export interface StackDetailResponse { stack: StackRecord; active_spec: StackSpec | null; rolling_spec: StackSpec | null; tasks: TaskRecord[]; events: DeploymentEvent[]; routes: PublishedRouteTable }

export interface ComposeInput { compose_yaml?: string; stack_name?: string; env?: Record<string, string>; profiles?: string[]; spec?: StackSpec }
export interface StackDeployRequest extends ComposeInput { expected_revision?: number; idempotency_key?: string }
export interface Diagnostic { severity: "info" | "warning" | "error"; path: string; code: string; message: string; hint: string | null }
export interface SecretCandidate { service: string; env_key: string; suggested_secret: string }
export type ServicePlanAction = "create" | "update" | "scale" | "noop" | "remove";
export interface StackPlan { stack: string; current_revision: number; next_revision: number; services: Record<string, ServicePlanAction> }
export interface StackDeployResponse { stack: StackRecord; tasks: TaskRecord[]; diagnostics: Diagnostic[]; secret_candidates: SecretCandidate[]; effects_count: number }
export interface StackPlanResponse { deployable: boolean; spec: StackSpec | null; plan: StackPlan | null; diagnostics: Diagnostic[]; secret_candidates: SecretCandidate[] }
export interface StackMigrateResponse { deployable: boolean; spec: StackSpec | null; rendered_yaml: string | null; diagnostics: Diagnostic[]; secret_candidates: SecretCandidate[] }
export interface StackScaleRequest { service: string; replicas: number; idempotency_key?: string }
export interface StackRollbackRequest { target_revision?: number; idempotency_key?: string }
export interface StackActionResponse { ok: boolean; stack: StackRecord | null; effects_count: number }

/** What the controller says about a secret. The value itself is never sent back, and a viewer gets no digest. */
export interface SecretMetadata { name: string; digest?: string; version: number; byte_len: number; updated_at_ms: number }
export interface GpuDevice { physical_id: string; cdi_id: string; vendor: GpuVendor; model: string; vram_mib: number | null; hooks_free: boolean; vfio_bound: boolean }
export interface NodeInfo {
  machine_id: string;
  approved: boolean;
  cordoned: boolean;
  healthy: boolean;
  lease_expires_at_ms: number;
  arch: string;
  labels: Record<string, string>;
  cpu_millicores_total: number;
  memory_mib_total: number;
  gpus: GpuDevice[];
}
