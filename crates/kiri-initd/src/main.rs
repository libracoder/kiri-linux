//! `kiri-initd`: Rust PID 1 / node daemon for Kiri Linux.
//!
//! Supervises declarative workloads (OCI containers, KVM VMs via `kiri-vmm`, optional Kubernetes),
//! enforces A/B rootfs rollback on lost connectivity, and serves `kiri-node-proto`.

mod ab;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod cdi;
mod cgroup;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod console;
mod container;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod dhcp;
mod ebpf;
mod firewall;
mod fleet;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod hw;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod installer;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod installer_web;
mod k3s;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod luks;
mod netlink;
mod observe;
mod oci;
mod pid1;
mod seccomp;
mod services;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod hive_runtime;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod storage;
mod telemetry;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod verity;
mod vm;
mod x25519;

use ab::AbManager;
use container::ContainerManager;
use k3s::K3sManager;
use kiri_node_config::NodeConfig;
use kiri_node_proto::{BootState, ClientRole, NodeStatus, Request, Response, Slot, WorkloadStatus, rbac, read_frame, tls, write_frame};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const OS_VERSION_PATH: &str = "/etc/kiri/os-version";
const OS_RELEASE_PATH: &str = "/etc/os-release";
const DEFAULT_OS_VERSION: &str = "Kiri Linux 0.2.0";

fn now_epoch_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Parses `PRETTY_NAME` from `/etc/os-release` so `--host` mode reports the underlying Linux
/// distribution (for example `Ubuntu 24.04.1 LTS (host)`) instead of a Kiri OS image string.
fn parse_os_release_pretty_name(raw: &str) -> Option<String> {
    for line in raw.lines() {
        let trimmed = line.trim();
        let Some(val) = trimmed.strip_prefix("PRETTY_NAME=") else {
            continue;
        };
        let unquoted = val
            .trim()
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| val.trim().strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
            .unwrap_or(val.trim())
            .trim();
        if !unquoted.is_empty() {
            return Some(format!("{unquoted} (host)"));
        }
    }
    None
}

fn resolve_host_os_version(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok().and_then(|raw| parse_os_release_pretty_name(&raw))
}

/// Reads the running OS version baked into the booted initramfs/rootfs (`/etc/kiri/os-version`),
/// falling back to the compile-time `KIRI_OS_VERSION` environment variable if set.
fn resolve_booted_os_version(path: &Path) -> Option<String> {
    if let Ok(raw) = fs::read_to_string(path) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    option_env!("KIRI_OS_VERSION")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

#[derive(Debug, Clone)]
pub struct BreakGlassSession {
    pub expires_at: Instant,
    pub reason: String,
}

#[derive(Debug)]
pub struct NodeEngine {
    pub config: NodeConfig,
    pub previous_config: Option<NodeConfig>,
    pub revision: u64,
    pub active_slot: Slot,
    pub boot_state: BootState,
    trial_deadline: Option<Instant>,
    pub store_root: PathBuf,
    pub state_dir: Option<PathBuf>,
    pub state_disk_mounted: bool,
    pub host_mode: bool,
    pub host_mesh_port: Option<u16>,
    pub execute_workloads: bool,
    pub containers: ContainerManager,
    pub k3s: K3sManager,
    pub ab: Option<AbManager>,
    pub break_glass_sessions: BTreeMap<String, BreakGlassSession>,
    pub live_tls: Option<Arc<tls::LiveServerTls>>,
    pub pki_persist_dir: Option<PathBuf>,
    pub os_version_path: PathBuf,
}

impl NodeEngine {
    pub fn new(config: NodeConfig) -> Self {
        let store_root = PathBuf::from("/tmp/kiri");
        let mut containers = ContainerManager::new(store_root.clone());
        containers.set_registries(&config.workloads.registries);
        containers.reconcile(&config.workloads.containers, false);
        let mut k3s = K3sManager::new(store_root.clone(), config.node.hostname.clone());
        k3s.reconcile_runtime_and_k3s(
            &config.workloads.runtime,
            &config.workloads.kubernetes,
            &config.node.hostname,
            false,
        );
        Self {
            config,
            previous_config: None,
            revision: 1,
            active_slot: Slot::A,
            boot_state: BootState::Committed,
            trial_deadline: None,
            store_root,
            state_dir: None,
            state_disk_mounted: false,
            host_mode: false,
            host_mesh_port: None,
            execute_workloads: false,
            containers,
            k3s,
            ab: None,
            break_glass_sessions: BTreeMap::new(),
            live_tls: None,
            pki_persist_dir: None,
            os_version_path: PathBuf::from(OS_VERSION_PATH),
        }
    }

    fn effective_mesh_port(&self, fallback: u16) -> u16 {
        if self.host_mode {
            self.host_mesh_port.unwrap_or(fallback)
        } else {
            fallback
        }
    }

    /// Normalizes a desired config in `--host` mode so host OS image, Fleet enrollment
    /// (`[fleet]` controller/CA/token/labels/endpoint), and host `mesh_port` (e.g. `51821`)
    /// are never wiped out when an operator or Fleet Console pushes a partial config without
    /// `[fleet]` or with default `mesh_port = 51820`.
    fn normalize_host_desired(&self, desired: &mut NodeConfig) {
        if !self.host_mode {
            return;
        }
        desired.node.image = self.config.node.image.clone();
        if desired.fleet.controller.is_none() {
            desired.fleet = self.config.fleet.clone();
        } else {
            if desired.fleet.ca_fingerprint.is_none() {
                desired.fleet.ca_fingerprint = self.config.fleet.ca_fingerprint.clone();
            }
            if desired.fleet.join_token.is_none() {
                desired.fleet.join_token = self.config.fleet.join_token.clone();
            }
            if desired.fleet.endpoint.is_none() {
                desired.fleet.endpoint = self.config.fleet.endpoint.clone();
            }
            if desired.fleet.labels.is_empty() && !self.config.fleet.labels.is_empty() {
                desired.fleet.labels = self.config.fleet.labels.clone();
            }
        }
        desired.fleet.mesh_port = self.effective_mesh_port(desired.fleet.mesh_port);
    }

    pub fn with_runtime(mut self, store_root: PathBuf, state_dir: Option<PathBuf>, boot_dir: PathBuf, disk_mounted: bool, execute: bool) -> Self {
        self.store_root = store_root.clone();
        self.state_dir = state_dir;
        self.state_disk_mounted = disk_mounted;
        self.execute_workloads = execute;
        self.containers = ContainerManager::new(store_root.clone());
        self.k3s = K3sManager::new(store_root, self.config.node.hostname.clone());
        self.k3s.host_mode = self.host_mode;
        if self.host_mode {
            // In `--host` mode (existing Linux distro), OS lifecycle and A/B trials are not managed
            // by kiri-initd; always report the live host distro from `/etc/os-release`.
            if let Some(os_ver) = resolve_host_os_version(Path::new(OS_RELEASE_PATH)) {
                self.config.node.image = os_ver;
            }
            self.boot_state = BootState::Committed;
            self.trial_deadline = None;
            self.ab = None;
        } else {
            // Load persistent A/B boot metadata, evaluate trial-boot watchdog, and mount active read-only slot.
            let booted_os = resolve_booted_os_version(&self.os_version_path);
            let default_img = booted_os
                .as_deref()
                .or_else(|| {
                    let img = self.config.node.image.trim();
                    if img.is_empty() { None } else { Some(img) }
                })
                .unwrap_or(DEFAULT_OS_VERSION);
            let mut ab = AbManager::load_or_init(boot_dir, default_img);
            let rolled_back = ab.on_boot();
            self.active_slot = ab.active_slot();
            if let Some(os_ver) = booted_os {
                self.config.node.image = os_ver;
            } else if !ab.active_image().is_empty() {
                self.config.node.image = ab.active_image().to_string();
            }
            if ab.is_trial() {
                let staged = ab.active_image().to_string();
                let timeout = self.config.node.rollback_timeout_secs;
                self.arm_trial(staged, timeout);
            } else {
                self.boot_state = BootState::Committed;
                self.trial_deadline = None;
            }
            if rolled_back {
                self.append_audit(&format!("AB_BOOT_ROLLBACK slot={:?} image={:?}", self.active_slot, self.config.node.image));
            }
            self.ab = Some(ab);
        }
        // Mark workloads configured immediately; actual pulls/starts run asynchronously after listeners bind.
        self.containers.set_registries(&self.config.workloads.registries);
        self.containers.reconcile(&self.config.workloads.containers, false);
        self.k3s.reconcile_runtime_and_k3s(
            &self.config.workloads.runtime,
            &self.config.workloads.kubernetes,
            &self.config.node.hostname,
            false,
        );
        self
    }

    /// Returns the running OS image string. In `--host` mode, reads `/etc/os-release` live so
    /// host distro upgrades are always reflected; otherwise prefers `/etc/kiri/os-version`,
    /// then compile-time `KIRI_OS_VERSION`, then node config, and finally `DEFAULT_OS_VERSION`.
    pub fn active_image(&self) -> String {
        if self.host_mode {
            if let Some(host_os) = resolve_host_os_version(Path::new(OS_RELEASE_PATH)) {
                return host_os;
            }
            if !self.config.node.image.trim().is_empty() && self.config.node.image.trim() != "host-linux" {
                return self.config.node.image.clone();
            }
            return "Linux (host)".to_string();
        }
        if let Some(os_ver) = resolve_booted_os_version(&self.os_version_path) {
            return os_ver;
        }
        if !self.config.node.image.trim().is_empty() {
            return self.config.node.image.clone();
        }
        DEFAULT_OS_VERSION.to_string()
    }

    pub(crate) fn append_audit(&self, entry: &str) {
        let audit_dir = self.store_root.join("audit");
        let _ = fs::create_dir_all(&audit_dir);
        let path = audit_dir.join("break-glass.log");
        if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(f, "[{}] {entry}", now_epoch_secs());
            let _ = f.sync_all();
        }
    }

    fn read_audit(&self, tail: usize) -> Vec<String> {
        let path = self.store_root.join("audit").join("break-glass.log");
        let Ok(raw) = fs::read_to_string(path) else {
            return Vec::new();
        };
        let lines: Vec<String> = raw.lines().map(|l| l.to_string()).collect();
        let start = lines.len().saturating_sub(tail.max(1));
        lines[start..].to_vec()
    }

    fn persist_config(&self) {
        let Some(dir) = &self.state_dir else { return };
        if fs::create_dir_all(dir).is_err() {
            return;
        }
        if let Ok(toml_str) = self.config.to_toml_string() {
            let tmp = dir.join("node.toml.tmp");
            let dst = dir.join("node.toml");
            if let Ok(mut f) = fs::File::create(&tmp)
                && f.write_all(toml_str.as_bytes()).is_ok()
                && f.sync_all().is_ok()
            {
                drop(f);
                let _ = fs::rename(&tmp, &dst);
                if let Ok(d) = fs::File::open(dir) {
                    let _ = d.sync_all();
                }
            }
        }
        let rev_tmp = dir.join("revision.tmp");
        let rev_dst = dir.join("revision");
        if let Ok(mut f) = fs::File::create(&rev_tmp)
            && f.write_all(self.revision.to_string().as_bytes()).is_ok()
            && f.sync_all().is_ok()
        {
            drop(f);
            let _ = fs::rename(&rev_tmp, &rev_dst);
        }
    }

    pub fn status(&mut self) -> NodeStatus {
        let mut workloads = Vec::new();
        for (name, state, detail) in self.containers.snapshot() {
            workloads.push(WorkloadStatus {
                name,
                kind: "container".into(),
                state,
                detail,
            });
        }
        for (name, vm) in &self.config.workloads.vms {
            workloads.push(WorkloadStatus {
                name: name.clone(),
                kind: "vm".into(),
                state: if vm.autostart { "running".into() } else { "stopped".into() },
                detail: format!("{} vCPU · {} MiB · {}", vm.vcpus, vm.memory_mib, vm.image),
            });
        }
        workloads.extend(self.k3s.workloads());

        NodeStatus {
            hostname: self.config.node.hostname.clone(),
            image: self.active_image(),
            active_slot: self.active_slot,
            boot_state: self.boot_state.clone(),
            config_revision: self.revision,
            ssh_enabled: false,
            break_glass_available: self.config.debug.break_glass_enabled,
            telemetry: telemetry::collect(self.state_disk_mounted),
            workloads,
        }
    }

    fn arm_trial(&mut self, staged_image: String, timeout_secs: u64) {
        self.boot_state = BootState::Trial {
            staged_image,
            deadline_epoch_secs: now_epoch_secs().saturating_add(timeout_secs),
        };
        self.trial_deadline = Some(Instant::now() + Duration::from_secs(timeout_secs));
    }

    fn execute_watchdog_rollback(&mut self) {
        if let Some(ab) = self.ab.as_mut() {
            if ab.is_trial()
                && let Ok((slot, img)) = ab.rollback()
            {
                self.active_slot = slot;
                if !img.is_empty() {
                    self.config.node.image = img;
                }
            }
        } else if self.previous_config.as_ref().is_some_and(|p| p.node.image != self.config.node.image) {
            self.active_slot = self.active_slot.other();
        }
        if let Some(prev) = self.previous_config.take() {
            let fw_changed = prev.network.firewall != self.config.network.firewall;
            self.config = prev;
            self.persist_config();
            if fw_changed && self.execute_workloads {
                match firewall::apply_host_firewall_for_iface(
                    &self.config.network.firewall,
                    self.effective_mesh_port(self.config.fleet.mesh_port),
                    firewall::DEFAULT_MTLS_CONTROL_PORT,
                    fleet::mesh_wg_iface(self.host_mode),
                ) {
                    Ok(backend) => eprintln!("watchdog: reverted host firewall via {}", backend.as_str()),
                    Err(e) => eprintln!("watchdog: failed to revert host firewall: {e}"),
                }
            }
        }
        self.boot_state = BootState::Committed;
        self.trial_deadline = None;
        self.append_audit(&format!("WATCHDOG_ROLLBACK slot={:?} image={:?}", self.active_slot, self.config.node.image));
    }

    /// Monotonic trial watchdog check immune to SNTP/NTP wall-clock jumps (`CLOCK_REALTIME`).
    pub fn check_watchdog_monotonic(&mut self) -> bool {
        if matches!(self.boot_state, BootState::Trial { .. })
            && let Some(deadline) = self.trial_deadline
            && Instant::now() >= deadline
        {
            self.execute_watchdog_rollback();
            return true;
        }
        false
    }

    /// Checks whether a trial boot or network transaction has exceeded its wall-clock watchdog deadline.
    pub fn check_watchdog(&mut self, now_secs: u64) -> bool {
        if let BootState::Trial { deadline_epoch_secs, .. } = self.boot_state
            && now_secs >= deadline_epoch_secs
        {
            self.execute_watchdog_rollback();
            return true;
        }
        false
    }

    pub fn handle(&mut self, req: Request) -> Response {
        self.handle_as(ClientRole::Admin, "local", req)
    }

    pub fn handle_as(&mut self, role: ClientRole, client_cn: &str, req: Request) -> Response {
        self.check_watchdog_monotonic();

        if !role.permits(&req) {
            let op = rbac::op_name(&req);
            let need = rbac::required_role_description(&req);
            self.append_audit(&format!("RBAC_DENY cn={client_cn:?} role={role} op={op} required={need:?}"));
            return Response::Error {
                message: format!("permission denied: role '{role}' cannot execute '{op}' (requires {need})"),
            };
        }

        match req {
            Request::GetStatus => Response::Status(self.status()),
            Request::GetConfig => Response::Config(self.config.redacted()),
            Request::DiffConfig { mut desired } => {
                if let Err(e) = desired.restore_redacted_secrets(&self.config) {
                    return Response::Error { message: e.to_string() };
                }
                self.normalize_host_desired(&mut desired);
                match desired.validate() {
                    Ok(()) => Response::Diff(self.config.diff(&desired)),
                    Err(e) => Response::Error { message: e.to_string() },
                }
            }
            Request::ApplyConfig { mut desired, dry_run } => {
                if let Err(e) = desired.restore_redacted_secrets(&self.config) {
                    return Response::Error { message: e.to_string() };
                }
                self.normalize_host_desired(&mut desired);
                if let Err(e) = desired.validate() {
                    return Response::Error { message: e.to_string() };
                }
                let mut diff = self.config.diff(&desired);
                if self.host_mode {
                    diff.reboot_required = false;
                }
                if !dry_run && !diff.is_empty() {
                    let fw_changed = self.config.network.firewall != desired.network.firewall;
                    if fw_changed && self.execute_workloads {
                        match firewall::apply_host_firewall_for_iface(
                            &desired.network.firewall,
                            self.effective_mesh_port(desired.fleet.mesh_port),
                            firewall::DEFAULT_MTLS_CONTROL_PORT,
                            fleet::mesh_wg_iface(self.host_mode),
                        ) {
                            Ok(backend) => {
                                self.append_audit(&format!(
                                    "FIREWALL_APPLY cn={client_cn:?} backend={} enabled={} ingress={} egress={}",
                                    backend.as_str(),
                                    desired.network.firewall.enabled,
                                    desired.network.firewall.ingress.len(),
                                    desired.network.firewall.egress.len(),
                                ));
                            }
                            Err(e) => {
                                return Response::Error {
                                    message: format!("failed to apply host firewall: {e}"),
                                };
                            }
                        }
                    }
                    let timeout = desired.node.rollback_timeout_secs;
                    if diff.rollback_armed {
                        self.previous_config = Some(self.config.clone());
                        if diff.reboot_required {
                            if let Some(ab) = self.ab.as_mut() {
                                if let Ok((slot, _)) = ab.stage_upgrade(&desired.node.image, None) {
                                    self.active_slot = slot;
                                }
                            } else {
                                self.active_slot = self.active_slot.other();
                            }
                        }
                        self.arm_trial(desired.node.image.clone(), timeout);
                    }
                    self.config = desired;
                    self.revision += 1;
                    self.persist_config();
                    if self.execute_workloads && !self.config.storage.disks.is_empty() {
                        storage::reconcile_extra_disks(&self.config.storage);
                    }
                    self.containers.set_registries(&self.config.workloads.registries);
                    self.containers.reconcile(&self.config.workloads.containers, self.execute_workloads);
                    self.k3s.host_mode = self.host_mode;
                    self.k3s.reconcile_runtime_and_k3s(
                        &self.config.workloads.runtime,
                        &self.config.workloads.kubernetes,
                        &self.config.node.hostname,
                        self.execute_workloads,
                    );
                }
                Response::Applied {
                    revision: self.revision,
                    diff,
                    dry_run,
                }
            }
            Request::ConfirmTransaction => {
                if let Some(ab) = self.ab.as_mut() {
                    match ab.confirm() {
                        Ok(slot) => self.active_slot = slot,
                        Err(e) => return Response::Error { message: e },
                    }
                }
                self.boot_state = BootState::Committed;
                self.trial_deadline = None;
                self.previous_config = None;
                self.append_audit(&format!("CONFIRM_TX cn={client_cn:?} slot={:?}", self.active_slot));
                Response::Confirmed { active_slot: self.active_slot }
            }
            Request::StageUpgrade { oci_ref } => {
                if self.host_mode {
                    return Response::Error {
                        message: "A/B OS upgrade staging is not supported in --host mode; manage OS updates with the host package manager".into(),
                    };
                }
                let target_slot = if let Some(ab) = self.ab.as_mut() {
                    match ab.stage_upgrade(&oci_ref, None) {
                        Ok((slot, sha)) => {
                            self.active_slot = slot;
                            self.append_audit(&format!("STAGE_UPGRADE cn={client_cn:?} slot={slot:?} ref={oci_ref:?} sha256={sha}"));
                            slot
                        }
                        Err(e) => return Response::Error { message: e },
                    }
                } else {
                    self.active_slot.other()
                };
                self.previous_config = Some(self.config.clone());
                let timeout = self.config.node.rollback_timeout_secs;
                self.arm_trial(oci_ref.clone(), timeout);
                Response::UpgradeStaged { target_slot, oci_ref }
            }
            Request::OpenBreakGlass { ttl_secs, reason } => {
                if !self.config.debug.break_glass_enabled {
                    return Response::Error {
                        message: "break-glass debugging is disabled by node policy".into(),
                    };
                }
                if reason.trim().is_empty() {
                    return Response::Error {
                        message: "break-glass session requires a non-empty audit reason".into(),
                    };
                }
                let capped = ttl_secs.clamp(60, self.config.debug.max_ttl_secs);
                let now = now_epoch_secs();
                let session_id = format!("bg-{}-{now}", self.config.node.hostname);
                self.break_glass_sessions.insert(
                    session_id.clone(),
                    BreakGlassSession {
                        expires_at: Instant::now() + Duration::from_secs(capped),
                        reason: reason.clone(),
                    },
                );
                self.append_audit(&format!("OPEN session={session_id} ttl={capped}s reason={reason:?}"));
                Response::BreakGlassGranted {
                    session_id,
                    expires_in_secs: capped,
                }
            }
            Request::ExecBreakGlass { session_id, command } => {
                let Some(sess) = self.break_glass_sessions.get(&session_id).cloned() else {
                    return Response::Error {
                        message: format!("unknown break-glass session '{session_id}'"),
                    };
                };
                if Instant::now() >= sess.expires_at {
                    self.break_glass_sessions.remove(&session_id);
                    self.append_audit(&format!("EXPIRED session={session_id}"));
                    return Response::Error {
                        message: format!("break-glass session '{session_id}' has expired"),
                    };
                }
                match self.containers.exec_break_glass(&command) {
                    Ok((exit_code, stdout, stderr)) => {
                        self.append_audit(&format!("EXEC session={session_id} exit={exit_code} cmd={command:?} reason={:?}", sess.reason));
                        Response::BreakGlassOutput { exit_code, stdout, stderr }
                    }
                    Err(message) => {
                        self.append_audit(&format!("EXEC_ERR session={session_id} cmd={command:?} err={message:?}"));
                        Response::Error { message }
                    }
                }
            }
            Request::GetAuditLog { tail } => Response::AuditLog { lines: self.read_audit(tail) },
            Request::GetLogs { name, tail } => {
                let res = if name == "kubernetes" || name == "k3s" {
                    self.k3s.read_logs(tail)
                } else if name == "kiri-cri" || name == "cri" {
                    self.k3s.read_cri_logs(tail)
                } else {
                    self.containers.read_logs(&name, tail)
                };
                match res {
                    Ok(lines) => Response::Logs { name, lines },
                    Err(message) => Response::Error { message },
                }
            }
            Request::RotateCerts {
                ca_cert_pem,
                node_cert_pem,
                node_key_pem,
            } => {
                let Some(live_tls) = self.live_tls.clone() else {
                    return Response::Error {
                        message: "mTLS listener is not active on this node".into(),
                    };
                };
                let res = if let Some(dir) = &self.pki_persist_dir {
                    live_tls.persist_and_rotate(dir, ca_cert_pem.as_deref(), &node_cert_pem, &node_key_pem)
                } else if let Some(ca) = ca_cert_pem.as_deref() {
                    live_tls.rotate_from_pem(ca, &node_cert_pem, &node_key_pem)
                } else {
                    return Response::Error {
                        message: "ca_cert_pem is required when no persistent PKI directory is configured".into(),
                    };
                };
                match res {
                    Ok(()) => {
                        self.append_audit(&format!("CERT_ROTATE cn={client_cn:?} role={role}"));
                        Response::CertsRotated
                    }
                    Err(e) => {
                        self.append_audit(&format!("CERT_ROTATE_ERR cn={client_cn:?} err={e:?}"));
                        Response::Error { message: e.to_string() }
                    }
                }
            }
            Request::GetKubeconfig => match self.k3s.read_kubeconfig() {
                Ok(kubeconfig) => Response::Kubeconfig { kubeconfig },
                Err(message) => Response::Error { message },
            },
            Request::Rollback => {
                if let Some(ab) = self.ab.as_mut() {
                    match ab.rollback() {
                        Ok((slot, img)) => {
                            self.active_slot = slot;
                            if !img.is_empty() {
                                self.config.node.image = img;
                            }
                        }
                        Err(message) => return Response::Error { message },
                    }
                } else {
                    self.active_slot = self.active_slot.other();
                }
                if let Some(prev) = self.previous_config.take() {
                    self.config = prev;
                }
                self.boot_state = BootState::Committed;
                self.trial_deadline = None;
                self.persist_config();
                self.append_audit(&format!("ROLLBACK cn={client_cn:?} slot={:?}", self.active_slot));
                Response::RolledBack {
                    active_slot: self.active_slot,
                    image: self.config.node.image.clone(),
                }
            }
            Request::Reboot => {
                if self.host_mode {
                    return Response::Error {
                        message: "remote reboot via kiri-initd is disabled in in-place Linux host mode; reboot the server via systemctl reboot".into(),
                    };
                }
                self.append_audit(&format!("REBOOT cn={client_cn:?}"));
                AbManager::trigger_reboot();
                Response::Rebooting
            }
            Request::EtcdSnapshot { name } => match self.k3s.etcd_snapshot(name.as_deref(), self.execute_workloads) {
                Ok(info) => {
                    self.append_audit(&format!(
                        "ETCD_SNAPSHOT cn={client_cn:?} name={:?} bytes={} sha256={}",
                        info.name,
                        info.size_bytes,
                        &info.sha256[..info.sha256.len().min(12)]
                    ));
                    Response::EtcdSnapshot(info)
                }
                Err(message) => Response::Error { message },
            },
            Request::EtcdListSnapshots => Response::EtcdSnapshots {
                snapshots: self.k3s.list_etcd_snapshots(),
            },
            Request::EtcdRestore { snapshot } => match self.k3s.etcd_restore(&snapshot, self.execute_workloads) {
                Ok(detail) => {
                    self.append_audit(&format!("ETCD_RESTORE cn={client_cn:?} snapshot={snapshot:?}"));
                    Response::EtcdRestored { snapshot, detail }
                }
                Err(message) => Response::Error { message },
            },
            Request::EtcdRemoveMember { node_name } => {
                match self.k3s.etcd_remove_member(&node_name, self.execute_workloads) {
                    Ok(detail) => {
                        self.append_audit(&format!("ETCD_REMOVE_MEMBER cn={client_cn:?} node={node_name:?}"));
                        Response::EtcdMemberRemoved { node_name, detail }
                    }
                    Err(message) => Response::Error { message },
                }
            }
        }
    }
}

fn serve_stream<S: Read + Write>(mut stream: S, engine: Arc<Mutex<NodeEngine>>, role: ClientRole, client_cn: &str) {
    while let Ok(req) = read_frame::<_, Request>(&mut stream) {
        let resp = engine.lock().unwrap().handle_as(role, client_cn, req);
        if write_frame(&mut stream, &resp).is_err() {
            break;
        }
    }
}

fn serve_mtls(mut tcp: std::net::TcpStream, server_cfg: Arc<rustls::ServerConfig>, engine: Arc<Mutex<NodeEngine>>) {
    let Ok(mut conn) = rustls::ServerConnection::new(server_cfg) else {
        return;
    };
    if conn.complete_io(&mut tcp).is_err() {
        return;
    }
    let Some(certs) = conn.peer_certificates() else {
        return;
    };
    let Some(role) = tls::extract_client_role_or_legacy(certs) else {
        let mut tls_stream = rustls::StreamOwned::new(conn, tcp);
        if read_frame::<_, Request>(&mut tls_stream).is_ok() {
            let _ = write_frame(
                &mut tls_stream,
                &Response::Error {
                    message: "client certificate has no valid kiri-role assignment".into(),
                },
            );
        }
        return;
    };
    let cn = tls::extract_client_cn(certs).unwrap_or_else(|| "unknown".into());
    serve_stream(rustls::StreamOwned::new(conn, tcp), engine, role, &cn);
}

fn main() {
    let state_disk_mounted = pid1::bootstrap_early();

    let is_pid1 = std::process::id() == 1;
    let mut args = std::env::args().skip(1);
    let mut host_mode = false;
    let mut explicit_config = false;
    let mut explicit_listen = false;
    let mut explicit_pki = false;
    let mut explicit_state_dir: Option<PathBuf> = None;
    let mut config_path = if is_pid1 { PathBuf::from("/etc/kiri/node.toml") } else { PathBuf::from("examples/edge-node.toml") };
    let mut socket_path: Option<PathBuf> = None;
    let mut listen_addr: Option<String> = if is_pid1 { Some("0.0.0.0:7443".to_string()) } else { None };
    let mut pki_dir: Option<PathBuf> = if is_pid1 { Some(PathBuf::from("/etc/kiri/pki")) } else { None };
    let mut launch_install_ui = false;
    let mut install_dry_run = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--host" => {
                host_mode = true;
            }
            "--state-dir" => {
                if let Some(p) = args.next() {
                    explicit_state_dir = Some(PathBuf::from(p));
                } else {
                    eprintln!("--state-dir requires a path");
                    std::process::exit(2);
                }
            }
            "--install-ui" => {
                launch_install_ui = true;
            }
            "--install-dry-run" => {
                launch_install_ui = true;
                install_dry_run = true;
            }
            "--config" => {
                if let Some(p) = args.next() {
                    config_path = PathBuf::from(p);
                    explicit_config = true;
                } else {
                    eprintln!("--config requires a path");
                    std::process::exit(2);
                }
            }
            "--socket" => {
                if let Some(p) = args.next() {
                    socket_path = Some(PathBuf::from(p));
                } else {
                    eprintln!("--socket requires a path");
                    std::process::exit(2);
                }
            }
            "--listen" => {
                if let Some(a) = args.next() {
                    listen_addr = Some(a);
                    explicit_listen = true;
                } else {
                    eprintln!("--listen requires an address");
                    std::process::exit(2);
                }
            }
            "--pki-dir" => {
                if let Some(p) = args.next() {
                    pki_dir = Some(PathBuf::from(p));
                    explicit_pki = true;
                } else {
                    eprintln!("--pki-dir requires a path");
                    std::process::exit(2);
                }
            }
            "-h" | "--help" => {
                println!(
                    "usage: kiri-initd [--host] [--config <path>] [--state-dir <dir>] [--listen <addr>] [--pki-dir <dir>] [--socket <path>]"
                );
                return;
            }
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }

    let persistent_state = state_disk_mounted || host_mode;
    let store_root = if let Some(ref dir) = explicit_state_dir {
        dir.clone()
    } else if persistent_state {
        PathBuf::from("/var/lib/kiri")
    } else {
        PathBuf::from("/tmp/kiri")
    };
    let state_dir: Option<PathBuf> = if persistent_state {
        Some(store_root.join("state"))
    } else {
        None
    };
    if host_mode {
        if !explicit_config {
            config_path = PathBuf::from("/etc/kiri/node.toml");
        }
        if !explicit_listen {
            listen_addr = Some("0.0.0.0:7443".to_string());
        }
        if !explicit_pki {
            pki_dir = Some(store_root.join("pki"));
        }
        let _ = fs::create_dir_all(&store_root);
        let _ = fs::create_dir_all(store_root.join("state"));
        let _ = fs::create_dir_all(store_root.join("pki"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(store_root.join("state"), fs::Permissions::from_mode(0o700));
            let _ = fs::set_permissions(store_root.join("pki"), fs::Permissions::from_mode(0o700));
        }
    }

    if launch_install_ui {
        if let Err(e) = installer::run_interactive_installer(install_dry_run, true) {
            eprintln!("kiri-initd installer error: {e}");
            std::process::exit(1);
        }
        return;
    }

    if is_pid1
        && let Ok(cmdline) = fs::read_to_string("/proc/cmdline")
        && installer::cmdline_requests_install(&cmdline)
    {
        // Bring up DHCP on primary Ethernet before starting the installer so the LAN Web UI
        // (`http://<ip>:8080`) is immediately reachable alongside the local `/dev/fb0` UI.
        if let Ok(raw) = fs::read_to_string(&config_path)
            && let Ok(boot_cfg) = NodeConfig::parse_toml(&raw)
        {
            pid1::apply_network_and_hostname(&boot_cfg);
        }
        if let Err(e) = installer::run_interactive_installer(false, installer::cmdline_prefers_tui(&cmdline)) {
            eprintln!("pid1: boot installer exited with error ({e}); continuing in live RAM mode");
        }
    }

    if socket_path.is_none() && listen_addr.is_none() {
        socket_path = Some(PathBuf::from("/tmp/kiri-node.sock"));
    }

    let persisted_cfg = state_dir.as_ref().map(|d| d.join("node.toml")).filter(|p| p.exists());
    let mut cfg = persisted_cfg
        .as_ref()
        .and_then(|p| match fs::read_to_string(p).map_err(|e| e.to_string()).and_then(|raw| NodeConfig::parse_toml(&raw).map_err(|e| e.to_string())) {
            Ok(c) => Some(c),
            Err(e) => {
                eprintln!("pid1: persisted {} unreadable ({e}), falling back to {}", p.display(), config_path.display());
                None
            }
        })
        .unwrap_or_else(|| {
            let raw = fs::read_to_string(&config_path).unwrap_or_else(|e| {
                eprintln!("failed to read {}: {e}", config_path.display());
                std::process::exit(1);
            });
            NodeConfig::parse_toml(&raw).unwrap_or_else(|e| {
                eprintln!("{e}");
                std::process::exit(1);
            })
        });
    if persisted_cfg.is_none()
        && let Ok(cmdline) = fs::read_to_string("/proc/cmdline")
    {
        let params = fleet::parse_cmdline_params(&cmdline);
        apply_cmdline_workload_overrides(&mut cfg, &params);
    }
    if is_pid1 {
        pid1::apply_network_and_hostname(&cfg);
    }
    if host_mode && (cfg.node.image.trim().is_empty() || cfg.node.image.trim() == "host-linux") {
        cfg.node.image = resolve_host_os_version(Path::new(OS_RELEASE_PATH))
            .unwrap_or_else(|| "Linux (host)".to_string());
    }
    if host_mode
        && persisted_cfg.is_some()
        && let Ok(raw) = fs::read_to_string(&config_path)
        && let Ok(boot_cfg) = NodeConfig::parse_toml(&raw)
    {
        // On an in-place Linux host there is no `/proc/cmdline` fallback for `[fleet]`;
        // restore missing enrollment fields and non-default host mesh_port from `/etc/kiri/node.toml`.
        restore_host_fleet_from_bootstrap(&mut cfg, &boot_cfg);
    }

    let fleet_boot = fleet::detect_bootstrap(&cfg);

    let hostname = cfg.node.hostname.clone();
    let mut engine_inner = NodeEngine::new(cfg);
    engine_inner.host_mode = host_mode;
    if host_mode {
        engine_inner.host_mesh_port = fleet_boot
            .as_ref()
            .map(|b| b.mesh_port)
            .or(Some(engine_inner.config.fleet.mesh_port));
    }
    if let Some(dir) = &state_dir
        && let Ok(rev_str) = fs::read_to_string(dir.join("revision"))
        && let Ok(rev) = rev_str.trim().parse::<u64>()
    {
        engine_inner.revision = rev;
    }
    let boot_mounted = fs::read_to_string("/proc/mounts")
        .map(|m| m.lines().any(|l| l.split_whitespace().nth(1) == Some("/boot/kiri")))
        .unwrap_or(false);
    let boot_dir = if !host_mode
        && (boot_mounted || (!is_pid1 && std::path::Path::new("/boot/kiri").is_dir()))
    {
        PathBuf::from("/boot/kiri")
    } else {
        store_root.join("boot")
    };
    engine_inner = engine_inner.with_runtime(
        store_root.clone(),
        state_dir,
        boot_dir,
        persistent_state,
        is_pid1 || host_mode,
    );
    let active_slot = engine_inner.active_slot;
    engine_inner.persist_config();
    if host_mode {
        if engine_inner.config.network.firewall.enabled
            && let Err(e) = firewall::apply_host_firewall_for_iface(
                &engine_inner.config.network.firewall,
                engine_inner.effective_mesh_port(engine_inner.config.fleet.mesh_port),
                firewall::DEFAULT_MTLS_CONTROL_PORT,
                fleet::mesh_wg_iface(true),
            )
        {
            eprintln!("kiri-initd: failed to re-apply host firewall on startup: {e}");
        }
        if !engine_inner.config.storage.disks.is_empty() {
            storage::reconcile_extra_disks(&engine_inner.config.storage);
        }
    }

    let live_tls = if listen_addr.is_some() {
        let seed_dir = pki_dir.clone().unwrap_or_else(|| {
            eprintln!("--pki-dir is required when --listen is set");
            std::process::exit(2);
        });
        let persisted_pki = store_root.join("pki");
        let active_pki_dir = if persistent_state && persisted_pki.join("node.crt").exists() && persisted_pki.join("ca.crt").exists() {
            persisted_pki.clone()
        } else {
            seed_dir.clone()
        };
        let persist_target = if persistent_state {
            // Seed persistent PKI directory on state disk (with fsync) so online cert rotations survive reboot.
            if active_pki_dir != persisted_pki && !persisted_pki.join("ca.crt").exists() && fs::create_dir_all(&persisted_pki).is_ok() {
                for f in ["ca.crt", "node.crt", "node.key"] {
                    let src = seed_dir.join(f);
                    if let Ok(bytes) = fs::read(&src) {
                        let dst = persisted_pki.join(f);
                        if let Ok(mut out) = fs::File::create(&dst) {
                            let _ = out.write_all(&bytes);
                            let _ = out.sync_all();
                        }
                    }
                }
            }
            persisted_pki
        } else {
            seed_dir.clone()
        };
        let describe_tls_err = |err: &tls::TlsError| -> &'static str {
            match err {
                tls::TlsError::Io(_) => "I/O error",
                tls::TlsError::Rcgen(_) => "PKI generation error",
                tls::TlsError::Rustls(_) => "TLS config error",
                tls::TlsError::Verifier(_) => "client verifier error",
                tls::TlsError::Pem(_) => "invalid PEM",
                tls::TlsError::Certificate(_) => "invalid certificate",
                tls::TlsError::ServerName(_) => "invalid server name",
            }
        };
        let live = Arc::new(
            tls::LiveServerTls::from_dir(&active_pki_dir)
                .or_else(|e| {
                    if active_pki_dir != seed_dir {
                        eprintln!(
                            "pid1: persisted PKI at {} unreadable ({}), falling back to {}",
                            active_pki_dir.display(),
                            describe_tls_err(&e),
                            seed_dir.display()
                        );
                        tls::LiveServerTls::from_dir(&seed_dir)
                    } else {
                        Err(e)
                    }
                })
                .or_else(|e| {
                    if fleet_boot.is_some() || is_pid1 {
                        // Zero-PKI generic image: generate an ephemeral local mTLS cert
                        // instead of ever exiting PID 1.
                        eprintln!("pid1: zero-PKI boot ({}); generating ephemeral mTLS cert", describe_tls_err(&e));
                        let tmp_pki = tls::PkiBundle::generate(&hostname, &[])?;
                        tls::LiveServerTls::from_pem(&tmp_pki.ca_cert_pem, &tmp_pki.node_cert_pem, &tmp_pki.node_key_pem)
                    } else {
                        Err(e)
                    }
                })
                .unwrap_or_else(|e| {
                    eprintln!(
                        "failed to load mTLS PKI from {}: {}",
                        active_pki_dir.display(),
                        describe_tls_err(&e)
                    );
                    std::process::exit(1);
                }),
        );
        engine_inner.live_tls = Some(Arc::clone(&live));
        engine_inner.pki_persist_dir = Some(persist_target);
        Some(live)
    } else {
        None
    };

    let dropin_ctx = {
        let wg_ip = engine_inner
            .config
            .network
            .wireguard
            .address
            .as_deref()
            .and_then(|cidr| cidr.split('/').next())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                fs::read_to_string(store_root.join("fleet").join("mesh-ip"))
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_default();
        #[cfg(target_os = "linux")]
        let node_ip = console::detect_primary_ipv4()
            .map(|ip| ip.to_string())
            .unwrap_or_default();
        #[cfg(not(target_os = "linux"))]
        let node_ip = String::new();
        let fleet_url = fleet_boot
            .as_ref()
            .map(|b| b.controller_url.clone())
            .or_else(|| engine_inner.config.fleet.controller.clone())
            .unwrap_or_default();
        let pki_base = engine_inner
            .pki_persist_dir
            .clone()
            .unwrap_or_else(|| store_root.join("pki"));
        services::TemplateContext {
            wg_ip,
            node_ip,
            hostname: hostname.clone(),
            state_dir: store_root.to_string_lossy().into_owned(),
            fleet_url,
            node_cert: pki_base.join("node.crt").to_string_lossy().into_owned(),
            node_key: pki_base.join("node.key").to_string_lossy().into_owned(),
            ca_cert: pki_base.join("ca.crt").to_string_lossy().into_owned(),
        }
    };

    let engine = Arc::new(Mutex::new(engine_inner));
    let fleet_hud: Arc<Mutex<Option<fleet::FleetHudState>>> = Arc::new(Mutex::new(None));
    let mut handles = Vec::new();

    if let Some(boot) = fleet_boot {
        fleet::spawn_agent(boot, Arc::clone(&engine), Arc::clone(&fleet_hud));
    }

    // Background boot worker + supervisor: starts workloads, then supervises every 2s.
    // On Kiri OS (PID 1) also runs SNTP sync and the /dev/tty0 DCUI; on existing Linux
    // hosts (`--host`), leaves host networking, NTP, and console untouched.
    if is_pid1 || host_mode {
        services::spawn_dropin_services(dropin_ctx);
        let dcui_modal = Arc::new(Mutex::new(console::DcuiModal::None));
        if is_pid1 {
            #[cfg(target_os = "linux")]
            {
                let eng_act = Arc::clone(&engine);
                let eng_draw = Arc::clone(&engine);
                let hud_draw = Arc::clone(&fleet_hud);
                console::spawn_dcui_input_loop(
                    Arc::clone(&dcui_modal),
                    move |action| match action {
                        console::DcuiAction::None => {}
                        console::DcuiAction::ApplyNetwork {
                            interface,
                            dhcp,
                            cidr,
                            gateway,
                        } => {
                            let cfg = {
                                let mut guard = eng_act.lock().unwrap();
                                let iface = if interface.trim().is_empty() {
                                    "eth0".to_string()
                                } else {
                                    interface.trim().to_string()
                                };
                                guard.config.network.interfaces.insert(
                                    iface,
                                    kiri_node_config::InterfaceConfig {
                                        dhcp,
                                        addresses: if dhcp || cidr.trim().is_empty() {
                                            vec![]
                                        } else {
                                            vec![cidr.trim().to_string()]
                                        },
                                        gateway: if dhcp || gateway.trim().is_empty() {
                                            None
                                        } else {
                                            Some(gateway.trim().to_string())
                                        },
                                    },
                                );
                                guard.revision += 1;
                                guard.persist_config();
                                guard.config.clone()
                            };
                            pid1::apply_network_and_hostname(&cfg);
                        }
                        console::DcuiAction::Reboot => {
                            // SAFETY: PID 1 flushes filesystems and requests kernel restart.
                            unsafe {
                                libc::sync();
                                libc::reboot(libc::LINUX_REBOOT_CMD_RESTART);
                            }
                        }
                        console::DcuiAction::Shutdown => {
                            // SAFETY: PID 1 flushes filesystems and requests ACPI power off.
                            unsafe {
                                libc::sync();
                                libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF);
                            }
                        }
                    },
                    move |modal_snap| {
                        let status = eng_draw.lock().unwrap().status();
                        let fl = hud_draw.lock().unwrap().clone();
                        console::draw_tty0_with_modal(&status, fl.as_ref(), modal_snap);
                    },
                );
            }
        }

        let sup = Arc::clone(&engine);
        let hud_ref = Arc::clone(&fleet_hud);
        let modal_ref = Arc::clone(&dcui_modal);
        std::thread::spawn(move || {
            if is_pid1 {
                {
                    let status = sup.lock().unwrap().status();
                    let fl_snapshot = hud_ref.lock().unwrap().clone();
                    let modal_snapshot = modal_ref.lock().unwrap().clone();
                    console::draw_tty0_with_modal(&status, fl_snapshot.as_ref(), &modal_snapshot);
                }
                pid1::sync_clock_sntp();
            }
            let (k8s_spec, k8s_store, exec) = {
                let mut guard = sup.lock().unwrap();
                let desired = guard.config.workloads.containers.clone();
                let exec = guard.execute_workloads;
                let regs = guard.config.workloads.registries.clone();
                guard.containers.set_registries(&regs);
                guard.containers.reconcile(&desired, exec);
                let rt_spec = guard.config.workloads.runtime.clone();
                let k8s_spec = guard.config.workloads.kubernetes.clone();
                let k8s_host = guard.config.node.hostname.clone();
                let k8s_store = guard.store_root.clone();
                if k8s_spec.enabled && exec {
                    guard.k3s.mark_downloading(&k8s_spec, &k8s_host);
                } else if exec {
                    guard.k3s.reconcile_runtime_and_k3s(&rt_spec, &k8s_spec, &k8s_host, true);
                }
                (k8s_spec, k8s_store, exec)
            };
            // Prepare k3s binary outside the NodeEngine mutex so mTLS RPCs stay responsive during download.
            if k8s_spec.enabled && exec {
                let ver = k8s_spec.version.as_deref().unwrap_or(k3s::DEFAULT_K3S_VERSION);
                match k3s::prepare_binary(&k8s_store, ver) {
                    Ok(_) => {
                        let mut guard = sup.lock().unwrap();
                        let cur_rt = guard.config.workloads.runtime.clone();
                        let cur_k8s = guard.config.workloads.kubernetes.clone();
                        let cur_host = guard.config.node.hostname.clone();
                        guard.k3s.reconcile_runtime_and_k3s(&cur_rt, &cur_k8s, &cur_host, true);
                    }
                    Err(e) => {
                        let mut guard = sup.lock().unwrap();
                        guard.k3s.record_download_error(e);
                    }
                }
            }
            loop {
                std::thread::sleep(std::time::Duration::from_secs(2));
                let status = {
                    let mut guard = sup.lock().unwrap();
                    let exec = guard.execute_workloads;
                    guard.check_watchdog_monotonic();
                    guard.containers.supervise(exec);
                    guard.k3s.supervise(exec);
                    guard.status()
                };
                if is_pid1 {
                    let fl_snapshot = hud_ref.lock().unwrap().clone();
                    let modal_snapshot = modal_ref.lock().unwrap().clone();
                    console::draw_tty0_with_modal(&status, fl_snapshot.as_ref(), &modal_snapshot);
                }
            }
        });
    }

    if let Some(addr) = listen_addr
        && let Some(live) = live_tls
    {
        let listener = TcpListener::bind(&addr).unwrap_or_else(|e| {
            eprintln!("failed to bind mTLS listener on {addr}: {e}");
            std::process::exit(1);
        });
        eprintln!("kiri-initd listening on mtls://{addr} (node={hostname}, slot={active_slot:?}, ssh=disabled, rbac=enforced)");
        let eng = Arc::clone(&engine);
        handles.push(std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(tcp) = stream else { continue };
                let eng = Arc::clone(&eng);
                let sc = live.current();
                std::thread::spawn(move || serve_mtls(tcp, sc, eng));
            }
        }));
    }

    if let Some(sock) = socket_path {
        let _ = fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap_or_else(|e| {
            eprintln!("failed to bind {}: {e}", sock.display());
            std::process::exit(1);
        });
        eprintln!("kiri-initd listening on unix://{} (node={hostname}, slot=A, ssh=disabled)", sock.display());
        let eng = Arc::clone(&engine);
        handles.push(std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                let eng = Arc::clone(&eng);
                std::thread::spawn(move || serve_stream(stream, eng, ClientRole::Admin, "local-unix"));
            }
        }));
    }

    for h in handles {
        let _ = h.join();
    }
}

fn truthy_param(params: &std::collections::BTreeMap<String, String>, key: &str) -> bool {
    params.get(key).is_some_and(|v| matches!(v.as_str(), "1" | "true" | "yes" | "on"))
}

/// Restores missing `[fleet]` enrollment fields and non-default host `mesh_port` from the
/// bootstrap `/etc/kiri/node.toml` when `--host` mode reloads a persisted `state/node.toml`.
fn restore_host_fleet_from_bootstrap(cfg: &mut NodeConfig, boot_cfg: &NodeConfig) {
    if cfg.fleet.controller.is_none() && boot_cfg.fleet.controller.is_some() {
        cfg.fleet = boot_cfg.fleet.clone();
        return;
    }
    if cfg.fleet.ca_fingerprint.is_none() {
        cfg.fleet.ca_fingerprint = boot_cfg.fleet.ca_fingerprint.clone();
    }
    if cfg.fleet.join_token.is_none() {
        cfg.fleet.join_token = boot_cfg.fleet.join_token.clone();
    }
    if cfg.fleet.endpoint.is_none() {
        cfg.fleet.endpoint = boot_cfg.fleet.endpoint.clone();
    }
    if cfg.fleet.labels.is_empty() && !boot_cfg.fleet.labels.is_empty() {
        cfg.fleet.labels = boot_cfg.fleet.labels.clone();
    }
    if cfg.fleet.mesh_port == 51820 && boot_cfg.fleet.mesh_port != 0 && boot_cfg.fleet.mesh_port != 51820 {
        cfg.fleet.mesh_port = boot_cfg.fleet.mesh_port;
    }
}

/// Applies first-boot workload overrides from `/proc/cmdline` (`kiri.k8s=1`, `kiri.runtime=...`,
/// `kiri.docker=1`, `kiri.k8s_ha=1`, `kiri.k8s_role=...`, `kiri.k8s_version=...`,
/// `kiri.k8s_server=...`, `kiri.k8s_token=...`).
fn apply_cmdline_workload_overrides(cfg: &mut NodeConfig, params: &std::collections::BTreeMap<String, String>) {
    if let Some(rt) = params.get("kiri.runtime").filter(|v| !v.is_empty())
        && matches!(rt.as_str(), "auto" | "kiri" | "containerd" | "custom")
    {
        cfg.workloads.runtime.engine = Some(rt.clone());
    }
    if let Some(ep) = params.get("kiri.cri_endpoint").filter(|v| !v.is_empty()) {
        cfg.workloads.runtime.cri_endpoint = Some(ep.clone());
    }
    if truthy_param(params, "kiri.docker") {
        cfg.workloads.runtime.docker_api = true;
        if cfg.workloads.runtime.engine.is_none() {
            cfg.workloads.runtime.engine = Some("kiri".to_string());
        }
    }
    if truthy_param(params, "kiri.k8s") {
        cfg.workloads.kubernetes.enabled = true;
        let role = params
            .get("kiri.k8s_role")
            .filter(|v| matches!(v.as_str(), "server" | "agent"))
            .cloned()
            .unwrap_or_else(|| "server".to_string());
        cfg.workloads.kubernetes.role = Some(role.clone());
        let version = params
            .get("kiri.k8s_version")
            .filter(|v| !v.is_empty())
            .cloned()
            .unwrap_or_else(|| "v1.31.4+k3s1".to_string());
        cfg.workloads.kubernetes.version = Some(version);
        if let Some(srv) = params.get("kiri.k8s_server").filter(|v| !v.is_empty()) {
            cfg.workloads.kubernetes.server_url = Some(srv.clone());
        }
        if let Some(tok) = params.get("kiri.k8s_token").filter(|v| !v.is_empty()) {
            cfg.workloads.kubernetes.token = Some(tok.clone());
        }
        if (truthy_param(params, "kiri.k8s_ha") || truthy_param(params, "kiri.k8s_cluster_init"))
            && role == "server"
            && cfg.workloads.kubernetes.server_url.is_none()
        {
            cfg.workloads.kubernetes.cluster_init = true;
        }
        if cfg.workloads.runtime.engine.is_none() {
            cfg.workloads.runtime.engine = Some("kiri".to_string());
        }
        eprintln!(
            "pid1: boot cmdline enabled Kubernetes (role={}, version={}, runtime={})",
            role,
            cfg.workloads.kubernetes.version.as_deref().unwrap_or("default"),
            cfg.workloads.runtime.engine.as_deref().unwrap_or("auto")
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cfg() -> NodeConfig {
        NodeConfig::parse_toml(
            r#"
schema = "kiri.node/v1"

[node]
hostname = "kiri-node-01"
image = "ghcr.io/kiri/linux:0.1.0"
rollback_timeout_secs = 60

[workloads.containers.web]
image = "nginx:alpine"
"#,
        )
        .unwrap()
    }

    #[test]
    fn watchdog_rolls_back_unconfirmed_upgrade() {
        let mut engine = NodeEngine::new(sample_cfg());
        let mut upgraded = sample_cfg();
        upgraded.node.image = "ghcr.io/kiri/linux:0.2.0".into();

        let resp = engine.handle(Request::ApplyConfig {
            desired: upgraded,
            dry_run: false,
        });
        assert!(matches!(resp, Response::Applied { revision: 2, .. }));
        assert_eq!(engine.active_slot, Slot::B);
        assert!(matches!(engine.boot_state, BootState::Trial { .. }));

        // Simulate watchdog expiry far in the future.
        assert!(engine.check_watchdog(u64::MAX));
        assert_eq!(engine.active_slot, Slot::A);
        assert_eq!(engine.config.node.image, "ghcr.io/kiri/linux:0.1.0");
        assert_eq!(engine.boot_state, BootState::Committed);
    }

    #[test]
    fn watchdog_ignores_wall_clock_sntp_jump() {
        let mut engine = NodeEngine::new(sample_cfg());
        let mut upgraded = sample_cfg();
        upgraded.node.image = "Kiri Linux 0.2.1-trial".into();

        let _ = engine.handle(Request::ApplyConfig {
            desired: upgraded,
            dry_run: false,
        });
        assert_eq!(engine.active_slot, Slot::B);
        // Simulate a wall-clock deadline computed at epoch 0 before SNTP jumped the clock forward.
        engine.boot_state = BootState::Trial {
            staged_image: "Kiri Linux 0.2.1-trial".into(),
            deadline_epoch_secs: 90,
        };
        assert!(!engine.check_watchdog_monotonic());
        assert_eq!(engine.active_slot, Slot::B);
        assert!(matches!(engine.boot_state, BootState::Trial { .. }));
    }

    #[test]
    fn confirm_transaction_commits_new_slot() {
        let mut engine = NodeEngine::new(sample_cfg());
        let mut upgraded = sample_cfg();
        upgraded.node.image = "ghcr.io/kiri/linux:0.2.0".into();

        let _ = engine.handle(Request::ApplyConfig {
            desired: upgraded,
            dry_run: false,
        });
        let resp = engine.handle(Request::ConfirmTransaction);
        assert!(matches!(resp, Response::Confirmed { active_slot: Slot::B }));
        assert_eq!(engine.boot_state, BootState::Committed);
    }

    #[test]
    fn break_glass_requires_reason_and_caps_ttl() {
        let mut engine = NodeEngine::new(sample_cfg());
        let denied = engine.handle(Request::OpenBreakGlass {
            ttl_secs: 300,
            reason: "   ".into(),
        });
        assert!(matches!(denied, Response::Error { .. }));

        let granted = engine.handle(Request::OpenBreakGlass {
            ttl_secs: 7200,
            reason: "INC-101 network debug".into(),
        });
        match granted {
            Response::BreakGlassGranted { expires_in_secs, .. } => assert_eq!(expires_in_secs, 900),
            other => panic!("unexpected response: {other:?}"),
        }
    }

    #[test]
    fn standalone_runtime_reports_cri_workload_and_logs_without_kubernetes() {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let tmp_store = std::env::temp_dir().join(format!("kiri-initd-standalone-{}-{nanos}", std::process::id()));
        fs::create_dir_all(tmp_store.join("logs")).unwrap();
        fs::write(tmp_store.join("logs/kiri-cri.log"), "line1\nline2\n").unwrap();

        let mut engine = NodeEngine::new(sample_cfg());
        engine.store_root = tmp_store.clone();
        engine.k3s = K3sManager::new(tmp_store.clone(), engine.config.node.hostname.clone());

        let mut desired = sample_cfg();
        desired.workloads.kubernetes.enabled = false;
        desired.workloads.runtime.docker_api = true;

        let resp = engine.handle(Request::ApplyConfig { desired, dry_run: false });
        assert!(matches!(resp, Response::Applied { revision: 2, .. }));

        let st = engine.status();
        let cri = st
            .workloads
            .iter()
            .find(|w| w.name == "kiri-cri")
            .expect("kiri-cri workload present when kubernetes is disabled");
        assert_eq!(cri.kind, "cri");
        assert_eq!(cri.detail, "socket=unix:///run/kiri/cri.sock mode=standalone");
        assert!(!st.workloads.iter().any(|w| w.name == "kubernetes"));

        let logs = engine.handle(Request::GetLogs {
            name: "kiri-cri".into(),
            tail: 10,
        });
        match logs {
            Response::Logs { name, lines } => {
                assert_eq!(name, "kiri-cri");
                assert_eq!(lines, vec!["line1", "line2"]);
            }
            other => panic!("unexpected logs response: {other:?}"),
        }

        let _ = fs::remove_dir_all(&tmp_store);
    }

    #[test]
    fn active_image_reads_os_version_file_when_present() {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let ver_path = std::env::temp_dir().join(format!("kiri-os-version-{}-{nanos}", std::process::id()));
        fs::write(&ver_path, "Kiri Linux 0.2.1\n").unwrap();

        let mut cfg = sample_cfg();
        cfg.node.image = "Kiri Linux 0.2.0".into();
        let mut engine = NodeEngine::new(cfg);
        engine.os_version_path = ver_path.clone();

        assert_eq!(engine.active_image(), "Kiri Linux 0.2.1");
        assert_eq!(engine.status().image, "Kiri Linux 0.2.1");

        // Removing the file falls back to the configured image.
        let _ = fs::remove_file(&ver_path);
        assert_eq!(engine.active_image(), "Kiri Linux 0.2.0");
    }

    #[test]
    fn apply_config_preserves_redacted_secrets_from_get_config() {
        let mut cfg = sample_cfg();
        cfg.network.wireguard.private_key = Some("wg-secret-123".into());
        cfg.fleet.join_token = Some("kjt_secret_456".into());
        cfg.workloads.kubernetes.token = Some("k3s-secret-789".into());
        let secret = format!("test-cred-{}", std::process::id());
        cfg.workloads
            .containers
            .get_mut("web")
            .unwrap()
            .env
            .insert("API_KEY".into(), secret.clone());
        cfg.workloads.registries.push(kiri_node_config::RegistryConfig {
            host: "ghcr.io".into(),
            password: Some(secret.clone()),
            ..Default::default()
        });
        let mut engine = NodeEngine::new(cfg);

        let mut desired = match engine.handle(Request::GetConfig) {
            Response::Config(c) => c,
            other => panic!("expected Config, got {other:?}"),
        };
        assert_eq!(desired.network.wireguard.private_key.as_deref(), Some(kiri_node_config::REDACTED));
        desired.workloads.kubernetes.enabled = true;
        desired.workloads.kubernetes.role = Some("server".into());
        desired.workloads.runtime.engine = Some("kiri".into());

        let resp = engine.handle(Request::ApplyConfig { desired, dry_run: false });
        assert!(matches!(resp, Response::Applied { .. }));
        assert!(engine.config.workloads.kubernetes.enabled);
        assert_eq!(engine.config.network.wireguard.private_key.as_deref(), Some("wg-secret-123"));
        assert_eq!(engine.config.fleet.join_token.as_deref(), Some("kjt_secret_456"));
        assert_eq!(engine.config.workloads.kubernetes.token.as_deref(), Some("k3s-secret-789"));
        assert!(engine.config.workloads.registries[0].password.as_ref() == Some(&secret));
        assert!(engine.config.workloads.containers["web"].env["API_KEY"] == secret);
        let mut desired = engine.config.redacted();
        desired.workloads.registries[0].username = Some("different".into());
        let resp = engine.handle(Request::ApplyConfig {
            desired,
            dry_run: false,
        });
        assert!(matches!(resp, Response::Error { .. }));
        assert!(engine.config.workloads.registries[0].username.is_none());
    }

    #[test]
    fn cmdline_k8s_and_docker_overrides_configure_first_boot() {
        let mut cfg = sample_cfg();
        let params = fleet::parse_cmdline_params(
            "console=ttyS0 kiri.k8s=1 kiri.k8s_ha=1 kiri.k8s_version=v1.31.4+k3s1",
        );
        apply_cmdline_workload_overrides(&mut cfg, &params);
        assert!(cfg.workloads.kubernetes.enabled);
        assert_eq!(cfg.workloads.kubernetes.role.as_deref(), Some("server"));
        assert!(cfg.workloads.kubernetes.cluster_init);
        assert_eq!(cfg.workloads.runtime.engine.as_deref(), Some("kiri"));
        assert!(cfg.validate().is_ok());

        let mut cfg_docker = sample_cfg();
        let params_docker = fleet::parse_cmdline_params("kiri.docker=1");
        apply_cmdline_workload_overrides(&mut cfg_docker, &params_docker);
        assert!(!cfg_docker.workloads.kubernetes.enabled);
        assert!(cfg_docker.workloads.runtime.docker_api);
        assert_eq!(cfg_docker.workloads.runtime.engine.as_deref(), Some("kiri"));
        assert!(cfg_docker.validate().is_ok());
    }

    #[test]
    fn firewall_apply_arms_rollback_watchdog_and_reverts_on_expiry() {
        use kiri_node_config::{FirewallAction, FirewallProtocol, FirewallRule};
        let mut engine = NodeEngine::new(sample_cfg());
        assert!(!engine.config.network.firewall.enabled);

        let mut desired = engine.config.clone();
        desired.network.firewall.enabled = true;
        desired.network.firewall.ingress.push(FirewallRule {
            name: Some("https".into()),
            action: FirewallAction::Accept,
            protocol: FirewallProtocol::Tcp,
            port: Some(443),
            port_end: None,
            cidr: Some("0.0.0.0/0".into()),
            interface: None,
        });

        let resp = engine.handle(Request::ApplyConfig { desired, dry_run: false });
        match resp {
            Response::Applied { diff, .. } => {
                assert!(diff.rollback_armed, "firewall change must arm rollback watchdog");
                assert!(diff.items.iter().any(|i| i.path == "network.firewall"));
            }
            other => panic!("expected Applied, got {other:?}"),
        }
        assert!(engine.config.network.firewall.enabled);
        let deadline = match engine.status().boot_state {
            BootState::Trial { deadline_epoch_secs, .. } => deadline_epoch_secs,
            other => panic!("expected Trial boot state, got {other:?}"),
        };
        assert!(engine.check_watchdog(deadline + 1), "watchdog must roll back unconfirmed firewall change");
        assert!(!engine.config.network.firewall.enabled);
        assert!(engine.config.network.firewall.ingress.is_empty());
    }

    #[test]
    fn parse_os_release_pretty_name_formats_host_distro_and_skips_missing() {
        let ubuntu = "NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nID=ubuntu\n";
        assert_eq!(
            parse_os_release_pretty_name(ubuntu).as_deref(),
            Some("Ubuntu 24.04.1 LTS (host)")
        );
        let debian = "PRETTY_NAME='Debian GNU/Linux 12 (bookworm)'\n";
        assert_eq!(
            parse_os_release_pretty_name(debian).as_deref(),
            Some("Debian GNU/Linux 12 (bookworm) (host)")
        );
        assert_eq!(parse_os_release_pretty_name("NAME=Minimal\n"), None);

        // Host mode rejects remote reboot and A/B upgrade staging, ignores node.image diffs
        // (so host distro PRETTY_NAME vs "host-linux" never arms an unconfirmed OS trial),
        // preserves [fleet] enrollment + host mesh_port across ApplyConfig and persisted reload,
        // and translates k3s flannel_iface "wg0" -> "kiri-wg0".
        let mut base = sample_cfg();
        base.fleet.controller = Some("https://fleet.example:8443".into());
        base.fleet.ca_fingerprint = Some("a".repeat(64));
        base.fleet.join_token = Some("kjt_host_tok".into());
        base.fleet.mesh_port = 51821;
        let state_dir = std::env::temp_dir().join(format!("kiri-host-persist-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&state_dir);
        fs::create_dir_all(&state_dir).unwrap();

        let mut engine = NodeEngine::new(base.clone());
        engine.host_mode = true;
        engine.host_mesh_port = Some(51821);
        engine.state_dir = Some(state_dir.clone());
        assert!(matches!(engine.handle(Request::Reboot), Response::Error { .. }));
        assert!(matches!(
            engine.handle(Request::StageUpgrade { oci_ref: "ghcr.io/kiri/os:v2".into() }),
            Response::Error { .. }
        ));

        // Apply a partial config with NO [fleet] section and default mesh_port=51820.
        let mut desired = sample_cfg();
        desired.node.image = "host-linux".into();
        desired.network.firewall.enabled = true;
        desired.workloads.kubernetes.enabled = true;
        desired.workloads.kubernetes.role = Some("server".into());
        desired.workloads.kubernetes.flannel_iface = Some("wg0".into());
        let resp = engine.handle(Request::ApplyConfig { desired, dry_run: false });
        match resp {
            Response::Applied { diff, .. } => {
                assert!(!diff.reboot_required, "host mode must never mark node.image diff as reboot_required");
                assert!(diff.rollback_armed, "firewall change still arms confirmable transaction");
            }
            other => panic!("expected Applied, got {other:?}"),
        }
        assert_eq!(engine.k3s.flannel_iface.as_deref(), Some("kiri-wg0"));

        // Reload persisted state/node.toml as a restart would: [fleet] and mesh_port=51821 must survive.
        let persisted_raw = fs::read_to_string(state_dir.join("node.toml")).expect("persisted node.toml");
        let reloaded = NodeConfig::parse_toml(&persisted_raw).expect("parse persisted node.toml");
        assert_eq!(reloaded.fleet.controller.as_deref(), Some("https://fleet.example:8443"));
        assert_eq!(reloaded.fleet.ca_fingerprint.as_deref(), Some("a".repeat(64).as_str()));
        assert_eq!(reloaded.fleet.join_token.as_deref(), Some("kjt_host_tok"));
        assert_eq!(reloaded.fleet.mesh_port, 51821);
        let boot = fleet::detect_bootstrap_from("", &reloaded).expect("fleet bootstrap survives restart");
        assert_eq!(boot.mesh_port, 51821);

        // Even if a pre-existing persisted file lacked [fleet] or had 51820, bootstrap fallback restores it.
        let mut legacy = sample_cfg();
        restore_host_fleet_from_bootstrap(&mut legacy, &base);
        assert_eq!(legacy.fleet.controller.as_deref(), Some("https://fleet.example:8443"));
        assert_eq!(legacy.fleet.mesh_port, 51821);
        let _ = fs::remove_dir_all(&state_dir);

        let nft_host = firewall::render_nft_ruleset_for_iface(
            &engine.config.network.firewall,
            51821,
            firewall::DEFAULT_MTLS_CONTROL_PORT,
            "kiri-wg0",
        )
        .unwrap();
        assert!(nft_host.contains("iifname \"kiri-wg0\""));
        assert!(!nft_host.contains("iifname \"wg0\""));
        assert!(nft_host.contains("udp dport 51821"));
    }
}
