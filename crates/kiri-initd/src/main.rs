//! `kiri-initd`: Rust PID 1 / node daemon for Kiri Linux.
//!
//! Supervises declarative workloads (OCI containers, KVM VMs via `kiri-vmm`, optional Kubernetes),
//! enforces A/B rootfs rollback on lost connectivity, and serves `kiri-node-proto`.

mod container;
mod oci;
mod pid1;
mod telemetry;

use container::ContainerManager;
use kiri_node_config::NodeConfig;
use kiri_node_proto::{BootState, NodeStatus, Request, Response, Slot, WorkloadStatus, read_frame, tls, write_frame};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

fn now_epoch_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[derive(Debug, Clone)]
pub struct BreakGlassSession {
    pub expires_epoch_secs: u64,
    pub reason: String,
}

#[derive(Debug)]
pub struct NodeEngine {
    pub config: NodeConfig,
    pub previous_config: Option<NodeConfig>,
    pub revision: u64,
    pub active_slot: Slot,
    pub boot_state: BootState,
    pub store_root: PathBuf,
    pub state_dir: Option<PathBuf>,
    pub state_disk_mounted: bool,
    pub execute_workloads: bool,
    pub containers: ContainerManager,
    pub break_glass_sessions: BTreeMap<String, BreakGlassSession>,
}

impl NodeEngine {
    pub fn new(config: NodeConfig) -> Self {
        let store_root = PathBuf::from("/tmp/kiri");
        let mut containers = ContainerManager::new(store_root.clone());
        containers.reconcile(&config.workloads.containers, false);
        Self {
            config,
            previous_config: None,
            revision: 1,
            active_slot: Slot::A,
            boot_state: BootState::Committed,
            store_root,
            state_dir: None,
            state_disk_mounted: false,
            execute_workloads: false,
            containers,
            break_glass_sessions: BTreeMap::new(),
        }
    }

    pub fn with_runtime(mut self, store_root: PathBuf, state_dir: Option<PathBuf>, disk_mounted: bool, execute: bool) -> Self {
        self.store_root = store_root.clone();
        self.state_dir = state_dir;
        self.state_disk_mounted = disk_mounted;
        self.execute_workloads = execute;
        self.containers = ContainerManager::new(store_root);
        // Mark workloads configured immediately; actual pulls/starts run asynchronously after listeners bind.
        self.containers.reconcile(&self.config.workloads.containers, false);
        self
    }

    fn append_audit(&self, entry: &str) {
        let audit_dir = self.store_root.join("audit");
        let _ = fs::create_dir_all(&audit_dir);
        let path = audit_dir.join("break-glass.log");
        if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(f, "[{}] {entry}", now_epoch_secs());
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
            if fs::write(&tmp, toml_str).is_ok() {
                let _ = fs::rename(&tmp, &dst);
            }
        }
        let _ = fs::write(dir.join("revision"), self.revision.to_string());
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
        if self.config.workloads.kubernetes.enabled {
            workloads.push(WorkloadStatus {
                name: "kubernetes".into(),
                kind: "k8s".into(),
                state: "running".into(),
                detail: self.config.workloads.kubernetes.role.clone().unwrap_or_else(|| "node".into()),
            });
        }

        NodeStatus {
            hostname: self.config.node.hostname.clone(),
            image: self.config.node.image.clone(),
            active_slot: self.active_slot,
            boot_state: self.boot_state.clone(),
            config_revision: self.revision,
            ssh_enabled: false,
            break_glass_available: self.config.debug.break_glass_enabled,
            telemetry: telemetry::collect(self.state_disk_mounted),
            workloads,
        }
    }

    /// Checks whether a trial boot or network transaction has exceeded its watchdog deadline and rolls back.
    pub fn check_watchdog(&mut self, now_secs: u64) -> bool {
        if let BootState::Trial { deadline_epoch_secs, .. } = self.boot_state
            && now_secs >= deadline_epoch_secs
        {
            self.active_slot = self.active_slot.other();
            if let Some(prev) = self.previous_config.take() {
                self.config = prev;
            }
            self.boot_state = BootState::Committed;
            return true;
        }
        false
    }

    pub fn handle(&mut self, req: Request) -> Response {
        self.check_watchdog(now_epoch_secs());

        match req {
            Request::GetStatus => Response::Status(self.status()),
            Request::GetConfig => Response::Config(self.config.redacted()),
            Request::DiffConfig { desired } => match desired.validate() {
                Ok(()) => Response::Diff(self.config.diff(&desired)),
                Err(e) => Response::Error { message: e.to_string() },
            },
            Request::ApplyConfig { desired, dry_run } => {
                if let Err(e) = desired.validate() {
                    return Response::Error { message: e.to_string() };
                }
                let diff = self.config.diff(&desired);
                if !dry_run && !diff.is_empty() {
                    let timeout = desired.node.rollback_timeout_secs;
                    if diff.rollback_armed {
                        self.previous_config = Some(self.config.clone());
                        if diff.reboot_required {
                            self.active_slot = self.active_slot.other();
                        }
                        self.boot_state = BootState::Trial {
                            staged_image: desired.node.image.clone(),
                            deadline_epoch_secs: now_epoch_secs().saturating_add(timeout),
                        };
                    }
                    self.config = desired;
                    self.revision += 1;
                    self.persist_config();
                    self.containers.reconcile(&self.config.workloads.containers, self.execute_workloads);
                }
                Response::Applied {
                    revision: self.revision,
                    diff,
                    dry_run,
                }
            }
            Request::ConfirmTransaction => {
                self.boot_state = BootState::Committed;
                self.previous_config = None;
                Response::Confirmed { active_slot: self.active_slot }
            }
            Request::StageUpgrade { oci_ref } => {
                let target_slot = self.active_slot.other();
                self.previous_config = Some(self.config.clone());
                self.boot_state = BootState::Trial {
                    staged_image: oci_ref.clone(),
                    deadline_epoch_secs: now_epoch_secs().saturating_add(self.config.node.rollback_timeout_secs),
                };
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
                        expires_epoch_secs: now.saturating_add(capped),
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
                let now = now_epoch_secs();
                let Some(sess) = self.break_glass_sessions.get(&session_id).cloned() else {
                    return Response::Error {
                        message: format!("unknown break-glass session '{session_id}'"),
                    };
                };
                if now >= sess.expires_epoch_secs {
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
            Request::GetLogs { name, tail } => match self.containers.read_logs(&name, tail) {
                Ok(lines) => Response::Logs { name, lines },
                Err(message) => Response::Error { message },
            },
        }
    }
}

fn serve_stream<S: Read + Write>(mut stream: S, engine: Arc<Mutex<NodeEngine>>) {
    while let Ok(req) = read_frame::<_, Request>(&mut stream) {
        let resp = engine.lock().unwrap().handle(req);
        if write_frame(&mut stream, &resp).is_err() {
            break;
        }
    }
}

fn main() {
    let state_disk_mounted = pid1::bootstrap_early();

    let is_pid1 = std::process::id() == 1;
    let mut args = std::env::args().skip(1);
    let mut config_path = if is_pid1 { PathBuf::from("/etc/kiri/node.toml") } else { PathBuf::from("examples/edge-node.toml") };
    let mut socket_path: Option<PathBuf> = None;
    let mut listen_addr: Option<String> = if is_pid1 { Some("0.0.0.0:7443".to_string()) } else { None };
    let mut pki_dir: Option<PathBuf> = if is_pid1 { Some(PathBuf::from("/etc/kiri/pki")) } else { None };
    let state_dir: Option<PathBuf> = if state_disk_mounted { Some(PathBuf::from("/var/lib/kiri/state")) } else { None };

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => {
                if let Some(p) = args.next() {
                    config_path = PathBuf::from(p);
                }
            }
            "--socket" => {
                if let Some(p) = args.next() {
                    socket_path = Some(PathBuf::from(p));
                }
            }
            "--listen" => {
                listen_addr = args.next();
            }
            "--pki-dir" => {
                if let Some(p) = args.next() {
                    pki_dir = Some(PathBuf::from(p));
                }
            }
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }

    if socket_path.is_none() && listen_addr.is_none() {
        socket_path = Some(PathBuf::from("/tmp/kiri-node.sock"));
    }

    let persisted_cfg = state_dir.as_ref().map(|d| d.join("node.toml")).filter(|p| p.exists());
    let effective_cfg_path = persisted_cfg.as_ref().unwrap_or(&config_path);
    let raw = fs::read_to_string(effective_cfg_path).unwrap_or_else(|e| {
        eprintln!("failed to read {}: {e}", effective_cfg_path.display());
        std::process::exit(1);
    });
    let cfg = NodeConfig::parse_toml(&raw).unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(1);
    });
    pid1::apply_network_and_hostname(&cfg);

    let hostname = cfg.node.hostname.clone();
    let store_root = if state_disk_mounted { PathBuf::from("/var/lib/kiri") } else { PathBuf::from("/tmp/kiri") };
    let mut engine_inner = NodeEngine::new(cfg);
    if let Some(dir) = &state_dir {
        if let Ok(rev_str) = fs::read_to_string(dir.join("revision"))
            && let Ok(rev) = rev_str.trim().parse::<u64>()
        {
            engine_inner.revision = rev;
        }
    }
    engine_inner = engine_inner.with_runtime(store_root, state_dir, state_disk_mounted, is_pid1);
    engine_inner.persist_config();
    let engine = Arc::new(Mutex::new(engine_inner));
    let mut handles = Vec::new();

    // Background boot worker + supervisor: syncs SNTP clock, starts workloads, then supervises every 2s.
    if is_pid1 {
        let sup = Arc::clone(&engine);
        std::thread::spawn(move || {
            pid1::sync_clock_sntp();
            {
                let mut guard = sup.lock().unwrap();
                let desired = guard.config.workloads.containers.clone();
                let exec = guard.execute_workloads;
                guard.containers.reconcile(&desired, exec);
            }
            loop {
                std::thread::sleep(std::time::Duration::from_secs(2));
                let mut guard = sup.lock().unwrap();
                let exec = guard.execute_workloads;
                guard.check_watchdog(now_epoch_secs());
                guard.containers.supervise(exec);
            }
        });
    }

    if let Some(addr) = listen_addr {
        let dir = pki_dir.unwrap_or_else(|| {
            eprintln!("--pki-dir is required when --listen is set");
            std::process::exit(2);
        });
        let server_cfg = tls::server_config_from_dir(&dir).unwrap_or_else(|e| {
            eprintln!("failed to load mTLS PKI from {}: {e}", dir.display());
            std::process::exit(1);
        });
        let listener = TcpListener::bind(&addr).unwrap_or_else(|e| {
            eprintln!("failed to bind mTLS listener on {addr}: {e}");
            std::process::exit(1);
        });
        eprintln!("kiri-initd listening on mtls://{addr} (node={hostname}, slot=A, ssh=disabled)");
        let eng = Arc::clone(&engine);
        handles.push(std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(tcp) = stream else { continue };
                let eng = Arc::clone(&eng);
                let sc = Arc::clone(&server_cfg);
                std::thread::spawn(move || {
                    if let Ok(conn) = rustls::ServerConnection::new(sc) {
                        serve_stream(rustls::StreamOwned::new(conn, tcp), eng);
                    }
                });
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
                std::thread::spawn(move || serve_stream(stream, eng));
            }
        }));
    }

    for h in handles {
        let _ = h.join();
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
}
