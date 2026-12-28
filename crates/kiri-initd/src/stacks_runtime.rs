//! Runs Kiri Stacks tasks as real containers and connects [`StacksWorker`] and `kiri-edge` to the
//! Fleet sync loop.
//!
//! Containers share the node's network, like every other `kiri-initd` container. A task is
//! reachable at the node's mesh address, and only one task per node can own a port. That is
//! checked before a task starts: without the check, its healthcheck could be answered by the task
//! it is meant to replace, and the rollout would go on with a container that never listened.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use kiri_initd::edge_proxy::EdgeProxy;
use kiri_initd::stacks_worker::{
    HostCapacity, StacksWorker, StartedTask, TaskLaunch, TaskRuntime, TaskStatus, WorkerConfig,
};
use kiri_node_config::ContainerWorkload;
use kiri_node_proto::fleet::sha256_hex;
use kiri_stacks_proto::{Assignment, ResourceSpec, ServiceSpec};

use crate::cdi::{self, CdiGpu};
use crate::container::{TaskContainer, TaskExtras, TaskMount};
use crate::fleet::{FleetBootstrap, post_stacks_sync};
use crate::observe::collect_gpu_telemetry_from_sysfs;
use crate::{NodeEngine, oci, telemetry};

const SECRETS_ROOT: &str = "/run/kiri-stacks/secrets";
const LEASE_TTL: Duration = Duration::from_secs(60);
/// Independent heartbeat/sync cadence on the dedicated Stacks sync thread (well under `LEASE_TTL`).
const SYNC_INTERVAL: Duration = Duration::from_secs(5);
const POLL_INTERVAL: Duration = Duration::from_millis(250);
const GPU_RESCAN: Duration = Duration::from_secs(30);
/// How long revocation holds up the fleet loop. Killing continues in the background after it.
const REVOKE_WAIT: Duration = Duration::from_secs(10);
/// Only the end of a log is read back.
const LOG_TAIL_BYTES: u64 = 64 * 1024;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Debug, Default)]
struct SyncLoopState {
    approved: bool,
    revoked: bool,
    stopped: bool,
    machine_token: Option<String>,
    mesh_ip: Option<IpAddr>,
    wake_seq: u64,
}

#[derive(Debug)]
struct SyncLoopShared {
    state: Mutex<SyncLoopState>,
    wake: Condvar,
}

/// The Stacks side of the fleet loop: runs on its own dedicated sync thread so lengthy Fleet
/// operations (K3s binary downloads, A/B release flashing) can never starve the 60s Stacks lease.
#[derive(Debug)]
pub struct StacksAgent {
    worker: StacksWorker,
    shared: Arc<SyncLoopShared>,
}

impl StacksAgent {
    pub fn new(
        boot: &FleetBootstrap,
        machine_id: &str,
        engine: Arc<Mutex<NodeEngine>>,
        store_root: &Path,
    ) -> Self {
        let worker = StacksWorker::new(
            WorkerConfig {
                machine_id: machine_id.to_owned(),
                secrets_root: SECRETS_ROOT.into(),
                require_tmpfs: true,
                journal: Some(store_root.join("stacks/active.json")),
                lease_ttl: LEASE_TTL,
                poll_interval: POLL_INTERVAL,
            },
            Arc::new(ContainerRuntime::new(engine, store_root)),
        );
        let shared = Arc::new(SyncLoopShared {
            state: Mutex::new(SyncLoopState::default()),
            wake: Condvar::new(),
        });
        let thread_worker = worker.clone();
        let thread_shared = Arc::clone(&shared);
        let thread_boot = boot.clone();
        let thread_machine_id = machine_id.to_owned();
        let edge_bind = boot.edge_bind;
        if let Err(e) = std::thread::Builder::new()
            .name("stacks-sync".into())
            .spawn(move || {
                run_sync_loop(
                    thread_worker,
                    thread_shared,
                    thread_boot,
                    thread_machine_id,
                    edge_bind,
                )
            })
        {
            eprintln!("stacks: could not start dedicated sync thread: {e}");
        }
        Self { worker, shared }
    }

    /// Updates approval, credentials, and WireGuard mesh IP from the Fleet loop without blocking.
    /// Wakes the dedicated Stacks sync thread immediately when state changes.
    pub fn update_credentials(
        &self,
        approved: bool,
        machine_token: Option<&str>,
        mesh_ip: Option<&str>,
    ) {
        let parsed_ip = mesh_ip.and_then(|ip| ip.parse().ok());
        let next_token = machine_token.map(str::to_owned);
        let needs_clear = approved && lock(&self.shared.state).revoked;
        if needs_clear {
            // Clear worker revocation BEFORE waking the sync thread so the immediate sync after
            // re-approval does not race and sleep for a full SYNC_INTERVAL.
            self.worker.clear_revoked();
        }
        let mut st = lock(&self.shared.state);
        let changed = st.approved != approved
            || st.machine_token != next_token
            || st.mesh_ip != parsed_ip
            || (approved && st.revoked);
        st.approved = approved;
        if approved {
            st.revoked = false;
        }
        st.machine_token = next_token;
        st.mesh_ip = parsed_ip;
        if changed {
            st.wake_seq = st.wake_seq.wrapping_add(1);
            self.shared.wake.notify_all();
        }
    }

    /// The machine was revoked: pause syncs, end every task, wipe every secret, stop routing.
    pub fn revoke(&self) {
        {
            let mut st = lock(&self.shared.state);
            st.revoked = true;
            st.approved = false;
            st.machine_token = None;
            st.wake_seq = st.wake_seq.wrapping_add(1);
            self.shared.wake.notify_all();
        }
        self.worker.revoke(REVOKE_WAIT);
    }
}

impl Drop for StacksAgent {
    fn drop(&mut self) {
        let mut st = lock(&self.shared.state);
        st.stopped = true;
        st.wake_seq = st.wake_seq.wrapping_add(1);
        self.shared.wake.notify_all();
    }
}

fn run_sync_loop(
    worker: StacksWorker,
    shared: Arc<SyncLoopShared>,
    boot: FleetBootstrap,
    machine_id: String,
    edge_bind: Option<SocketAddr>,
) {
    let mut edge: Option<Arc<EdgeProxy>> = None;
    let mut last_error: Option<String> = None;

    loop {
        let (token, mesh_ip, last_wake_seq) = {
            let mut st = lock(&shared.state);
            loop {
                if st.stopped {
                    return;
                }
                if st.approved && !st.revoked && st.machine_token.is_some() {
                    break (st.machine_token.clone().unwrap(), st.mesh_ip, st.wake_seq);
                }
                st = shared.wake.wait(st).unwrap_or_else(PoisonError::into_inner);
            }
        };

        worker.set_mesh_ip(mesh_ip);
        let edge_res = keep_edge_running(&worker, edge_bind, &mut edge);
        let synced = worker.sync_once(|req| post_stacks_sync(&boot, &machine_id, &token, req));
        let error = edge_res.and(synced).err();
        if error != last_error {
            match &error {
                Some(e) => eprintln!("stacks: {e}"),
                None => eprintln!("stacks: worker sync is working again"),
            }
            last_error = error;
        }

        let st = lock(&shared.state);
        if !st.stopped && st.wake_seq == last_wake_seq {
            let _ = shared
                .wake
                .wait_timeout(st, SYNC_INTERVAL)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

/// Starts the edge proxy when it is enabled, and again if its listener is gone. The node
/// takes part in route cutovers only while it is serving.
fn keep_edge_running(
    worker: &StacksWorker,
    edge_bind: Option<SocketAddr>,
    edge_slot: &mut Option<Arc<EdgeProxy>>,
) -> Result<(), String> {
    let Some(bind) = edge_bind else {
        return Ok(());
    };
    if edge_slot.as_ref().is_some_and(|e| e.is_serving()) {
        return Ok(());
    }
    *edge_slot = None;
    worker.set_edge(None);
    let edge = EdgeProxy::start(bind)
        .map(Arc::new)
        .map_err(|e| format!("kiri-edge cannot listen on {bind}: {e}"))?;
    eprintln!(
        "stacks: kiri-edge listening on http://{}",
        edge.local_addr()
    );
    worker.set_edge(Some(Arc::clone(&edge)));
    *edge_slot = Some(edge);
    Ok(())
}

/// What one running task holds until it is gone.
#[derive(Debug)]
struct LiveTask {
    container: TaskContainer,
    dir: PathBuf,
    _claims: Claims,
}

/// Ports and writable volumes in use by the tasks of this node.
#[derive(Debug)]
struct Claims {
    names: Vec<String>,
    all: Arc<Mutex<BTreeSet<String>>>,
}

impl Claims {
    fn take(all: &Arc<Mutex<BTreeSet<String>>>, names: Vec<String>) -> Result<Self, String> {
        let mut held = lock(all);
        if let Some(taken) = names.iter().find(|n| held.contains(*n)) {
            return Err(format!("{taken} is in use by another task on this node"));
        }
        held.extend(names.iter().cloned());
        Ok(Self {
            names,
            all: Arc::clone(all),
        })
    }
}

impl Drop for Claims {
    fn drop(&mut self) {
        let mut held = lock(&self.all);
        for name in &self.names {
            held.remove(name);
        }
    }
}

#[derive(Debug)]
pub struct ContainerRuntime {
    engine: Arc<Mutex<NodeEngine>>,
    store_root: PathBuf,
    live: Mutex<BTreeMap<String, LiveTask>>,
    claims: Arc<Mutex<BTreeSet<String>>>,
    gpus: Mutex<Option<(Instant, Vec<CdiGpu>)>>,
}

impl ContainerRuntime {
    pub fn new(engine: Arc<Mutex<NodeEngine>>, store_root: &Path) -> Self {
        let runtime = Self {
            engine,
            store_root: store_root.to_path_buf(),
            live: Mutex::default(),
            claims: Arc::default(),
            gpus: Mutex::default(),
        };
        // Writable layers of tasks that ended with the previous boot.
        let _ = fs::remove_dir_all(runtime.tasks_dir());
        runtime
    }

    fn tasks_dir(&self) -> PathBuf {
        self.store_root.join("stacks/tasks")
    }

    fn volume_dir(&self, stack: &str, volume: &str) -> PathBuf {
        self.store_root
            .join("stacks/volumes")
            .join(stack)
            .join(volume)
    }

    fn gpus(&self) -> Vec<CdiGpu> {
        let mut cached = lock(&self.gpus);
        if let Some((at, gpus)) = &*cached
            && at.elapsed() < GPU_RESCAN
        {
            return gpus.clone();
        }
        let gpus = cdi::load(
            &cdi::CDI_DIRS.map(Path::new),
            &collect_gpu_telemetry_from_sysfs(Path::new("/sys/bus/pci/devices")),
            cdi::bdf_of_device_node,
        );
        *cached = Some((Instant::now(), gpus.clone()));
        gpus
    }

    fn extras(
        &self,
        launch: &TaskLaunch<'_>,
        dir: &Path,
        name: &str,
    ) -> Result<TaskExtras, String> {
        let a = launch.assignment;
        let mut mounts = Vec::new();
        for v in &a.spec.volumes {
            let source = self.volume_dir(&a.stack, &v.volume);
            fs::create_dir_all(&source).map_err(|e| format!("create volume {}: {e}", v.volume))?;
            mounts.push(TaskMount {
                source,
                target: v.target.clone(),
                read_only: v.read_only,
            });
        }
        if let Some(secrets) = launch.secrets_dir {
            mounts.push(TaskMount {
                source: secrets.to_path_buf(),
                target: "/run/secrets".into(),
                read_only: true,
            });
        }
        let mut devices = Vec::new();
        for (host, inside) in self.gpu_edits(a)?.into_iter().flat_map(|e| {
            mounts.extend(e.mounts.into_iter().map(|(source, target)| TaskMount {
                source: source.into(),
                target,
                read_only: true,
            }));
            e.devices
        }) {
            // GPUs of one vendor share control nodes.
            if !devices.iter().any(|(_, d)| *d == inside) {
                devices.push((host, inside));
            }
        }
        let normalize_mount_target = |t: &str| {
            let trimmed = t.trim_end_matches('/');
            if trimmed.is_empty() {
                "/".to_owned()
            } else {
                trimmed.to_owned()
            }
        };
        let mut targets = BTreeSet::new();
        mounts.retain(|m| targets.insert(normalize_mount_target(&m.target)));
        let mut tmpfs = a.spec.tmpfs.clone();
        if !targets.contains("/dev/shm")
            && !tmpfs.iter().any(|t| t.trim_end_matches('/') == "/dev/shm")
        {
            tmpfs.push("/dev/shm".into());
        }
        Ok(TaskExtras {
            dir: dir.to_path_buf(),
            entrypoint: a.spec.entrypoint.clone(),
            args: a.spec.command.clone(),
            mounts,
            tmpfs,
            devices,
            hosts: hosts_file(name, &a.spec.extra_hosts),
        })
    }

    fn gpu_edits(&self, a: &Assignment) -> Result<Vec<cdi::Edits>, String> {
        if a.devices.is_empty() {
            return Ok(Vec::new());
        }
        let gpus = self.gpus();
        a.devices
            .iter()
            .map(|id| {
                gpus.iter()
                    .find(|g| g.device.cdi_id == *id)
                    .map(|g| g.edits.clone())
                    .ok_or_else(|| format!("GPU {id} is not available on this node"))
            })
            .collect()
    }
}

/// Readable in logs and metrics, and short enough for a hostname and a cgroup.
fn container_name(a: &Assignment) -> String {
    let id = format!("{}/{}/{}", a.task_id, a.attempt_id, a.generation);
    let service: String = a.service.chars().take(24).collect();
    format!("stk-{service}-{}", &sha256_hex(id.as_bytes())[..16])
}

fn hosts_file(name: &str, extra: &[String]) -> String {
    let mut out = format!("127.0.0.1 localhost {name}\n::1 localhost\n");
    for (host, ip) in extra.iter().filter_map(|e| e.split_once(':')) {
        out.push_str(&format!("{ip} {host}\n"));
    }
    out
}

fn workload(spec: &ServiceSpec) -> ContainerWorkload {
    let ResourceSpec {
        cpu_limit_millicores,
        memory_limit_mib,
        ..
    } = spec.resources;
    ContainerWorkload {
        image: spec.image.clone(),
        command: Vec::new(),
        ports: Vec::new(),
        env: spec.env.clone(),
        restart: Default::default(),
        memory_mib: memory_limit_mib,
        // Percent of one core, rounded up so a small limit does not become none.
        cpu_percent: cpu_limit_millicores.map(|m| m.div_ceil(10).clamp(1, 10_000)),
        pids_max: None,
        privileged: false,
        read_only_rootfs: false,
        network: Default::default(),
    }
}

/// Architecture as OCI images name it.
fn oci_arch(arch: &str) -> &str {
    match arch {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

impl TaskRuntime for ContainerRuntime {
    fn capacity(&self) -> HostCapacity {
        let host = telemetry::collect(false);
        let runs_containers = cfg!(target_os = "linux") && lock(&self.engine).execute_workloads;
        HostCapacity {
            healthy: runs_containers && host.mem_total_kib > 0,
            arch: oci_arch(&host.arch).to_owned(),
            cpu_millicores: u32::try_from(host.cpu_cores.saturating_mul(1000)).unwrap_or(u32::MAX),
            memory_mib: host.mem_total_kib / 1024,
            gpus: self.gpus().into_iter().map(|g| g.device).collect(),
        }
    }

    fn prepare(&self, a: &Assignment) -> Result<(), String> {
        let (registries, state_is_persistent) = {
            let engine = lock(&self.engine);
            if !engine.execute_workloads {
                return Err("this node does not run containers".into());
            }
            (
                engine.config.workloads.registries.clone(),
                engine.state_disk_mounted,
            )
        };
        if a.spec.has_writable_volume() && !state_is_persistent {
            return Err("this node has no state disk, so volumes would be lost on reboot".into());
        }
        self.gpu_edits(a)?;
        oci::ensure_image_with_registries(&self.store_root, &a.spec.image, &registries).map(|_| ())
    }

    fn start(&self, launch: &TaskLaunch<'_>) -> Result<StartedTask, String> {
        let a = launch.assignment;
        let ports = a.spec.required_host_ports();
        let claims = ports
            .iter()
            .map(|p| format!("port {p}"))
            .chain(
                a.spec
                    .writable_volume_names()
                    .iter()
                    .map(|v| format!("volume {}/{v}", a.stack)),
            )
            .collect();
        let claims = Claims::take(&self.claims, claims)?;
        for port in &ports {
            TcpListener::bind((Ipv4Addr::UNSPECIFIED, *port))
                .map_err(|e| format!("port {port} is not free on this node: {e}"))?;
        }

        let name = container_name(a);
        let dir = self.tasks_dir().join(&name);
        let registries = lock(&self.engine).config.workloads.registries.clone();
        let started = self.extras(launch, &dir, &name).and_then(|extras| {
            let mut spec = workload(&a.spec);
            for edits in self.gpu_edits(a)? {
                spec.env.extend(edits.env);
            }
            fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
            let log = dir.join("log");
            TaskContainer::spawn(&self.store_root, &name, &spec, &log, &registries, &extras)
        });
        let container = started.inspect_err(|_| {
            let _ = fs::remove_dir_all(&dir);
        })?;
        eprintln!(
            "stacks: started {name} ({}/{} revision {})",
            a.stack, a.service, a.revision
        );
        lock(&self.live).insert(
            name.clone(),
            LiveTask {
                container,
                dir,
                _claims: claims,
            },
        );
        Ok(StartedTask {
            container_id: name,
            mesh_ip: None,
        })
    }

    fn status(&self, id: &str) -> TaskStatus {
        let exited = match lock(&self.live).get_mut(id) {
            Some(task) => task.container.try_wait(),
            None => Some((125, false)),
        };
        exited.map_or(TaskStatus::Running, |(code, oom_killed)| {
            TaskStatus::Exited { code, oom_killed }
        })
    }

    fn terminate(&self, id: &str) {
        if let Some(task) = lock(&self.live).get(id) {
            task.container.terminate();
        }
    }

    fn kill(&self, id: &str) {
        if let Some(task) = lock(&self.live).get(id) {
            task.container.kill();
        }
    }

    fn logs(&self, id: &str, max: usize) -> Vec<String> {
        let path = self.tasks_dir().join(id).join("log");
        read_tail(&path, max).unwrap_or_default()
    }

    fn remove(&self, id: &str) {
        // The claims go with the entry, after the files are gone.
        if let Some(task) = lock(&self.live).remove(id)
            && let Err(e) = fs::remove_dir_all(&task.dir)
        {
            eprintln!("stacks: could not remove {}: {e}", task.dir.display());
        }
    }
}

fn read_tail(path: &Path, max: usize) -> std::io::Result<Vec<String>> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = fs::File::open(path)?;
    let len = file.metadata()?.len();
    let start = len.saturating_sub(LOG_TAIL_BYTES);
    file.seek(SeekFrom::Start(start))?;
    let mut raw = Vec::new();
    file.take(LOG_TAIL_BYTES).read_to_end(&mut raw)?;
    let text = String::from_utf8_lossy(&raw);
    // The first line is cut unless the whole file was read.
    let lines: Vec<&str> = text.lines().skip(usize::from(start > 0)).collect();
    let skip = lines.len().saturating_sub(max);
    Ok(lines[skip..].iter().map(|l| (*l).to_owned()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assignment(task: &str, spec: serde_json::Value) -> Assignment {
        serde_json::from_value(serde_json::json!({
            "task_id": task, "attempt_id": format!("{task}-a1"), "stack": "shop",
            "service": "web", "revision": 1, "generation": 1, "epoch": 1, "spec": spec,
        }))
        .unwrap()
    }

    fn runtime(root: &Path) -> ContainerRuntime {
        let cfg = kiri_node_config::NodeConfig::parse_toml(
            "schema = \"kiri.node/v1\"\n[node]\nhostname = \"n\"\nimage = \"Kiri Linux 0.2.0\"\n",
        )
        .unwrap();
        let mut engine = NodeEngine::new(cfg);
        engine.execute_workloads = true;
        engine.state_disk_mounted = true;
        ContainerRuntime::new(Arc::new(Mutex::new(engine)), root)
    }

    fn temp_root(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("kiri-stacks-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn maps_limits_names_ports_and_hosts() {
        let a = assignment(
            "shop-web-r1-1",
            serde_json::json!({
                "image": "nginx", "expose": [9000], "extra_hosts": ["db.internal:10.0.0.5", "six:fd00::1"],
                "domains": [{"host": "a.example.com", "port": 8080}],
                "healthcheck": {"probe": {"kind": "tcp", "port": 8081}},
                "resources": {"cpu_limit_millicores": 1505, "memory_limit_mib": 64},
            }),
        );
        let w = workload(&a.spec);
        assert_eq!((w.cpu_percent, w.memory_mib), (Some(151), Some(64)));
        assert!(!w.privileged);
        assert_eq!(
            a.spec.required_host_ports().into_iter().collect::<Vec<_>>(),
            [8080, 8081]
        );
        let name = container_name(&a);
        assert!(name.starts_with("stk-web-") && name.len() <= 63);
        let mut next = a.clone();
        next.generation = 2;
        assert_ne!(container_name(&next), name);
        let hosts = hosts_file(&name, &a.spec.extra_hosts);
        assert!(hosts.contains("10.0.0.5 db.internal\n") && hosts.contains("fd00::1 six\n"));
        assert_eq!(
            (oci_arch("x86_64"), oci_arch("aarch64")),
            ("amd64", "arm64")
        );
    }

    #[test]
    fn a_port_or_writable_volume_belongs_to_one_task() {
        let all = Arc::default();
        let first = Claims::take(&all, vec!["port 80".into(), "volume shop/db".into()]).unwrap();
        let err = Claims::take(&all, vec!["port 81".into(), "port 80".into()]).unwrap_err();
        assert!(err.contains("port 80 is in use"));
        assert_eq!(lock(&all).len(), 2, "a refused claim leaves nothing behind");
        drop(first);
        Claims::take(&all, vec!["port 80".into()]).unwrap();
    }

    #[test]
    fn refuses_ports_in_use_missing_gpus_and_volumes_without_a_disk() {
        let root = temp_root("refuse");
        let rt = runtime(&root);
        let busy = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        let port = busy.local_addr().unwrap().port();
        let a = assignment(
            "t",
            serde_json::json!({"image": "x", "domains": [{"host": "a.example.com", "port": port}]}),
        );
        let err = rt
            .start(&TaskLaunch {
                assignment: &a,
                secrets_dir: None,
            })
            .unwrap_err();
        assert!(err.contains("is not free on this node"), "{err}");
        assert!(lock(&rt.claims).is_empty());

        let mut gpu = assignment("g", serde_json::json!({"image": "x"}));
        gpu.devices = vec!["nvidia.com/gpu=77".into()];
        assert!(rt.prepare(&gpu).unwrap_err().contains("not available"));
        lock(&rt.engine).state_disk_mounted = false;
        let vol = assignment(
            "v",
            serde_json::json!({"image": "x", "volumes": [{"volume": "db", "target": "/data"}]}),
        );
        assert!(rt.prepare(&vol).unwrap_err().contains("no state disk"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn log_tail_drops_the_cut_first_line() {
        let root = temp_root("tail");
        let path = root.join("log");
        fs::write(&path, "a\nb\nc\n").unwrap();
        assert_eq!(read_tail(&path, 2).unwrap(), ["b", "c"]);
        fs::write(
            &path,
            format!("{}\nend\n", "x".repeat(LOG_TAIL_BYTES as usize)),
        )
        .unwrap();
        assert_eq!(read_tail(&path, 10).unwrap(), ["end"]);
        let _ = fs::remove_dir_all(&root);
    }

    /// Runs inside the containers of the test below, which use this test binary as their image.
    #[cfg(target_os = "linux")]
    #[test]
    fn container_payload() {
        extern "C" fn on_term(_: libc::c_int) {
            // SAFETY: _exit is async-signal-safe.
            unsafe { libc::_exit(42) }
        }
        let Ok(mode) = std::env::var("KIRI_TEST_PAYLOAD") else {
            return;
        };
        if mode == "graceful" {
            // SAFETY: installs a handler that only calls _exit.
            unsafe { libc::signal(libc::SIGTERM, on_term as *const () as libc::sighandler_t) };
        }
        if mode == "oom" {
            let mut hog = Vec::new();
            loop {
                hog.push(vec![1u8; 1 << 20]);
            }
        }
        let secret = fs::read_to_string("/run/secrets/token").unwrap();
        assert!(
            fs::write("/run/secrets/token", "x").is_err(),
            "secrets are read-only"
        );
        assert!(
            fs::read_to_string("/etc/hosts")
                .unwrap()
                .contains("10.9.8.7 db.internal")
        );
        assert!(!Path::new("/.pivot_old/etc").exists());
        // `/link` leads to `/etc` in the image: the mount must land in the container's own /etc.
        assert!(Path::new("/etc/inner/volume-marker").exists());
        fs::write("/data/seen", &secret).unwrap();
        fs::write("/scratch/x", "x").unwrap();
        fs::write("/dev/shm/x", "x").unwrap();
        fs::write("/only-in-this-task", "x").unwrap();
        fs::write("/dev/stdout", format!("payload {mode} ready\n")).unwrap();
        let fds = fs::read_dir("/proc/self/fd").unwrap().count();
        assert!(fds < 10, "{fds} descriptors leaked into the container");
        fs::write("/data/ready", "x").unwrap();
        if mode == "crash" {
            // SAFETY: ends the process.
            unsafe { libc::_exit(7) }
        }
        std::thread::sleep(Duration::from_secs(60));
    }

    /// Needs root and a statically linked test binary, for example in a Linux VM:
    /// `cargo zigbuild --tests --target aarch64-unknown-linux-musl`, then run it with
    /// `KIRI_ROOT_TESTS=1`.
    #[cfg(target_os = "linux")]
    #[test]
    fn real_containers_mount_stop_crash_and_clean_up() {
        if std::env::var("KIRI_ROOT_TESTS").as_deref() != Ok("1") {
            eprintln!("skipped: set KIRI_ROOT_TESTS=1 and run as root");
            return;
        }
        let root = temp_root("real");
        let rootfs = root
            .join("images")
            .join(oci::ImageRef::parse("payload:latest").cache_key())
            .join("rootfs");
        fs::create_dir_all(rootfs.join("etc")).unwrap();
        fs::copy(std::env::current_exe().unwrap(), rootfs.join("payload")).unwrap();
        std::os::unix::fs::symlink("/etc", rootfs.join("link")).unwrap();
        fs::write(
            rootfs.join("../config.json"),
            r#"{"entrypoint":["/payload","--exact","stacks_runtime::tests::container_payload","--nocapture"]}"#,
        )
        .unwrap();
        fs::create_dir_all(root.join("stacks/volumes/shop/linked")).unwrap();
        fs::write(root.join("stacks/volumes/shop/linked/volume-marker"), "x").unwrap();
        let secrets = root.join("secrets");
        fs::create_dir_all(&secrets).unwrap();
        fs::write(secrets.join("token"), "s3cret").unwrap();
        let rt = runtime(&root);
        let data = root.join("stacks/volumes/shop/data");

        let run = |task: &str, mode: &str| {
            let _ = fs::remove_dir_all(&data);
            let a = assignment(
                task,
                serde_json::json!({
                    "image": "payload:latest", "env": {"KIRI_TEST_PAYLOAD": mode},
                    "extra_hosts": ["db.internal:10.9.8.7"], "tmpfs": ["/scratch"],
                    "volumes": [
                        {"volume": "data", "target": "/data"},
                        {"volume": "linked", "target": "/link/inner", "read_only": true},
                    ],
                    "resources": {"memory_limit_mib": 128, "cpu_limit_millicores": 1000},
                }),
            );
            rt.prepare(&a).unwrap();
            let id = rt
                .start(&TaskLaunch {
                    assignment: &a,
                    secrets_dir: Some(&secrets),
                })
                .unwrap()
                .container_id;
            (a, id)
        };
        let wait = |id: &str, what: &str, done: &dyn Fn() -> bool| {
            let deadline = Instant::now() + Duration::from_secs(20);
            while !done() {
                assert!(
                    Instant::now() < deadline,
                    "{what} never happened: {:?} {:?}",
                    rt.status(id),
                    rt.logs(id, 50)
                );
                std::thread::sleep(Duration::from_millis(20));
            }
        };
        let exited = |id: &str| matches!(rt.status(id), TaskStatus::Exited { .. });
        let ready = || data.join("ready").exists();

        let (a, id) = run("graceful", "graceful");
        wait(&id, "ready", &ready);
        assert_eq!(rt.status(&id), TaskStatus::Running);
        assert_eq!(fs::read_to_string(data.join("seen")).unwrap(), "s3cret");
        assert!(
            !rootfs.join("only-in-this-task").exists(),
            "image was changed"
        );
        let clash = rt.start(&TaskLaunch {
            assignment: &a,
            secrets_dir: Some(&secrets),
        });
        assert!(clash.unwrap_err().contains("volume shop/data is in use"));
        rt.terminate(&id);
        wait(&id, "exit", &|| exited(&id));
        assert_eq!(
            rt.status(&id),
            TaskStatus::Exited {
                code: 42,
                oom_killed: false
            }
        );
        assert!(
            rt.logs(&id, 50)
                .join("\n")
                .contains("payload graceful ready")
        );
        rt.remove(&id);
        assert_eq!(fs::read_dir(rt.tasks_dir()).unwrap().count(), 0);
        assert!(!crate::cgroup::container_dir(&id).exists());

        // Ignores SIGTERM. Nothing but the caller may end it, not even after 3 seconds.
        let (_, id) = run("stubborn", "stubborn");
        wait(&id, "ready", &ready);
        rt.terminate(&id);
        std::thread::sleep(Duration::from_secs(4));
        assert_eq!(rt.status(&id), TaskStatus::Running, "drain was cut short");
        rt.kill(&id);
        wait(&id, "exit", &|| exited(&id));
        rt.remove(&id);

        for (mode, code, oom_killed) in [("crash", 7, false), ("oom", 137, true)] {
            let (_, id) = run(mode, mode);
            wait(&id, "exit", &|| exited(&id));
            assert_eq!(rt.status(&id), TaskStatus::Exited { code, oom_killed });
            rt.remove(&id);
        }
        assert!(lock(&rt.claims).is_empty());
        fs::remove_dir_all(&root).unwrap();
    }
}
