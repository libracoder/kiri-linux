//! Kiri Stacks worker agent: turns the directives of `POST /v1/stacks/worker/sync` into running
//! containers and reports what it observes.
//!
//! Directives are level-triggered. The control plane repeats a dispatch until it sees the task
//! starting and repeats a stop until it sees the task stopped, so everything here is keyed by
//! `(task_id, attempt_id, generation)` and safe to receive again. Observations work the same way:
//! a terminal one is repeated until a sync carrying it succeeded.
//!
//! Each task has one driver thread that owns its container from image pull to cleanup. Image
//! pulls and drains can take minutes and must not delay the sync, which also renews the node's
//! lease. The driver reports a task as stopped only after the runtime confirmed that every
//! process is gone, because the control plane then hands its volumes and GPUs to another task.
//!
//! Secrets exist as plaintext in two places: in memory until the task starts, and in a per-task
//! directory on tmpfs while it runs. Both are overwritten afterwards, and no error or log line
//! made here contains a value.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{Ordering, compiler_fence};
use std::sync::mpsc::{self, TryRecvError};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use kiri_node_proto::fleet::sha256_hex;
use kiri_stacks_proto::{
    Assignment, GpuDevice, HealthProbe, HealthState, HealthcheckSpec, SecretRef, TaskObservation,
    TaskState, check_protocol_version, validate_name, validate_secret_name,
};
use serde::{Deserialize, Serialize};

use crate::edge_proxy::{EdgeProxy, PublishedRouteTable};

/// Same limit as the control plane applies to a stored secret.
const MAX_SECRET_BYTES: usize = 64 * 1024;
/// Log lines and bytes per line sent with a failed task.
const MAX_LOG_LINES: usize = 50;
const MAX_LOG_LINE_BYTES: usize = 512;
/// Shortest secret line replaced in log lines. Shorter ones would blank out ordinary text.
const MIN_REDACTED_BYTES: usize = 6;
/// Finished tasks remembered so a late or repeated dispatch cannot run them again.
const MAX_FINISHED_TASKS: usize = 512;
/// How long to wait after a kill before trying it again.
const KILL_RETRY: Duration = Duration::from_secs(5);

// -------------------------------------------------------------------------
// Wire types of `POST /v1/stacks/worker/sync`, as defined in `kiri-fleetd/src/stacks.rs`
// -------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WorkerHeartbeat {
    pub machine_id: String,
    pub healthy: bool,
    pub arch: String,
    pub cpu_millicores_total: u32,
    pub memory_mib_total: u64,
    pub gpus: Vec<GpuDevice>,
    pub lease_ttl_ms: Option<u64>,
    pub edge_proxy: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WorkerSyncRequest {
    pub heartbeat: Option<WorkerHeartbeat>,
    pub observations: Vec<TaskObservation>,
    pub edge_ack_generation: Option<u64>,
    pub last_seen_route_generation: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerSyncResponse {
    pub epoch: u64,
    #[serde(default)]
    pub directives: Vec<WorkerDirective>,
    #[serde(default)]
    pub route_table: Option<PublishedRouteTable>,
    #[serde(default)]
    pub server_time_ms: u64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum WorkerDirective {
    DispatchTask {
        assignment: Box<Assignment>,
        #[serde(default)]
        secrets_b64: BTreeMap<String, String>,
    },
    StopTask {
        task_id: String,
        attempt_id: String,
        generation: u64,
        drain_timeout_secs: u32,
    },
}

/// Zeroizes any carried secret values on every drop path (including early returns on stale
/// epochs or revocation).
impl Drop for WorkerDirective {
    fn drop(&mut self) {
        if let Self::DispatchTask { secrets_b64, .. } = self {
            for value in std::mem::take(secrets_b64).into_values() {
                zeroize(&mut value.into_bytes());
            }
        }
    }
}

/// Names the secrets a dispatch carries, never their values.
impl fmt::Debug for WorkerDirective {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DispatchTask {
                assignment,
                secrets_b64,
            } => f
                .debug_struct("DispatchTask")
                .field("task_id", &assignment.task_id)
                .field("attempt_id", &assignment.attempt_id)
                .field("generation", &assignment.generation)
                .field("epoch", &assignment.epoch)
                .field("secrets", &secrets_b64.keys())
                .finish_non_exhaustive(),
            Self::StopTask {
                task_id,
                attempt_id,
                generation,
                drain_timeout_secs,
            } => f
                .debug_struct("StopTask")
                .field("task_id", task_id)
                .field("attempt_id", attempt_id)
                .field("generation", generation)
                .field("drain_timeout_secs", drain_timeout_secs)
                .finish(),
        }
    }
}

// -------------------------------------------------------------------------
// Runtime boundary
// -------------------------------------------------------------------------

/// What this node can offer the scheduler.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostCapacity {
    /// False keeps new tasks away from this node.
    pub healthy: bool,
    pub arch: String,
    pub cpu_millicores: u32,
    pub memory_mib: u64,
    pub gpus: Vec<GpuDevice>,
}

/// Everything a runtime needs to start one task.
#[derive(Debug)]
pub struct TaskLaunch<'a> {
    pub assignment: &'a Assignment,
    /// Directory with one read-only file per secret, to be mounted at `/run/secrets`.
    pub secrets_dir: Option<&'a Path>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartedTask {
    pub container_id: String,
    /// Address other nodes reach the task at, if it differs from the node's own mesh address.
    pub mesh_ip: Option<IpAddr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskStatus {
    Running,
    /// Every process of the task is gone.
    Exited {
        code: i32,
        oom_killed: bool,
    },
}

/// Runs containers for [`StacksWorker`]. Calls for one container come from one thread at a time.
pub trait TaskRuntime: Send + Sync + fmt::Debug {
    fn capacity(&self) -> HostCapacity;
    /// Checks the assignment and fetches its image. May take minutes.
    fn prepare(&self, assignment: &Assignment) -> Result<(), String>;
    /// Starts the container. On error nothing of it may be left running.
    fn start(&self, launch: &TaskLaunch<'_>) -> Result<StartedTask, String>;
    fn status(&self, container_id: &str) -> TaskStatus;
    /// Asks the task to exit (SIGTERM).
    fn terminate(&self, container_id: &str);
    /// Ends every process of the task (SIGKILL).
    fn kill(&self, container_id: &str);
    /// The last `max` log lines.
    fn logs(&self, container_id: &str, max: usize) -> Vec<String>;
    /// Releases what is left of an exited container.
    fn remove(&self, container_id: &str);
}

// -------------------------------------------------------------------------
// Secrets
// -------------------------------------------------------------------------

/// Overwrites `buf` in a way the optimizer must keep.
fn zeroize(buf: &mut [u8]) {
    buf.fill(0);
    std::hint::black_box(buf);
    compiler_fence(Ordering::SeqCst);
}

/// Plaintext secret in memory, overwritten when dropped.
struct SecretBytes(Vec<u8>);

impl Drop for SecretBytes {
    fn drop(&mut self) {
        zeroize(&mut self.0);
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{} secret bytes]", self.0.len())
    }
}

type SecretSet = Vec<(String, SecretBytes)>;

/// Decodes exactly the secrets the assignment declares and checks them against their digests.
/// Anything else in `delivered` is left alone.
fn decode_secrets(
    declared: &[SecretRef],
    delivered: &BTreeMap<String, String>,
) -> Result<SecretSet, String> {
    let mut out = SecretSet::new();
    for sref in declared {
        let name = &sref.name;
        validate_secret_name(name).map_err(|e| e.to_string())?;
        if out.iter().any(|(n, _)| n == name) {
            return Err(format!("secret {name:?} is declared twice"));
        }
        let encoded = delivered
            .get(name)
            .ok_or_else(|| format!("secret {name:?} was not delivered"))?;
        if encoded.len() > MAX_SECRET_BYTES.div_ceil(3) * 4 {
            return Err(format!("secret {name:?} is too large"));
        }
        // The decoder's own message quotes input bytes, so it is not passed on.
        let bytes = B64
            .decode(encoded)
            .map(SecretBytes)
            .map_err(|_| format!("secret {name:?} is not valid base64"))?;
        if format!("sha256:{}", sha256_hex(&bytes.0)) != sref.digest {
            return Err(format!("secret {name:?} does not match its pinned digest"));
        }
        out.push((name.clone(), bytes));
    }
    Ok(out)
}

/// Per-task secret directories below one `0700` root.
#[derive(Debug)]
struct SecretStore {
    root: PathBuf,
    require_tmpfs: bool,
}

/// A task's secret files. Dropping it overwrites and removes them.
#[derive(Debug)]
struct SecretDir {
    path: PathBuf,
}

impl Drop for SecretDir {
    fn drop(&mut self) {
        wipe_secret_dir(&self.path);
    }
}

impl SecretStore {
    fn write(&self, task: &TaskKey, secrets: &SecretSet) -> Result<Option<SecretDir>, String> {
        if secrets.is_empty() {
            return Ok(None);
        }
        let mut private = fs::DirBuilder::new();
        private.mode(0o700);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.root)
            .and_then(|()| fs::set_permissions(&self.root, fs::Permissions::from_mode(0o700)))
            .map_err(|e| format!("create secret directory: {e}"))?;
        if self.require_tmpfs && !is_memory_backed(&self.root) {
            return Err(format!(
                "refusing to write secrets: {} is not on tmpfs",
                self.root.display()
            ));
        }
        let path = self.root.join(task.dir_name()?);
        // Fails if the directory exists, so two tasks never share one.
        private
            .create(&path)
            .map_err(|e| format!("create secret directory: {e}"))?;
        let dir = SecretDir { path };
        for (name, bytes) in secrets {
            validate_secret_name(name).map_err(|e| e.to_string())?;
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o400)
                .open(dir.path.join(name))
                .and_then(|mut f| f.write_all(&bytes.0))
                .map_err(|e| format!("write secret {name:?}: {e}"))?;
        }
        Ok(Some(dir))
    }

    fn wipe_all(&self) {
        let Ok(entries) = fs::read_dir(&self.root) else {
            return;
        };
        for entry in entries.flatten() {
            wipe_secret_dir(&entry.path());
        }
    }
}

/// Overwrites every file in `dir` with zeros, then removes it. Safe to repeat.
fn wipe_secret_dir(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for path in entries.flatten().map(|e| e.path()) {
        if let Ok(meta) = fs::symlink_metadata(&path)
            && meta.is_file()
        {
            let zeros = vec![0u8; usize::try_from(meta.len()).unwrap_or(0)];
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
            let overwritten = fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .and_then(|mut f| f.write_all(&zeros).and_then(|()| f.sync_all()));
            if let Err(e) = overwritten {
                eprintln!("stacks: could not overwrite a secret file: {e}");
            }
        }
        let _ = fs::remove_file(&path);
    }
    if let Err(e) = fs::remove_dir(dir)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        eprintln!("stacks: could not remove a secret directory: {e}");
    }
}

#[cfg(target_os = "linux")]
fn is_memory_backed(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    const TMPFS_MAGIC: u64 = 0x0102_1994;
    const RAMFS_MAGIC: u64 = 0x8584_58f6;
    let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: statfs is plain data, for which all zeros is valid.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: a valid NUL-terminated path and a live output struct.
    let rc = unsafe { libc::statfs(c_path.as_ptr(), &mut st) };
    rc == 0 && matches!(st.f_type as u64 & 0xffff_ffff, TMPFS_MAGIC | RAMFS_MAGIC)
}

#[cfg(not(target_os = "linux"))]
fn is_memory_backed(_path: &Path) -> bool {
    false
}

/// Cuts log lines to size and replaces secret values an application printed.
fn clean_logs(lines: Vec<String>, secrets: Option<&SecretDir>) -> Vec<String> {
    let values: Vec<SecretBytes> = secrets
        .and_then(|dir| fs::read_dir(&dir.path).ok())
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| fs::read(e.path()).ok())
        .map(SecretBytes)
        .collect();
    let needles: Vec<&str> = values
        .iter()
        .filter_map(|v| std::str::from_utf8(&v.0).ok())
        .flat_map(str::lines)
        .map(str::trim)
        .filter(|l| l.len() >= MIN_REDACTED_BYTES)
        .collect();
    let skip = lines.len().saturating_sub(MAX_LOG_LINES);
    lines
        .into_iter()
        .skip(skip)
        .map(|mut line| {
            // Before cutting, so no part of a value is left at the end of a line.
            for needle in &needles {
                if line.contains(needle) {
                    line = line.replace(needle, "[redacted]");
                }
            }
            truncate_utf8(&mut line, MAX_LOG_LINE_BYTES);
            line
        })
        .collect()
}

fn truncate_utf8(s: &mut String, max_bytes: usize) {
    if s.len() <= max_bytes {
        return;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
}

// -------------------------------------------------------------------------
// Worker
// -------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct WorkerConfig {
    pub machine_id: String,
    /// Holds one directory per task. Everything in it is wiped when the worker starts.
    pub secrets_root: PathBuf,
    /// Refuse to write secrets unless `secrets_root` is on tmpfs or ramfs.
    pub require_tmpfs: bool,
    /// Remembers which tasks were running, so they are reported as failed after a restart.
    pub journal: Option<PathBuf>,
    pub lease_ttl: Duration,
    /// How often a driver looks at its container.
    pub poll_interval: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct TaskKey {
    task_id: String,
    attempt_id: String,
    generation: u64,
}

impl TaskKey {
    /// `<task_id>-<attempt_id>`, or a digest of it when that is too long for a file name.
    fn dir_name(&self) -> Result<String, String> {
        check_id("task", &self.task_id)?;
        check_id("attempt", &self.attempt_id)?;
        let name = format!("{}-{}", self.task_id, self.attempt_id);
        Ok(if name.len() <= 200 {
            name
        } else {
            sha256_hex(name.as_bytes())
        })
    }
}

/// Task and attempt IDs become file names, so they may not be able to name another directory.
fn check_id(kind: &str, id: &str) -> Result<(), String> {
    let ok = !id.is_empty()
        && id.len() <= 256
        && !id.starts_with('.')
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if ok {
        Ok(())
    } else {
        Err(format!("{kind} id is not usable as a file name"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Waiting for an older task or the image. No container exists.
    Preparing,
    /// The driver owns a container, or is creating it.
    Active,
    Done,
}

#[derive(Debug)]
struct Entry {
    phase: Phase,
    observation: TaskObservation,
    /// The control plane has seen the terminal observation.
    delivered: bool,
    /// Set once the task has to end; the container is killed at this time.
    stop_by: Option<Instant>,
    /// Kept until the container starts.
    secrets: SecretSet,
    /// Position in the order tasks finished.
    finished_seq: u64,
}

impl Entry {
    fn finish(&mut self, seq: &mut u64, update: impl FnOnce(&mut TaskObservation)) {
        *seq += 1;
        self.phase = Phase::Done;
        self.delivered = false;
        self.secrets.clear();
        self.finished_seq = *seq;
        update(&mut self.observation);
    }
}

fn blank_observation(key: &TaskKey, state: TaskState) -> TaskObservation {
    TaskObservation {
        task_id: key.task_id.clone(),
        attempt_id: key.attempt_id.clone(),
        generation: key.generation,
        container_id: None,
        mesh_ip: None,
        state,
        health: HealthState::Unknown,
        exit_code: None,
        oom_killed: false,
        error: None,
        last_logs: Vec::new(),
    }
}

#[derive(Debug, Default)]
struct State {
    highest_manager_epoch: u64,
    last_seen_route_generation: u64,
    mesh_ip: Option<IpAddr>,
    edge: Option<Arc<EdgeProxy>>,
    revoked: bool,
    revocation_epoch: u64,
    tasks: BTreeMap<TaskKey, Entry>,
    finished_seq: u64,
    journaled: BTreeSet<TaskKey>,
}

#[derive(Debug)]
struct Shared {
    cfg: WorkerConfig,
    runtime: Arc<dyn TaskRuntime>,
    secrets: SecretStore,
    state: Mutex<State>,
    changed: Condvar,
}

/// The worker agent. Cloning shares the same tasks.
#[derive(Debug, Clone)]
pub struct StacksWorker {
    shared: Arc<Shared>,
}

impl StacksWorker {
    pub fn new(cfg: WorkerConfig, runtime: Arc<dyn TaskRuntime>) -> Self {
        let secrets = SecretStore {
            root: cfg.secrets_root.clone(),
            require_tmpfs: cfg.require_tmpfs,
        };
        // Containers do not outlive this process, so whatever is left belongs to nobody.
        secrets.wipe_all();

        let mut state = State::default();
        for key in cfg.journal.as_deref().map(read_journal).unwrap_or_default() {
            let mut entry = new_entry(&key, TaskState::Failed);
            entry.finish(&mut state.finished_seq, |o| {
                o.error = Some("the node restarted while this task was running".into());
            });
            state.journaled.insert(key.clone());
            state.tasks.insert(key, entry);
        }
        Self {
            shared: Arc::new(Shared {
                cfg,
                runtime,
                secrets,
                state: Mutex::new(state),
                changed: Condvar::new(),
            }),
        }
    }

    /// Attaches the edge proxy whose routes this worker keeps up to date.
    pub fn set_edge(&self, edge: Option<Arc<EdgeProxy>>) {
        self.shared.lock().edge = edge;
    }

    /// Address other nodes reach this node at. Tasks cannot be routed without it.
    pub fn set_mesh_ip(&self, ip: Option<IpAddr>) {
        self.shared.lock().mesh_ip = ip;
    }

    pub fn highest_manager_epoch(&self) -> u64 {
        self.shared.lock().highest_manager_epoch
    }

    /// Re-enables syncing after an explicit re-approval following [`Self::revoke`].
    pub fn clear_revoked(&self) {
        self.shared.lock().revoked = false;
    }

    /// Runs one sync through `transport`: reports, then applies the answer.
    pub fn sync_once(
        &self,
        transport: impl FnOnce(&WorkerSyncRequest) -> Result<WorkerSyncResponse, String>,
    ) -> Result<(), String> {
        let start_rev_epoch = {
            let st = self.shared.lock();
            if st.revoked {
                return Err("ignored sync while machine is revoked".into());
            }
            st.revocation_epoch
        };
        let request = self.build_request_if_active(start_rev_epoch)?;
        let response = transport(&request)?;
        self.apply_response(&request, response, start_rev_epoch)
    }

    #[cfg(test)]
    fn build_request(&self) -> WorkerSyncRequest {
        // Reads hardware state, so not under the lock.
        let host = self.shared.runtime.capacity();
        let st = self.shared.lock();
        self.request_from_state(&st, host)
    }

    fn build_request_if_active(&self, start_rev_epoch: u64) -> Result<WorkerSyncRequest, String> {
        // Reads hardware state outside the lock, then re-checks revocation so a concurrent
        // `revoke()` during `capacity()` invalidates this sync instead of being overwritten.
        let host = self.shared.runtime.capacity();
        let st = self.shared.lock();
        if st.revoked || st.revocation_epoch != start_rev_epoch {
            return Err("ignored sync invalidated by revocation".into());
        }
        Ok(self.request_from_state(&st, host))
    }

    fn request_from_state(&self, st: &State, host: HostCapacity) -> WorkerSyncRequest {
        let edge_proxy = st.edge.as_ref().is_some_and(|e| e.is_serving());
        WorkerSyncRequest {
            heartbeat: Some(WorkerHeartbeat {
                machine_id: self.shared.cfg.machine_id.clone(),
                healthy: host.healthy && st.mesh_ip.is_some(),
                arch: host.arch,
                cpu_millicores_total: host.cpu_millicores,
                memory_mib_total: host.memory_mib,
                gpus: host.gpus,
                lease_ttl_ms: u64::try_from(self.shared.cfg.lease_ttl.as_millis()).ok(),
                edge_proxy,
            }),
            observations: st
                .tasks
                .values()
                .filter(|e| !e.delivered)
                .map(|e| e.observation.clone())
                .collect(),
            edge_ack_generation: st.edge.as_ref().and_then(|e| e.acked_generation()),
            // A restarted edge has no routes, and asking from 0 gets it the whole table.
            last_seen_route_generation: st
                .edge
                .as_ref()
                .map_or(st.last_seen_route_generation, |e| {
                    e.applied_generation().unwrap_or(0)
                }),
        }
    }

    fn apply_response(
        &self,
        request: &WorkerSyncRequest,
        response: WorkerSyncResponse,
        start_rev_epoch: u64,
    ) -> Result<(), String> {
        let mut st = self.shared.lock();
        if response.epoch < st.highest_manager_epoch {
            // An old manager's answer proves nothing about what the current one knows.
            return Err(format!(
                "ignored a sync answer from manager epoch {} (current is {})",
                response.epoch, st.highest_manager_epoch
            ));
        }
        if st.revoked || st.revocation_epoch != start_rev_epoch {
            return Err("ignored a sync answer that arrived after revocation".into());
        }
        st.highest_manager_epoch = response.epoch;

        for seen in &request.observations {
            let key = TaskKey {
                task_id: seen.task_id.clone(),
                attempt_id: seen.attempt_id.clone(),
                generation: seen.generation,
            };
            if let Some(entry) = st.tasks.get_mut(&key)
                && entry.observation == *seen
            {
                entry.delivered = entry.phase == Phase::Done;
            }
        }

        // Stops first: a replacement may need the port or volume of the task it replaces.
        let (stops, dispatches): (Vec<_>, Vec<_>) = response
            .directives
            .into_iter()
            .partition(|d| matches!(d, WorkerDirective::StopTask { .. }));
        for mut directive in stops.into_iter().chain(dispatches) {
            match &mut directive {
                WorkerDirective::StopTask {
                    task_id,
                    attempt_id,
                    generation,
                    drain_timeout_secs,
                } => st.stop_task(
                    &TaskKey {
                        task_id: std::mem::take(task_id),
                        attempt_id: std::mem::take(attempt_id),
                        generation: *generation,
                    },
                    Duration::from_secs((*drain_timeout_secs).into()),
                ),
                WorkerDirective::DispatchTask {
                    assignment,
                    secrets_b64,
                } => self.dispatch(&mut st, (**assignment).clone(), std::mem::take(secrets_b64)),
            }
        }
        st.forget_old_tasks();
        let _ = self.shared.write_journal(&mut st);
        // Apply routes while holding `st` so a concurrent `revoke()` cannot have its
        // `clear_routes()` overwritten by a pre-revocation route table.
        let route_result = if let Some(table) = &response.route_table {
            if let Some(edge) = &st.edge {
                edge.apply_route_table(table)
                    .map_err(|e| format!("route table {} refused: {e}", table.generation))
            } else {
                st.last_seen_route_generation = table.generation;
                Ok(())
            }
        } else {
            Ok(())
        };
        drop(st);
        self.shared.changed.notify_all();
        route_result
    }

    fn dispatch(
        &self,
        st: &mut State,
        assignment: Assignment,
        secrets_b64: BTreeMap<String, String>,
    ) {
        // Overwrites the encoded values on every path out of here.
        struct Encoded(BTreeMap<String, String>);
        impl Drop for Encoded {
            fn drop(&mut self) {
                for value in std::mem::take(&mut self.0).into_values() {
                    zeroize(&mut value.into_bytes());
                }
            }
        }
        let encoded = Encoded(secrets_b64);

        let key = TaskKey {
            task_id: assignment.task_id.clone(),
            attempt_id: assignment.attempt_id.clone(),
            generation: assignment.generation,
        };
        if assignment.epoch < st.highest_manager_epoch {
            eprintln!(
                "stacks: ignored task {:?} from manager epoch {} (current is {})",
                key.task_id, assignment.epoch, st.highest_manager_epoch
            );
            return;
        }
        if let Some(known) = st.tasks.get_mut(&key) {
            // Never run the same assignment twice. If it is over, say so again.
            known.delivered = false;
            return;
        }
        let same_task = |k: &TaskKey| k.task_id == key.task_id;
        if st
            .tasks
            .iter()
            .any(|(k, e)| same_task(k) && e.observation.generation > key.generation)
        {
            eprintln!(
                "stacks: ignored superseded generation {} of task {:?}",
                key.generation, key.task_id
            );
            return;
        }

        let mut entry = new_entry(&key, TaskState::Starting);
        match check_assignment(&assignment)
            .and_then(|()| key.dir_name())
            .and_then(|_| decode_secrets(&assignment.secrets, &encoded.0))
        {
            Ok(secrets) => entry.secrets = secrets,
            Err(e) => {
                entry.finish(&mut st.finished_seq, |o| {
                    o.state = TaskState::Failed;
                    o.error = Some(e);
                });
                st.tasks.insert(key, entry);
                return;
            }
        }

        // An older run of the same task has to be gone before this one starts.
        let drain = Duration::from_secs(assignment.spec.update.drain_timeout_secs.into());
        let older: Vec<TaskKey> = st
            .tasks
            .iter()
            .filter(|(k, e)| same_task(k) && e.phase != Phase::Done)
            .map(|(k, _)| k.clone())
            .collect();
        for k in older {
            st.stop_task(&k, drain);
        }

        st.tasks.insert(key.clone(), entry);
        // Recorded before anything runs, so a crash right after cannot hide the task.
        // Refuse to launch an untracked container if journal persistence fails.
        if let Err(e) = self.shared.write_journal(st) {
            st.finish(&key, |o| {
                o.state = TaskState::Failed;
                o.error = Some(e);
            });
            return;
        }
        let shared = Arc::clone(&self.shared);
        let driver_key = key.clone();
        let spawned = std::thread::Builder::new()
            .name("stacks-task".into())
            .spawn(move || shared.drive(&driver_key, &assignment));
        if let Err(e) = spawned {
            st.finish(&key, |o| {
                o.state = TaskState::Failed;
                o.error = Some(format!("could not start a thread for the task: {e}"));
            });
        }
    }

    /// Ends every task at once, wipes all secrets and clears the edge routes. Returns when that is
    /// done or after `wait`; tasks that need longer are still killed in the background.
    pub fn revoke(&self, wait: Duration) {
        let mut st = self.shared.lock();
        st.revoked = true;
        st.revocation_epoch = st.revocation_epoch.wrapping_add(1);
        st.last_seen_route_generation = 0;
        if let Some(edge) = &st.edge {
            edge.clear_routes();
        }
        let live: Vec<TaskKey> = st
            .tasks
            .iter()
            .filter(|(_, e)| e.phase != Phase::Done)
            .map(|(k, _)| k.clone())
            .collect();
        for key in &live {
            st.stop_task(key, Duration::ZERO);
        }
        self.shared.changed.notify_all();

        let deadline = Instant::now() + wait;
        while st.tasks.values().any(|e| e.phase != Phase::Done) {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                eprintln!("stacks: some tasks are still being killed after revocation");
                break;
            }
            st = self
                .shared
                .changed
                .wait_timeout(st, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        let _ = self.shared.write_journal(&mut st);
        // Held under the lock so no driver can write a new directory in between.
        self.shared.secrets.wipe_all();
    }
}

fn new_entry(key: &TaskKey, state: TaskState) -> Entry {
    Entry {
        phase: Phase::Preparing,
        observation: blank_observation(key, state),
        delivered: false,
        stop_by: None,
        secrets: SecretSet::new(),
        finished_seq: 0,
    }
}

/// Repeats the control plane's validation: this is the side that acts on names and paths.
fn check_assignment(a: &Assignment) -> Result<(), String> {
    check_protocol_version(a.protocol_version).map_err(|e| e.to_string())?;
    validate_name("stack", &a.stack).map_err(|e| e.to_string())?;
    validate_name("service", &a.service).map_err(|e| e.to_string())?;
    let volumes = a.spec.volumes.iter().map(|v| v.volume.clone()).collect();
    let secrets = a.secrets.iter().map(|s| s.name.clone()).collect();
    a.spec
        .validate(&a.service, &volumes, &secrets)
        .map_err(|e| e.to_string())?;
    if let Some(HealthcheckSpec {
        probe: HealthProbe::Exec { .. },
        ..
    }) = &a.spec.healthcheck
    {
        // Reporting no result instead would leave the rollout waiting for its deadline.
        return Err(
            "this node cannot run exec healthchecks yet; use an http or tcp healthcheck".into(),
        );
    }
    Ok(())
}

impl State {
    fn finish(&mut self, key: &TaskKey, update: impl FnOnce(&mut TaskObservation)) {
        if let Some(entry) = self.tasks.get_mut(key) {
            entry.finish(&mut self.finished_seq, update);
        }
    }

    /// Ends the task, or confirms that it is not running. Either way the control plane gets a
    /// `Stopped` with the generation it asked about, or it would hold the task's volumes forever.
    fn stop_task(&mut self, key: &TaskKey, drain: Duration) {
        let live = self
            .tasks
            .iter()
            .find(|(k, e)| {
                e.phase != Phase::Done
                    && k.task_id == key.task_id
                    && k.attempt_id == key.attempt_id
                    && e.observation.generation <= key.generation
            })
            .map(|(k, _)| k.clone());
        let Some(live) = live else {
            // Known and over, or never seen here.
            let mut entry = self
                .tasks
                .remove(key)
                .unwrap_or_else(|| new_entry(key, TaskState::Stopped));
            entry.finish(&mut self.finished_seq, |o| {
                o.state = TaskState::Stopped;
                o.health = HealthState::Unknown;
                o.oom_killed = false;
            });
            self.tasks.insert(key.clone(), entry);
            return;
        };
        let Some(entry) = self.tasks.get_mut(&live) else {
            return;
        };
        entry.observation.generation = key.generation;
        // The stop is repeated with every sync, which must not push the deadline back.
        let by = Instant::now() + drain;
        entry.stop_by = Some(entry.stop_by.map_or(by, |old| old.min(by)));
        if entry.phase == Phase::Preparing {
            // No container yet, and the driver checks the phase before it makes one.
            self.finish(&live, |o| o.state = TaskState::Stopped);
        }
    }

    fn forget_old_tasks(&mut self) {
        let mut finished: Vec<(u64, TaskKey)> = self
            .tasks
            .iter()
            .filter(|(_, e)| e.phase == Phase::Done && e.delivered)
            .map(|(k, e)| (e.finished_seq, k.clone()))
            .collect();
        finished.sort();
        let excess = finished.len().saturating_sub(MAX_FINISHED_TASKS);
        for (_, key) in finished.drain(..excess) {
            self.tasks.remove(&key);
        }
    }
}

// -------------------------------------------------------------------------
// Task driver
// -------------------------------------------------------------------------

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records every task whose end the control plane has not seen yet.
    fn write_journal(&self, st: &mut State) -> Result<(), String> {
        let Some(path) = &self.cfg.journal else {
            return Ok(());
        };
        let open: BTreeSet<TaskKey> = st
            .tasks
            .iter()
            .filter(|(_, e)| !e.delivered)
            .map(|(k, _)| k.clone())
            .collect();
        if open == st.journaled {
            return Ok(());
        }
        let tmp = path.with_extension("tmp");
        let written = serde_json::to_vec(&open)
            .map_err(std::io::Error::from)
            .and_then(|json| {
                if let Some(parent) = path.parent() {
                    fs::create_dir_all(parent)?;
                }
                let mut f = fs::File::create(&tmp)?;
                f.write_all(&json)?;
                f.sync_all()?;
                fs::rename(&tmp, path)
            });
        match written {
            Ok(()) => {
                st.journaled = open;
                Ok(())
            }
            Err(e) => {
                let msg = format!("could not write the task journal: {e}");
                eprintln!("stacks: {msg}");
                Err(msg)
            }
        }
    }

    fn finish(&self, key: &TaskKey, update: impl FnOnce(&mut TaskObservation)) {
        self.lock().finish(key, update);
        self.changed.notify_all();
    }

    fn fail(&self, key: &TaskKey, error: String) {
        self.finish(key, |o| {
            // A task that was told to stop has stopped, whatever else went wrong.
            if o.state != TaskState::Stopped {
                o.state = TaskState::Failed;
                o.error = Some(error);
            }
        });
    }

    /// Takes one task from dispatch to its terminal observation.
    fn drive(&self, key: &TaskKey, assignment: &Assignment) {
        if !self.wait_for_older_runs(key) {
            return;
        }
        let prepared = self.runtime.prepare(assignment);

        // From here on a stop has to go through the container, so decide under the lock.
        let secret_dir = {
            let mut st = self.lock();
            let Some(entry) = st.tasks.get_mut(key) else {
                return;
            };
            if entry.phase != Phase::Preparing {
                return;
            }
            if let Err(e) = prepared {
                drop(st);
                return self.fail(key, e);
            }
            entry.phase = Phase::Active;
            let secrets = std::mem::take(&mut entry.secrets);
            match self.secrets.write(key, &secrets) {
                Ok(dir) => dir,
                Err(e) => {
                    drop(st);
                    return self.fail(key, e);
                }
            }
        };

        let started = self.runtime.start(&TaskLaunch {
            assignment,
            secrets_dir: secret_dir.as_ref().map(|d| d.path.as_path()),
        });
        let started = match started {
            Ok(s) => s,
            Err(e) => {
                drop(secret_dir);
                let stopping = self
                    .lock()
                    .tasks
                    .get(key)
                    .is_some_and(|e| e.stop_by.is_some());
                return if stopping {
                    self.finish(key, |o| o.state = TaskState::Stopped)
                } else {
                    self.fail(key, e)
                };
            }
        };
        let id = started.container_id.as_str();

        let address = {
            let mut st = self.lock();
            let address = started.mesh_ip.or(st.mesh_ip);
            if let Some(entry) = st.tasks.get_mut(key) {
                entry.observation.container_id = Some(id.to_owned());
                entry.observation.mesh_ip = address.map(|ip| ip.to_string());
                entry.observation.state = TaskState::Running;
            }
            address
        };
        self.changed.notify_all();

        let mut health = HealthMonitor::new(assignment.spec.healthcheck.clone(), address);
        let (code, oom_killed, stopped) = loop {
            // Status before stop: a crash that happened first is still a crash.
            let status = self.runtime.status(id);
            let mut st = self.lock();
            let Some(entry) = st.tasks.get_mut(key) else {
                break (0, false, true);
            };
            if let TaskStatus::Exited { code, oom_killed } = status {
                break (code, oom_killed, entry.stop_by.is_some());
            }
            if entry.stop_by.is_some() {
                entry.observation.state = TaskState::Draining;
                drop(st);
                break (self.stop_container(key, id), false, true);
            }
            entry.observation.health = health.poll();
            drop(
                self.changed
                    .wait_timeout(st, self.cfg.poll_interval)
                    .unwrap_or_else(PoisonError::into_inner),
            );
        };

        // A scheduled job that exits with 0 is done. The control plane tells jobs from services.
        let failed = !stopped && (code != 0 || oom_killed);
        let last_logs = if failed {
            clean_logs(self.runtime.logs(id, MAX_LOG_LINES), secret_dir.as_ref())
        } else {
            Vec::new()
        };
        drop(secret_dir);
        self.runtime.remove(id);
        self.finish(key, |o| {
            o.state = if failed {
                TaskState::Failed
            } else {
                TaskState::Stopped
            };
            o.health = HealthState::Unknown;
            o.exit_code = Some(code);
            o.oom_killed = failed && oom_killed;
            o.error = failed.then(|| {
                if oom_killed {
                    "the container ran out of memory".to_owned()
                } else {
                    format!("the container exited with code {code}")
                }
            });
            o.last_logs = last_logs;
        });
    }

    /// Waits until no older run of the task is left. False if the task was stopped meanwhile.
    fn wait_for_older_runs(&self, key: &TaskKey) -> bool {
        let mut st = self.lock();
        loop {
            if st
                .tasks
                .get(key)
                .is_none_or(|e| e.phase != Phase::Preparing)
            {
                return false;
            }
            let busy = st
                .tasks
                .iter()
                .any(|(k, e)| k != key && k.task_id == key.task_id && e.phase == Phase::Active);
            if !busy {
                return true;
            }
            st = self
                .changed
                .wait_timeout(st, self.cfg.poll_interval)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// SIGTERM, the drain period, SIGKILL. Returns the exit code once every process is gone, and
    /// keeps trying until then: claiming it earlier could put two writers on one volume.
    fn stop_container(&self, key: &TaskKey, id: &str) -> i32 {
        self.runtime.terminate(id);
        let mut next_kill: Option<Instant> = None;
        loop {
            if let TaskStatus::Exited { code, .. } = self.runtime.status(id) {
                return code;
            }
            let now = Instant::now();
            let st = self.lock();
            // Read again each time, since a revocation moves the deadline forward.
            let stop_by = st.tasks.get(key).and_then(|e| e.stop_by).unwrap_or(now);
            let kill_at = next_kill.unwrap_or(stop_by);
            if now >= kill_at {
                drop(st);
                self.runtime.kill(id);
                next_kill = Some(now + KILL_RETRY);
                continue;
            }
            let wait = self
                .cfg
                .poll_interval
                .min(kill_at.saturating_duration_since(now))
                .max(Duration::from_millis(1));
            drop(
                self.changed
                    .wait_timeout(st, wait)
                    .unwrap_or_else(PoisonError::into_inner),
            );
        }
    }
}

fn read_journal(path: &Path) -> BTreeSet<TaskKey> {
    match fs::read(path) {
        Ok(raw) => serde_json::from_slice(&raw).unwrap_or_else(|e| {
            eprintln!("stacks: ignored a damaged task journal: {e}");
            BTreeSet::new()
        }),
        Err(_) => BTreeSet::new(),
    }
}

// -------------------------------------------------------------------------
// Healthchecks
// -------------------------------------------------------------------------

/// Runs a task's healthcheck on helper threads so a hanging probe never delays a stop.
#[derive(Debug)]
struct HealthMonitor {
    spec: Option<HealthcheckSpec>,
    address: Option<IpAddr>,
    started: Instant,
    next: Instant,
    running: Option<mpsc::Receiver<bool>>,
    failures: u32,
    health: HealthState,
}

impl HealthMonitor {
    fn new(spec: Option<HealthcheckSpec>, address: Option<IpAddr>) -> Self {
        let now = Instant::now();
        Self {
            health: if spec.is_none() {
                HealthState::Healthy
            } else {
                HealthState::Unknown
            },
            spec,
            address,
            started: now,
            next: now,
            running: None,
            failures: 0,
        }
    }

    fn poll(&mut self) -> HealthState {
        // Without an address nobody can reach the task, so there is nothing to probe.
        let (Some(spec), Some(address)) = (&self.spec, self.address) else {
            return self.health;
        };
        if let Some(rx) = &self.running {
            let passed = match rx.try_recv() {
                Ok(passed) => passed,
                Err(TryRecvError::Empty) => return self.health,
                Err(TryRecvError::Disconnected) => false,
            };
            self.running = None;
            self.next = Instant::now() + Duration::from_secs(spec.interval_secs.into());
            if passed {
                self.failures = 0;
                self.health = HealthState::Healthy;
            } else if self.health == HealthState::Healthy
                || self.started.elapsed() >= Duration::from_secs(spec.start_period_secs.into())
            {
                // Failures only count once the task had its time to start.
                self.failures = self.failures.saturating_add(1);
                if self.failures >= spec.retries {
                    self.health = HealthState::Unhealthy;
                }
            } else {
                // Look again soon, so a slow start does not wait a whole interval extra.
                self.next = Instant::now()
                    + Duration::from_secs(spec.interval_secs.into()).min(Duration::from_secs(1));
            }
        }
        if Instant::now() >= self.next {
            let (tx, rx) = mpsc::channel();
            let probe = spec.probe.clone();
            let timeout = Duration::from_secs(spec.timeout_secs.into());
            let spawned = std::thread::Builder::new()
                .name("stacks-probe".into())
                .spawn(move || {
                    let _ = tx.send(run_probe(&probe, address, timeout));
                });
            if spawned.is_ok() {
                self.running = Some(rx);
            }
        }
        self.health
    }
}

fn run_probe(probe: &HealthProbe, address: IpAddr, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    let connect = |port| TcpStream::connect_timeout(&SocketAddr::new(address, port), timeout);
    match probe {
        HealthProbe::Tcp { port } => connect(*port).is_ok(),
        HealthProbe::Http { path, port } => {
            let Ok(mut stream) = connect(*port) else {
                return false;
            };
            let request = format!(
                "GET {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: kiri-healthcheck\r\nConnection: close\r\n\r\n",
                SocketAddr::new(address, *port)
            );
            let _ = stream.set_write_timeout(Some(timeout));
            if stream.write_all(request.as_bytes()).is_err() {
                return false;
            }
            // `HTTP/1.1 200` is all that matters.
            let mut head = [0u8; 12];
            let mut have = 0;
            while have < head.len() {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() || stream.set_read_timeout(Some(left)).is_err() {
                    return false;
                }
                match stream.read(&mut head[have..]) {
                    Ok(n) if n > 0 => have += n,
                    _ => return false,
                }
            }
            head.starts_with(b"HTTP/1.") && matches!(head[9], b'2' | b'3')
        }
        HealthProbe::Exec { .. } => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kiri_stacks_proto::ServiceSpec;
    use std::net::{Ipv4Addr, TcpListener};
    use std::sync::atomic::AtomicU64;

    const SECRET: &str = "correct horse battery staple";

    /// Deterministic runtime: containers exist only as entries whose status the test controls.
    #[derive(Debug, Default)]
    struct FakeRuntime {
        state: Mutex<FakeState>,
        changed: Condvar,
    }

    #[derive(Debug, Default)]
    struct FakeState {
        status: BTreeMap<String, TaskStatus>,
        calls: Vec<String>,
        /// Content and mode of the secret files at start.
        secrets: Vec<(String, String, u32)>,
        logs: Vec<String>,
        /// `prepare` blocks while this is set.
        hold_pull: bool,
        ignore_term: bool,
        unkillable: bool,
        pull_error: Option<String>,
    }

    impl FakeRuntime {
        fn with<T>(&self, f: impl FnOnce(&mut FakeState) -> T) -> T {
            let out = f(&mut self.state.lock().unwrap());
            self.changed.notify_all();
            out
        }

        fn calls(&self, prefix: &str) -> Vec<String> {
            self.with(|s| {
                s.calls
                    .iter()
                    .filter(|c| c.starts_with(prefix))
                    .cloned()
                    .collect()
            })
        }

        fn exit(&self, id: &str, code: i32, oom_killed: bool) {
            self.with(|s| {
                s.status
                    .insert(id.into(), TaskStatus::Exited { code, oom_killed })
            });
        }
    }

    impl TaskRuntime for FakeRuntime {
        fn capacity(&self) -> HostCapacity {
            HostCapacity {
                healthy: true,
                arch: "amd64".into(),
                cpu_millicores: 4000,
                memory_mib: 8192,
                gpus: Vec::new(),
            }
        }

        fn prepare(&self, a: &Assignment) -> Result<(), String> {
            let mut st = self.state.lock().unwrap();
            st.calls.push(format!("prepare {}", a.attempt_id));
            while st.hold_pull {
                st = self.changed.wait(st).unwrap();
            }
            st.pull_error.clone().map_or(Ok(()), Err)
        }

        fn start(&self, launch: &TaskLaunch<'_>) -> Result<StartedTask, String> {
            let id = format!("c-{}", launch.assignment.attempt_id);
            self.with(|s| {
                s.calls.push(format!("start {id}"));
                s.status.insert(id.clone(), TaskStatus::Running);
                for e in launch
                    .secrets_dir
                    .into_iter()
                    .flat_map(|d| fs::read_dir(d).unwrap().flatten())
                {
                    s.secrets.push((
                        e.file_name().into_string().unwrap(),
                        fs::read_to_string(e.path()).unwrap(),
                        e.metadata().unwrap().permissions().mode() & 0o777,
                    ));
                }
            });
            Ok(StartedTask {
                container_id: id,
                mesh_ip: None,
            })
        }

        fn status(&self, id: &str) -> TaskStatus {
            self.with(|s| s.status[id])
        }

        fn terminate(&self, id: &str) {
            self.with(|s| {
                s.calls.push(format!("term {id}"));
                if !s.ignore_term {
                    s.status.insert(
                        id.into(),
                        TaskStatus::Exited {
                            code: 0,
                            oom_killed: false,
                        },
                    );
                }
            });
        }

        fn kill(&self, id: &str) {
            self.with(|s| {
                s.calls.push(format!("kill {id}"));
                if !s.unkillable {
                    s.status.insert(
                        id.into(),
                        TaskStatus::Exited {
                            code: 137,
                            oom_killed: false,
                        },
                    );
                }
            });
        }

        fn logs(&self, _id: &str, _max: usize) -> Vec<String> {
            self.with(|s| s.logs.clone())
        }

        fn remove(&self, id: &str) {
            self.with(|s| s.calls.push(format!("remove {id}")));
        }
    }

    struct Bench {
        dir: PathBuf,
        runtime: Arc<FakeRuntime>,
        worker: StacksWorker,
    }

    impl Drop for Bench {
        fn drop(&mut self) {
            self.runtime.with(|s| s.hold_pull = false);
            self.worker.revoke(Duration::from_secs(5));
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    impl Bench {
        fn new() -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "kiri-stacks-worker-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            let runtime = Arc::new(FakeRuntime::default());
            let worker = Self::worker(&dir, &runtime);
            Self {
                dir,
                runtime,
                worker,
            }
        }

        fn worker(dir: &Path, runtime: &Arc<FakeRuntime>) -> StacksWorker {
            let worker = StacksWorker::new(
                WorkerConfig {
                    machine_id: "km-test".into(),
                    secrets_root: dir.join("secrets"),
                    require_tmpfs: false,
                    journal: Some(dir.join("active.json")),
                    lease_ttl: Duration::from_secs(30),
                    poll_interval: Duration::from_millis(5),
                },
                Arc::clone(runtime) as Arc<dyn TaskRuntime>,
            );
            worker.set_mesh_ip(Some(Ipv4Addr::LOCALHOST.into()));
            worker
        }

        /// One sync answered with `directives`. Returns what the worker reported.
        fn sync(&self, epoch: u64, directives: Vec<WorkerDirective>) -> Vec<TaskObservation> {
            let mut seen = Vec::new();
            self.worker
                .sync_once(|req| {
                    seen = req.observations.clone();
                    Ok(answer(epoch, directives))
                })
                .unwrap();
            seen
        }

        /// Current observations, without a successful sync that would settle them.
        fn peek(&self) -> Vec<TaskObservation> {
            self.worker.build_request().observations
        }

        fn wait_for(&self, state: TaskState) -> TaskObservation {
            self.wait(|o| o.state == state)
        }

        fn wait(&self, want: impl Fn(&TaskObservation) -> bool) -> TaskObservation {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let seen = self.peek();
                if let Some(o) = seen.iter().find(|o| want(o)) {
                    return o.clone();
                }
                assert!(Instant::now() < deadline, "never happened, have {seen:?}");
                std::thread::sleep(Duration::from_millis(2));
            }
        }

        fn secret_dirs(&self) -> usize {
            fs::read_dir(self.dir.join("secrets")).map_or(0, |d| d.flatten().count())
        }
    }

    fn answer(epoch: u64, directives: Vec<WorkerDirective>) -> WorkerSyncResponse {
        WorkerSyncResponse {
            epoch,
            directives,
            route_table: None,
            server_time_ms: 0,
        }
    }

    fn spec(extra: &str) -> ServiceSpec {
        serde_json::from_str(&format!(r#"{{"image":"nginx:1.27"{extra}}}"#)).unwrap()
    }

    fn assignment(task: &str, generation: u64, epoch: u64) -> Assignment {
        Assignment {
            protocol_version: 1,
            task_id: task.into(),
            attempt_id: format!("{task}-a1"),
            stack: "shop".into(),
            service: "web".into(),
            revision: 1,
            generation,
            epoch,
            spec: spec(""),
            devices: Vec::new(),
            secrets: Vec::new(),
            lease_secs: None,
        }
    }

    fn dispatch(assignment: Assignment) -> WorkerDirective {
        WorkerDirective::DispatchTask {
            assignment: Box::new(assignment),
            secrets_b64: BTreeMap::new(),
        }
    }

    fn dispatch_secret(mut a: Assignment, name: &str) -> WorkerDirective {
        a.secrets = vec![SecretRef {
            name: name.into(),
            version: 1,
            digest: format!("sha256:{}", sha256_hex(SECRET.as_bytes())),
        }];
        WorkerDirective::DispatchTask {
            assignment: Box::new(a),
            secrets_b64: BTreeMap::from([
                (name.into(), B64.encode(SECRET)),
                ("undeclared".into(), "%%% not base64 %%%".into()),
            ]),
        }
    }

    fn stop(task: &str, generation: u64, drain_timeout_secs: u32) -> WorkerDirective {
        WorkerDirective::StopTask {
            task_id: task.into(),
            attempt_id: format!("{task}-a1"),
            generation,
            drain_timeout_secs,
        }
    }

    #[test]
    fn repeated_dispatch_starts_a_task_once() {
        let b = Bench::new();
        b.runtime.with(|s| s.hold_pull = true);
        for _ in 0..5 {
            b.sync(1, vec![dispatch(assignment("t", 1, 1))]);
        }
        assert_eq!(b.peek()[0].state, TaskState::Starting);
        b.runtime.with(|s| s.hold_pull = false);
        let running = b.wait_for(TaskState::Running);
        assert_eq!(running.health, HealthState::Healthy, "has no healthcheck");
        assert_eq!(running.mesh_ip.as_deref(), Some("127.0.0.1"));
        for _ in 0..5 {
            b.sync(1, vec![dispatch(assignment("t", 1, 1))]);
        }
        b.runtime.exit("c-t-a1", 3, false);
        assert_eq!(b.wait_for(TaskState::Failed).exit_code, Some(3));

        // Settled by a sync, then repeated: reported again, not run again.
        b.sync(1, vec![]);
        assert!(b.peek().is_empty());
        b.sync(1, vec![dispatch(assignment("t", 1, 1))]);
        assert_eq!(b.wait_for(TaskState::Failed).generation, 1);
        assert_eq!(b.runtime.calls("prepare").len(), 1);
        assert_eq!(b.runtime.calls("start").len(), 1);
    }

    #[test]
    fn stale_epoch_and_superseded_generation_are_ignored() {
        let b = Bench::new();
        b.sync(5, vec![dispatch(assignment("current", 10, 5))]);
        b.wait_for(TaskState::Running);

        // An assignment from an old manager inside a current answer.
        b.sync(5, vec![dispatch(assignment("old", 11, 4))]);
        // A whole answer from an old manager, which may not stop anything either.
        let err = b
            .worker
            .sync_once(|_| {
                Ok(answer(
                    4,
                    vec![stop("current", 10, 0), dispatch(assignment("old", 12, 5))],
                ))
            })
            .unwrap_err();
        assert!(err.contains("manager epoch 4"), "{err}");
        // An older generation of a task that already moved on.
        b.sync(5, vec![dispatch(assignment("current", 9, 5))]);

        assert_eq!(b.worker.highest_manager_epoch(), 5);
        let seen = b.peek();
        assert_eq!(seen.len(), 1);
        assert_eq!(
            (seen[0].generation, seen[0].state),
            (10, TaskState::Running)
        );
        assert_eq!(b.runtime.calls("start").len(), 1);
        b.sync(6, vec![]);
        assert_eq!(b.worker.highest_manager_epoch(), 6);
    }

    #[test]
    fn a_stale_answer_does_not_settle_terminal_observations() {
        let b = Bench::new();
        b.sync(5, vec![dispatch(assignment("t", 1, 5))]);
        b.wait_for(TaskState::Running);
        b.runtime.exit("c-t-a1", 1, false);
        b.wait_for(TaskState::Failed);
        assert!(b.worker.sync_once(|_| Ok(answer(4, vec![]))).is_err());
        assert!(b.worker.sync_once(|_| Err("network".into())).is_err());
        assert_eq!(b.sync(5, vec![]).len(), 1, "still reported");
        assert!(b.sync(5, vec![]).is_empty(), "settled");
    }

    #[test]
    fn secrets_are_private_files_and_vanish_on_stop() {
        let b = Bench::new();
        let directive = dispatch_secret(assignment("t", 1, 1), "db_password");
        let shown = format!("{directive:?}");
        assert!(shown.contains("db_password") && !shown.contains(&B64.encode(SECRET)));
        b.sync(1, vec![directive]);
        b.wait_for(TaskState::Running);
        let seen = b.runtime.with(|s| s.secrets.clone());
        assert_eq!(seen, [("db_password".into(), SECRET.into(), 0o400)]);
        let task_dir = b.dir.join("secrets/t-t-a1");
        for dir in [&task_dir, &b.dir.join("secrets")] {
            let mode = fs::metadata(dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "{}", dir.display());
        }

        // A second name for the same file shows what was left in it when it was unlinked.
        let witness = b.dir.join("witness");
        fs::hard_link(task_dir.join("db_password"), &witness).unwrap();
        b.sync(1, vec![stop("t", 1, 5)]);
        b.wait_for(TaskState::Stopped);
        assert_eq!(b.secret_dirs(), 0);
        assert_eq!(fs::read(&witness).unwrap(), vec![0u8; SECRET.len()]);
        let journal = fs::read_to_string(b.dir.join("active.json")).unwrap();
        assert!(!journal.contains(SECRET));
    }

    #[test]
    fn secrets_are_wiped_on_crash_and_kept_out_of_reported_logs() {
        let b = Bench::new();
        b.sync(1, vec![dispatch_secret(assignment("t", 1, 1), "token")]);
        b.wait_for(TaskState::Running);
        b.runtime.with(|s| {
            s.logs = (0..80).map(|i| format!("line {i}")).collect();
            s.logs.push(format!("connecting with {SECRET}!"));
            s.logs.push(format!(
                "{}{SECRET}",
                "é".repeat(MAX_LOG_LINE_BYTES / 2 - 4)
            ));
        });
        b.runtime.exit("c-t-a1", 137, true);
        let failed = b.wait_for(TaskState::Failed);
        assert!(failed.oom_killed);
        assert_eq!(failed.last_logs.len(), MAX_LOG_LINES);
        assert!(
            failed
                .last_logs
                .iter()
                .all(|l| l.len() <= MAX_LOG_LINE_BYTES)
        );
        let logs = failed.last_logs.join("\n");
        assert!(logs.contains("connecting with [redacted]!"));
        assert!(!logs.contains("correct"));
        assert_eq!(b.secret_dirs(), 0);
    }

    #[test]
    fn unsafe_secret_names_and_task_ids_are_refused() {
        let b = Bench::new();
        let mut bad_id = assignment("t", 1, 1);
        bad_id.task_id = "../../etc".into();
        let mut bad_attempt = assignment("u", 2, 1);
        bad_attempt.attempt_id = "a/b".into();
        b.sync(
            1,
            vec![
                dispatch_secret(assignment("n1", 3, 1), "../escape"),
                dispatch_secret(assignment("n2", 4, 1), "a/b"),
                dispatch_secret(assignment("n3", 5, 1), "nul\0"),
                dispatch_secret(bad_id, "ok"),
                dispatch_secret(bad_attempt, "ok"),
            ],
        );
        let seen = b.peek();
        assert_eq!(seen.len(), 5);
        assert!(seen.iter().all(|o| o.state == TaskState::Failed));
        assert!(b.runtime.calls("").is_empty());
        assert_eq!(b.secret_dirs(), 0);
        assert!(!b.dir.join("escape").exists());
    }

    #[test]
    fn missing_damaged_or_substituted_secrets_fail_without_showing_values() {
        let good = SecretRef {
            name: "s".into(),
            version: 1,
            digest: format!("sha256:{}", sha256_hex(SECRET.as_bytes())),
        };
        let one = |v: &str| BTreeMap::from([("s".to_owned(), v.to_owned())]);
        let refs = std::slice::from_ref(&good);
        for (delivered, want) in [
            (BTreeMap::new(), "not delivered"),
            (one("?secretvalue?"), "not valid base64"),
            (one(&B64.encode("another value")), "pinned digest"),
            (one(&"A".repeat(MAX_SECRET_BYTES * 2)), "too large"),
        ] {
            let err = decode_secrets(refs, &delivered).unwrap_err();
            assert!(err.contains(want), "{err}");
            assert!(!err.contains("secretvalue"));
        }
        assert_eq!(
            decode_secrets(refs, &one(&B64.encode(SECRET))).unwrap()[0]
                .1
                .0,
            SECRET.as_bytes()
        );
    }

    #[test]
    fn stopping_an_unknown_or_finished_task_confirms_the_exact_generation() {
        let b = Bench::new();
        b.sync(1, vec![stop("never-seen", 42, 30)]);
        let seen = b.sync(1, vec![dispatch(assignment("t", 7, 1))]);
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].task_id, "never-seen");
        assert_eq!(
            (seen[0].generation, seen[0].state),
            (42, TaskState::Stopped)
        );

        b.wait_for(TaskState::Running);
        b.runtime.exit("c-t-a1", 1, false);
        b.wait_for(TaskState::Failed);
        b.sync(1, vec![stop("t", 7, 30)]);
        assert_eq!(b.wait_for(TaskState::Stopped).generation, 7);
        // Asked again after it was settled, it is confirmed again.
        b.sync(1, vec![]);
        b.sync(1, vec![stop("t", 7, 30), stop("t", 9, 30)]);
        let mut generations: Vec<_> = b.sync(1, vec![]).iter().map(|o| o.generation).collect();
        generations.sort_unstable();
        assert_eq!(generations, [7, 9]);
        assert!(b.runtime.calls("term").is_empty());
    }

    #[test]
    fn stop_drains_then_kills_and_only_then_confirms() {
        let b = Bench::new();
        b.runtime.with(|s| {
            s.ignore_term = true;
            s.unkillable = true;
        });
        b.sync(1, vec![dispatch(assignment("t", 1, 1))]);
        b.wait_for(TaskState::Running);
        let asked = Instant::now();
        b.sync(1, vec![stop("t", 1, 1)]);
        // Repeating the stop must not restart the drain period.
        while b.runtime.calls("kill").is_empty() {
            b.sync(1, vec![stop("t", 1, 1)]);
            std::thread::sleep(Duration::from_millis(5));
            assert!(asked.elapsed() < Duration::from_secs(3));
        }
        assert!(
            asked.elapsed() >= Duration::from_secs(1),
            "killed too early"
        );
        assert_eq!(
            b.peek()[0].state,
            TaskState::Draining,
            "still has processes"
        );
        b.runtime.exit("c-t-a1", 137, false);
        let stopped = b.wait_for(TaskState::Stopped);
        assert_eq!((stopped.generation, stopped.exit_code), (1, Some(137)));
        assert_eq!(b.runtime.calls("term").len(), 1);
    }

    #[test]
    fn stop_during_image_pull_confirms_at_once_and_never_starts() {
        let b = Bench::new();
        b.runtime.with(|s| s.hold_pull = true);
        b.sync(1, vec![dispatch_secret(assignment("t", 1, 1), "s")]);
        b.sync(1, vec![stop("t", 1, 30)]);
        assert_eq!(b.peek()[0].state, TaskState::Stopped);
        b.runtime.with(|s| s.hold_pull = false);
        std::thread::sleep(Duration::from_millis(50));
        assert!(b.runtime.calls("start").is_empty());
        assert_eq!(b.secret_dirs(), 0);
    }

    #[test]
    fn a_newer_generation_waits_until_the_older_run_is_gone() {
        let b = Bench::new();
        b.runtime.with(|s| s.ignore_term = true);
        b.sync(1, vec![dispatch(assignment("t", 1, 1))]);
        b.wait_for(TaskState::Running);
        let mut newer = assignment("t", 2, 1);
        newer.attempt_id = "t-a2".into();
        b.sync(1, vec![dispatch(newer)]);
        b.wait_for(TaskState::Draining);
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(b.runtime.calls("start").len(), 1);
        b.runtime.exit("c-t-a1", 0, false);
        b.wait(|o| o.generation == 2 && o.state == TaskState::Running);
    }

    #[test]
    fn revocation_kills_tasks_wipes_secrets_and_clears_routes() {
        let b = Bench::new();
        let edge = Arc::new(EdgeProxy::start((Ipv4Addr::LOCALHOST, 0).into()).unwrap());
        b.worker.set_edge(Some(Arc::clone(&edge)));
        b.worker
            .sync_once(|req| {
                assert!(req.heartbeat.as_ref().unwrap().edge_proxy);
                assert_eq!(req.edge_ack_generation, None);
                Ok(WorkerSyncResponse {
                    route_table: Some(PublishedRouteTable {
                        generation: 3,
                        acked_generation: 0,
                        routes: vec![],
                    }),
                    ..answer(
                        1,
                        vec![
                            dispatch_secret(assignment("a", 1, 1), "s"),
                            dispatch_secret(assignment("b", 2, 1), "s"),
                        ],
                    )
                })
            })
            .unwrap();
        b.wait(|o| o.task_id == "a" && o.state == TaskState::Running);
        b.wait(|o| o.task_id == "b" && o.state == TaskState::Running);
        assert_eq!(b.worker.build_request().edge_ack_generation, Some(3));
        b.runtime.with(|s| s.ignore_term = true);

        let asked = Instant::now();
        b.worker.revoke(Duration::from_secs(5));
        assert!(asked.elapsed() < Duration::from_secs(2), "no drain period");
        assert_eq!(b.runtime.calls("kill").len(), 2);
        assert_eq!(b.secret_dirs(), 0);
        assert_eq!(edge.acked_generation(), None);
        assert!(b.peek().iter().all(|o| o.state == TaskState::Stopped));

        // A revoked worker refuses new syncs until explicitly re-approved.
        assert!(
            b.worker
                .sync_once(|_| Ok(answer(1, vec![dispatch(assignment("while-revoked", 8, 1))])))
                .is_err()
        );
        assert_eq!(b.runtime.calls("start").len(), 2);

        // After explicit re-approval, an answer that was on its way when revoked again starts nothing.
        b.worker.clear_revoked();
        let late = b.worker.sync_once(|_| {
            b.worker.revoke(Duration::ZERO);
            Ok(answer(1, vec![dispatch(assignment("late", 9, 1))]))
        });
        assert!(late.is_err());
        assert_eq!(b.runtime.calls("start").len(), 2);
    }

    #[test]
    fn revoke_during_capacity_collection_invalidates_outstanding_sync() {
        use std::sync::Barrier;

        #[derive(Debug)]
        struct BarrierRuntime {
            entered: Arc<Barrier>,
            release: Arc<Barrier>,
            inner: FakeRuntime,
        }
        impl TaskRuntime for BarrierRuntime {
            fn capacity(&self) -> HostCapacity {
                self.entered.wait();
                self.release.wait();
                self.inner.capacity()
            }
            fn prepare(&self, a: &Assignment) -> Result<(), String> {
                self.inner.prepare(a)
            }
            fn start(&self, launch: &TaskLaunch<'_>) -> Result<StartedTask, String> {
                self.inner.start(launch)
            }
            fn status(&self, id: &str) -> TaskStatus {
                self.inner.status(id)
            }
            fn terminate(&self, id: &str) {
                self.inner.terminate(id);
            }
            fn kill(&self, id: &str) {
                self.inner.kill(id);
            }
            fn logs(&self, id: &str, max: usize) -> Vec<String> {
                self.inner.logs(id, max)
            }
            fn remove(&self, id: &str) {
                self.inner.remove(id);
            }
        }

        let dir =
            std::env::temp_dir().join(format!("kiri-stacks-revoke-cap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let rt = Arc::new(BarrierRuntime {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
            inner: FakeRuntime::default(),
        });
        let worker = StacksWorker::new(
            WorkerConfig {
                machine_id: "m1".into(),
                secrets_root: dir.join("secrets"),
                require_tmpfs: false,
                journal: Some(dir.join("active.json")),
                lease_ttl: Duration::from_secs(30),
                poll_interval: Duration::from_millis(5),
            },
            Arc::clone(&rt) as Arc<dyn TaskRuntime>,
        );
        worker.set_mesh_ip(Some(Ipv4Addr::new(100, 88, 0, 2).into()));

        let w = worker.clone();
        let sync_thread = std::thread::spawn(move || {
            w.sync_once(|_| Ok(answer(1, vec![dispatch(assignment("raced", 1, 1))])))
        });
        // Wait until sync_once is inside runtime.capacity(), then revoke before it finishes.
        entered.wait();
        worker.revoke(Duration::ZERO);
        release.wait();

        let res = sync_thread.join().unwrap();
        assert!(res.is_err(), "sync raced with revoke must fail: {res:?}");
        assert_eq!(rt.inner.calls("start").len(), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn restart_reports_lost_tasks_as_failed_and_wipes_leftover_secrets() {
        let b = Bench::new();
        b.sync(1, vec![dispatch_secret(assignment("t", 4, 1), "s")]);
        b.wait_for(TaskState::Running);
        assert_eq!(b.secret_dirs(), 1);

        let restarted = Bench::worker(&b.dir, &Arc::default());
        assert_eq!(b.secret_dirs(), 0);
        let mut seen = Vec::new();
        restarted
            .sync_once(|req| {
                seen = req.observations.clone();
                Ok(answer(2, vec![]))
            })
            .unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!((seen[0].generation, seen[0].state), (4, TaskState::Failed));
        let again = Bench::worker(&b.dir, &Arc::default());
        assert!(again.build_request().observations.is_empty(), "settled");
    }

    #[test]
    fn invalid_or_unsupported_assignments_fail_with_a_reason() {
        let b = Bench::new();
        let mut volume = assignment("vol", 1, 1);
        volume.spec = spec(r#","volumes":[{"volume":"data","target":"/run/../etc"}]"#);
        let mut exec = assignment("exec", 2, 1);
        exec.spec = spec(r#","healthcheck":{"probe":{"kind":"exec","command":["true"]}}"#);
        let mut version = assignment("ver", 3, 1);
        version.protocol_version = 99;
        b.sync(1, vec![dispatch(volume), dispatch(exec), dispatch(version)]);
        for (task, want) in [
            ("vol", "mount target"),
            ("exec", "exec healthchecks"),
            ("ver", "protocol version 99"),
        ] {
            let o = b.wait(|o| o.task_id == task);
            assert_eq!(o.state, TaskState::Failed);
            assert!(o.error.as_deref().unwrap().contains(want), "{o:?}");
        }
        b.runtime
            .with(|s| s.pull_error = Some("no such image".into()));
        b.sync(1, vec![dispatch(assignment("pull", 4, 1))]);
        let o = b.wait(|o| o.task_id == "pull" && o.state == TaskState::Failed);
        assert_eq!(o.error.as_deref(), Some("no such image"));
    }

    #[test]
    fn healthchecks_follow_a_real_server() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let healthy = Arc::new(Mutex::new(true));
        let answers = Arc::clone(&healthy);
        std::thread::spawn(move || {
            for mut s in listener.incoming().flatten() {
                let _ = s.read(&mut [0u8; 1024]);
                let code = if *answers.lock().unwrap() { 204 } else { 500 };
                let _ = s.write_all(format!("HTTP/1.1 {code} X\r\n\r\n").as_bytes());
            }
        });
        let b = Bench::new();
        let mut http = assignment("http", 1, 1);
        http.spec = spec(&format!(
            r#","healthcheck":{{"probe":{{"kind":"http","path":"/up","port":{port}}},"interval_secs":1,"timeout_secs":1,"retries":1}}"#
        ));
        // Nothing listens on port 1. The start period keeps the verdict open.
        let mut starting = assignment("starting", 2, 1);
        starting.spec = spec(
            r#","healthcheck":{"probe":{"kind":"tcp","port":1},"retries":1,"start_period_secs":60}"#,
        );
        let mut dead = assignment("dead", 3, 1);
        dead.spec = spec(r#","healthcheck":{"probe":{"kind":"tcp","port":1},"retries":1}"#);
        b.sync(1, vec![dispatch(http), dispatch(starting), dispatch(dead)]);

        b.wait(|o| o.task_id == "http" && o.health == HealthState::Healthy);
        b.wait(|o| o.task_id == "dead" && o.health == HealthState::Unhealthy);
        *healthy.lock().unwrap() = false;
        b.wait(|o| o.task_id == "http" && o.health == HealthState::Unhealthy);
        let o = b.wait(|o| o.task_id == "starting");
        assert_eq!(
            (o.state, o.health),
            (TaskState::Running, HealthState::Unknown)
        );
    }

    #[test]
    fn heartbeat_reports_capacity_and_needs_a_mesh_address() {
        let b = Bench::new();
        let hb = b.worker.build_request().heartbeat.unwrap();
        assert!(hb.healthy && !hb.edge_proxy);
        assert_eq!((hb.cpu_millicores_total, hb.memory_mib_total), (4000, 8192));
        assert_eq!((hb.arch.as_str(), hb.lease_ttl_ms), ("amd64", Some(30_000)));
        b.worker.set_mesh_ip(None);
        assert!(!b.worker.build_request().heartbeat.unwrap().healthy);
    }

    #[test]
    fn secrets_need_memory_backed_storage_when_required() {
        let b = Bench::new();
        let store = SecretStore {
            root: b.dir.join("on-disk"),
            require_tmpfs: true,
        };
        let key = TaskKey {
            task_id: "t".into(),
            attempt_id: "a".into(),
            generation: 1,
        };
        let secrets = vec![("s".to_owned(), SecretBytes(b"value".to_vec()))];
        if !is_memory_backed(&b.dir) {
            let err = store.write(&key, &secrets).unwrap_err();
            assert!(err.contains("not on tmpfs"), "expected tmpfs rejection");
            assert_eq!(fs::read_dir(&store.root).unwrap().count(), 0);
        }
        let long = TaskKey {
            task_id: "t".repeat(180),
            attempt_id: "a".repeat(180),
            generation: 1,
        };
        assert_eq!(long.dir_name().unwrap().len(), 64);
    }

    #[test]
    fn journal_write_failure_refuses_to_launch_untracked_container() {
        let dir =
            std::env::temp_dir().join(format!("kiri-stacks-journal-fail-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        // Point the journal path at an existing directory so atomic rename/file creation fails.
        let bad_journal = dir.join("not-a-file");
        fs::create_dir_all(&bad_journal).unwrap();
        let runtime = Arc::new(FakeRuntime::default());
        let worker = StacksWorker::new(
            WorkerConfig {
                machine_id: "m1".into(),
                secrets_root: dir.join("secrets"),
                require_tmpfs: false,
                journal: Some(bad_journal),
                lease_ttl: Duration::from_secs(30),
                poll_interval: Duration::from_millis(5),
            },
            runtime.clone(),
        );
        worker.set_mesh_ip(Some(Ipv4Addr::new(100, 88, 0, 2).into()));
        worker
            .sync_once(|_| {
                Ok(WorkerSyncResponse {
                    epoch: 1,
                    directives: vec![dispatch(assignment("t-journal", 1, 1))],
                    route_table: None,
                    server_time_ms: 0,
                })
            })
            .unwrap();
        let obs = worker.build_request().observations;
        assert_eq!(obs.len(), 1, "{obs:?}");
        assert_eq!(obs[0].state, TaskState::Failed);
        assert!(
            obs[0]
                .error
                .as_deref()
                .is_some_and(|e| e.contains("journal")),
            "{obs:?}"
        );
        assert_eq!(runtime.with(|s| s.calls.len()), 0);
        let _ = fs::remove_dir_all(&dir);
    }
}
