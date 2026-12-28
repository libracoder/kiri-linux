//! Real Linux OCI container supervisor: pulls images via `oci`, isolates PID, mount, UTS and IPC
//! namespaces, applies cgroup v2 limits, pivots into the unpacked rootfs, drops capabilities,
//! installs a default seccomp filter, captures logs, and tracks live PIDs.

use kiri_node_config::{ContainerWorkload, RegistryConfig, RestartPolicy};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::cgroup;
use crate::ebpf;
#[cfg(target_os = "linux")]
use crate::seccomp;

#[derive(Debug, Clone)]
pub struct ManagedContainer {
    pub image: String,
    pub state: String,
    pub pid: Option<i32>,
    pub restarts: u32,
    pub spec: ContainerWorkload,
}

#[derive(Debug)]
pub struct ContainerManager {
    store_root: PathBuf,
    registries: Vec<RegistryConfig>,
    containers: BTreeMap<String, ManagedContainer>,
    ebpf_guards: BTreeMap<String, ebpf::CgroupEbpfGuard>,
}

impl ContainerManager {
    pub fn new(store_root: PathBuf) -> Self {
        Self {
            store_root,
            registries: Vec::new(),
            containers: BTreeMap::new(),
            ebpf_guards: BTreeMap::new(),
        }
    }

    /// Updates the OCI registry mirror and authentication policies used for image pulls.
    #[allow(dead_code)]
    pub fn set_registries(&mut self, registries: &[RegistryConfig]) {
        self.registries = registries.to_vec();
    }

    /// Returns the currently configured OCI registry mirror and authentication policies.
    #[allow(dead_code)]
    pub fn registries(&self) -> &[RegistryConfig] {
        &self.registries
    }

    pub fn snapshot(&mut self) -> Vec<(String, String, String)> {
        self.refresh_states();
        self.containers
            .iter()
            .map(|(name, c)| {
                let mut parts = Vec::new();
                if let Some(pid) = c.pid {
                    parts.push(format!("pid={pid}"));
                }
                if c.restarts > 0 {
                    parts.push(format!("restarts={}", c.restarts));
                }
                if let Some(guard) = self.ebpf_guards.get(name) {
                    let s = guard.read_stats();
                    parts.push(format!(
                        "ebpf(rx={}p/{}B tx={}p/{}B drop={})",
                        s.rx_packets, s.rx_bytes, s.tx_packets, s.tx_bytes, s.dropped_packets
                    ));
                }
                parts.push(c.image.clone());
                (name.clone(), c.state.clone(), parts.join(" · "))
            })
            .collect()
    }

    pub fn read_logs(&self, name: &str, tail: usize) -> Result<Vec<String>, String> {
        let log_path = self.store_root.join("logs").join(format!("{name}.log"));
        let raw = fs::read_to_string(&log_path).map_err(|e| format!("no logs for '{name}': {e}"))?;
        let lines: Vec<String> = raw.lines().map(|l| l.to_string()).collect();
        let start = lines.len().saturating_sub(tail.max(1));
        Ok(lines[start..].to_vec())
    }

    fn refresh_states(&mut self) {
        #[cfg(target_os = "linux")]
        for (name, c) in self.containers.iter_mut() {
            if let Some(pid) = c.pid {
                let alive = Path::new(&format!("/proc/{pid}")).exists();
                if !alive && c.state == "running" {
                    c.state = "exited".into();
                    c.pid = None;
                    self.ebpf_guards.remove(name);
                    // Every process has left the container cgroup, so its directory can be removed.
                    cgroup::cleanup_container_cgroup(name);
                }
            }
        }
    }

    /// Supervises running containers: restarts any container whose PID died if its RestartPolicy allows it.
    pub fn supervise(&mut self, execute: bool) {
        if !execute {
            return;
        }
        self.refresh_states();
        let names: Vec<String> = self
            .containers
            .iter()
            .filter(|(_, c)| c.state == "exited" && matches!(c.spec.restart, RestartPolicy::Always | RestartPolicy::OnFailure))
            .map(|(k, _)| k.clone())
            .collect();
        for name in names {
            let Some(cur) = self.containers.get(&name).cloned() else { continue };
            let log_path = self.store_root.join("logs").join(format!("{name}.log"));
            match spawn_linux_container(&self.store_root, &name, &cur.spec, &log_path, &self.registries) {
                Ok((pid, guard)) => {
                    let restarts = cur.restarts.saturating_add(1);
                    eprintln!("supervisor: restarted {name} (pid={pid}, restarts={restarts})");
                    if let Some(g) = guard {
                        self.ebpf_guards.insert(name.clone(), g);
                    }
                    if let Some(entry) = self.containers.get_mut(&name) {
                        entry.pid = Some(pid);
                        entry.state = "running".into();
                        entry.restarts = restarts;
                    }
                }
                Err(e) => {
                    if let Some(entry) = self.containers.get_mut(&name) {
                        entry.state = format!("error: {e}");
                    }
                }
            }
        }
    }

    /// Executes an audited break-glass command inside an ephemeral container using any cached busybox/alpine rootfs.
    pub fn exec_break_glass(&self, command: &[String]) -> Result<(i32, String, String), String> {
        #[cfg(target_os = "linux")]
        {
            if command.is_empty() {
                return Err("empty break-glass command".into());
            }
            let (rootfs, _) = crate::oci::ensure_image_with_registries(&self.store_root, "busybox:latest", &self.registries)?;
            let out = run_ephemeral_debug(&rootfs, command)?;
            Ok(out)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = command;
            Err("break-glass execution requires Linux".into())
        }
    }

    /// Updates configured registry mirrors/auth and reconciles running containers against `desired`.
    #[allow(dead_code)]
    pub fn reconcile_with_registries(
        &mut self,
        desired: &BTreeMap<String, ContainerWorkload>,
        registries: &[RegistryConfig],
        execute: bool,
    ) {
        self.set_registries(registries);
        self.reconcile(desired, execute);
    }

    /// Reconciles running containers against `desired` (only executes real Linux containers when running as PID 1 on Linux).
    pub fn reconcile(&mut self, desired: &BTreeMap<String, ContainerWorkload>, execute: bool) {
        // 1. Stop containers no longer in desired
        let to_remove: Vec<String> = self.containers.keys().filter(|k| !desired.contains_key(*k)).cloned().collect();
        for name in to_remove {
            if let Some(old) = self.containers.remove(&name) {
                stop_pid(old.pid);
                self.ebpf_guards.remove(&name);
                // Best effort: the directory is removed only once the stopped container has exited.
                cgroup::cleanup_container_cgroup(&name);
            }
        }

        // 2. Start or update desired containers
        for (name, spec) in desired {
            let needs_start = match self.containers.get(name) {
                None => true,
                Some(cur) => cur.spec != *spec || (execute && cur.state != "running"),
            };
            if !needs_start {
                continue;
            }
            if let Some(old) = self.containers.get(name) {
                stop_pid(old.pid);
                self.ebpf_guards.remove(name);
            }
            let log_path = self.store_root.join("logs").join(format!("{name}.log"));
            if !execute {
                self.containers.insert(
                    name.clone(),
                    ManagedContainer {
                        image: spec.image.clone(),
                        state: "configured".into(),
                        pid: None,
                        restarts: 0,
                        spec: spec.clone(),
                    },
                );
                continue;
            }

            match spawn_linux_container(&self.store_root, name, spec, &log_path, &self.registries) {
                Ok((pid, guard)) => {
                    let ebpf_msg = if guard.is_some() { ", ebpf=attached" } else { "" };
                    eprintln!("container: started {name} (pid={pid}, image={}{ebpf_msg})", spec.image);
                    if let Some(g) = guard {
                        self.ebpf_guards.insert(name.clone(), g);
                    }
                    self.containers.insert(
                        name.clone(),
                        ManagedContainer {
                            image: spec.image.clone(),
                            state: "running".into(),
                            pid: Some(pid),
                            restarts: 0,
                            spec: spec.clone(),
                        },
                    );
                }
                Err(e) => {
                    eprintln!("container: failed to start {name} ({}): {e}", spec.image);
                    self.containers.insert(
                        name.clone(),
                        ManagedContainer {
                            image: spec.image.clone(),
                            state: format!("error: {e}"),
                            pid: None,
                            restarts: 0,
                            spec: spec.clone(),
                        },
                    );
                }
            }
        }
    }
}

fn stop_pid(pid: Option<i32>) {
    #[cfg(target_os = "linux")]
    if let Some(p) = pid {
        // SAFETY: sending SIGTERM to a child container PID we spawned.
        unsafe {
            libc::kill(p, libc::SIGTERM);
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = pid;
}

/// What a Kiri Stacks task needs beyond a [`ContainerWorkload`].
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Default)]
pub struct TaskExtras {
    /// Private directory for the task's writable layer. The image stays untouched, so tasks that
    /// share an image do not see each other's files.
    pub dir: PathBuf,
    /// Replaces the image entrypoint, and with it the image command, unless empty.
    pub entrypoint: Vec<String>,
    /// Replaces the image command unless empty.
    pub args: Vec<String>,
    pub mounts: Vec<TaskMount>,
    /// Container paths that get an empty tmpfs.
    pub tmpfs: Vec<String>,
    /// (host device node, path below `/dev` in the container)
    pub devices: Vec<(String, String)>,
    /// Content of `/etc/hosts`.
    pub hosts: String,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskMount {
    pub source: PathBuf,
    pub target: String,
    pub read_only: bool,
}

/// A running task container. Unlike [`ContainerManager`], which only looks for the PID, this keeps
/// the exit code and calls a container gone only when its cgroup is empty.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug)]
pub struct TaskContainer {
    name: String,
    pid: i32,
    ebpf_guard: Option<ebpf::CgroupEbpfGuard>,
    #[cfg(target_os = "linux")]
    reaped: std::sync::mpsc::Receiver<libc::c_int>,
    lost_since: Option<std::time::Instant>,
    code: Option<i32>,
    exit: Option<(i32, bool)>,
}

#[cfg(target_os = "linux")]
impl TaskContainer {
    pub fn spawn(
        store_root: &Path,
        name: &str,
        spec: &ContainerWorkload,
        log_path: &Path,
        registries: &[RegistryConfig],
        extras: &TaskExtras,
    ) -> Result<Self, String> {
        let (pid, ebpf_guard) = spawn_container(store_root, name, spec, log_path, registries, Some(extras))?;
        Ok(Self {
            name: name.to_string(),
            pid,
            ebpf_guard,
            reaped: crate::pid1::register_supervised_pid(pid),
            lost_since: None,
            code: None,
            exit: None,
        })
    }

    /// Exit code and whether memory ran out, once every process of the container is gone.
    pub fn try_wait(&mut self) -> Option<(i32, bool)> {
        if self.exit.is_some() {
            return self.exit;
        }
        if self.code.is_none() {
            self.code = self.reap_supervisor();
        }
        let code = self.code?;
        if cgroup::has_processes(&self.name) {
            // The supervisor died before the processes it watched.
            cgroup::kill_all(&self.name);
            return None;
        }
        let oom_killed = code != 0 && cgroup::was_oom_killed(&self.name);
        self.ebpf_guard = None;
        cgroup::cleanup_container_cgroup(&self.name);
        self.exit = Some((code, oom_killed));
        self.exit
    }

    fn reap_supervisor(&mut self) -> Option<i32> {
        let mut status: libc::c_int = 0;
        // SAFETY: waitpid writes one int into `status`.
        let rc = unsafe { libc::waitpid(self.pid, &mut status, libc::WNOHANG) };
        if rc == 0 {
            return None;
        }
        if rc != self.pid {
            // PID 1's reaper was faster and hands the status over a moment later.
            match self.reaped.try_recv() {
                Ok(s) => status = s,
                Err(_) if self.lost_since.get_or_insert_with(std::time::Instant::now).elapsed().as_secs() < 2 => return None,
                Err(_) => return Some(125),
            }
        }
        Some(exit_code(status))
    }

    /// Sends SIGTERM to the container's init.
    pub fn terminate(&self) {
        if self.code.is_none() {
            stop_pid(Some(self.pid));
        }
    }

    /// Sends SIGKILL to every process of the container.
    pub fn kill(&self) {
        cgroup::kill_all(&self.name);
    }
}

#[cfg(target_os = "linux")]
impl Drop for TaskContainer {
    fn drop(&mut self) {
        crate::pid1::unregister_supervised_pid(self.pid);
    }
}

#[cfg(target_os = "linux")]
fn exit_code(status: libc::c_int) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        125
    }
}

#[cfg(not(target_os = "linux"))]
impl TaskContainer {
    pub fn spawn(
        _store_root: &Path,
        _name: &str,
        _spec: &ContainerWorkload,
        _log_path: &Path,
        _registries: &[RegistryConfig],
        _extras: &TaskExtras,
    ) -> Result<Self, String> {
        Err("container execution requires Linux".into())
    }

    pub fn try_wait(&mut self) -> Option<(i32, bool)> {
        self.exit
    }

    pub fn terminate(&self) {}

    pub fn kill(&self) {}
}

/// Command line of a task, with the same precedence as `docker run --entrypoint`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn task_argv(extras: &TaskExtras, image_entrypoint: &[String], image_cmd: &[String]) -> Vec<String> {
    let (entrypoint, default_args): (&[String], &[String]) = if extras.entrypoint.is_empty() {
        (image_entrypoint, image_cmd)
    } else {
        (&extras.entrypoint, &[])
    };
    let args = if extras.args.is_empty() { default_args } else { &extras.args };
    [entrypoint, args].concat()
}

/// `/a/b/c` as `/a`, `/a/b`, `/a/b/c`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn path_and_parents(path: &str) -> Vec<String> {
    let path = path.trim_end_matches('/');
    path.char_indices()
        .filter(|(i, c)| *c == '/' && *i > 0)
        .map(|(i, _)| path[..i].to_string())
        .chain(std::iter::once(path.to_string()))
        .collect()
}

/// Most mounts one task may have. The forked child keeps their descriptors in a fixed array.
#[cfg(target_os = "linux")]
const MAX_TASK_MOUNTS: usize = 128;

#[cfg(target_os = "linux")]
struct PlannedMount {
    /// `None` mounts an empty tmpfs.
    source: Option<std::ffi::CString>,
    target: std::ffi::CString,
    /// Directories to create first, outermost first.
    dirs: Vec<std::ffi::CString>,
    is_file: bool,
    read_only: bool,
}

/// The task part of [`InitPlan`].
#[cfg(target_os = "linux")]
struct TaskPlan {
    overlay_opts: std::ffi::CString,
    mounts: Vec<PlannedMount>,
    dev_dirs: Vec<std::ffi::CString>,
}

#[cfg(target_os = "linux")]
fn build_task_plan(extras: &TaskExtras, image_rootfs: &Path, rootfs: &Path) -> Result<TaskPlan, String> {
    let layer = |p: &Path| {
        let s = p.to_string_lossy().into_owned();
        // These separate overlay options and layers.
        if s.contains([',', ':', '\\']) { Err(format!("path {s} cannot be an overlay layer")) } else { Ok(s) }
    };
    let overlay_opts = cstring(format!(
        "lowerdir={},upperdir={},workdir={}",
        layer(image_rootfs)?,
        layer(&extras.dir.join("upper"))?,
        layer(&extras.dir.join("work"))?
    ))?;

    let mut mounts = Vec::new();
    for m in &extras.mounts {
        let is_file = !fs::metadata(&m.source).map_err(|e| format!("mount source {}: {e}", m.source.display()))?.is_dir();
        mounts.push((m.target.as_str(), Some(cstring(m.source.to_string_lossy())?), is_file, m.read_only));
    }
    mounts.extend(extras.tmpfs.iter().map(|t| (t.as_str(), None, false, false)));
    if mounts.len() > MAX_TASK_MOUNTS {
        return Err(format!("a task can have at most {MAX_TASK_MOUNTS} mounts"));
    }
    // A mount below another one has to come after it.
    mounts.sort_by_key(|(target, ..)| target.trim_end_matches('/').matches('/').count());
    let mounts = mounts
        .into_iter()
        .map(|(target, source, is_file, read_only)| {
            let mut dirs = path_and_parents(target);
            if is_file {
                dirs.pop();
            }
            Ok(PlannedMount {
                source,
                target: cstring(target)?,
                dirs: dirs.iter().map(cstring).collect::<Result<_, String>>()?,
                is_file,
                read_only,
            })
        })
        .collect::<Result<_, String>>()?;

    let mut dev_dirs = Vec::new();
    for (_, target) in &extras.devices {
        let mut dirs = path_and_parents(target);
        dirs.pop();
        // `/dev` itself is mounted already.
        for dir in dirs.iter().skip(1) {
            dev_dirs.push(cstring(rootfs.join(dir.trim_start_matches('/')).to_string_lossy())?);
        }
    }
    Ok(TaskPlan { overlay_opts, mounts, dev_dirs })
}

/// Everything the forked children need, converted to C strings in the parent so the children
/// only make system calls and never allocate paths.
#[cfg(target_os = "linux")]
struct InitPlan {
    hostname: String,
    rootfs: std::ffi::CString,
    pivot_old_host: std::ffi::CString,
    pivot_old_inside: std::ffi::CString,
    proc_target: std::ffi::CString,
    tmp_target: std::ffi::CString,
    dev_target: std::ffi::CString,
    dev_tmpfs_opts: std::ffi::CString,
    /// (host device node, bind target inside the rootfs)
    dev_binds: Vec<(std::ffi::CString, std::ffi::CString)>,
    workdir: std::ffi::CString,
    exec_candidates: Vec<std::ffi::CString>,
    argv: Vec<std::ffi::CString>,
    env: Vec<std::ffi::CString>,
    privileged: bool,
    read_only: bool,
    /// Seconds between SIGTERM and SIGKILL, 0 when the caller sends SIGKILL itself.
    stop_grace_secs: libc::c_uint,
    task: Option<TaskPlan>,
}

#[cfg(target_os = "linux")]
fn cstring(s: impl AsRef<str>) -> Result<std::ffi::CString, String> {
    std::ffi::CString::new(s.as_ref()).map_err(|e| format!("string contains NUL byte: {e}"))
}

#[cfg(target_os = "linux")]
fn build_init_plan(name: &str, rootfs: &Path, spec: &ContainerWorkload, argv: &[String], env: &BTreeMap<String, String>, workdir: &str) -> Result<InitPlan, String> {
    const DEV_NODES: [&str; 6] = ["null", "zero", "full", "random", "urandom", "tty"];
    const SEARCH_DIRS: [&str; 6] = ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"];

    let rootfs_s = rootfs.to_string_lossy().into_owned();
    let exe = argv.first().ok_or_else(|| "empty command".to_string())?;
    let exec_candidates = if exe.starts_with('/') {
        vec![cstring(exe)?]
    } else {
        SEARCH_DIRS.iter().map(|dir| cstring(format!("{dir}/{exe}"))).collect::<Result<Vec<_>, _>>()?
    };

    // `env` already merges the default PATH, the image environment and the spec overrides.
    let env_entries = env.iter().map(|(k, v)| cstring(format!("{k}={v}"))).collect::<Result<Vec<_>, _>>()?;

    Ok(InitPlan {
        hostname: name.to_string(),
        rootfs: cstring(&rootfs_s)?,
        pivot_old_host: cstring(rootfs.join(".pivot_old").to_string_lossy())?,
        pivot_old_inside: cstring("/.pivot_old")?,
        proc_target: cstring(rootfs.join("proc").to_string_lossy())?,
        tmp_target: cstring(rootfs.join("tmp").to_string_lossy())?,
        dev_target: cstring(rootfs.join("dev").to_string_lossy())?,
        dev_tmpfs_opts: cstring("mode=755")?,
        dev_binds: DEV_NODES
            .iter()
            .map(|n| Ok((cstring(format!("/dev/{n}"))?, cstring(rootfs.join("dev").join(n).to_string_lossy())?)))
            .collect::<Result<Vec<_>, String>>()?,
        workdir: cstring(workdir)?,
        exec_candidates,
        argv: argv.iter().map(cstring).collect::<Result<Vec<_>, _>>()?,
        env: env_entries,
        privileged: spec.privileged,
        read_only: spec.read_only_rootfs,
        stop_grace_secs: STOP_GRACE_SECS,
        task: None,
    })
}

#[cfg(target_os = "linux")]
fn spawn_linux_container(
    store_root: &Path,
    name: &str,
    spec: &ContainerWorkload,
    log_path: &Path,
    registries: &[RegistryConfig],
) -> Result<(i32, Option<ebpf::CgroupEbpfGuard>), String> {
    spawn_container(store_root, name, spec, log_path, registries, None)
}

#[cfg(target_os = "linux")]
fn spawn_container(
    store_root: &Path,
    name: &str,
    spec: &ContainerWorkload,
    log_path: &Path,
    registries: &[RegistryConfig],
    task: Option<&TaskExtras>,
) -> Result<(i32, Option<ebpf::CgroupEbpfGuard>), String> {
    use crate::oci;
    use std::os::unix::io::IntoRawFd;

    let (image_rootfs, img_cfg) = oci::ensure_image_with_registries(store_root, &spec.image, registries)?;
    // `rootfs` becomes the container's root. Files are prepared in `prepare_in`, which for a task
    // is its empty upper layer, where the image cannot have placed a symlink to a host path.
    let (rootfs, prepare_in) = match task {
        Some(t) => (t.dir.join("root"), t.dir.join("upper")),
        None => (image_rootfs.clone(), image_rootfs.clone()),
    };
    if let Some(t) = task {
        for dir in [&rootfs, &prepare_in, &t.dir.join("work")] {
            fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        }
    }

    if let Some(parent) = log_path.parent() {
        let _ = fs::create_dir_all(parent);
    }

    // Build argv: spec.command overrides image entrypoint+cmd if provided.
    let mut argv_strings: Vec<String> = if !spec.command.is_empty() {
        spec.command.clone()
    } else {
        let mut v = img_cfg.entrypoint.clone();
        v.extend(img_cfg.cmd.clone());
        v
    };
    if let Some(t) = task {
        argv_strings = task_argv(t, &img_cfg.entrypoint, &img_cfg.cmd);
    }
    if argv_strings.is_empty() {
        argv_strings.push("/bin/sh".into());
    }

    // Build env: default PATH + image env + spec env overrides.
    let mut env_map: BTreeMap<String, String> = BTreeMap::new();
    env_map.insert("PATH".into(), "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into());
    for entry in &img_cfg.env {
        if let Some((k, v)) = entry.split_once('=') {
            env_map.insert(k.to_string(), v.to_string());
        }
    }
    for (k, v) in &spec.env {
        env_map.insert(k.clone(), v.clone());
    }

    // Mountpoints inside rootfs, and resolver config for the container.
    for dir in ["etc", "proc", "dev", "tmp", ".pivot_old"] {
        let _ = fs::create_dir_all(prepare_in.join(dir));
    }
    if let Ok(resolv) = fs::read("/etc/resolv.conf") {
        let _ = fs::write(prepare_in.join("etc/resolv.conf"), resolv);
    }

    let workdir = if img_cfg.working_dir.is_empty() { "/" } else { img_cfg.working_dir.as_str() };
    let mut plan = build_init_plan(name, &rootfs, spec, &argv_strings, &env_map, workdir)?;
    if let Some(t) = task {
        fs::write(prepare_in.join("etc/hosts"), &t.hosts).map_err(|e| format!("write /etc/hosts: {e}"))?;
        for (host, target) in &t.devices {
            let inside = rootfs.join(target.trim_start_matches('/'));
            plan.dev_binds.push((cstring(host)?, cstring(inside.to_string_lossy())?));
        }
        plan.task = Some(build_task_plan(t, &image_rootfs, &rootfs)?);
        plan.stop_grace_secs = 0;
    }

    let log_file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .map_err(|e| format!("open log {}: {e}", log_path.display()))?;
    let log_fd = log_file.into_raw_fd();

    // Gate pipe: the supervisor blocks on it until the host has placed it in the container cgroup,
    // so no container process ever runs outside the limits.
    let mut gate = [0 as libc::c_int; 2];
    // SAFETY: pipe(2) writes two descriptors into the array.
    if unsafe { libc::pipe(gate.as_mut_ptr()) } != 0 {
        let err = std::io::Error::last_os_error();
        // SAFETY: closing descriptors we own.
        unsafe { libc::close(log_fd) };
        return Err(format!("pipe failed: {err}"));
    }

    // SAFETY: fork(2). The child only uses the prepared plan and system calls, and never returns.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        let err = std::io::Error::last_os_error();
        // SAFETY: closing descriptors we own.
        unsafe {
            libc::close(log_fd);
            libc::close(gate[0]);
            libc::close(gate[1]);
        }
        return Err(format!("fork failed: {err}"));
    }
    if pid == 0 {
        // SAFETY: the child closes its copy of the write end and keeps the read end.
        unsafe { libc::close(gate[1]) };
        supervisor_child(gate[0], log_fd, &plan);
    }

    // SAFETY: the parent keeps only the write end of the gate.
    unsafe {
        libc::close(gate[0]);
        libc::close(log_fd);
    }
    let gate_w = gate[1];

    let limits = cgroup::ContainerLimits {
        memory_mib: spec.memory_mib,
        cpu_percent: spec.cpu_percent,
        pids_max: spec.pids_max,
    };
    let cgroup_dir = match cgroup::setup_container_cgroup(name, pid, &limits) {
        Ok(dir) => Some(dir),
        Err(e) => {
            // A task is only known to be gone when its cgroup is empty, so it needs one.
            if task.is_none() && limits.is_empty() && spec.network.allow_ingress && spec.network.allow_egress {
                eprintln!("container: {name}: cgroup setup skipped: {e}");
                None
            } else {
                // Limits or restrictive network policy were requested, so refuse to run without cgroup.
                abort_gate(gate_w, pid);
                return Err(format!("cgroup setup failed: {e}"));
            }
        }
    };

    // Attach cgroup_skb eBPF firewall and live traffic telemetry before releasing the container init.
    // Pass the shared host flow map fd when Observe is active so denied flows report `drop`.
    let ebpf_guard = if let Some(dir) = &cgroup_dir {
        match ebpf::CgroupEbpfGuard::attach_with_flow_map(dir, &spec.network, ebpf::active_flow_map_fd()) {
            Ok(guard) => Some(guard),
            Err(e) => {
                if !spec.network.allow_ingress || !spec.network.allow_egress {
                    abort_gate(gate_w, pid);
                    return Err(format!("eBPF policy attach failed: {e}"));
                }
                eprintln!("container: {name}: eBPF telemetry skipped: {e}");
                None
            }
        }
    } else {
        None
    };

    // Release the supervisor; it forks the container init only after this point.
    // SAFETY: writing one byte to a pipe we own.
    let released = unsafe { libc::write(gate_w, b"g".as_ptr().cast(), 1) } == 1;
    // SAFETY: closing the descriptor we own.
    unsafe { libc::close(gate_w) };
    if !released {
        reap(pid);
        return Err("container supervisor exited before start".into());
    }
    Ok((pid, ebpf_guard))
}

/// Closes the gate without releasing the supervisor, then reaps it.
#[cfg(target_os = "linux")]
fn abort_gate(gate_w: libc::c_int, pid: i32) {
    // SAFETY: closing the descriptor we own; the supervisor sees EOF and exits.
    unsafe { libc::close(gate_w) };
    reap(pid);
}

#[cfg(target_os = "linux")]
fn reap(pid: i32) {
    // SAFETY: waiting for a child we forked.
    unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
}

/// Container init is PID 1 of the container's PID namespace; the supervisor's SIGTERM handler
/// forwards to it. Set once before the handlers are installed, read from signal context.
#[cfg(target_os = "linux")]
static CONTAINER_INIT: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

/// Seconds the container init gets after SIGTERM before it is killed. PID 1 ignores signals it has
/// no handler for, so SIGTERM alone may not stop a container.
#[cfg(target_os = "linux")]
const STOP_GRACE_SECS: libc::c_uint = 3;

/// Grace of this supervisor's container. Set once before the handlers are installed.
#[cfg(target_os = "linux")]
static STOP_GRACE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(STOP_GRACE_SECS);

#[cfg(target_os = "linux")]
extern "C" fn on_term(_sig: libc::c_int) {
    let init = CONTAINER_INIT.load(std::sync::atomic::Ordering::SeqCst);
    if init > 0 {
        // SAFETY: kill(2) and alarm(2) are async-signal-safe.
        unsafe {
            libc::kill(init, libc::SIGTERM);
            // alarm(0) sets no timer.
            libc::alarm(STOP_GRACE.load(std::sync::atomic::Ordering::SeqCst));
        }
    }
}

#[cfg(target_os = "linux")]
extern "C" fn on_grace_expired(_sig: libc::c_int) {
    let init = CONTAINER_INIT.load(std::sync::atomic::Ordering::SeqCst);
    if init > 0 {
        // SAFETY: kill(2) is async-signal-safe.
        unsafe { libc::kill(init, libc::SIGKILL) };
    }
}

#[cfg(target_os = "linux")]
fn install_handler(sig: libc::c_int, handler: extern "C" fn(libc::c_int)) {
    // SAFETY: a zeroed sigaction with an empty mask is a valid starting point.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = handler as libc::sighandler_t;
    // SAFETY: the action is fully initialised and the old action is not requested.
    unsafe {
        libc::sigemptyset(&mut action.sa_mask);
        libc::sigaction(sig, &action, std::ptr::null_mut());
    }
}

/// Waits for `pid`, retrying when a signal interrupts the wait. Returns None on other errors.
#[cfg(target_os = "linux")]
fn wait_for(pid: libc::pid_t) -> Option<libc::c_int> {
    let mut status: libc::c_int = 0;
    loop {
        // SAFETY: waitpid writes one int into `status`.
        let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
        if rc == pid {
            return Some(status);
        }
        if rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return None;
    }
}

/// Exits the process after reporting a setup failure on the container log.
#[cfg(target_os = "linux")]
fn init_fail(msg: &str) -> ! {
    eprintln!("container init: {msg}");
    // SAFETY: _exit never returns and skips atexit handlers, which a forked child must not run.
    unsafe { libc::_exit(125) }
}

/// Runs in the forked supervisor. It sends stdout and stderr to the container log, moves into new
/// UTS, mount, IPC and PID namespaces, waits for the cgroup release, then forks the container init
/// (PID 1 in the new PID namespace). It forwards SIGTERM to that init and exits with its status.
#[cfg(target_os = "linux")]
fn supervisor_child(gate_fd: libc::c_int, log_fd: libc::c_int, plan: &InitPlan) -> ! {
    // SAFETY: dup2 and close on descriptors the child owns.
    unsafe {
        libc::dup2(log_fd, 1);
        libc::dup2(log_fd, 2);
        if log_fd > 2 {
            libc::close(log_fd);
        }
    }
    close_inherited_fds(gate_fd);

    // SAFETY: unshare(2) with namespace flags only. The new PID namespace applies to the next fork.
    if unsafe { libc::unshare(libc::CLONE_NEWUTS | libc::CLONE_NEWNS | libc::CLONE_NEWIPC | libc::CLONE_NEWPID) } != 0 {
        init_fail(&format!("unshare failed: {}", std::io::Error::last_os_error()));
    }

    // Wait for the host to place this process in its cgroup before the init is forked.
    let mut go = 0u8;
    // SAFETY: reading one byte into a live local.
    let n = unsafe { libc::read(gate_fd, (&mut go as *mut u8).cast(), 1) };
    // SAFETY: closing the descriptor we own.
    unsafe { libc::close(gate_fd) };
    if n != 1 {
        init_fail("cgroup gate closed before start");
    }

    // SAFETY: fork(2); the child becomes PID 1 of the new PID namespace.
    let init = unsafe { libc::fork() };
    if init < 0 {
        init_fail(&format!("fork for container init failed: {}", std::io::Error::last_os_error()));
    }
    if init == 0 {
        run_container_init(plan);
    }

    STOP_GRACE.store(plan.stop_grace_secs, std::sync::atomic::Ordering::SeqCst);
    CONTAINER_INIT.store(init, std::sync::atomic::Ordering::SeqCst);
    install_handler(libc::SIGTERM, on_term);
    install_handler(libc::SIGALRM, on_grace_expired);

    let code = match wait_for(init) {
        Some(status) if libc::WIFEXITED(status) => libc::WEXITSTATUS(status),
        Some(status) if libc::WIFSIGNALED(status) => 128 + libc::WTERMSIG(status),
        _ => 125,
    };
    // SAFETY: alarm(0) cancels the pending grace timer; _exit ends the supervisor.
    unsafe {
        libc::alarm(0);
        libc::_exit(code)
    }
}

/// Closes every descriptor except stdio and `keep`. The supervisor never execs, so close-on-exec
/// does not help: it would hold the daemon's listeners and client connections open for as long as
/// the container runs.
#[cfg(target_os = "linux")]
fn close_inherited_fds(keep: libc::c_int) {
    const SYS_CLOSE_RANGE: libc::c_long = 436;
    let keep = keep as libc::c_uint;
    for (first, last) in [(3, keep.saturating_sub(1)), (keep + 1, libc::c_uint::MAX)] {
        if first > last {
            continue;
        }
        // SAFETY: close_range(2) takes integers; nothing in this process uses these descriptors.
        let rc = unsafe { libc::syscall(SYS_CLOSE_RANGE, first, last, 0 as libc::c_uint) };
        if rc != 0 {
            // Kernels before 5.9.
            for fd in first..=last.min(65_535) {
                // SAFETY: closing an unused or unopened descriptor is harmless here.
                unsafe { libc::close(fd as libc::c_int) };
            }
        }
    }
}

/// Takes a detached copy of the mount at `source`. It stays usable after the host root is gone.
#[cfg(target_os = "linux")]
fn clone_mount(source: &std::ffi::CStr) -> std::io::Result<libc::c_int> {
    const OPEN_TREE_CLONE: libc::c_uint = 1;
    // SAFETY: open_tree(2) with a valid NUL-terminated path.
    let fd = unsafe { libc::syscall(seccomp::SYS_OPEN_TREE as libc::c_long, libc::AT_FDCWD, source.as_ptr(), OPEN_TREE_CLONE | libc::O_CLOEXEC as libc::c_uint) };
    if fd < 0 { Err(std::io::Error::last_os_error()) } else { Ok(fd as libc::c_int) }
}

/// Places one task mount. Runs inside the new root, so a symlink in the image or in a volume can
/// only lead to another path of the same container.
#[cfg(target_os = "linux")]
fn place_task_mount(m: &PlannedMount, fd: libc::c_int) -> std::io::Result<()> {
    const MOVE_MOUNT_F_EMPTY_PATH: libc::c_uint = 0x04;
    const MOVE_MOUNT_T_SYMLINKS: libc::c_uint = 0x10;
    for dir in &m.dirs {
        // SAFETY: mkdir(2) with a valid path. If it fails for another reason than an existing
        // directory, the mount below fails too and is reported.
        unsafe { libc::mkdir(dir.as_ptr(), 0o755) };
    }
    if m.is_file {
        create_mount_target(&m.target)?;
    }
    if m.source.is_none() {
        return sys_mount(Some(c"tmpfs"), &m.target, Some(c"tmpfs"), libc::MS_NOSUID | libc::MS_NODEV, Some(c"mode=1777"));
    }
    // SAFETY: move_mount(2) with an open detached mount and valid NUL-terminated paths.
    let rc = unsafe {
        libc::syscall(
            seccomp::SYS_MOVE_MOUNT as libc::c_long,
            fd,
            c"".as_ptr(),
            libc::AT_FDCWD,
            m.target.as_ptr(),
            MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_SYMLINKS,
        )
    };
    let moved = if rc == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) };
    // SAFETY: closing the descriptor from `clone_mount`.
    unsafe { libc::close(fd) };
    moved?;
    let read_only = if m.read_only { libc::MS_RDONLY } else { 0 };
    sys_mount(None, &m.target, None, libc::MS_BIND | libc::MS_REMOUNT | libc::MS_NOSUID | libc::MS_NODEV | read_only, None)
}

/// mount(2) with optional source, filesystem type and data.
#[cfg(target_os = "linux")]
fn sys_mount(src: Option<&std::ffi::CStr>, target: &std::ffi::CStr, fstype: Option<&std::ffi::CStr>, flags: libc::c_ulong, data: Option<&std::ffi::CStr>) -> std::io::Result<()> {
    let ptr_of = |s: Option<&std::ffi::CStr>| -> *const libc::c_char { s.map_or(std::ptr::null(), |c| c.as_ptr()) };
    // SAFETY: every pointer is null or a NUL-terminated string that outlives the call.
    let rc = unsafe { libc::mount(ptr_of(src), target.as_ptr(), ptr_of(fstype), flags, ptr_of(data).cast()) };
    if rc == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
}

/// Creates an empty file as a bind-mount target. Errors are returned to the caller.
#[cfg(target_os = "linux")]
fn create_mount_target(path: &std::ffi::CStr) -> std::io::Result<()> {
    // SAFETY: open(2) with a valid NUL-terminated path; the fd is closed right away.
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_CREAT | libc::O_WRONLY, 0o600 as libc::mode_t) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: closing the fd opened above.
    unsafe { libc::close(fd) };
    Ok(())
}

/// Container init, PID 1 in the container's PID namespace. Sets up the root filesystem, drops
/// privileges and execs the workload. Never returns.
#[cfg(target_os = "linux")]
fn run_container_init(plan: &InitPlan) -> ! {
    // Die with the supervisor so the container cannot outlive its owner.
    // SAFETY: prctl(PR_SET_PDEATHSIG) takes integer arguments only.
    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong);
    }

    // Set isolated container hostname in the new UTS namespace.
    // SAFETY: valid pointer and length for sethostname(2).
    unsafe {
        let _ = libc::sethostname(plan.hostname.as_ptr().cast(), plan.hostname.len());
    }

    let private = libc::MS_REC | libc::MS_PRIVATE;
    let no_suid_dev_exec = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;

    // 1. Keep mounts made here from propagating back to the host.
    if let Err(e) = sys_mount(None, c"/", None, private, None) {
        init_fail(&format!("make / private failed: {e}"));
    }
    // A task gets its own writable layer over the image, and copies of its mounts while their
    // host paths can still be seen.
    let mut mount_fds = [-1 as libc::c_int; MAX_TASK_MOUNTS];
    if let Some(task) = &plan.task {
        if let Err(e) = sys_mount(Some(c"overlay"), plan.rootfs.as_c_str(), Some(c"overlay"), 0, Some(task.overlay_opts.as_c_str())) {
            init_fail(&format!("mount overlay root failed: {e}"));
        }
        for (m, fd) in task.mounts.iter().zip(mount_fds.iter_mut()) {
            let Some(source) = &m.source else { continue };
            match clone_mount(source) {
                Ok(cloned) => *fd = cloned,
                Err(e) => init_fail(&format!("open mount for {} failed: {e}", m.target.to_string_lossy())),
            }
        }
    }
    // 2. pivot_root needs the new root to be a mount point, so bind the rootfs onto itself.
    if let Err(e) = sys_mount(Some(plan.rootfs.as_c_str()), plan.rootfs.as_c_str(), None, libc::MS_BIND | libc::MS_REC, None) {
        init_fail(&format!("bind rootfs failed: {e}"));
    }
    // 3. proc shows only this PID namespace. A failure leaves an empty directory, which is harmless.
    if let Err(e) = sys_mount(Some(c"proc"), plan.proc_target.as_c_str(), Some(c"proc"), no_suid_dev_exec, None) {
        eprintln!("container init: mount /proc failed: {e}");
    }
    // 4. Private /tmp.
    if let Err(e) = sys_mount(Some(c"tmpfs"), plan.tmp_target.as_c_str(), Some(c"tmpfs"), libc::MS_NOSUID | libc::MS_NODEV, None) {
        eprintln!("container init: mount /tmp failed: {e}");
    }
    // 5. /dev: the host /dev when privileged, otherwise a small tmpfs with only the standard nodes.
    if plan.privileged {
        if let Err(e) = sys_mount(Some(c"/dev"), plan.dev_target.as_c_str(), None, libc::MS_BIND | libc::MS_REC, None) {
            eprintln!("container init: bind /dev failed: {e}");
        }
    } else {
        if let Err(e) = sys_mount(Some(c"tmpfs"), plan.dev_target.as_c_str(), Some(c"tmpfs"), libc::MS_NOSUID | libc::MS_STRICTATIME, Some(plan.dev_tmpfs_opts.as_c_str())) {
            eprintln!("container init: mount /dev failed: {e}");
        }
        for dir in plan.task.iter().flat_map(|t| &t.dev_dirs) {
            // SAFETY: mkdir(2) with a valid path; an existing directory is fine.
            unsafe { libc::mkdir(dir.as_ptr(), 0o755) };
        }
        for (host, target) in &plan.dev_binds {
            let bound = create_mount_target(target.as_c_str()).and_then(|_| sys_mount(Some(host.as_c_str()), target.as_c_str(), None, libc::MS_BIND, None));
            if let Err(e) = bound {
                eprintln!("container init: bind {} failed: {e}", host.to_string_lossy());
            }
        }
    }

    // 6. Switch the root into the rootfs and detach the host root.
    // SAFETY: pivot_root(2) with two valid NUL-terminated paths.
    let rc = unsafe { libc::syscall(libc::SYS_pivot_root, plan.rootfs.as_ptr(), plan.pivot_old_host.as_ptr()) };
    if rc == 0 {
        // SAFETY: chdir/umount2/rmdir with valid paths inside the new root.
        unsafe {
            libc::chdir(c"/".as_ptr());
            if libc::umount2(plan.pivot_old_inside.as_ptr(), libc::MNT_DETACH) != 0 {
                init_fail(&format!("detach old root failed: {}", std::io::Error::last_os_error()));
            }
            libc::rmdir(plan.pivot_old_inside.as_ptr());
        }
    } else {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINVAL) {
            init_fail(&format!("pivot_root failed: {err}"));
        }
        eprintln!("container init: pivot_root refused ({err}); falling back to chroot");
        // SAFETY: chroot, chdir and rmdir with valid paths.
        unsafe {
            if libc::chroot(plan.rootfs.as_ptr()) != 0 {
                init_fail(&format!("chroot failed: {}", std::io::Error::last_os_error()));
            }
            libc::chdir(c"/".as_ptr());
            libc::rmdir(plan.pivot_old_inside.as_ptr());
        }
    }

    if let Some(task) = &plan.task {
        // Many images log to /dev/stdout and /dev/stderr.
        for (to, link) in [(c"/proc/self/fd", c"/dev/fd"), (c"/proc/self/fd/0", c"/dev/stdin"), (c"/proc/self/fd/1", c"/dev/stdout"), (c"/proc/self/fd/2", c"/dev/stderr")] {
            // SAFETY: symlink(2) with valid NUL-terminated paths.
            unsafe { libc::symlink(to.as_ptr(), link.as_ptr()) };
        }
        for (m, fd) in task.mounts.iter().zip(mount_fds) {
            if let Err(e) = place_task_mount(m, fd) {
                init_fail(&format!("mount {} failed: {e}", m.target.to_string_lossy()));
            }
        }
    }

    // 7. Optional read-only root. Mounts below it (/proc, /tmp, /dev) keep their own flags.
    if plan.read_only
        && let Err(e) = sys_mount(None, c"/", None, libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY, None)
    {
        init_fail(&format!("remount / read-only failed: {e}"));
    }

    // 8. Capabilities and syscall filter, after every mount is done and before exec.
    if !plan.privileged {
        if let Err(e) = seccomp::drop_capabilities() {
            init_fail(&e);
        }
        if let Err(e) = seccomp::apply_default_seccomp() {
            init_fail(&e);
        }
    }

    // 9. Working directory, then exec.
    // SAFETY: chdir with a valid path.
    if unsafe { libc::chdir(plan.workdir.as_ptr()) } != 0 {
        // SAFETY: chdir with a valid path.
        unsafe { libc::chdir(c"/".as_ptr()) };
    }
    let argv: Vec<*const libc::c_char> = plan.argv.iter().map(|s| s.as_ptr()).chain(std::iter::once(std::ptr::null())).collect();
    let envp: Vec<*const libc::c_char> = plan.env.iter().map(|s| s.as_ptr()).chain(std::iter::once(std::ptr::null())).collect();
    for candidate in &plan.exec_candidates {
        // SAFETY: argv and envp are null-terminated arrays of valid C strings that outlive the call.
        unsafe { libc::execve(candidate.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
    }
    // SAFETY: _exit after a failed exec; no Rust cleanup should run in a forked child.
    unsafe { libc::_exit(127) }
}

#[cfg(target_os = "linux")]
fn run_ephemeral_debug(rootfs: &Path, command: &[String]) -> Result<(i32, String, String), String> {
    use std::ffi::CString;
    use std::io::Read;
    use std::os::unix::io::FromRawFd;
    use std::ptr;

    let mut out_pipe = [0i32; 2];
    let mut err_pipe = [0i32; 2];
    if unsafe { libc::pipe(out_pipe.as_mut_ptr()) } != 0 {
        return Err("pipe(stdout) failed".into());
    }
    if unsafe { libc::pipe(err_pipe.as_mut_ptr()) } != 0 {
        unsafe {
            libc::close(out_pipe[0]);
            libc::close(out_pipe[1]);
        }
        return Err("pipe(stderr) failed".into());
    }

    let _ = fs::create_dir_all(rootfs.join("proc"));
    let _ = fs::create_dir_all(rootfs.join("dev"));
    let c_rootfs = CString::new(rootfs.to_string_lossy().as_bytes()).map_err(|e| e.to_string())?;
    let c_proc = CString::new(rootfs.join("proc").to_string_lossy().as_bytes()).map_err(|e| e.to_string())?;
    let c_dev_host = CString::new("/dev").unwrap();
    let c_dev_tgt = CString::new(rootfs.join("dev").to_string_lossy().as_bytes()).map_err(|e| e.to_string())?;
    let c_argv: Vec<CString> = command.iter().map(|s| CString::new(s.as_str()).unwrap()).collect();

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        unsafe {
            libc::close(out_pipe[0]);
            libc::close(out_pipe[1]);
            libc::close(err_pipe[0]);
            libc::close(err_pipe[1]);
        }
        return Err("fork failed".into());
    }
    if pid == 0 {
        unsafe {
            libc::close(out_pipe[0]);
            libc::close(err_pipe[0]);
            libc::dup2(out_pipe[1], 1);
            libc::dup2(err_pipe[1], 2);
            libc::close(out_pipe[1]);
            libc::close(err_pipe[1]);

            let _ = libc::unshare(libc::CLONE_NEWNS);
            let c_slash = CString::new("/").unwrap();
            let _ = libc::mount(ptr::null(), c_slash.as_ptr(), ptr::null(), libc::MS_REC | libc::MS_PRIVATE, ptr::null());
            let _ = libc::mount(c_dev_host.as_ptr(), c_dev_tgt.as_ptr(), ptr::null(), libc::MS_BIND | libc::MS_REC, ptr::null());
            let c_proc_fs = CString::new("proc").unwrap();
            let _ = libc::mount(c_proc_fs.as_ptr(), c_proc.as_ptr(), c_proc_fs.as_ptr(), 0, ptr::null());

            if libc::chroot(c_rootfs.as_ptr()) != 0 {
                libc::_exit(126);
            }
            let _ = libc::chdir(c_slash.as_ptr());

            let path_env = CString::new("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin").unwrap();
            let env_ptrs = [path_env.as_ptr(), ptr::null()];
            let mut argv_ptrs: Vec<*const libc::c_char> = c_argv.iter().map(|s| s.as_ptr()).collect();
            argv_ptrs.push(ptr::null());

            let exe = &command[0];
            if exe.starts_with('/') {
                libc::execve(c_argv[0].as_ptr(), argv_ptrs.as_ptr(), env_ptrs.as_ptr());
            } else {
                for dir in ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"] {
                    let cand = CString::new(format!("{dir}/{exe}")).unwrap();
                    libc::execve(cand.as_ptr(), argv_ptrs.as_ptr(), env_ptrs.as_ptr());
                }
            }
            libc::_exit(127);
        }
    }

    unsafe {
        libc::close(out_pipe[1]);
        libc::close(err_pipe[1]);
    }
    let mut out_file = unsafe { fs::File::from_raw_fd(out_pipe[0]) };
    let mut err_file = unsafe { fs::File::from_raw_fd(err_pipe[0]) };
    let mut stdout = String::new();
    let mut stderr = String::new();
    let _ = out_file.read_to_string(&mut stdout);
    let _ = err_file.read_to_string(&mut stderr);

    let mut status: libc::c_int = 0;
    unsafe {
        libc::waitpid(pid, &mut status, 0);
    }
    let exit_code = if libc::WIFEXITED(status) { libc::WEXITSTATUS(status) } else { -1 };
    Ok((exit_code, stdout, stderr))
}

#[cfg(not(target_os = "linux"))]
fn spawn_linux_container(
    _store_root: &Path,
    _name: &str,
    _spec: &ContainerWorkload,
    _log_path: &Path,
    _registries: &[RegistryConfig],
) -> Result<(i32, Option<ebpf::CgroupEbpfGuard>), String> {
    Err("container execution requires Linux".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_argv_follows_docker_precedence() {
        let v = |s: &str| s.split_whitespace().map(str::to_string).collect::<Vec<_>>();
        let argv = |entrypoint: &str, args: &str| {
            let extras = TaskExtras { entrypoint: v(entrypoint), args: v(args), ..Default::default() };
            task_argv(&extras, &v("/entry"), &v("serve --all")).join(" ")
        };
        assert_eq!(argv("", ""), "/entry serve --all");
        assert_eq!(argv("", "migrate"), "/entry migrate");
        assert_eq!(argv("/bin/sh -c", ""), "/bin/sh -c", "drops the image command");
        assert_eq!(argv("/bin/sh -c", "true"), "/bin/sh -c true");
    }

    #[test]
    fn mount_parents_are_listed_outermost_first() {
        assert_eq!(path_and_parents("/a/b/c/"), ["/a", "/a/b", "/a/b/c"]);
        assert_eq!(path_and_parents("/data"), ["/data"]);
    }

    #[test]
    fn container_manager_tracks_registry_policies_and_reconciles() {
        let mut mgr = ContainerManager::new(PathBuf::from("/tmp/kiri-test-store"));
        assert!(mgr.registries().is_empty());

        let regs = vec![RegistryConfig {
            host: "docker.io".into(),
            kind: "dockerhub".into(),
            mirrors: vec!["https://mirror.gcr.io".into()],
            username: Some("puller".into()),
            password: Some("secret".into()),
            allow_insecure_http: false,
            ecr_region: None,
        }];
        let mut desired = BTreeMap::new();
        desired.insert(
            "web".into(),
            ContainerWorkload {
                image: "nginx:1.27".into(),
                command: vec![],
                ports: vec![],
                env: BTreeMap::new(),
                restart: RestartPolicy::Always,
                memory_mib: None,
                cpu_percent: None,
                pids_max: None,
                privileged: false,
                read_only_rootfs: false,
                network: Default::default(),
            },
        );

        mgr.reconcile_with_registries(&desired, &regs, false);
        assert_eq!(mgr.registries(), regs.as_slice());
        let snap = mgr.snapshot();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].0, "web");
        assert_eq!(snap[0].1, "configured");
    }
}
