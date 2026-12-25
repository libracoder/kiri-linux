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
    use crate::oci;
    use std::os::unix::io::IntoRawFd;

    let (rootfs, img_cfg) = oci::ensure_image_with_registries(store_root, &spec.image, registries)?;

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
        let _ = fs::create_dir_all(rootfs.join(dir));
    }
    if let Ok(resolv) = fs::read("/etc/resolv.conf") {
        let _ = fs::write(rootfs.join("etc/resolv.conf"), resolv);
    }

    let workdir = if img_cfg.working_dir.is_empty() { "/" } else { img_cfg.working_dir.as_str() };
    let plan = build_init_plan(name, &rootfs, spec, &argv_strings, &env_map, workdir)?;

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
            if limits.is_empty() && spec.network.allow_ingress && spec.network.allow_egress {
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

#[cfg(target_os = "linux")]
extern "C" fn on_term(_sig: libc::c_int) {
    let init = CONTAINER_INIT.load(std::sync::atomic::Ordering::SeqCst);
    if init > 0 {
        // SAFETY: kill(2) and alarm(2) are async-signal-safe.
        unsafe {
            libc::kill(init, libc::SIGTERM);
            libc::alarm(STOP_GRACE_SECS);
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
