//! Real Linux OCI container supervisor: pulls images via `oci`, isolates UTS/mount namespaces,
//! chroots into the unpacked rootfs, captures logs, and tracks live PIDs.

use kiri_node_config::{ContainerWorkload, RestartPolicy};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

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
    containers: BTreeMap<String, ManagedContainer>,
}

impl ContainerManager {
    pub fn new(store_root: PathBuf) -> Self {
        Self {
            store_root,
            containers: BTreeMap::new(),
        }
    }

    pub fn snapshot(&mut self) -> Vec<(String, String, String)> {
        self.refresh_states();
        self.containers
            .iter()
            .map(|(name, c)| {
                let detail = match c.pid {
                    Some(pid) if c.restarts > 0 => format!("pid={pid} · restarts={} · {}", c.restarts, c.image),
                    Some(pid) => format!("pid={pid} · {}", c.image),
                    None => c.image.clone(),
                };
                (name.clone(), c.state.clone(), detail)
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
        for c in self.containers.values_mut() {
            if let Some(pid) = c.pid {
                let alive = Path::new(&format!("/proc/{pid}")).exists();
                if !alive && c.state == "running" {
                    c.state = "exited".into();
                    c.pid = None;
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
            match spawn_linux_container(&self.store_root, &name, &cur.spec, &log_path) {
                Ok(pid) => {
                    let restarts = cur.restarts.saturating_add(1);
                    eprintln!("supervisor: restarted {name} (pid={pid}, restarts={restarts})");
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
            let (rootfs, _) = crate::oci::ensure_image(&self.store_root, "busybox:latest")?;
            let out = run_ephemeral_debug(&rootfs, command)?;
            Ok(out)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = command;
            Err("break-glass execution requires Linux".into())
        }
    }

    /// Reconciles running containers against `desired` (only executes real Linux containers when running as PID 1 on Linux).
    pub fn reconcile(&mut self, desired: &BTreeMap<String, ContainerWorkload>, execute: bool) {
        // 1. Stop containers no longer in desired
        let to_remove: Vec<String> = self.containers.keys().filter(|k| !desired.contains_key(*k)).cloned().collect();
        for name in to_remove {
            if let Some(old) = self.containers.remove(&name) {
                stop_pid(old.pid);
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

            match spawn_linux_container(&self.store_root, name, spec, &log_path) {
                Ok(pid) => {
                    eprintln!("container: started {name} (pid={pid}, image={})", spec.image);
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

#[cfg(target_os = "linux")]
fn spawn_linux_container(store_root: &Path, name: &str, spec: &ContainerWorkload, log_path: &Path) -> Result<i32, String> {
    use crate::oci;
    use std::ffi::CString;
    use std::os::unix::io::IntoRawFd;
    use std::ptr;

    let (rootfs, img_cfg) = oci::ensure_image(store_root, &spec.image)?;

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

    // Prepare /etc/resolv.conf and mountpoints inside rootfs.
    let _ = fs::create_dir_all(rootfs.join("etc"));
    let _ = fs::create_dir_all(rootfs.join("proc"));
    let _ = fs::create_dir_all(rootfs.join("dev"));
    let _ = fs::create_dir_all(rootfs.join("tmp"));
    if let Ok(resolv) = fs::read("/etc/resolv.conf") {
        let _ = fs::write(rootfs.join("etc/resolv.conf"), resolv);
    }

    let c_rootfs = CString::new(rootfs.to_string_lossy().as_bytes()).map_err(|e| e.to_string())?;
    let c_proc = CString::new(rootfs.join("proc").to_string_lossy().as_bytes()).map_err(|e| e.to_string())?;
    let c_dev_host = CString::new("/dev").unwrap();
    let c_dev_tgt = CString::new(rootfs.join("dev").to_string_lossy().as_bytes()).map_err(|e| e.to_string())?;
    let c_workdir = CString::new(if img_cfg.working_dir.is_empty() { "/" } else { img_cfg.working_dir.as_str() }).unwrap();
    let c_argv: Vec<CString> = argv_strings.iter().map(|s| CString::new(s.as_str()).unwrap()).collect();
    let c_env: Vec<CString> = env_map.iter().map(|(k, v)| CString::new(format!("{k}={v}")).unwrap()).collect();
    let c_name = name.to_string();

    let log_file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .map_err(|e| format!("open log {}: {e}", log_path.display()))?;
    let log_fd = log_file.into_raw_fd();

    // SAFETY: fork + namespace isolation + chroot + exec in child.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        unsafe { libc::close(log_fd) };
        return Err(format!("fork failed: {}", std::io::Error::last_os_error()));
    }
    if pid == 0 {
        unsafe {
            // Isolate mount + UTS namespaces
            let _ = libc::unshare(libc::CLONE_NEWUTS | libc::CLONE_NEWNS);
            let _ = libc::sethostname(c_name.as_ptr().cast(), c_name.len());

            // Make mount propagation private so container mounts don't leak
            let c_slash = CString::new("/").unwrap();
            let _ = libc::mount(ptr::null(), c_slash.as_ptr(), ptr::null(), libc::MS_REC | libc::MS_PRIVATE, ptr::null());

            // Bind-mount /dev and mount /proc inside rootfs
            let _ = libc::mount(c_dev_host.as_ptr(), c_dev_tgt.as_ptr(), ptr::null(), libc::MS_BIND | libc::MS_REC, ptr::null());
            let c_proc_fs = CString::new("proc").unwrap();
            let _ = libc::mount(c_proc_fs.as_ptr(), c_proc.as_ptr(), c_proc_fs.as_ptr(), 0, ptr::null());

            // Redirect stdout + stderr to container log file
            libc::dup2(log_fd, 1);
            libc::dup2(log_fd, 2);
            if log_fd > 2 {
                libc::close(log_fd);
            }

            if libc::chroot(c_rootfs.as_ptr()) != 0 {
                libc::_exit(126);
            }
            if libc::chdir(c_workdir.as_ptr()) != 0 {
                let _ = libc::chdir(c_slash.as_ptr());
            }

            // Set environment
            let mut argv_ptrs: Vec<*const libc::c_char> = c_argv.iter().map(|s| s.as_ptr()).collect();
            argv_ptrs.push(ptr::null());
            let mut env_ptrs: Vec<*const libc::c_char> = c_env.iter().map(|s| s.as_ptr()).collect();
            env_ptrs.push(ptr::null());

            // Try direct execve first, then PATH search if not absolute
            let exe = &argv_strings[0];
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

    unsafe { libc::close(log_fd) };
    Ok(pid)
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
fn spawn_linux_container(_store_root: &Path, _name: &str, _spec: &ContainerWorkload, _log_path: &Path) -> Result<i32, String> {
    Err("container execution requires Linux".into())
}
