//! Generic drop-in service supervisor for `kiri-initd`.
//!
//! Reads JSON service descriptors from `/etc/kiri/services.d/*.json` and
//! `/var/lib/kiri/services.d/*.json`, expands node template variables, loads
//! optional kernel modules best-effort, waits for prerequisite files (such as
//! mTLS certificates), spawns each service, reaps exited children, and restarts
//! them with capped exponential backoff.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// Default directories scanned for drop-in JSON service descriptors.
/// Later directories override earlier ones when filenames match.
pub const DEFAULT_SERVICE_DIRS: &[&str] = &["/etc/kiri/services.d", "/var/lib/kiri/services.d"];

const WAIT_FOR_FILES_TIMEOUT: Duration = Duration::from_secs(60);
const WAIT_FOR_FILES_POLL: Duration = Duration::from_millis(500);
const MAX_RESTART_DELAY_SECS: u64 = 60;
const HEALTHY_UPTIME_SECS: u64 = 30;
const MAX_SERVICE_LOG_BYTES: u64 = 4 * 1024 * 1024;
const MODULES_DIR: &str = "/lib/modules";

fn default_enabled() -> bool {
    true
}

fn default_restart_delay_secs() -> u64 {
    3
}

/// Declarative drop-in service descriptor stored as JSON under `services.d/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceSpec {
    pub name: String,
    pub exec: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub modules: Vec<String>,
    #[serde(default)]
    pub wait_for_files: Vec<String>,
    #[serde(default)]
    pub wait_for_vars: Vec<String>,
    #[serde(default = "default_restart_delay_secs")]
    pub restart_delay_secs: u64,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

/// Node runtime values substituted into `${VAR}` placeholders in service args,
/// environment variables, and `wait_for_files` paths.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TemplateContext {
    pub wg_ip: String,
    pub node_ip: String,
    pub hostname: String,
    pub state_dir: String,
    pub fleet_url: String,
    pub node_cert: String,
    pub node_key: String,
    pub ca_cert: String,
}

/// Returns `true` when `exec` is an absolute path without `..` segments or NUL bytes.
pub fn is_valid_exec_path(exec: &str) -> bool {
    if !exec.starts_with('/') || exec.contains('\0') || exec.contains("..") {
        return false;
    }
    let path = Path::new(exec);
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return false;
    }
    exec.len() > 1
}

/// Returns `true` when a service name is non-empty and safe for log filenames and threads.
pub fn is_valid_service_name(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed != name || trimmed == "." || trimmed == ".." {
        return false;
    }
    !trimmed.chars().any(|c| c == '/' || c == '\\' || c == '\0' || c.is_control())
}

/// Returns `true` when a drop-in spec file in a writable state directory has safe
/// ownership and permissions (not group- or world-writable, and owned by root when
/// `require_root` is `true`).
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub fn is_safe_writable_spec_mode(uid: u32, mode: u32, require_root: bool) -> bool {
    if require_root && uid != 0 {
        return false;
    }
    (mode & 0o022) == 0
}

#[cfg(target_os = "linux")]
fn check_writable_spec_metadata(dir: &Path, path: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    if dir.starts_with("/etc") {
        return Ok(());
    }
    let meta = fs::metadata(path).map_err(|e| format!("stat failed: {e}"))?;
    let require_root = !cfg!(test);
    if !is_safe_writable_spec_mode(meta.uid(), meta.mode(), require_root) {
        let reason = if require_root && meta.uid() != 0 {
            "non-root owner"
        } else {
            "group/world writable"
        };
        return Err(format!(
            "unsafe ownership/permissions ({reason}, mode={:04o}) in writable dir {}",
            meta.mode() & 0o7777,
            dir.display()
        ));
    }
    Ok(())
}

/// Returns `true` when `spec` references `${<var>}` in its `args` or `env` values.
pub fn uses_template_var(spec: &ServiceSpec, var: &str) -> bool {
    let needle = format!("${{{var}}}");
    spec.args.iter().any(|a| a.contains(&needle))
        || spec.env.values().any(|v| v.contains(&needle))
}

fn template_var_value<'a>(ctx: &'a TemplateContext, var: &str) -> Option<&'a str> {
    match var {
        "WG_IP" => Some(ctx.wg_ip.as_str()),
        "NODE_IP" => Some(ctx.node_ip.as_str()),
        "HOSTNAME" => Some(ctx.hostname.as_str()),
        "STATE_DIR" => Some(ctx.state_dir.as_str()),
        "FLEET_URL" => Some(ctx.fleet_url.as_str()),
        "NODE_CERT" => Some(ctx.node_cert.as_str()),
        "NODE_KEY" => Some(ctx.node_key.as_str()),
        "CA_CERT" => Some(ctx.ca_cert.as_str()),
        _ => None,
    }
}

/// Returns the names of required template variables that currently resolve to empty.
///
/// Automatically includes `"WG_IP"` whenever the spec references `${WG_IP}` so a
/// service never spawns with an empty or `0.0.0.0` bind address.
pub fn missing_required_vars(spec: &ServiceSpec, ctx: &TemplateContext) -> Vec<String> {
    let mut required: Vec<&str> = Vec::new();
    for raw in &spec.wait_for_vars {
        let name = raw.trim().trim_start_matches("${").trim_end_matches('}');
        if !name.is_empty() && !required.contains(&name) {
            required.push(name);
        }
    }
    if uses_template_var(spec, "WG_IP") && !required.contains(&"WG_IP") {
        required.push("WG_IP");
    }
    required
        .into_iter()
        .filter(|var| template_var_value(ctx, var).is_none_or(str::is_empty))
        .map(String::from)
        .collect()
}

/// Loads all valid, enabled `*.json` service specs from `dirs`, sorted by filename.
///
/// Later directories override earlier ones when two files share the same filename.
/// Invalid JSON files, disabled specs, and specs with unsafe `exec` paths or names
/// are logged and skipped safely.
pub fn load_service_specs(dirs: &[&Path]) -> Vec<ServiceSpec> {
    let mut by_filename: BTreeMap<String, PathBuf> = BTreeMap::new();
    for dir in dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let file_name = entry.file_name().to_string_lossy().into_owned();
            if !file_name.ends_with(".json") {
                continue;
            }
            #[cfg(target_os = "linux")]
            if let Err(reason) = check_writable_spec_metadata(dir, &path) {
                eprintln!("services: skipping {} ({reason})", path.display());
                continue;
            }
            by_filename.insert(file_name, path);
        }
    }

    let mut specs = Vec::new();
    for (file_name, path) in by_filename {
        let raw = match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("services: skipping {} (read failed: {e})", path.display());
                continue;
            }
        };
        let spec: ServiceSpec = match serde_json::from_str(&raw) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("services: skipping {} (invalid JSON: {e})", path.display());
                continue;
            }
        };
        if !spec.enabled {
            continue;
        }
        if !is_valid_service_name(&spec.name) {
            eprintln!("services: skipping {file_name} (invalid service name {:?})", spec.name);
            continue;
        }
        if !is_valid_exec_path(&spec.exec) {
            eprintln!("services: skipping {} (invalid exec path {:?})", spec.name, spec.exec);
            continue;
        }
        specs.push(spec);
    }
    specs
}

/// Expands `${VAR}` placeholders in `input` using `ctx` in a single pass.
///
/// Supported placeholders: `${WG_IP}`, `${NODE_IP}`, `${HOSTNAME}`, `${STATE_DIR}`,
/// `${FLEET_URL}`, `${NODE_CERT}`, `${NODE_KEY}`, `${CA_CERT}`.
/// Unknown placeholders are preserved verbatim.
pub fn expand_template(input: &str, ctx: &TemplateContext) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 2..];
        let Some(end) = after_open.find('}') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let key = &after_open[..end];
        let replacement = template_var_value(ctx, key);
        if let Some(val) = replacement {
            out.push_str(val);
        } else {
            out.push_str("${");
            out.push_str(key);
            out.push('}');
        }
        rest = &after_open[end + 1..];
    }
    out.push_str(rest);
    out
}

/// Waits until every path in `paths` exists on disk, or until `timeout` elapses.
/// Returns `true` if all paths exist, `false` on timeout.
pub fn wait_for_files(paths: &[String], timeout: Duration, poll_interval: Duration) -> bool {
    if paths.is_empty() {
        return true;
    }
    let deadline = Instant::now() + timeout;
    loop {
        if paths.iter().all(|p| !p.is_empty() && Path::new(p).exists()) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        std::thread::sleep(poll_interval.min(remaining));
    }
}

/// Refreshes runtime network fields (`wg_ip`, `node_ip`) from live host state right
/// before spawning a service, picking up addresses assigned asynchronously after boot.
///
/// Leaves `wg_ip` empty when neither config nor `<state_dir>/fleet/mesh-ip` provides an
/// address (never falls back to `0.0.0.0`).
fn refresh_runtime_context(base: &TemplateContext) -> TemplateContext {
    let mut ctx = base.clone();
    if !ctx.state_dir.is_empty() {
        let mesh_ip_path = Path::new(&ctx.state_dir).join("fleet").join("mesh-ip");
        if let Ok(raw) = fs::read_to_string(mesh_ip_path) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                ctx.wg_ip = trimmed.to_string();
            }
        }
    }
    #[cfg(target_os = "linux")]
    if ctx.node_ip.is_empty()
        && let Some(ip) = crate::console::detect_primary_ipv4()
    {
        ctx.node_ip = ip.to_string();
    }
    ctx
}

/// Rotates `log_path` to `<log_path>.1` and truncates it when its size reaches `max_bytes`.
fn rotate_log_if_oversized(log_path: &Path, max_bytes: u64) {
    let Ok(meta) = fs::metadata(log_path) else {
        return;
    };
    if meta.len() < max_bytes {
        return;
    }
    let mut rotated = log_path.as_os_str().to_os_string();
    rotated.push(".1");
    let rotated_path = PathBuf::from(rotated);
    if let Err(e) = fs::rename(log_path, &rotated_path) {
        eprintln!(
            "services: failed to rotate {} -> {}: {e}; truncating in place",
            log_path.display(),
            rotated_path.display()
        );
    }
    let _ = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(log_path);
}

fn spawn_service_command(
    spec: &ServiceSpec,
    ctx: &TemplateContext,
    log_path: Option<&Path>,
) -> Result<std::process::Child, String> {
    if !is_valid_exec_path(&spec.exec) {
        return Err(format!("invalid exec path {:?}", spec.exec));
    }
    let mut cmd = Command::new(&spec.exec);
    for arg in &spec.args {
        cmd.arg(expand_template(arg, ctx));
    }
    for (k, v) in &spec.env {
        cmd.env(k, expand_template(v, ctx));
    }
    cmd.stdin(Stdio::null());
    if let Some(lp) = log_path
        && let Some(parent) = lp.parent()
        && fs::create_dir_all(parent).is_ok()
    {
        rotate_log_if_oversized(lp, MAX_SERVICE_LOG_BYTES);
        if let Ok(out_file) = OpenOptions::new().create(true).append(true).open(lp)
            && let Ok(err_file) = out_file.try_clone()
        {
            cmd.stdout(Stdio::from(out_file));
            cmd.stderr(Stdio::from(err_file));
        }
    }
    cmd.spawn()
        .map_err(|e| format!("spawn {} ({}): {e}", spec.name, spec.exec))
}

fn wait_supervised_child(child: &mut std::process::Child) -> std::io::Result<ExitStatus> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::ExitStatusExt;
        let pid = child.id() as libc::pid_t;
        let rx = crate::pid1::register_supervised_pid(pid);
        match child.wait() {
            Ok(status) => {
                crate::pid1::unregister_supervised_pid(pid);
                Ok(status)
            }
            Err(e) if e.raw_os_error() == Some(libc::ECHILD) => {
                let wait_dur = if std::process::id() == 1 {
                    Duration::from_secs(2)
                } else {
                    Duration::from_millis(50)
                };
                let res = rx.recv_timeout(wait_dur);
                crate::pid1::unregister_supervised_pid(pid);
                match res {
                    Ok(raw) => Ok(ExitStatus::from_raw(raw)),
                    Err(_) => Err(e),
                }
            }
            Err(e) => {
                crate::pid1::unregister_supervised_pid(pid);
                Err(e)
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        child.wait()
    }
}

/// Runs a single service spec once with template expansion and waits for it to exit.
#[cfg_attr(not(test), allow(dead_code))]
pub fn run_service_once(spec: &ServiceSpec, ctx: &TemplateContext) -> Result<ExitStatus, String> {
    let mut child = spawn_service_command(spec, ctx, None)?;
    child
        .wait()
        .map_err(|e| format!("wait {} ({}): {e}", spec.name, spec.exec))
}

/// Supervises a single drop-in service forever inside its own background thread.
fn supervise_service(spec: ServiceSpec, base_ctx: TemplateContext) {
    if !spec.modules.is_empty() {
        let mod_dir = Path::new(MODULES_DIR);
        if mod_dir.is_dir() {
            let names: Vec<&str> = spec.modules.iter().map(String::as_str).collect();
            let loaded = crate::hw::load_named_modules(mod_dir, &names);
            eprintln!("services: [{}] loaded {loaded} kernel module(s)", spec.name);
        }
    }

    let base_delay = spec.restart_delay_secs.max(1);
    let mut delay_secs = base_delay;
    let log_path = if base_ctx.state_dir.is_empty() {
        None
    } else {
        Some(Path::new(&base_ctx.state_dir).join("logs").join(format!("{}.log", spec.name)))
    };

    loop {
        let mut run_ctx = refresh_runtime_context(&base_ctx);
        if !spec.wait_for_files.is_empty() {
            let expanded_files: Vec<String> = spec
                .wait_for_files
                .iter()
                .map(|p| expand_template(p, &run_ctx))
                .collect();
            if !wait_for_files(&expanded_files, WAIT_FOR_FILES_TIMEOUT, WAIT_FOR_FILES_POLL) {
                let missing: Vec<&str> = expanded_files
                    .iter()
                    .filter(|p| p.is_empty() || !Path::new(p.as_str()).exists())
                    .map(String::as_str)
                    .collect();
                eprintln!(
                    "services: [{}] timed out waiting for {:?}; retrying after {}s",
                    spec.name, missing, delay_secs
                );
                std::thread::sleep(Duration::from_secs(delay_secs));
                delay_secs = (delay_secs.saturating_mul(2)).min(MAX_RESTART_DELAY_SECS);
                continue;
            }
            run_ctx = refresh_runtime_context(&base_ctx);
        }

        let missing_vars = missing_required_vars(&spec, &run_ctx);
        if !missing_vars.is_empty() {
            eprintln!(
                "services: [{}] waiting for template var(s) {:?}; retrying after {}s",
                spec.name, missing_vars, delay_secs
            );
            std::thread::sleep(Duration::from_secs(delay_secs));
            delay_secs = (delay_secs.saturating_mul(2)).min(MAX_RESTART_DELAY_SECS);
            continue;
        }

        let started = Instant::now();
        match spawn_service_command(&spec, &run_ctx, log_path.as_deref()) {
            Ok(mut child) => {
                eprintln!("services: [{}] started {} (pid={})", spec.name, spec.exec, child.id());
                match wait_supervised_child(&mut child) {
                    Ok(status) => {
                        eprintln!("services: [{}] exited with {status}", spec.name);
                    }
                    Err(e) => {
                        eprintln!("services: [{}] wait error: {e}", spec.name);
                    }
                }
            }
            Err(e) => {
                eprintln!("services: [{}] failed to start: {e}", spec.name);
            }
        }

        if started.elapsed() >= Duration::from_secs(HEALTHY_UPTIME_SECS) {
            delay_secs = base_delay;
        }
        eprintln!("services: [{}] restarting in {}s", spec.name, delay_secs);
        std::thread::sleep(Duration::from_secs(delay_secs));
        delay_secs = (delay_secs.saturating_mul(2)).min(MAX_RESTART_DELAY_SECS);
    }
}

/// Discovers enabled drop-in services from `/etc/kiri/services.d` and
/// `/var/lib/kiri/services.d` and spawns a supervisor thread for each on Linux.
pub fn spawn_dropin_services(ctx: TemplateContext) {
    let dirs: Vec<&Path> = DEFAULT_SERVICE_DIRS.iter().map(Path::new).collect();
    let specs = load_service_specs(&dirs);
    if specs.is_empty() {
        return;
    }
    eprintln!("services: supervising {} drop-in service(s)", specs.len());
    for spec in specs {
        let name = spec.name.clone();
        let thread_ctx = ctx.clone();
        let builder = std::thread::Builder::new().name(format!("kiri-svc-{name}"));
        if let Err(e) = builder.spawn(move || supervise_service(spec, thread_ctx)) {
            eprintln!("services: failed to spawn supervisor thread for {name}: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("kiri-services-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn loads_sorts_filters_and_overrides_dropin_specs() {
        let etc_dir = make_temp_dir("etc");
        let var_dir = make_temp_dir("var");

        fs::write(
            etc_dir.join("20-beta.json"),
            r#"{"name":"beta","exec":"/usr/local/bin/beta","args":["--port","8080"]}"#,
        )
        .unwrap();
        fs::write(
            etc_dir.join("10-alpha.json"),
            r#"{"name":"alpha","exec":"/usr/local/bin/alpha","restart_delay_secs":5}"#,
        )
        .unwrap();
        fs::write(
            etc_dir.join("30-disabled.json"),
            r#"{"name":"disabled","exec":"/usr/local/bin/disabled","enabled":false}"#,
        )
        .unwrap();
        fs::write(etc_dir.join("40-broken.json"), r#"{ not valid json"#).unwrap();
        fs::write(etc_dir.join("README.txt"), "ignored non-json").unwrap();
        // Override 20-beta.json from /var/lib/kiri/services.d with updated args.
        fs::write(
            var_dir.join("20-beta.json"),
            r#"{"name":"beta","exec":"/usr/local/bin/beta-v2","args":["--port","9090"]}"#,
        )
        .unwrap();
        // Add a third service in var_dir that sorts first.
        fs::write(
            var_dir.join("05-early.json"),
            r#"{"name":"early","exec":"/usr/local/bin/early"}"#,
        )
        .unwrap();

        let specs = load_service_specs(&[etc_dir.as_path(), var_dir.as_path()]);
        let names: Vec<&str> = specs.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, vec!["early", "alpha", "beta"]);
        assert_eq!(specs[1].restart_delay_secs, 5);
        assert_eq!(specs[2].exec, "/usr/local/bin/beta-v2");
        assert_eq!(specs[2].args, vec!["--port", "9090"]);
        assert_eq!(specs[2].restart_delay_secs, 3);
        assert!(specs[2].enabled);

        let _ = fs::remove_dir_all(&etc_dir);
        let _ = fs::remove_dir_all(&var_dir);
    }

    #[test]
    fn rejects_relative_and_traversal_exec_paths() {
        assert!(is_valid_exec_path("/usr/local/bin/example-svc"));
        assert!(is_valid_exec_path("/bin/true"));
        assert!(!is_valid_exec_path(""));
        assert!(!is_valid_exec_path("/"));
        assert!(!is_valid_exec_path("usr/local/bin/example-svc"));
        assert!(!is_valid_exec_path("./example-svc"));
        assert!(!is_valid_exec_path("/usr/local/../bin/example-svc"));
        assert!(!is_valid_exec_path("/usr/local/bin/.."));
        assert!(!is_valid_exec_path("/usr/local/bin/foo..bar"));
        assert!(!is_valid_exec_path("/bin/true\0bad"));

        let dir = make_temp_dir("invalid-exec");
        fs::write(
            dir.join("01-rel.json"),
            r#"{"name":"rel","exec":"bin/foo"}"#,
        )
        .unwrap();
        fs::write(
            dir.join("02-dotdot.json"),
            r#"{"name":"dotdot","exec":"/usr/local/../bin/foo"}"#,
        )
        .unwrap();
        fs::write(
            dir.join("03-badname.json"),
            r#"{"name":"../evil","exec":"/bin/true"}"#,
        )
        .unwrap();
        fs::write(
            dir.join("04-ok.json"),
            r#"{"name":"good-svc","exec":"/bin/true"}"#,
        )
        .unwrap();

        let specs = load_service_specs(&[dir.as_path()]);
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].name, "good-svc");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn expands_all_template_variables_without_double_expansion() {
        let ctx = TemplateContext {
            wg_ip: "100.88.0.11".into(),
            node_ip: "192.168.1.42".into(),
            hostname: "node-01".into(),
            state_dir: "/var/lib/kiri".into(),
            fleet_url: "https://fleet.example.com:8443".into(),
            node_cert: "/var/lib/kiri/pki/node.crt".into(),
            node_key: "/var/lib/kiri/pki/node.key".into(),
            ca_cert: "/var/lib/kiri/pki/ca.crt".into(),
        };

        assert_eq!(expand_template("${WG_IP}:7444", &ctx), "100.88.0.11:7444");
        assert_eq!(
            expand_template(
                "${NODE_IP}|${HOSTNAME}|${STATE_DIR}|${FLEET_URL}|${NODE_CERT}|${NODE_KEY}|${CA_CERT}",
                &ctx
            ),
            "192.168.1.42|node-01|/var/lib/kiri|https://fleet.example.com:8443|/var/lib/kiri/pki/node.crt|/var/lib/kiri/pki/node.key|/var/lib/kiri/pki/ca.crt"
        );
        // Unknown placeholders and unclosed braces pass through untouched.
        assert_eq!(expand_template("${UNKNOWN}-${WG_IP}-${UNCLOSED", &ctx), "${UNKNOWN}-100.88.0.11-${UNCLOSED");

        // Ensure single-pass expansion does not re-expand values containing placeholders.
        let tricky = TemplateContext {
            hostname: "${WG_IP}".into(),
            wg_ip: "100.88.0.99".into(),
            ..Default::default()
        };
        assert_eq!(expand_template("host=${HOSTNAME}", &tricky), "host=${WG_IP}");
    }

    #[test]
    fn wait_for_files_handles_ready_delayed_and_timeout() {
        let dir = make_temp_dir("wait");
        let existing = dir.join("ready.crt");
        fs::write(&existing, "cert").unwrap();
        let delayed = dir.join("delayed.crt");
        let missing = dir.join("never.crt");

        assert!(wait_for_files(
            &[existing.to_string_lossy().into_owned()],
            Duration::from_millis(200),
            Duration::from_millis(20)
        ));

        let delayed_clone = delayed.clone();
        let creator = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(60));
            fs::write(&delayed_clone, "cert2").unwrap();
        });
        assert!(wait_for_files(
            &[
                existing.to_string_lossy().into_owned(),
                delayed.to_string_lossy().into_owned(),
            ],
            Duration::from_secs(2),
            Duration::from_millis(20)
        ));
        creator.join().unwrap();

        assert!(!wait_for_files(
            &[missing.to_string_lossy().into_owned()],
            Duration::from_millis(80),
            Duration::from_millis(20)
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn spawns_and_reaps_short_lived_service_with_expanded_args_and_env() {
        let dir = make_temp_dir("spawn");
        let out_file = dir.join("marker.txt");
        let spec_json = serde_json::json!({
            "name": "test-echo",
            "exec": "/bin/sh",
            "args": [
                "-c",
                format!(
                    "printf '%s|%s|%s' \"$1\" \"$TEST_STATE\" \"$TEST_FLEET\" > {}",
                    out_file.display()
                ),
                "--",
                "${WG_IP}:7444"
            ],
            "env": {
                "TEST_STATE": "${STATE_DIR}",
                "TEST_FLEET": "${FLEET_URL}"
            },
            "enabled": true
        });
        fs::write(dir.join("10-test.json"), spec_json.to_string()).unwrap();

        let specs = load_service_specs(&[dir.as_path()]);
        assert_eq!(specs.len(), 1);

        let ctx = TemplateContext {
            wg_ip: "100.88.0.25".into(),
            state_dir: dir.to_string_lossy().into_owned(),
            fleet_url: "https://fleet.local:8443".into(),
            ..Default::default()
        };
        let status = run_service_once(&specs[0], &ctx).expect("service should spawn and exit cleanly");
        assert!(status.success(), "expected zero exit code, got {status}");

        let written = fs::read_to_string(&out_file).expect("service should write marker file");
        assert_eq!(
            written,
            format!("100.88.0.25:7444|{}|https://fleet.local:8443", dir.display())
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wg_ip_stays_empty_without_fallback_and_uses_template_var_detects_vars() {
        let dir = make_temp_dir("wg-ip-empty");
        let base = TemplateContext {
            state_dir: dir.to_string_lossy().into_owned(),
            ..Default::default()
        };
        let refreshed = refresh_runtime_context(&base);
        assert!(
            refreshed.wg_ip.is_empty(),
            "wg_ip must remain empty (never fall back to 0.0.0.0), got {:?}",
            refreshed.wg_ip
        );

        let spec: ServiceSpec = serde_json::from_str(
            r#"{
                "name": "mesh-svc",
                "exec": "/usr/local/bin/mesh-svc",
                "args": ["--listen", "${WG_IP}:7444"],
                "env": { "FLEET": "${FLEET_URL}" },
                "wait_for_vars": ["FLEET_URL"]
            }"#,
        )
        .unwrap();
        assert!(uses_template_var(&spec, "WG_IP"));
        assert!(uses_template_var(&spec, "FLEET_URL"));
        assert!(!uses_template_var(&spec, "NODE_IP"));

        let missing = missing_required_vars(&spec, &refreshed);
        assert_eq!(missing, vec!["FLEET_URL", "WG_IP"]);

        // Once mesh-ip and fleet_url exist, no required vars remain missing.
        fs::create_dir_all(dir.join("fleet")).unwrap();
        fs::write(dir.join("fleet").join("mesh-ip"), "100.88.0.42\n").unwrap();
        let mut ready_base = base.clone();
        ready_base.fleet_url = "https://fleet.example.com:8443".into();
        let ready_ctx = refresh_runtime_context(&ready_base);
        assert_eq!(ready_ctx.wg_ip, "100.88.0.42");
        assert!(missing_required_vars(&spec, &ready_ctx).is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn writable_spec_mode_checks_ownership_and_write_bits() {
        assert!(is_safe_writable_spec_mode(0, 0o100644, true));
        assert!(is_safe_writable_spec_mode(0, 0o100600, true));
        assert!(!is_safe_writable_spec_mode(1000, 0o100644, true));
        assert!(is_safe_writable_spec_mode(1000, 0o100644, false));
        assert!(!is_safe_writable_spec_mode(0, 0o100664, true));
        assert!(!is_safe_writable_spec_mode(0, 0o100646, true));
        assert!(!is_safe_writable_spec_mode(0, 0o100666, false));
    }

    #[test]
    fn rotates_oversized_service_log_at_cap() {
        let dir = make_temp_dir("log-rotate");
        let log_path = dir.join("svc.log");
        let rotated_path = dir.join("svc.log.1");

        fs::write(&log_path, vec![b'a'; 128]).unwrap();
        rotate_log_if_oversized(&log_path, 256);
        assert!(!rotated_path.exists());
        assert_eq!(fs::metadata(&log_path).unwrap().len(), 128);

        fs::write(&log_path, vec![b'b'; 256]).unwrap();
        rotate_log_if_oversized(&log_path, 256);
        assert!(rotated_path.exists());
        assert_eq!(fs::metadata(&rotated_path).unwrap().len(), 256);
        assert_eq!(fs::metadata(&log_path).unwrap().len(), 0);

        let _ = fs::remove_dir_all(&dir);
    }
}
