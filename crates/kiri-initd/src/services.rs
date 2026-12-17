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
        let replacement = match key {
            "WG_IP" => Some(ctx.wg_ip.as_str()),
            "NODE_IP" => Some(ctx.node_ip.as_str()),
            "HOSTNAME" => Some(ctx.hostname.as_str()),
            "STATE_DIR" => Some(ctx.state_dir.as_str()),
            "FLEET_URL" => Some(ctx.fleet_url.as_str()),
            "NODE_CERT" => Some(ctx.node_cert.as_str()),
            "NODE_KEY" => Some(ctx.node_key.as_str()),
            "CA_CERT" => Some(ctx.ca_cert.as_str()),
            _ => None,
        };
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
    if ctx.wg_ip.is_empty() {
        ctx.wg_ip = "0.0.0.0".to_string();
    }
    #[cfg(target_os = "linux")]
    if ctx.node_ip.is_empty()
        && let Some(ip) = crate::console::detect_primary_ipv4()
    {
        ctx.node_ip = ip.to_string();
    }
    ctx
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
        && let Ok(out_file) = OpenOptions::new().create(true).append(true).open(lp)
        && let Ok(err_file) = out_file.try_clone()
    {
        cmd.stdout(Stdio::from(out_file));
        cmd.stderr(Stdio::from(err_file));
    }
    cmd.spawn()
        .map_err(|e| format!("spawn {} ({}): {e}", spec.name, spec.exec))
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
        if !spec.wait_for_files.is_empty() {
            let expanded_files: Vec<String> = spec
                .wait_for_files
                .iter()
                .map(|p| expand_template(p, &base_ctx))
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
        }

        let run_ctx = refresh_runtime_context(&base_ctx);
        let started = Instant::now();
        match spawn_service_command(&spec, &run_ctx, log_path.as_deref()) {
            Ok(mut child) => {
                eprintln!("services: [{}] started {} (pid={})", spec.name, spec.exec, child.id());
                match child.wait() {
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
}
