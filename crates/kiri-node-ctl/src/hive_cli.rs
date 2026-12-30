//! `kirictl hive ...`: declarative Compose-first Kiri Hive CLI.
//!
//! - `migrate` runs offline via `kiri-hive-compose` (no controller connection required).
//! - `plan`, `deploy`, `ls`, `ps`, `scale`, `rollback`, `rm`, `nodes`, `cordon`, `uncordon`,
//!   `fence`, `routes`, and `secret` talk to `kiri-fleetd` over CA-pinned TLS.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use kiri_hive_compose::{
    Diagnostic, DiagnosticSeverity, TranslateOptions, analyze_migration, parse_dotenv,
    render_compose_yaml,
};
use serde_json::{Value, json};

use crate::fleet_cli::{
    FleetClient, apply_env, encode_segment, load_default_settings, render_table,
};

/// Maximum Compose file or `.env` file size accepted by the CLI (1 MiB, matching translator cap).
const MAX_LOCAL_FILE_BYTES: u64 = 1024 * 1024;

/// Maximum secret payload size read from file or stdin (64 KiB, matching server cap).
const MAX_SECRET_BYTES: usize = 64 * 1024;

fn print_usage(bin: &str) {
    println!(
        "{}",
        crate::format_usage(&format!(
            "Kiri Hive commands (Compose-first multi-node orchestration):

Connect & register Linux servers:
  {bin} hive login <https://host:8443> --ca-fp <sha256> --token <key>
  {bin} hive logout | whoami
  {bin} hive join-cmd [--label <text>] [--labels k=v,...] [--auto-approve] [--json]
  {bin} hive approve|reject|revoke [machine-id...] [--all] [--json]
  {bin} hive nodes [--json]

Deploy & manage Compose apps:
  {bin} hive migrate -f <compose.yml> [--name <n>] [--env-file <p>...] [--no-dotenv] [--profile <p>...] [--write <out.yml>] [--json]
  {bin} hive plan    -f <compose.yml> [--name <n>] [--env-file <p>...] [--no-dotenv] [--profile <p>...] [--json]
  {bin} hive deploy  -f <compose.yml> [--name <n>] [--env-file <p>...] [--no-dotenv] [--profile <p>...] [--expected-revision <r>] [--idempotency-key <k>] [--json]
  {bin} hive ls [--json]
  {bin} hive ps <hive> [--json]
  {bin} hive scale <hive> <service>=<replicas> [--idempotency-key <k>] [--json]
  {bin} hive rollback <hive> [--to <rev>] [--idempotency-key <k>] [--json]
  {bin} hive rm <hive> [--idempotency-key <k>] [--json]
  {bin} hive cordon <machine-id> [--json]
  {bin} hive uncordon <machine-id> [--json]
  {bin} hive fence <machine-id> [--json]
  {bin} hive routes [--json]
  {bin} hive secret ls [--json]
  {bin} hive secret set <name> (--from-file <path> | --from-stdin) [--json]
  {bin} hive secret rm <name> [--json]

Fleet connection flags (override ~/.kiri/config.toml and KIRI_FLEET/KIRI_CA_FP/KIRI_ADMIN_TOKEN):
  --fleet <https://host:8443> --ca-fp <sha256> --token <key>"
        ))
    );
}

#[derive(Default)]
struct ConnectionOverrides {
    fleet_url: Option<String>,
    ca_fp: Option<String>,
    admin_token: Option<String>,
}

impl ConnectionOverrides {
    fn build_client(&self) -> Result<FleetClient, String> {
        let mut s = load_default_settings()?;
        let env = |k: &str| std::env::var(k).ok();
        apply_env(&mut s, &env);
        if let Some(v) = &self.fleet_url {
            s.fleet_url = Some(v.clone());
        }
        if let Some(v) = &self.ca_fp {
            s.ca_fp = Some(v.clone());
        }
        if let Some(v) = &self.admin_token {
            s.admin_token = Some(v.clone());
        }
        FleetClient::from_settings(&s)
    }

    fn try_consume(&mut self, args: &[String], i: &mut usize) -> Result<bool, String> {
        match args[*i].as_str() {
            "--fleet" | "--url" => {
                let v = args
                    .get(*i + 1)
                    .ok_or_else(|| format!("{} requires a value", args[*i]))?;
                self.fleet_url = Some(v.clone());
                *i += 2;
                Ok(true)
            }
            "--ca-fp" => {
                let v = args.get(*i + 1).ok_or("--ca-fp requires a value")?;
                self.ca_fp = Some(v.clone());
                *i += 2;
                Ok(true)
            }
            "--token" | "--admin-token" => {
                let v = args
                    .get(*i + 1)
                    .ok_or_else(|| format!("{} requires a value", args[*i]))?;
                self.admin_token = Some(v.clone());
                *i += 2;
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}

struct ComposeFileArgs {
    file: PathBuf,
    hive_name: Option<String>,
    env_files: Vec<PathBuf>,
    no_dotenv: bool,
    profiles: BTreeSet<String>,
    write_path: Option<PathBuf>,
    expected_revision: Option<u64>,
    idempotency_key: Option<String>,
    json_out: bool,
    conn: ConnectionOverrides,
}

fn parse_compose_args(
    args: &[String],
    allow_write: bool,
    allow_deploy: bool,
) -> Result<ComposeFileArgs, String> {
    let mut file: Option<PathBuf> = None;
    let mut hive_name = None;
    let mut env_files = Vec::new();
    let mut no_dotenv = false;
    let mut profiles = BTreeSet::new();
    let mut write_path = None;
    let mut expected_revision = None;
    let mut idempotency_key = None;
    let mut json_out = false;
    let mut conn = ConnectionOverrides::default();

    let mut i = 0;
    while i < args.len() {
        if conn.try_consume(args, &mut i)? {
            continue;
        }
        match args[i].as_str() {
            "-f" | "--file" => {
                let v = args.get(i + 1).ok_or("-f/--file requires a path")?;
                file = Some(PathBuf::from(v));
                i += 2;
            }
            "--name" => {
                let v = args.get(i + 1).ok_or("--name requires a value")?;
                hive_name = Some(v.clone());
                i += 2;
            }
            "--env-file" => {
                let v = args.get(i + 1).ok_or("--env-file requires a path")?;
                env_files.push(PathBuf::from(v));
                i += 2;
            }
            "--no-dotenv" => {
                no_dotenv = true;
                i += 1;
            }
            "--profile" => {
                let v = args.get(i + 1).ok_or("--profile requires a profile name")?;
                profiles.insert(v.clone());
                i += 2;
            }
            "--write" if allow_write => {
                let v = args.get(i + 1).ok_or("--write requires an output path")?;
                write_path = Some(PathBuf::from(v));
                i += 2;
            }
            "--expected-revision" if allow_deploy => {
                let v = args
                    .get(i + 1)
                    .ok_or("--expected-revision requires a revision number")?;
                let rev = v
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --expected-revision '{v}': expected integer"))?;
                expected_revision = Some(rev);
                i += 2;
            }
            "--idempotency-key" if allow_deploy => {
                let v = args
                    .get(i + 1)
                    .ok_or("--idempotency-key requires a non-empty value")?;
                idempotency_key = Some(v.clone());
                i += 2;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            other if !other.starts_with('-') && file.is_none() => {
                file = Some(PathBuf::from(other));
                i += 1;
            }
            other => return Err(format!("unknown or unexpected argument '{}'", redact_arg(other))),
        }
    }

    let file = file.unwrap_or_else(|| PathBuf::from("compose.yml"));
    Ok(ComposeFileArgs {
        file,
        hive_name,
        env_files,
        no_dotenv,
        profiles,
        write_path,
        expected_revision,
        idempotency_key,
        json_out,
        conn,
    })
}

fn read_bounded_text(path: &Path) -> Result<String, String> {
    let meta = fs::metadata(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    if meta.len() > MAX_LOCAL_FILE_BYTES {
        return Err(format!(
            "{} exceeds maximum allowed size of {} bytes",
            path.display(),
            MAX_LOCAL_FILE_BYTES
        ));
    }
    fs::read_to_string(path).map_err(|e| format!("failed to read {}: {e}", path.display()))
}

fn is_env_ident(tok: &str) -> bool {
    !tok.is_empty()
        && tok.len() <= 128
        && (tok.as_bytes()[0].is_ascii_alphabetic() || tok.as_bytes()[0] == b'_')
        && tok.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Strips an unquoted YAML inline `# comment` from a line.
fn strip_yaml_inline_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let bytes = line.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double && b == b'\\' {
            escaped = true;
            continue;
        }
        if !in_double && b == b'\'' {
            in_single = !in_single;
            continue;
        }
        if !in_single && b == b'"' {
            in_double = !in_double;
            continue;
        }
        if !in_single
            && !in_double
            && b == b'#'
            && (idx == 0 || bytes[idx - 1].is_ascii_whitespace())
        {
            return &line[..idx];
        }
    }
    line
}

/// Extracts variable identifiers referenced in Compose YAML (`$VAR`, `${VAR...}`, bare passthrough
/// `environment` entries in block or flow syntax, and Compose control variables) so the CLI
/// overlays matching shell environment variables (matching Docker Compose precedence) without
/// transmitting unrelated host environment variables over the network.
fn extract_referenced_env_keys(compose_yaml: &str) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    keys.insert("COMPOSE_PROJECT_NAME".to_owned());
    keys.insert("COMPOSE_PROFILES".to_owned());
    let bytes = compose_yaml.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'$' {
                i += 2;
                continue;
            }
            let start = if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                i + 2
            } else {
                i + 1
            };
            if start < bytes.len() && (bytes[start].is_ascii_alphabetic() || bytes[start] == b'_') {
                let mut end = start + 1;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                if let Ok(name) = std::str::from_utf8(&bytes[start..end]) {
                    keys.insert(name.to_owned());
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }
    // Also include bare passthrough environment keys in block syntax (`- FOO`, `FOO:`, `FOO: null`,
    // including trailing `# comments`) and inline flow syntax (`environment: [FOO, BAR=1]`).
    for raw_line in compose_yaml.lines() {
        let trimmed = strip_yaml_inline_comment(raw_line).trim();
        let candidate = trimmed
            .strip_prefix("- ")
            .map(str::trim)
            .or_else(|| trimmed.strip_suffix(':').map(str::trim))
            .or_else(|| trimmed.strip_suffix(": null").map(str::trim))
            .or_else(|| trimmed.strip_suffix(": ~").map(str::trim));
        if let Some(tok) = candidate {
            let unquoted = tok.trim_matches('"').trim_matches('\'');
            if is_env_ident(unquoted) {
                keys.insert(unquoted.to_owned());
            }
        }
        if let Some(open) = trimmed.find('[')
            && let Some(close) = trimmed[open + 1..].rfind(']')
        {
            let inner = &trimmed[open + 1..open + 1 + close];
            for elem in inner.split(',') {
                let unquoted = elem.trim().trim_matches('"').trim_matches('\'');
                if is_env_ident(unquoted) {
                    keys.insert(unquoted.to_owned());
                }
            }
        }
    }
    keys
}

fn load_compose_and_env(
    cfg: &ComposeFileArgs,
) -> Result<(String, BTreeMap<String, String>), String> {
    let compose_yaml = read_bounded_text(&cfg.file)?;
    let mut env = BTreeMap::new();

    if !cfg.no_dotenv {
        let dotenv_path = cfg
            .file
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map_or_else(|| PathBuf::from(".env"), |dir| dir.join(".env"));
        if dotenv_path.is_file() {
            let raw = read_bounded_text(&dotenv_path)?;
            let parsed = parse_dotenv(&raw)
                .map_err(|e| format!("failed to parse {}: {e}", dotenv_path.display()))?;
            for (k, v) in parsed {
                env.insert(k, v);
            }
        }
    }

    for env_path in &cfg.env_files {
        let raw = read_bounded_text(env_path)?;
        let parsed = parse_dotenv(&raw)
            .map_err(|e| format!("failed to parse {}: {e}", env_path.display()))?;
        for (k, v) in parsed {
            env.insert(k, v);
        }
    }

    // Match Docker Compose precedence: shell environment variables override `.env` / `--env-file`
    // for variables referenced by this Compose file (never leaking unrelated process env vars).
    for key in extract_referenced_env_keys(&compose_yaml) {
        if let Ok(val) = std::env::var(&key) {
            env.insert(key, val);
        }
    }

    Ok((compose_yaml, env))
}

fn print_diagnostics_and_hints(bin: &str, diags: &[Diagnostic], candidate_rows: &[Value]) {
    for d in diags {
        let tag = match d.severity {
            DiagnosticSeverity::Error => "ERROR",
            DiagnosticSeverity::Warning => "WARN ",
            DiagnosticSeverity::Info => "INFO ",
        };
        println!("  [{tag}] {} ({}): {}", d.path, d.code, d.message);
        if let Some(hint) = d.hint.as_deref().filter(|h| !h.is_empty()) {
            println!("          hint: {hint}");
        }
    }
    if !candidate_rows.is_empty() {
        println!("\nSuggested external credential names:");
        for row in candidate_rows {
            let target_id = row
                .get("suggested_secret")
                .and_then(Value::as_str)
                .unwrap_or("-");
            let svc = row.get("service").and_then(Value::as_str).unwrap_or("-");
            let env_k = row.get("env_key").and_then(Value::as_str).unwrap_or("-");
            println!("  - {target_id} ({svc}.environment.{env_k})");
            println!("    upload: {bin} hive secret set {target_id} --from-stdin");
        }
    }
}

fn run_migrate(bin: &str, args: &[String]) -> Result<(), String> {
    let cfg = parse_compose_args(args, true, false)?;
    let (compose_yaml, env) = load_compose_and_env(&cfg)?;
    let opts = TranslateOptions {
        hive_name: cfg.hive_name.clone(),
        env,
        profiles: cfg.profiles.clone(),
    };
    let report = analyze_migration(&compose_yaml, &opts);
    let deployable = report.is_deployable();
    let rendered = report.spec.as_ref().map(render_compose_yaml);
    let spec_json = report
        .spec
        .as_ref()
        .and_then(|s| serde_json::to_value(s).ok())
        .unwrap_or(Value::Null);
    let candidate_rows: Vec<Value> = report
        .secret_candidates
        .iter()
        .filter_map(|c| serde_json::to_value(c).ok())
        .collect();

    // Attempt `--write` before rendering JSON so `written_to` is only reported when the file
    // actually wrote, while still printing diagnostics before returning any write I/O error.
    let mut written_to: Option<String> = None;
    let mut write_err: Option<String> = None;
    if deployable
        && let Some(out_path) = &cfg.write_path
        && let Some(yaml) = &rendered
    {
        match fs::write(out_path, yaml) {
            Ok(()) => written_to = Some(out_path.display().to_string()),
            Err(e) => write_err = Some(format!("failed to write {}: {e}", out_path.display())),
        }
    }

    if cfg.json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "deployable": deployable,
                "spec": spec_json,
                "diagnostics": report.diagnostics,
                "secret_candidates": candidate_rows,
                "written_to": written_to,
            }))
            .unwrap_or_default()
        );
    } else {
        if let Some(spec_obj) = (!spec_json.is_null()).then_some(&spec_json) {
            let hive_name = spec_obj.get("name").and_then(Value::as_str).unwrap_or("-");
            let svc_count = spec_obj
                .get("services")
                .and_then(Value::as_object)
                .map_or(0, serde_json::Map::len);
            let ext_count = spec_obj
                .get("secrets")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            println!(
                "Hive '{hive_name}' is ready to deploy ({svc_count} service(s), {ext_count} external ref(s))."
            );
        } else {
            println!("Compose file is not yet deployable to Kiri Hive:");
        }
        print_diagnostics_and_hints(bin, &report.diagnostics, &candidate_rows);
    }

    if !deployable {
        let errs = report
            .diagnostics
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Error)
            .count();
        return Err(format!("migration found {errs} blocking error(s)"));
    }

    if let Some(err) = write_err {
        return Err(err);
    }
    if !cfg.json_out
        && let Some(dest) = &written_to
    {
        println!("Wrote normalized Compose file to {dest}.");
    }
    Ok(())
}

fn run_plan(bin: &str, args: &[String]) -> Result<(), String> {
    let cfg = parse_compose_args(args, false, false)?;
    let (compose_yaml, env) = load_compose_and_env(&cfg)?;
    let client = cfg.conn.build_client()?;
    let payload = serde_json::to_vec(&json!({
        "compose_yaml": compose_yaml,
        "hive_name": cfg.hive_name,
        "env": env,
        "profiles": cfg.profiles,
    }))
    .map_err(|e| e.to_string())?;
    let reply = client.call("POST", "hives/plan", Some(&payload))?;
    if cfg.json_out {
        println!("{}", reply.body_text());
        let val: Value = reply.json()?;
        if !val
            .get("deployable")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return Err("hive plan reported blocking diagnostics".into());
        }
        return Ok(());
    }
    let val: Value = reply.json()?;
    let deployable = val
        .get("deployable")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if let Some(plan) = val.get("plan").filter(|v| !v.is_null()) {
        let hive = plan.get("hive").and_then(Value::as_str).unwrap_or("-");
        let cur = plan
            .get("current_revision")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let next = plan
            .get("next_revision")
            .and_then(Value::as_u64)
            .unwrap_or(1);
        println!("Plan for hive '{hive}': revision {cur} -> {next}");
        if let Some(svcs) = plan.get("services").and_then(Value::as_object) {
            let rows: Vec<Vec<String>> = svcs
                .iter()
                .map(|(k, v)| vec![k.clone(), v.as_str().unwrap_or("-").to_owned()])
                .collect();
            print!("{}", render_table(&["SERVICE", "ACTION"], &rows));
        }
    }
    let diags: Vec<Diagnostic> = val
        .get("diagnostics")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    let candidates: Vec<Value> = val
        .get("secret_candidates")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if !diags.is_empty() || !candidates.is_empty() {
        print_diagnostics_and_hints(bin, &diags, &candidates);
    }
    if !deployable {
        return Err("hive plan reported blocking diagnostics".into());
    }
    Ok(())
}

fn run_deploy(bin: &str, args: &[String]) -> Result<(), String> {
    let cfg = parse_compose_args(args, false, true)?;
    let (compose_yaml, env) = load_compose_and_env(&cfg)?;
    let client = cfg.conn.build_client()?;
    let payload = serde_json::to_vec(&json!({
        "compose_yaml": compose_yaml,
        "hive_name": cfg.hive_name,
        "env": env,
        "profiles": cfg.profiles,
        "expected_revision": cfg.expected_revision,
        "idempotency_key": cfg.idempotency_key,
    }))
    .map_err(|e| e.to_string())?;
    let reply = client.call("POST", "hives", Some(&payload))?;
    if cfg.json_out {
        println!("{}", reply.body_text());
        return Ok(());
    }
    let val: Value = reply.json()?;
    let hive = val.get("hive").unwrap_or(&Value::Null);
    let name = hive.get("name").and_then(Value::as_str).unwrap_or("-");
    let active = hive
        .get("active_revision")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let rolling = hive
        .get("rolling_revision")
        .and_then(Value::as_u64)
        .map_or_else(|| "-".to_owned(), |r| r.to_string());
    let status = hive.get("status").and_then(Value::as_str).unwrap_or("-");
    let tasks = val
        .get("tasks")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    println!(
        "Accepted deploy for hive '{name}' (status={status}, active_rev={active}, rolling_rev={rolling}, scheduled_tasks={tasks})."
    );
    let diags: Vec<Diagnostic> = val
        .get("diagnostics")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    let candidates: Vec<Value> = val
        .get("secret_candidates")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if !diags.is_empty() || !candidates.is_empty() {
        print_diagnostics_and_hints(bin, &diags, &candidates);
    }
    Ok(())
}

struct SimpleArgs {
    pos: Vec<String>,
    json_out: bool,
    idempotency_key: Option<String>,
    target_revision: Option<u64>,
    conn: ConnectionOverrides,
}

fn parse_simple_args(
    args: &[String],
    expected_pos: usize,
    allow_idempotency: bool,
    allow_to: bool,
    usage: &str,
) -> Result<SimpleArgs, String> {
    let mut pos = Vec::new();
    let mut json_out = false;
    let mut idempotency_key = None;
    let mut target_revision = None;
    let mut conn = ConnectionOverrides::default();
    let mut i = 0;
    while i < args.len() {
        if conn.try_consume(args, &mut i)? {
            continue;
        }
        match args[i].as_str() {
            "--json" => {
                json_out = true;
                i += 1;
            }
            "--idempotency-key" if allow_idempotency => {
                let v = args
                    .get(i + 1)
                    .ok_or("--idempotency-key requires a value")?;
                idempotency_key = Some(v.clone());
                i += 2;
            }
            "--to" | "--target-revision" if allow_to => {
                let v = args.get(i + 1).ok_or("--to requires a revision number")?;
                let r = v
                    .parse::<u64>()
                    .map_err(|_| format!("invalid revision '{v}': expected integer"))?;
                target_revision = Some(r);
                i += 2;
            }
            other if !other.starts_with('-') => {
                pos.push(other.to_owned());
                i += 1;
            }
            other => return Err(format!("unknown or unsupported option '{}' ({usage})", redact_arg(other))),
        }
    }
    if pos.len() != expected_pos {
        return Err(format!(
            "expected {expected_pos} argument(s), got {} ({usage})",
            pos.len()
        ));
    }
    Ok(SimpleArgs {
        pos,
        json_out,
        idempotency_key,
        target_revision,
        conn,
    })
}

fn run_ls(bin: &str, args: &[String]) -> Result<(), String> {
    let usage = format!("usage: {bin} hive ls [--json]");
    let parsed = parse_simple_args(args, 0, false, false, &usage)?;
    let client = parsed.conn.build_client()?;
    let reply = client.call("GET", "hives", None)?;
    if parsed.json_out {
        println!("{}", reply.body_text());
        return Ok(());
    }
    let val: Value = reply.json()?;
    let hives = val
        .get("hives")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if hives.is_empty() {
        println!("No hives deployed.");
        return Ok(());
    }
    let rows: Vec<Vec<String>> = hives
        .iter()
        .map(|s| {
            let domains = s
                .get("domains")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .filter(|d| !d.is_empty())
                .unwrap_or_else(|| "-".to_owned());
            vec![
                s.get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("-")
                    .to_owned(),
                s.get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("-")
                    .to_owned(),
                s.get("active_revision")
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
                    .to_string(),
                format!(
                    "{}/{}",
                    s.get("running_tasks").and_then(Value::as_u64).unwrap_or(0),
                    s.get("desired_replicas")
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                ),
                domains,
            ]
        })
        .collect();
    print!(
        "{}",
        render_table(&["NAME", "STATUS", "REV", "RUNNING", "DOMAINS"], &rows)
    );
    Ok(())
}

fn run_ps(bin: &str, args: &[String]) -> Result<(), String> {
    let usage = format!("usage: {bin} hive ps <hive> [--json]");
    let parsed = parse_simple_args(args, 1, false, false, &usage)?;
    let name = &parsed.pos[0];
    let client = parsed.conn.build_client()?;
    let reply = client.call("GET", &format!("hives/{}", encode_segment(name)), None)?;
    if parsed.json_out {
        println!("{}", reply.body_text());
        return Ok(());
    }
    let val: Value = reply.json()?;
    let hive = val.get("hive").unwrap_or(&Value::Null);
    println!(
        "Hive: {}  Status: {}  Active rev: {}",
        hive.get("name").and_then(Value::as_str).unwrap_or(name),
        hive.get("status").and_then(Value::as_str).unwrap_or("-"),
        hive
            .get("active_revision")
            .and_then(Value::as_u64)
            .unwrap_or(0)
    );
    let tasks = val
        .get("tasks")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let rows: Vec<Vec<String>> = tasks
        .iter()
        .map(|t| {
            vec![
                t.get("task_id")
                    .and_then(Value::as_str)
                    .unwrap_or("-")
                    .to_owned(),
                t.get("service")
                    .and_then(Value::as_str)
                    .unwrap_or("-")
                    .to_owned(),
                t.get("revision")
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
                    .to_string(),
                t.get("machine_id")
                    .and_then(Value::as_str)
                    .unwrap_or("-")
                    .to_owned(),
                t.get("state")
                    .and_then(Value::as_str)
                    .unwrap_or("-")
                    .to_owned(),
                t.get("health")
                    .and_then(Value::as_str)
                    .unwrap_or("-")
                    .to_owned(),
                t.get("mesh_ip")
                    .and_then(Value::as_str)
                    .unwrap_or("-")
                    .to_owned(),
            ]
        })
        .collect();
    print!(
        "{}",
        render_table(
            &[
                "TASK", "SERVICE", "REV", "NODE", "STATE", "HEALTH", "MESH IP"
            ],
            &rows
        )
    );
    Ok(())
}

fn run_scale(bin: &str, args: &[String]) -> Result<(), String> {
    let usage = format!(
        "usage: {bin} hive scale <hive> <service>=<replicas> [--idempotency-key <k>] [--json]"
    );
    let parsed = parse_simple_args(args, 2, true, false, &usage)?;
    let hive = &parsed.pos[0];
    let (service, replicas_raw) = parsed.pos[1]
        .split_once('=')
        .ok_or("expected <service>=<replicas>, for example api=3")?;
    let replicas = replicas_raw.parse::<u32>().map_err(|_| {
        format!("invalid replica count '{replicas_raw}': expected non-negative integer")
    })?;
    let client = parsed.conn.build_client()?;
    let payload = serde_json::to_vec(&json!({
        "service": service,
        "replicas": replicas,
        "idempotency_key": parsed.idempotency_key,
    }))
    .map_err(|e| e.to_string())?;
    let reply = client.call(
        "POST",
        &format!("hives/{}/scale", encode_segment(hive)),
        Some(&payload),
    )?;
    if parsed.json_out {
        println!("{}", reply.body_text());
    } else {
        println!("Requested scale for {hive}/{service} to {replicas} replica(s).");
    }
    Ok(())
}

fn run_rollback(bin: &str, args: &[String]) -> Result<(), String> {
    let usage = format!(
        "usage: {bin} hive rollback <hive> [--to <rev>] [--idempotency-key <k>] [--json]"
    );
    let parsed = parse_simple_args(args, 1, true, true, &usage)?;
    let hive = &parsed.pos[0];
    let client = parsed.conn.build_client()?;
    let payload = serde_json::to_vec(&json!({
        "target_revision": parsed.target_revision,
        "idempotency_key": parsed.idempotency_key,
    }))
    .map_err(|e| e.to_string())?;
    let reply = client.call(
        "POST",
        &format!("hives/{}/rollback", encode_segment(hive)),
        Some(&payload),
    )?;
    if parsed.json_out {
        println!("{}", reply.body_text());
    } else {
        println!("Requested rollback for hive '{hive}'.");
    }
    Ok(())
}

fn run_rm(bin: &str, args: &[String]) -> Result<(), String> {
    let usage = format!("usage: {bin} hive rm <hive> [--idempotency-key <k>] [--json]");
    let parsed = parse_simple_args(args, 1, true, false, &usage)?;
    let hive = &parsed.pos[0];
    let client = parsed.conn.build_client()?;
    let path = match parsed.idempotency_key {
        Some(k) if !k.trim().is_empty() => format!(
            "hives/{}?idempotency_key={}",
            encode_segment(hive),
            encode_segment(k.trim())
        ),
        _ => format!("hives/{}", encode_segment(hive)),
    };
    let reply = client.call("DELETE", &path, None)?;
    if parsed.json_out {
        println!("{}", reply.body_text());
    } else {
        println!("Initiated removal of hive '{hive}' (draining tasks and routes).");
    }
    Ok(())
}

fn run_nodes(bin: &str, args: &[String]) -> Result<(), String> {
    let usage = format!("usage: {bin} hive nodes [--json]");
    let parsed = parse_simple_args(args, 0, false, false, &usage)?;
    let client = parsed.conn.build_client()?;
    let reply = client.call("GET", "hive-nodes", None)?;
    if parsed.json_out {
        println!("{}", reply.body_text());
        return Ok(());
    }
    let nodes: Vec<Value> = reply.json()?;
    if nodes.is_empty() {
        println!("No hive worker nodes registered.");
        return Ok(());
    }
    let rows: Vec<Vec<String>> = nodes
        .iter()
        .map(|n| {
            let gpus = n.get("gpus").and_then(Value::as_array).map_or(0, Vec::len);
            vec![
                n.get("machine_id")
                    .and_then(Value::as_str)
                    .unwrap_or("-")
                    .to_owned(),
                n.get("arch")
                    .and_then(Value::as_str)
                    .unwrap_or("-")
                    .to_owned(),
                if n.get("healthy").and_then(Value::as_bool).unwrap_or(false) {
                    "healthy".to_owned()
                } else {
                    "unhealthy".to_owned()
                },
                if n.get("cordoned").and_then(Value::as_bool).unwrap_or(false) {
                    "yes".to_owned()
                } else {
                    "no".to_owned()
                },
                format!(
                    "{}m",
                    n.get("cpu_millicores_total")
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                ),
                format!(
                    "{}MiB",
                    n.get("memory_mib_total")
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                ),
                gpus.to_string(),
            ]
        })
        .collect();
    print!(
        "{}",
        render_table(
            &[
                "NODE", "ARCH", "HEALTH", "CORDONED", "CPU", "MEMORY", "GPUS"
            ],
            &rows
        )
    );
    Ok(())
}

fn run_node_action(bin: &str, action: &str, args: &[String]) -> Result<(), String> {
    let usage = format!("usage: {bin} hive {action} <machine-id> [--json]");
    let parsed = parse_simple_args(args, 1, false, false, &usage)?;
    let machine_id = &parsed.pos[0];
    let client = parsed.conn.build_client()?;
    let reply = client.call(
        "POST",
        &format!("hive-nodes/{}/{action}", encode_segment(machine_id)),
        None,
    )?;
    if parsed.json_out {
        println!("{}", reply.body_text());
    } else {
        println!("Node '{machine_id}': {action} applied.");
    }
    Ok(())
}

fn run_routes(bin: &str, args: &[String]) -> Result<(), String> {
    let usage = format!("usage: {bin} hive routes [--json]");
    let parsed = parse_simple_args(args, 0, false, false, &usage)?;
    let client = parsed.conn.build_client()?;
    let reply = client.call("GET", "hive-routes", None)?;
    if parsed.json_out {
        println!("{}", reply.body_text());
        return Ok(());
    }
    let val: Value = reply.json()?;
    let gen_num = val.get("generation").and_then(Value::as_u64).unwrap_or(0);
    let acked = val
        .get("acked_generation")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    println!("Route generation: {gen_num} (acked: {acked})");
    let routes = val
        .get("routes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if routes.is_empty() {
        println!("No public routes published.");
        return Ok(());
    }
    let rows: Vec<Vec<String>> = routes
        .iter()
        .map(|r| {
            let host = r
                .pointer("/domain/host")
                .and_then(Value::as_str)
                .unwrap_or("-");
            let backends = r
                .get("backends")
                .and_then(Value::as_array)
                .map(|b| {
                    b.iter()
                        .filter_map(|x| {
                            let addr = x.get("address")?.as_str()?;
                            let port = x.get("port")?.as_u64()?;
                            Some(format!("{addr}:{port}"))
                        })
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "(none)".to_owned());
            vec![
                host.to_owned(),
                format!(
                    "{}/{}",
                    r.get("hive").and_then(Value::as_str).unwrap_or("-"),
                    r.get("service").and_then(Value::as_str).unwrap_or("-")
                ),
                backends,
            ]
        })
        .collect();
    print!("{}", render_table(&["HOST", "TARGET", "BACKENDS"], &rows));
    Ok(())
}

fn run_secret(bin: &str, args: &[String]) -> Result<(), String> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        println!(
            "{}",
            crate::format_usage(&format!(
                "Secret commands (encrypted AES-256-GCM at rest on kiri-fleetd):\n  \
                 {bin} hive secret ls [--json]\n  \
                 {bin} hive secret set <name> (--from-file <path> | --from-stdin) [--json]\n  \
                 {bin} hive secret rm <name> [--json]"
            ))
        );
        return Ok(());
    }
    match args[0].as_str() {
        "ls" | "list" => {
            let usage = format!("usage: {bin} hive secret ls [--json]");
            let parsed = parse_simple_args(&args[1..], 0, false, false, &usage)?;
            let client = parsed.conn.build_client()?;
            let reply = client.call("GET", "secrets", None)?;
            if parsed.json_out {
                println!("{}", reply.body_text());
                return Ok(());
            }
            let secrets: Vec<Value> = reply.json()?;
            if secrets.is_empty() {
                println!("No secrets defined.");
                return Ok(());
            }
            let rows: Vec<Vec<String>> = secrets
                .iter()
                .map(|s| {
                    vec![
                        s.get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("-")
                            .to_owned(),
                        format!("v{}", s.get("version").and_then(Value::as_u64).unwrap_or(0)),
                        format!(
                            "{}B",
                            s.get("byte_len").and_then(Value::as_u64).unwrap_or(0)
                        ),
                        s.get("digest")
                            .and_then(Value::as_str)
                            .unwrap_or("(redacted)")
                            .chars()
                            .take(23)
                            .collect(),
                    ]
                })
                .collect();
            print!(
                "{}",
                render_table(&["NAME", "VERSION", "SIZE", "DIGEST"], &rows)
            );
            Ok(())
        }
        "set" | "put" => {
            let rest = &args[1..];
            let mut name: Option<String> = None;
            let mut from_file: Option<PathBuf> = None;
            let mut from_stdin = false;
            let mut json_out = false;
            let mut conn = ConnectionOverrides::default();
            let mut i = 0;
            while i < rest.len() {
                if conn.try_consume(rest, &mut i)? {
                    continue;
                }
                match rest[i].as_str() {
                    "--from-file" => {
                        let v = rest.get(i + 1).ok_or("--from-file requires a path")?;
                        from_file = Some(PathBuf::from(v));
                        i += 2;
                    }
                    "--from-stdin" => {
                        from_stdin = true;
                        i += 1;
                    }
                    "--json" => {
                        json_out = true;
                        i += 1;
                    }
                    other if !other.starts_with('-') && name.is_none() => {
                        name = Some(other.to_owned());
                        i += 1;
                    }
                    other => return Err(format!("unknown or unexpected argument '{}'", redact_arg(other))),
                }
            }
            let name = name.ok_or_else(|| {
                format!("usage: {bin} hive secret set <name> (--from-file <path> | --from-stdin)")
            })?;
            let bytes = match (from_file, from_stdin) {
                (Some(_), true) => {
                    return Err("pass either --from-file or --from-stdin, not both".into());
                }
                (Some(path), false) => {
                    let meta = fs::metadata(&path)
                        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
                    if meta.len() > MAX_SECRET_BYTES as u64 {
                        return Err(format!(
                            "secret file exceeds maximum size of {MAX_SECRET_BYTES} bytes"
                        ));
                    }
                    fs::read(&path)
                        .map_err(|e| format!("failed to read {}: {e}", path.display()))?
                }
                (None, true) => {
                    let mut buf = Vec::new();
                    let mut limited = io::stdin().take((MAX_SECRET_BYTES + 1) as u64);
                    limited
                        .read_to_end(&mut buf)
                        .map_err(|e| format!("failed to read secret from stdin: {e}"))?;
                    if buf.len() > MAX_SECRET_BYTES {
                        return Err(format!(
                            "secret input exceeds maximum size of {MAX_SECRET_BYTES} bytes"
                        ));
                    }
                    buf
                }
                (None, false) => {
                    return Err(
                        "secret value must come from --from-file <path> or --from-stdin (never passed in argv)"
                            .into(),
                    );
                }
            };
            if bytes.is_empty() {
                return Err("secret value must not be empty".into());
            }
            let client = conn.build_client()?;
            let payload = serde_json::to_vec(&json!({
                "value_b64": B64.encode(&bytes),
            }))
            .map_err(|e| e.to_string())?;
            let reply = client.call(
                "PUT",
                &format!("secrets/{}", encode_segment(&name)),
                Some(&payload),
            )?;
            if json_out {
                println!("{}", reply.body_text());
            } else {
                let meta: Value = reply.json()?;
                let ver = meta.get("version").and_then(Value::as_u64).unwrap_or(1);
                let byte_count = bytes.len();
                println!("Stored encrypted entry '{name}' (v{ver}, {byte_count} bytes).");
            }
            Ok(())
        }
        "rm" | "delete" => {
            let usage = format!("usage: {bin} hive secret rm <name> [--json]");
            let parsed = parse_simple_args(&args[1..], 1, false, false, &usage)?;
            let name = &parsed.pos[0];
            let client = parsed.conn.build_client()?;
            let reply =
                client.call("DELETE", &format!("secrets/{}", encode_segment(name)), None)?;
            if parsed.json_out {
                println!("{}", reply.body_text());
            } else {
                println!("Deleted secret '{name}'.");
            }
            Ok(())
        }
        other => Err(format!(
            "unknown `{bin} hive secret` subcommand '{}' (expected ls|set|rm)",
            redact_arg(other)
        )),
    }
}

fn redact_arg(arg: &str) -> &str {
    arg.split('=').next().unwrap_or(arg)
}

/// Dispatches `kirictl hive <subcommand> ...`.
pub(crate) fn run(args: &[String]) -> Result<(), String> {
    run_with_bin("kirictl", args)
}

pub(crate) fn run_with_bin(bin: &str, args: &[String]) -> Result<(), String> {
    if args.is_empty()
        || args.first().is_some_and(|a| a == "help")
        || args.iter().any(|a| matches!(a.as_str(), "-h" | "--help"))
    {
        print_usage(bin);
        return Ok(());
    }
    let res = match args[0].as_str() {
        "login" => crate::fleet_cli::run_login(&args[1..]),
        "logout" => crate::fleet_cli::run_logout(&args[1..]),
        "whoami" => crate::fleet_cli::run_whoami(&args[1..]),
        "join-cmd" | "approve" | "reject" | "revoke" => crate::fleet_cli::run(args),
        "migrate" => run_migrate(bin, &args[1..]),
        "plan" => run_plan(bin, &args[1..]),
        "deploy" => run_deploy(bin, &args[1..]),
        "ls" | "list" => run_ls(bin, &args[1..]),
        "ps" | "inspect" | "status" => run_ps(bin, &args[1..]),
        "scale" => run_scale(bin, &args[1..]),
        "rollback" => run_rollback(bin, &args[1..]),
        "rm" | "remove" | "delete" => run_rm(bin, &args[1..]),
        "nodes" => run_nodes(bin, &args[1..]),
        "cordon" => run_node_action(bin, "cordon", &args[1..]),
        "uncordon" => run_node_action(bin, "uncordon", &args[1..]),
        "fence" => run_node_action(bin, "fence", &args[1..]),
        "routes" => run_routes(bin, &args[1..]),
        "secret" | "secrets" => run_secret(bin, &args[1..]),
        other => {
            let shown = redact_arg(other);
            Err(format!(
                "unknown `{bin} hive` subcommand '{shown}' (run `{bin} hive --help`)"
            ))
        }
    };
    res.map_err(|e| {
        let e = e
            .replace("kirictl fleet help", &format!("{bin} hive --help"))
            .replace("kirictl fleet context set", &format!("{bin} hive login"))
            .replace("kirictl fleet ", &format!("{bin} hive "))
            .replace("kirictl hive ", &format!("{bin} hive "));
        if bin != "kirictl" {
            e.replace("kirictl ", &format!("{bin} hive "))
        } else {
            e
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hive_migrate_loads_dotenv_filters_profiles_and_writes_normalized_yaml() {
        let dir =
            std::env::temp_dir().join(format!("kiri-hive-cli-migrate-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        fs::write(dir.join(".env"), "TAG=2.4.0\nAPP_HOST=shop.example.com\n").unwrap();
        let compose_path = dir.join("compose.yml");
        fs::write(
            &compose_path,
            r#"
name: shop
services:
  api:
    image: ghcr.io/acme/api:${TAG}
    tmpfs:
      - /tmp
    extra_hosts:
      - "legacy.internal:10.0.0.5"
    deploy:
      replicas: 2
      resources:
        reservations:
          cpus: "0.5"
          memory: 256M
        limits:
          cpus: "1.0"
          memory: 512M
    x-kiri:
      domains:
        - host: ${APP_HOST}
          port: 8080
  debug-tools:
    image: alpine:3.20
    profiles:
      - debug
"#,
        )
        .unwrap();

        let out_path = dir.join("normalized.yml");
        run(&[
            "migrate".into(),
            "-f".into(),
            compose_path.display().to_string(),
            "--write".into(),
            out_path.display().to_string(),
            "--json".into(),
        ])
        .expect("migrate succeeds without debug profile");

        let rendered = fs::read_to_string(&out_path).unwrap();
        assert!(rendered.contains("ghcr.io/acme/api:2.4.0"));
        assert!(rendered.contains("shop.example.com"));
        assert!(rendered.contains("/tmp"));
        assert!(rendered.contains("legacy.internal:10.0.0.5"));
        assert!(!rendered.contains("debug-tools"));

        // Passing --profile debug includes debug-tools too.
        let out_debug = dir.join("normalized-debug.yml");
        run(&[
            "migrate".into(),
            "-f".into(),
            compose_path.display().to_string(),
            "--profile".into(),
            "debug".into(),
            "--write".into(),
            out_debug.display().to_string(),
        ])
        .expect("migrate succeeds with debug profile");
        let rendered_debug = fs::read_to_string(&out_debug).unwrap();
        assert!(rendered_debug.contains("debug-tools"));

        // Passing --profile '*' matches all profiles.
        let out_star = dir.join("normalized-star.yml");
        run(&[
            "migrate".into(),
            "-f".into(),
            compose_path.display().to_string(),
            "--profile".into(),
            "*".into(),
            "--write".into(),
            out_star.display().to_string(),
        ])
        .expect("migrate succeeds with wildcard profile");
        let rendered_star = fs::read_to_string(&out_star).unwrap();
        assert!(rendered_star.contains("debug-tools"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hive_migrate_fails_on_blocking_error_without_writing_output() {
        let dir =
            std::env::temp_dir().join(format!("kiri-hive-cli-migrate-err-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let compose_path = dir.join("compose.yml");
        fs::write(
            &compose_path,
            r#"
name: bad
services:
  app:
    image: nginx:1.27
    privileged: true
"#,
        )
        .unwrap();
        let out_path = dir.join("should-not-exist.yml");
        let err = run(&[
            "migrate".into(),
            "-f".into(),
            compose_path.display().to_string(),
            "--write".into(),
            out_path.display().to_string(),
        ])
        .unwrap_err();
        assert!(err.contains("blocking error"));
        assert!(!out_path.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hive_cli_rejects_surplus_arguments_and_unsupported_flags() {
        assert!(run(&["rm".into(), "first".into(), "second".into()]).is_err());
        assert!(run(&["rm".into(), "first".into(), "--to".into(), "5".into()]).is_err());
        assert!(run(&["rollback".into(), "shop".into(), "3".into()]).is_err());
        assert!(run(&["ls".into(), "extra".into()]).is_err());
        assert!(run(&["migrate".into(), "-p".into(), "debug".into()]).is_err());
    }

    #[test]
    fn hive_plan_posts_to_hives_plan_endpoint() {
        use kiri_node_proto::tls;
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let pki = tls::PkiBundle::generate("127.0.0.1", &[]).expect("generate test pki");
        let ca_fp = tls::ca_fingerprint_sha256(&pki.ca_cert_pem).expect("ca fp");
        let server_cfg = tls::server_config_tls_only_from_pem(
            &pki.ca_cert_pem,
            &pki.node_cert_pem,
            &pki.node_key_pem,
        )
        .expect("server tls config");

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let server = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().expect("accept");
            let conn = rustls::ServerConnection::new(server_cfg).expect("server conn");
            let mut stream = rustls::StreamOwned::new(conn, tcp);
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).expect("read request");
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let body = r#"{"deployable":true,"spec":null,"plan":{"hive":"demo","current_revision":0,"next_revision":1,"services":{"web":"create"}},"diagnostics":[],"secret_candidates":[]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).expect("write response");
            let _ = stream.flush();
            req
        });

        let dir = std::env::temp_dir().join(format!("kiri-hive-cli-plan-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let compose_path = dir.join("compose.yml");
        fs::write(
            &compose_path,
            "name: demo\nservices:\n  web:\n    image: nginx:1.27\n",
        )
        .unwrap();

        run(&[
            "plan".into(),
            "-f".into(),
            compose_path.display().to_string(),
            "--fleet".into(),
            format!("https://{addr}"),
            "--ca-fp".into(),
            ca_fp,
            "--token".into(),
            "test-token".into(),
            "--json".into(),
        ])
        .expect("hive plan must succeed against /api/v1/hives/plan");

        let req = server.join().expect("server thread");
        let first_line = req.lines().next().unwrap_or("");
        assert_eq!(first_line, "POST /api/v1/hives/plan HTTP/1.1");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract_referenced_env_keys_picks_only_referenced_variables() {
        let yaml = r#"
name: demo
services:
  api:
    image: ghcr.io/acme/api:${APP_TAG:-latest}
    environment:
      - PASSTHROUGH_VAR
      - HOST=$PUBLIC_HOST
      - LITERAL=$$NOT_A_VAR
"#;
        let keys = extract_referenced_env_keys(yaml);
        assert!(keys.contains("APP_TAG"));
        assert!(keys.contains("PUBLIC_HOST"));
        assert!(keys.contains("PASSTHROUGH_VAR"));
        assert!(keys.contains("COMPOSE_PROJECT_NAME"));
        assert!(keys.contains("COMPOSE_PROFILES"));
        assert!(!keys.contains("NOT_A_VAR"));
        assert!(!keys.contains("AWS_SECRET_ACCESS_KEY"));
    }

    #[test]
    fn hive_onboarding_aliases_dispatch_and_honor_help_safely() {
        let s = |xs: &[&str]| xs.iter().map(|v| (*v).to_string()).collect::<Vec<_>>();
        // `--help` on any onboarding alias exits cleanly without touching config or network.
        for cmd in [
            &["login", "https://127.0.0.1:1", "--ca-fp", "00", "--token", "t", "--help"][..],
            &["logout", "--help"][..],
            &["whoami", "--help"][..],
            &["join-cmd", "--help"][..],
            &["approve", "--help"][..],
            &["reject", "--help"][..],
            &["revoke", "--help"][..],
        ] {
            run_with_bin("kiri", &s(cmd)).expect("help on hive onboarding alias must succeed");
        }
        // Unknown flags on `kiri hive` and `kirictl hive` aliases/subcommands never echo `=VALUE`
        // secrets, never double-prefix (`hive hive`), and preserve `{bin} hive` branding.
        for bin in ["kiri", "kirictl"] {
            for cmd in [
                &["login", "--bogus=SECRET"][..],
                &["approve", "--bogus=SECRET"][..],
                &["join-cmd", "--bogus=SECRET"][..],
                &["ls", "--bogus=SECRET"][..],
                &["cordon", "--bogus=SECRET"][..],
                &["foo=SECRET"][..],
            ] {
                let err = run_with_bin(bin, &s(cmd))
                    .expect_err("invalid flag or arg must fail");
                assert!(!err.contains("SECRET"), "{bin} {cmd:?} -> {err}");
                assert!(!err.contains("hive hive"), "{bin} {cmd:?} -> {err}");
                assert!(!err.contains("hive context set"), "{bin} {cmd:?} -> {err}");
                assert!(!err.contains(&format!("{bin} fleet ")), "{bin} {cmd:?} -> {err}");
                if bin != "kirictl" {
                    assert!(!err.contains("kirictl "), "{bin} {cmd:?} -> {err}");
                }
            }
        }

        let top_err = run_with_bin("kiri", &s(&["--bogus=TOPSECRET"]))
            .expect_err("invalid top-level flag must fail");
        assert!(top_err.contains("--bogus"), "{top_err}");
        assert!(!top_err.contains("TOPSECRET"), "{top_err}");
    }
}
