use std::collections::{BTreeMap, BTreeSet};

use kiri_stacks_proto::{HealthProbe, HealthcheckSpec, VolumeMount};

use crate::diagnostic::{ComposeError, DiagSink, Diagnostic, SecretCandidate};
use crate::env::{InterpBudget, MAX_INTERPOLATED_BYTES, interpolate_str};
use crate::parse_values::{
    is_likely_secret_env, parse_duration_secs, parse_expose_port, parse_short_port,
    split_shell_words, suggest_secret_name, validate_single_port,
};
use crate::yaml_util::{MAX_YAML_KEY_BYTES, Node};

/// Interpolates a YAML scalar node, returning `Ok(None)` when the node is not a scalar.
pub(crate) fn scalar_interp_opt(
    node: &Node,
    env: &BTreeMap<String, String>,
    path: &str,
    budget: &mut InterpBudget,
    diags: &mut DiagSink,
) -> Result<Option<String>, ComposeError> {
    let Some(raw) = node.as_scalar_string() else {
        return Ok(None);
    };
    Ok(Some(interpolate_str(&raw, env, path, budget, diags)?))
}

/// Interpolates a YAML scalar node, emitting an `Error` diagnostic if the node is non-scalar.
#[allow(clippy::too_many_arguments)]
pub(crate) fn require_scalar_interp(
    node: &Node,
    env: &BTreeMap<String, String>,
    path: &str,
    code: &str,
    expected_msg: &str,
    hint: &str,
    budget: &mut InterpBudget,
    diags: &mut DiagSink,
) -> Result<Option<String>, ComposeError> {
    match scalar_interp_opt(node, env, path, budget, diags)? {
        Some(s) => Ok(Some(s)),
        None => {
            diags.push(Diagnostic::error(path, code, expected_msg, hint));
            Ok(None)
        }
    }
}

/// Interpolates a YAML scalar and parses an unsigned 32-bit integer (rejecting `+` prefixes and
/// non-scalars).
#[allow(clippy::too_many_arguments)]
pub(crate) fn require_u32_interp(
    node: &Node,
    env: &BTreeMap<String, String>,
    path: &str,
    code: &str,
    expected_msg: &str,
    hint: &str,
    budget: &mut InterpBudget,
    diags: &mut DiagSink,
) -> Result<Option<u32>, ComposeError> {
    let Some(s) = scalar_interp_opt(node, env, path, budget, diags)? else {
        diags.push(Diagnostic::error(path, code, expected_msg, hint));
        return Ok(None);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        diags.push(Diagnostic::error(path, code, expected_msg, hint));
        return Ok(None);
    }
    match trimmed.parse::<u32>() {
        Ok(n) => Ok(Some(n)),
        Err(_) => {
            diags.push(Diagnostic::error(path, code, expected_msg, hint));
            Ok(None)
        }
    }
}

/// Interpolates a YAML scalar and parses an unsigned 64-bit integer (rejecting `+` prefixes and
/// non-scalars).
#[allow(clippy::too_many_arguments)]
pub(crate) fn require_u64_interp(
    node: &Node,
    env: &BTreeMap<String, String>,
    path: &str,
    code: &str,
    expected_msg: &str,
    hint: &str,
    budget: &mut InterpBudget,
    diags: &mut DiagSink,
) -> Result<Option<u64>, ComposeError> {
    let Some(s) = scalar_interp_opt(node, env, path, budget, diags)? else {
        diags.push(Diagnostic::error(path, code, expected_msg, hint));
        return Ok(None);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        diags.push(Diagnostic::error(path, code, expected_msg, hint));
        return Ok(None);
    }
    match trimmed.parse::<u64>() {
        Ok(n) => Ok(Some(n)),
        Err(_) => {
            diags.push(Diagnostic::error(path, code, expected_msg, hint));
            Ok(None)
        }
    }
}

/// Interpolates a YAML scalar and parses a non-zero TCP/UDP port (1..=65535).
#[allow(clippy::too_many_arguments)]
pub(crate) fn require_u16_nonzero_interp(
    node: &Node,
    env: &BTreeMap<String, String>,
    path: &str,
    code: &str,
    expected_msg: &str,
    hint: &str,
    budget: &mut InterpBudget,
    diags: &mut DiagSink,
) -> Result<Option<u16>, ComposeError> {
    let Some(s) = scalar_interp_opt(node, env, path, budget, diags)? else {
        diags.push(Diagnostic::error(path, code, expected_msg, hint));
        return Ok(None);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        diags.push(Diagnostic::error(path, code, expected_msg, hint));
        return Ok(None);
    }
    match trimmed.parse::<u16>() {
        Ok(p) if p > 0 => Ok(Some(p)),
        _ => {
            diags.push(Diagnostic::error(path, code, expected_msg, hint));
            Ok(None)
        }
    }
}

/// Interpolates a YAML scalar and parses a strict boolean (`true` / `false`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn require_bool_interp(
    node: &Node,
    env: &BTreeMap<String, String>,
    path: &str,
    code: &str,
    expected_msg: &str,
    hint: &str,
    budget: &mut InterpBudget,
    diags: &mut DiagSink,
) -> Result<Option<bool>, ComposeError> {
    let Some(s) = scalar_interp_opt(node, env, path, budget, diags)? else {
        diags.push(Diagnostic::error(path, code, expected_msg, hint));
        return Ok(None);
    };
    match s.trim().to_ascii_lowercase().as_str() {
        "true" => Ok(Some(true)),
        "false" => Ok(Some(false)),
        _ => {
            diags.push(Diagnostic::error(path, code, expected_msg, hint));
            Ok(None)
        }
    }
}

pub(crate) fn parse_argv(
    path: &str,
    val: &Node,
    out: &mut Vec<String>,
    env: &BTreeMap<String, String>,
    budget: &mut InterpBudget,
    diags: &mut DiagSink,
) -> Result<(), ComposeError> {
    if matches!(val, Node::Null) {
        return Ok(());
    }
    if let Some(seq) = val.as_seq() {
        if seq.is_empty() {
            diags.push(Diagnostic::error(
                path,
                "empty_override_unsupported",
                "explicit empty list (`[]`) override for `command`/`entrypoint` is not supported in Phase 1",
                "Omit the key to use the image default, or provide a non-empty argument list.",
            ));
            return Ok(());
        }
        for (idx, item) in seq.iter().enumerate() {
            let ipath = format!("{path}[{idx}]");
            if let Some(s) = scalar_interp_opt(item, env, &ipath, budget, diags)? {
                out.push(s);
            } else {
                diags.push(Diagnostic::error(
                    ipath,
                    "invalid_argv",
                    "command/entrypoint items must be scalar strings",
                    "Use an array of strings such as `[\"server\", \"--port\", \"8080\"]`.",
                ));
            }
        }
        return Ok(());
    }
    if let Some(s) = scalar_interp_opt(val, env, path, budget, diags)? {
        match split_shell_words(&s) {
            Ok(words) => {
                if words.is_empty() {
                    diags.push(Diagnostic::error(
                        path,
                        "empty_override_unsupported",
                        "explicit empty string override for `command`/`entrypoint` is not supported in Phase 1",
                        "Omit the key to use the image default, or provide a non-empty command.",
                    ));
                } else {
                    out.extend(words);
                }
            }
            Err(msg) => diags.push(Diagnostic::error(
                path,
                "invalid_argv",
                msg,
                "Fix unbalanced quotes or use YAML array syntax.",
            )),
        }
        return Ok(());
    }
    diags.push(Diagnostic::error(
        path,
        "invalid_argv",
        "expected a string or list of strings",
        "Example: `command: [\"./app\", \"--listen\", \":8080\"]`.",
    ));
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn parse_environment(
    svc_name: &str,
    path: &str,
    val: &Node,
    out: &mut BTreeMap<String, String>,
    env: &BTreeMap<String, String>,
    budget: &mut InterpBudget,
    diags: &mut DiagSink,
    secret_candidates: &mut Vec<SecretCandidate>,
) -> Result<(), ComposeError> {
    if matches!(val, Node::Null) {
        return Ok(());
    }
    if let Some(map) = val.as_map() {
        for (k, v) in map {
            let kpath = format!("{path}.{k}");
            let resolved = if matches!(v, Node::Null) {
                match env.get(k) {
                    Some(val_str) => {
                        charge_passthrough_env(val_str, &kpath, budget)?;
                        Some(val_str.clone())
                    }
                    None => {
                        diags.push(Diagnostic::warning(
                            kpath.clone(),
                            "unset_env_passthrough",
                            format!(
                                "environment variable {k:?} has no value in Compose or `.env` and was omitted"
                            ),
                            Some(format!("Set `{k}` in `.env` or pass an explicit value.")),
                        ));
                        None
                    }
                }
            } else if let Some(s) = scalar_interp_opt(v, env, &kpath, budget, diags)? {
                Some(s)
            } else {
                diags.push(Diagnostic::error(
                    kpath,
                    "invalid_env",
                    "environment value must be a scalar or null",
                    "Convert structured values to strings.",
                ));
                continue;
            };
            if let Some(val_str) = resolved {
                record_env(svc_name, k, val_str, out, &kpath, diags, secret_candidates);
            }
        }
        return Ok(());
    }
    if let Some(seq) = val.as_seq() {
        for (idx, item) in seq.iter().enumerate() {
            let ipath = format!("{path}[{idx}]");
            let Some(raw) = scalar_interp_opt(item, env, &ipath, budget, diags)? else {
                diags.push(Diagnostic::error(
                    ipath,
                    "invalid_env",
                    "environment list entries must be `KEY=VALUE` or `KEY` strings",
                    "Example: `- PORT=8080`.",
                ));
                continue;
            };
            if raw.trim().is_empty() {
                diags.push(Diagnostic::error(
                    ipath,
                    "invalid_env",
                    "environment list entry must not be empty",
                    "Provide a `KEY=VALUE` or `KEY` entry.",
                ));
                continue;
            }
            if let Some((k, v)) = raw.split_once('=') {
                let key = k.trim();
                if key.is_empty() {
                    diags.push(Diagnostic::error(
                        ipath,
                        "invalid_env",
                        "environment entry has an empty variable name before `=`",
                        "Provide a variable name such as `PORT=8080`.",
                    ));
                    continue;
                }
                if key.len() > MAX_YAML_KEY_BYTES {
                    return Err(ComposeError::LimitExceeded(format!(
                        "environment key at {ipath} exceeds maximum length ({MAX_YAML_KEY_BYTES} bytes)"
                    )));
                }
                record_env(
                    svc_name,
                    key,
                    v.to_owned(),
                    out,
                    &ipath,
                    diags,
                    secret_candidates,
                );
            } else {
                let k = raw.trim();
                if k.len() > MAX_YAML_KEY_BYTES {
                    return Err(ComposeError::LimitExceeded(format!(
                        "environment key at {ipath} exceeds maximum length ({MAX_YAML_KEY_BYTES} bytes)"
                    )));
                }
                if let Some(v) = env.get(k) {
                    charge_passthrough_env(v, &ipath, budget)?;
                    record_env(
                        svc_name,
                        k,
                        v.clone(),
                        out,
                        &ipath,
                        diags,
                        secret_candidates,
                    );
                } else {
                    diags.push(Diagnostic::warning(
                        ipath,
                        "unset_env_passthrough",
                        format!(
                            "environment variable {k:?} has no value in Compose or `.env` and was omitted"
                        ),
                        Some(format!("Set `{k}` in `.env` or pass an explicit value.")),
                    ));
                }
            }
        }
        return Ok(());
    }
    diags.push(Diagnostic::error(
        path,
        "invalid_env",
        "`environment` must be a mapping or list of `KEY=VALUE` strings",
        "Example: `environment: { PORT: \"8080\" }`.",
    ));
    Ok(())
}

fn charge_passthrough_env(
    val: &str,
    path: &str,
    budget: &mut InterpBudget,
) -> Result<(), ComposeError> {
    if val.len() > MAX_INTERPOLATED_BYTES {
        return Err(ComposeError::LimitExceeded(format!(
            "passthrough environment value at {path} exceeds maximum size of {MAX_INTERPOLATED_BYTES} bytes"
        )));
    }
    budget.charge(val.len(), path)
}

fn record_env(
    svc_name: &str,
    key: &str,
    value: String,
    out: &mut BTreeMap<String, String>,
    path: &str,
    diags: &mut DiagSink,
    secret_candidates: &mut Vec<SecretCandidate>,
) {
    if is_likely_secret_env(key, &value) {
        let suggested = suggest_secret_name(key);
        secret_candidates.push(SecretCandidate {
            service: svc_name.to_owned(),
            env_key: key.to_owned(),
            suggested_secret: suggested.clone(),
        });
        diags.push(Diagnostic::warning(
            path,
            "plaintext_secret_env",
            format!("environment variable {key:?} looks like a plaintext credential"),
            Some(format!(
                "Migrate it to a Kiri secret (`kirictl stack secret set {suggested} --from-stdin`) and mount it via `secrets: [{suggested}]`."
            )),
        ));
    }
    out.insert(key.to_owned(), value);
}

pub(crate) fn parse_expose(
    path: &str,
    val: &Node,
    out: &mut BTreeSet<u16>,
    env: &BTreeMap<String, String>,
    budget: &mut InterpBudget,
    diags: &mut DiagSink,
) -> Result<(), ComposeError> {
    let Some(seq) = val.as_seq() else {
        diags.push(Diagnostic::error(
            path,
            "invalid_expose",
            "`expose` must be a list of port numbers",
            "Example: `expose: [\"8080\"]`.",
        ));
        return Ok(());
    };
    for (idx, item) in seq.iter().enumerate() {
        let ipath = format!("{path}[{idx}]");
        let Some(s) = scalar_interp_opt(item, env, &ipath, budget, diags)? else {
            diags.push(Diagnostic::error(
                ipath,
                "invalid_expose",
                "expose item must be a port number or string",
                "Example: `\"8080\"`.",
            ));
            continue;
        };
        match parse_expose_port(&s) {
            Ok((port, is_udp)) => {
                out.insert(port);
                if is_udp {
                    diags.push(Diagnostic::warning(
                        ipath,
                        "udp_expose_note",
                        format!(
                            "exposed UDP port {port} recorded as mesh port; verify UDP support in Phase 1"
                        ),
                        None,
                    ));
                }
            }
            Err(msg) => diags.push(Diagnostic::error(
                ipath,
                "invalid_expose",
                msg,
                "Use an individual port number (1..=65535).",
            )),
        }
    }
    Ok(())
}

pub(crate) fn parse_ports(
    path: &str,
    val: &Node,
    out: &mut BTreeSet<u16>,
    env: &BTreeMap<String, String>,
    budget: &mut InterpBudget,
    diags: &mut DiagSink,
) -> Result<(), ComposeError> {
    let Some(seq) = val.as_seq() else {
        diags.push(Diagnostic::error(
            path,
            "invalid_ports",
            "`ports` must be a list of port mappings",
            "Example: `ports: [\"8080:8080\"]` or move public ingress to `x-kiri.domains`.",
        ));
        return Ok(());
    };
    for (idx, item) in seq.iter().enumerate() {
        let ipath = format!("{path}[{idx}]");
        if let Some(s) = scalar_interp_opt(item, env, &ipath, budget, diags)? {
            match parse_short_port(&s) {
                Ok(parsed) => {
                    out.insert(parsed.container_port);
                    // In Docker Compose, every `ports:` entry publishes to a host port (explicit
                    // or ephemeral), whereas Kiri Stacks maps `ports:` to mesh-only `expose:`.
                    let publish_msg = if parsed.has_host_publish {
                        format!(
                            "host port publishing in {s:?} was converted to internal mesh `expose: [{}]`",
                            parsed.container_port
                        )
                    } else {
                        format!(
                            "ephemeral host port publishing in `ports: [{s:?}]` was converted to internal mesh `expose: [{}]`",
                            parsed.container_port
                        )
                    };
                    diags.push(Diagnostic::warning(
                        ipath.clone(),
                        "host_port_converted_to_expose",
                        publish_msg,
                        Some(format!(
                            "To expose this service publicly with auto-TLS, add `x-kiri: {{ domains: [\"app.example.com:{}\"] }}`.",
                            parsed.container_port
                        )),
                    ));
                    if parsed.is_udp {
                        diags.push(Diagnostic::warning(
                            ipath,
                            "udp_port_note",
                            format!(
                                "UDP port {} was recorded on `expose`",
                                parsed.container_port
                            ),
                            None,
                        ));
                    }
                }
                Err(msg) => diags.push(Diagnostic::error(
                    ipath,
                    "invalid_port",
                    msg,
                    "Use `\"<host>:<container>\"` or `x-kiri.domains`.",
                )),
            }
            continue;
        }
        let Some(pmap) = item.as_map() else {
            diags.push(Diagnostic::error(
                ipath,
                "invalid_port",
                "port entry must be a string or long-syntax mapping",
                "Example: `{ target: 8080, published: 80 }`.",
            ));
            continue;
        };
        let mut target: Option<u16> = None;
        let mut published = false;
        let mut is_udp = false;
        let mut protocol_invalid = false;
        let mut saw_target_key = false;

        for (pk, pv) in pmap {
            let ppath = format!("{ipath}.{pk}");
            match pk.as_str() {
                "target" => {
                    saw_target_key = true;
                    target = require_u16_nonzero_interp(
                        pv,
                        env,
                        &ppath,
                        "invalid_port",
                        "long-syntax port `target` must be a non-zero integer (1..=65535)",
                        "Set `target: 8080`.",
                        budget,
                        diags,
                    )?;
                }
                "published" => {
                    if let Some(s) = require_scalar_interp(
                        pv,
                        env,
                        &ppath,
                        "invalid_port",
                        "long-syntax port `published` must be a single port number",
                        "Set `published: 80` or use `x-kiri.domains`.",
                        budget,
                        diags,
                    )? {
                        match validate_single_port(&s, &s, "published port") {
                            Ok(_) => published = true,
                            Err(msg) => diags.push(Diagnostic::error(
                                ppath,
                                "invalid_port",
                                msg,
                                "Use a single port number (1..=65535) or `x-kiri.domains`.",
                            )),
                        }
                    }
                }
                "protocol" => {
                    if let Some(s) = require_scalar_interp(
                        pv,
                        env,
                        &ppath,
                        "invalid_port",
                        "long-syntax port `protocol` must be `tcp` or `udp`",
                        "Use `protocol: tcp` or `protocol: udp`.",
                        budget,
                        diags,
                    )? {
                        match s.trim().to_ascii_lowercase().as_str() {
                            "tcp" => {}
                            "udp" => is_udp = true,
                            other => {
                                protocol_invalid = true;
                                diags.push(Diagnostic::error(
                                    ppath,
                                    "invalid_port",
                                    format!("unsupported port protocol {other:?}"),
                                    "Use `tcp` or `udp`.",
                                ));
                            }
                        }
                    }
                }
                "host_ip" | "mode" | "app_protocol" | "name" => {
                    if require_scalar_interp(
                        pv,
                        env,
                        &ppath,
                        "invalid_port",
                        &format!("long-syntax port `{pk}` must be a scalar string"),
                        "Use a scalar value or remove this key.",
                        budget,
                        diags,
                    )?
                    .is_some()
                    {
                        diags.push(Diagnostic::warning(
                            ppath,
                            "port_option_ignored",
                            format!(
                                "port mapping option `{pk}` is ignored because Kiri Stacks routes services over Fleet mesh `expose` and `x-kiri.domains`"
                            ),
                            None,
                        ));
                    }
                }
                other => diags.push(Diagnostic::error(
                    ppath,
                    "unknown_port_key",
                    format!("unknown port mapping key {other:?}"),
                    "Supported keys are target, published, host_ip, protocol, and mode.",
                )),
            }
        }
        if let Some(t) = target {
            if !protocol_invalid {
                out.insert(t);
            }
            let msg = if published {
                format!("published host port was converted to internal mesh `expose: [{t}]`")
            } else {
                format!(
                    "long-syntax `ports` entry without `published` (ephemeral host port) was converted to internal mesh `expose: [{t}]`"
                )
            };
            diags.push(Diagnostic::warning(
                ipath.clone(),
                "host_port_converted_to_expose",
                msg,
                Some(format!(
                    "Add `x-kiri: {{ domains: [\"app.example.com:{t}\"] }}` for public HTTPS ingress."
                )),
            ));
            if is_udp {
                diags.push(Diagnostic::warning(
                    ipath,
                    "udp_port_note",
                    format!("UDP port {t} was recorded on `expose`"),
                    None,
                ));
            }
        } else if !saw_target_key {
            diags.push(Diagnostic::error(
                ipath,
                "invalid_port",
                "long-syntax port entry requires `target`",
                "Set `target: 8080`.",
            ));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn parse_service_volumes(
    path: &str,
    val: &Node,
    declared_volumes: &BTreeSet<String>,
    out: &mut Vec<VolumeMount>,
    tmpfs_out: &mut Vec<String>,
    env: &BTreeMap<String, String>,
    budget: &mut InterpBudget,
    diags: &mut DiagSink,
) -> Result<(), ComposeError> {
    let Some(seq) = val.as_seq() else {
        diags.push(Diagnostic::error(
            path,
            "invalid_volumes",
            "`volumes` must be a list of volume mounts",
            "Example: `volumes: [\"pgdata:/var/lib/postgresql/data\"]`.",
        ));
        return Ok(());
    };
    for (idx, item) in seq.iter().enumerate() {
        let ipath = format!("{path}[{idx}]");
        if let Some(raw) = scalar_interp_opt(item, env, &ipath, budget, diags)? {
            let parts: Vec<&str> = raw.split(':').collect();
            let (source, target, mode) = match parts.as_slice() {
                [src, tgt] => (*src, *tgt, ""),
                [src, tgt, m] => (*src, *tgt, *m),
                _ => {
                    diags.push(Diagnostic::error(
                        ipath,
                        "invalid_volume_mount",
                        format!(
                            "volume mount {raw:?} must be `volume_name:/container/path[:ro|rw]`"
                        ),
                        "Anonymous or malformed mounts are not allowed in Kiri Stacks; declare a named volume.",
                    ));
                    continue;
                }
            };
            if source.is_empty()
                || source.starts_with('/')
                || source.starts_with('.')
                || source.starts_with('~')
                || source.contains('/')
            {
                diags.push(Diagnostic::error(
                    ipath,
                    "bind_mount_unsupported",
                    format!("host bind mount {source:?} is not portable across multi-node stacks"),
                    "Declare a named persistent volume under top-level `volumes:` or bake read-only files into the container image.",
                ));
                continue;
            }
            let read_only = match parse_volume_mode(mode) {
                Ok(ro) => ro,
                Err(msg) => {
                    diags.push(Diagnostic::error(
                        ipath,
                        "invalid_volume_mode",
                        msg,
                        "Use `:ro` or `:rw`.",
                    ));
                    continue;
                }
            };
            if !declared_volumes.contains(source) {
                diags.push(Diagnostic::error(
                    ipath,
                    "undeclared_volume",
                    format!("named volume {source:?} is not declared under top-level `volumes:`"),
                    format!("Add `volumes:\\n  {source}: {{}}` at the top level of compose.yml."),
                ));
                continue;
            }
            out.push(VolumeMount {
                volume: source.to_owned(),
                target: target.to_owned(),
                read_only,
            });
            continue;
        }

        let Some(vmap) = item.as_map() else {
            diags.push(Diagnostic::error(
                ipath,
                "invalid_volume_mount",
                "volume mount must be a string or long-syntax mapping",
                "Example: `{ type: volume, source: pgdata, target: /var/lib/postgresql/data }`.",
            ));
            continue;
        };
        let mut kind: Option<String> = Some("volume".to_owned());
        let mut source = None;
        let mut target = None;
        let mut read_only = false;
        let mut saw_source_key = false;
        let mut saw_target_key = false;

        for (vk, vv) in vmap {
            let vpath = format!("{ipath}.{vk}");
            match vk.as_str() {
                "type" => {
                    kind = require_scalar_interp(
                        vv,
                        env,
                        &vpath,
                        "invalid_volume_mount",
                        "`volumes[].type` must be a string such as `volume`",
                        "Use `type: volume`.",
                        budget,
                        diags,
                    )?
                    .map(|s| s.trim().to_ascii_lowercase());
                }
                "source" => {
                    saw_source_key = true;
                    source = require_scalar_interp(
                        vv,
                        env,
                        &vpath,
                        "invalid_volume_mount",
                        "`volumes[].source` must be a volume name string",
                        "Set `source` to a declared volume name.",
                        budget,
                        diags,
                    )?;
                }
                "target" => {
                    saw_target_key = true;
                    target = require_scalar_interp(
                        vv,
                        env,
                        &vpath,
                        "invalid_volume_mount",
                        "`volumes[].target` must be an absolute container path string",
                        "Set `target` to an absolute container path.",
                        budget,
                        diags,
                    )?;
                }
                "read_only" => {
                    if let Some(b) = require_bool_interp(
                        vv,
                        env,
                        &vpath,
                        "invalid_volume_mount",
                        "`read_only` must be a boolean",
                        "Set `read_only: true` or `false`.",
                        budget,
                        diags,
                    )? {
                        read_only = b;
                    }
                }
                "volume" => {
                    if matches!(vv, Node::Null) {
                        continue;
                    }
                    let Some(opt_map) = vv.as_map() else {
                        diags.push(Diagnostic::error(
                            vpath,
                            "invalid_volume_mount",
                            "`volumes[].volume` must be a mapping",
                            "Remove `volume:` options; Phase 1 mounts whole named volumes.",
                        ));
                        continue;
                    };
                    for (ok, _) in opt_map {
                        let opath = format!("{vpath}.{ok}");
                        let code = if ok == "subpath" {
                            "unsupported_volume_subpath"
                        } else {
                            "unsupported_volume_option"
                        };
                        diags.push(Diagnostic::error(
                            opath,
                            code,
                            format!(
                                "long-syntax volume option `volume.{ok}` is not supported in Phase 1 Kiri Stacks"
                            ),
                            "Mount a dedicated named volume instead of `subpath` or `nocopy`.",
                        ));
                    }
                }
                "tmpfs" => {
                    if matches!(vv, Node::Null) {
                        continue;
                    }
                    let Some(tmap) = vv.as_map() else {
                        diags.push(Diagnostic::error(
                            vpath,
                            "invalid_volume_mount",
                            "`volumes[].tmpfs` must be a mapping",
                            "Remove `tmpfs:` sub-options or set `{}`.",
                        ));
                        continue;
                    };
                    for (tk, _) in tmap {
                        diags.push(Diagnostic::warning(
                            format!("{vpath}.{tk}"),
                            "tmpfs_option_ignored",
                            format!(
                                "tmpfs sub-option `{tk}` is ignored; Kiri mounts tmpfs with worker defaults"
                            ),
                            None,
                        ));
                    }
                }
                "consistency" => {
                    if require_scalar_interp(
                        vv,
                        env,
                        &vpath,
                        "invalid_volume_mount",
                        "`volumes[].consistency` must be a string",
                        "Remove `consistency`.",
                        budget,
                        diags,
                    )?
                    .is_some()
                    {
                        diags.push(Diagnostic::warning(
                            vpath,
                            "volume_consistency_ignored",
                            "`volumes[].consistency` is ignored on Linux native persistent volumes",
                            None,
                        ));
                    }
                }
                other => diags.push(Diagnostic::error(
                    vpath,
                    "unknown_volume_mount_key",
                    format!("unsupported long-syntax volume key {other:?}"),
                    "Supported keys are type, source, target, and read_only.",
                )),
            }
        }
        let Some(kind) = kind else {
            continue;
        };
        match kind.as_str() {
            "bind" => diags.push(Diagnostic::error(
                ipath,
                "bind_mount_unsupported",
                "host bind mounts (`type: bind`) are not supported in multi-node stacks",
                "Use `type: volume` with a declared named volume or bake assets into the image.",
            )),
            "tmpfs" => match target {
                Some(tgt) => {
                    if source.is_some() {
                        diags.push(Diagnostic::error(
                            ipath,
                            "invalid_volume_mount",
                            "`type: tmpfs` mounts must not specify `source`",
                            "Remove `source` from the tmpfs mount.",
                        ));
                    } else if read_only {
                        diags.push(Diagnostic::error(
                            ipath,
                            "unsupported_tmpfs_option",
                            "`read_only: true` on `type: tmpfs` mounts is not supported in Phase 1",
                            "Remove `read_only: true` from the tmpfs mount.",
                        ));
                    } else if tgt.contains(':') {
                        diags.push(Diagnostic::error(
                            ipath,
                            "invalid_tmpfs",
                            format!("tmpfs target {tgt:?} must not contain `:`"),
                            "Use a simple normalized absolute path such as `/cache`.",
                        ));
                    } else if !tmpfs_out.contains(&tgt) {
                        tmpfs_out.push(tgt);
                    }
                }
                None if !saw_target_key => diags.push(Diagnostic::error(
                    ipath,
                    "invalid_volume_mount",
                    "`type: tmpfs` mount requires `target`",
                    "Set `target` to an absolute container path such as `/cache`.",
                )),
                None => {}
            },
            "volume" => match (source, target) {
                (Some(src), Some(tgt)) => {
                    if !declared_volumes.contains(&src) {
                        diags.push(Diagnostic::error(
                            ipath,
                            "undeclared_volume",
                            format!(
                                "named volume {src:?} is not declared under top-level `volumes:`"
                            ),
                            format!("Add `volumes:\\n  {src}: {{}}` at the top level."),
                        ));
                    } else {
                        out.push(VolumeMount {
                            volume: src,
                            target: tgt,
                            read_only,
                        });
                    }
                }
                _ if !saw_source_key || !saw_target_key => diags.push(Diagnostic::error(
                    ipath,
                    "invalid_volume_mount",
                    "volume mount requires both `source` and `target`",
                    "Set `source` to a declared volume name and `target` to an absolute container path.",
                )),
                _ => {}
            },
            other => diags.push(Diagnostic::error(
                ipath,
                "invalid_volume_mount",
                format!("unsupported volume mount type {other:?}"),
                "Use `type: volume`.",
            )),
        }
    }
    Ok(())
}

fn parse_volume_mode(mode: &str) -> Result<bool, String> {
    if mode.is_empty() {
        return Ok(false);
    }
    let mut ro = false;
    for part in mode.split(',') {
        match part.trim() {
            "ro" => ro = true,
            "rw" | "z" | "Z" | "cached" | "delegated" | "consistent" => {}
            other => return Err(format!("unsupported volume mount option {other:?}")),
        }
    }
    Ok(ro)
}

pub(crate) fn parse_tmpfs(
    path: &str,
    val: &Node,
    out: &mut Vec<String>,
    env: &BTreeMap<String, String>,
    budget: &mut InterpBudget,
    diags: &mut DiagSink,
) -> Result<(), ComposeError> {
    if matches!(val, Node::Null) {
        return Ok(());
    }
    if let Some(s) = scalar_interp_opt(val, env, path, budget, diags)? {
        push_tmpfs_entry(path, &s, out, diags);
        return Ok(());
    }
    let Some(seq) = val.as_seq() else {
        diags.push(Diagnostic::error(
            path,
            "invalid_tmpfs",
            "`tmpfs` must be a path string or list of path strings",
            "Example: `tmpfs: [\"/run/cache\", \"/tmp/work\"]`.",
        ));
        return Ok(());
    };
    for (idx, item) in seq.iter().enumerate() {
        let ipath = format!("{path}[{idx}]");
        if let Some(s) = require_scalar_interp(
            item,
            env,
            &ipath,
            "invalid_tmpfs",
            "`tmpfs` entries must be path strings",
            "Example: `\"/run/cache\"`.",
            budget,
            diags,
        )? {
            push_tmpfs_entry(&ipath, &s, out, diags);
        }
    }
    Ok(())
}

fn push_tmpfs_entry(path: &str, raw: &str, out: &mut Vec<String>, diags: &mut DiagSink) {
    let (target, opts) = match raw.split_once(':') {
        Some((t, o)) => (t.trim(), Some(o.trim())),
        None => (raw.trim(), None),
    };
    if target.is_empty() {
        diags.push(Diagnostic::error(
            path,
            "invalid_tmpfs",
            "`tmpfs` target path must not be empty",
            "Example: `tmpfs: [\"/run/cache\"]`.",
        ));
        return;
    }
    if let Some(o) = opts
        && !o.is_empty()
    {
        diags.push(Diagnostic::warning(
            path,
            "tmpfs_option_ignored",
            format!(
                "tmpfs mount options {o:?} are ignored; Kiri mounts tmpfs with worker defaults"
            ),
            None,
        ));
    }
    if !out.iter().any(|existing| existing == target) {
        out.push(target.to_owned());
    }
}

pub(crate) fn parse_extra_hosts(
    path: &str,
    val: &Node,
    out: &mut Vec<String>,
    env: &BTreeMap<String, String>,
    budget: &mut InterpBudget,
    diags: &mut DiagSink,
) -> Result<(), ComposeError> {
    if matches!(val, Node::Null) {
        return Ok(());
    }
    if let Some(map) = val.as_map() {
        for (host, ip_node) in map {
            let hpath = format!("{path}.{host}");
            if let Some(ip) = require_scalar_interp(
                ip_node,
                env,
                &hpath,
                "invalid_extra_host",
                "`extra_hosts` value must be an IP address string",
                "Example: `extra_hosts: { api.internal: \"10.0.0.5\" }`.",
                budget,
                diags,
            )? {
                push_extra_host(&hpath, host.trim(), ip.trim(), out, diags);
            }
        }
        return Ok(());
    }
    let Some(seq) = val.as_seq() else {
        diags.push(Diagnostic::error(
            path,
            "invalid_extra_host",
            "`extra_hosts` must be a list of `host:ip` strings or a `host: ip` mapping",
            "Example: `extra_hosts: [\"api.internal:10.0.0.5\"]`.",
        ));
        return Ok(());
    };
    for (idx, item) in seq.iter().enumerate() {
        let ipath = format!("{path}[{idx}]");
        let Some(raw) = require_scalar_interp(
            item,
            env,
            &ipath,
            "invalid_extra_host",
            "`extra_hosts` entry must be a `host:ip` or `host=ip` string",
            "Example: `\"api.internal:10.0.0.5\"`.",
            budget,
            diags,
        )?
        else {
            continue;
        };
        let split = raw.split_once('=').or_else(|| raw.split_once(':'));
        let Some((host, ip)) = split else {
            diags.push(Diagnostic::error(
                ipath,
                "invalid_extra_host",
                format!("extra_hosts entry {raw:?} must be formatted as `host:ip` or `host=ip`"),
                "Example: `\"api.internal:10.0.0.5\"`.",
            ));
            continue;
        };
        push_extra_host(&ipath, host.trim(), ip.trim(), out, diags);
    }
    Ok(())
}

fn push_extra_host(path: &str, host: &str, ip: &str, out: &mut Vec<String>, diags: &mut DiagSink) {
    if host.is_empty()
        || host.len() > 253
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        diags.push(Diagnostic::error(
            path,
            "invalid_extra_host",
            format!("invalid hostname {host:?} in `extra_hosts`"),
            "Use a valid DNS hostname such as `api.internal`.",
        ));
        return;
    }
    let ip_clean = ip
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(ip);
    if ip_clean.parse::<std::net::IpAddr>().is_err() {
        diags.push(Diagnostic::error(
            path,
            "invalid_extra_host",
            format!("invalid IP address {ip:?} in `extra_hosts` (host-gateway is not portable across multi-node clusters)"),
            "Specify a static IPv4 or IPv6 address such as `10.0.0.5`.",
        ));
        return;
    }
    let normalized = format!("{host}:{ip_clean}");
    if !out.contains(&normalized) {
        out.push(normalized);
    }
}

pub(crate) fn parse_links(
    path: &str,
    val: &Node,
    out_targets: &mut Vec<(String, String)>,
    env: &BTreeMap<String, String>,
    budget: &mut InterpBudget,
    diags: &mut DiagSink,
) -> Result<(), ComposeError> {
    if matches!(val, Node::Null) {
        return Ok(());
    }
    let Some(seq) = val.as_seq() else {
        diags.push(Diagnostic::error(
            path,
            "invalid_links",
            "`links` must be a list of service names",
            "Remove `links`; Fleet mesh DNS resolves every service by name automatically.",
        ));
        return Ok(());
    };
    let mut emitted_info = false;
    for (idx, item) in seq.iter().enumerate() {
        let ipath = format!("{path}[{idx}]");
        let Some(raw) = require_scalar_interp(
            item,
            env,
            &ipath,
            "invalid_links",
            "`links` entries must be strings",
            "Example: `- db`.",
            budget,
            diags,
        )?
        else {
            continue;
        };
        let trimmed = raw.trim();
        let target_svc = trimmed
            .split_once(':')
            .map_or(trimmed, |(svc, _)| svc.trim());
        if !target_svc.is_empty() {
            out_targets.push((ipath.clone(), target_svc.to_owned()));
        }
        if let Some((svc, alias)) = trimmed.split_once(':')
            && !alias.trim().is_empty()
            && alias.trim() != svc.trim()
        {
            diags.push(Diagnostic::warning(
                ipath,
                "links_custom_alias_ignored",
                format!(
                    "link alias {:?} for service {:?} is not mapped; Phase 1 services share the node network (use explicit node addresses or `extra_hosts` until private mesh DNS lands)",
                    alias.trim(),
                    svc.trim()
                ),
                None,
            ));
        } else if !emitted_info {
            emitted_info = true;
            diags.push(Diagnostic::info(
                path,
                "links_mesh_dns_automatic",
                "`links` is accepted as an ordering hint; Phase 1 services share the node network (use explicit node addresses or `extra_hosts` until private mesh DNS lands)",
                None,
            ));
        }
    }
    Ok(())
}

pub(crate) fn parse_profiles(
    path: &str,
    val: &Node,
    env: &BTreeMap<String, String>,
    budget: &mut InterpBudget,
    diags: &mut DiagSink,
) -> Result<Vec<String>, ComposeError> {
    if matches!(val, Node::Null) {
        return Ok(Vec::new());
    }
    let Some(seq) = val.as_seq() else {
        diags.push(Diagnostic::error(
            path,
            "invalid_profiles",
            "`profiles` must be a list of profile name strings",
            "Example: `profiles: [\"debug\", \"gpu\"]`.",
        ));
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(seq.len());
    for (idx, item) in seq.iter().enumerate() {
        let ipath = format!("{path}[{idx}]");
        if let Some(s) = require_scalar_interp(
            item,
            env,
            &ipath,
            "invalid_profiles",
            "`profiles` entries must be non-empty strings",
            "Example: `\"debug\"`.",
            budget,
            diags,
        )? {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                diags.push(Diagnostic::error(
                    ipath,
                    "invalid_profiles",
                    "`profiles` entry must not be empty",
                    "Provide a non-empty profile name such as `debug`.",
                ));
            } else {
                out.push(trimmed.to_owned());
            }
        }
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn parse_service_secrets(
    path: &str,
    val: &Node,
    declared_secrets: &BTreeSet<String>,
    out: &mut Vec<String>,
    env: &BTreeMap<String, String>,
    budget: &mut InterpBudget,
    diags: &mut DiagSink,
) -> Result<(), ComposeError> {
    let Some(seq) = val.as_seq() else {
        diags.push(Diagnostic::error(
            path,
            "invalid_secrets",
            "service `secrets` must be a list of secret names",
            "Example: `secrets: [\"db_password\"]`.",
        ));
        return Ok(());
    };
    let mut seen = BTreeSet::new();
    for (idx, item) in seq.iter().enumerate() {
        let ipath = format!("{path}[{idx}]");
        let name = if let Some(s) = scalar_interp_opt(item, env, &ipath, budget, diags)? {
            Some(s)
        } else if let Some(smap) = item.as_map() {
            let mut src = None;
            let mut tgt = None;
            let mut saw_src_key = false;
            for (sk, sv) in smap {
                let spath = format!("{ipath}.{sk}");
                match sk.as_str() {
                    "source" => {
                        saw_src_key = true;
                        src = require_scalar_interp(
                            sv,
                            env,
                            &spath,
                            "invalid_secret_ref",
                            "service secret `source` must be a secret name string",
                            "Example: `{ source: db_password }`.",
                            budget,
                            diags,
                        )?;
                    }
                    "target" => {
                        tgt = require_scalar_interp(
                            sv,
                            env,
                            &spath,
                            "invalid_secret_ref",
                            "service secret `target` must be a string path",
                            "Omit `target` or set it to `/run/secrets/<name>`.",
                            budget,
                            diags,
                        )?;
                    }
                    "uid" | "gid" | "mode" => {
                        if require_scalar_interp(
                            sv,
                            env,
                            &spath,
                            "invalid_secret_ref",
                            &format!("service secret `{sk}` must be a scalar value"),
                            "Remove this option; Kiri mounts secrets read-only at `/run/secrets/<name>`.",
                            budget,
                            diags,
                        )?
                        .is_some()
                        {
                            diags.push(Diagnostic::warning(
                                spath,
                                "secret_mount_option_ignored",
                                format!(
                                    "secret mount option `{sk}` is ignored; Kiri mounts secrets read-only at `/run/secrets/<name>`"
                                ),
                                None,
                            ));
                        }
                    }
                    other => diags.push(Diagnostic::error(
                        spath,
                        "unknown_secret_mount_key",
                        format!("unknown service secret key {other:?}"),
                        "Use short syntax `[\"secret_name\"]` or `{ source: secret_name }`.",
                    )),
                }
            }
            if let (Some(s), Some(t)) = (&src, &tgt)
                && t != s
                && t != &format!("/run/secrets/{s}")
            {
                diags.push(Diagnostic::error(
                    ipath.clone(),
                    "custom_secret_target_unsupported",
                    format!("custom secret target {t:?} differs from `/run/secrets/{s}`"),
                    format!("Read the secret from `/run/secrets/{s}` in Phase 1."),
                ));
                continue;
            }
            if src.is_none() && saw_src_key {
                continue;
            }
            src
        } else {
            None
        };

        let Some(secret_name) = name else {
            diags.push(Diagnostic::error(
                ipath,
                "invalid_secret_ref",
                "secret entry must be a secret name string or `{ source: <name> }`",
                "Example: `secrets: [\"db_password\"]`.",
            ));
            continue;
        };
        if !declared_secrets.contains(&secret_name) {
            diags.push(Diagnostic::error(
                ipath,
                "undeclared_secret",
                format!("secret {secret_name:?} is not declared under top-level `secrets:`"),
                format!("Add `secrets:\\n  {secret_name}:\\n    external: true` at the top level."),
            ));
            continue;
        }
        if seen.insert(secret_name.clone()) {
            out.push(secret_name);
        }
    }
    Ok(())
}

pub(crate) fn parse_labels(
    path: &str,
    val: &Node,
    out: &mut BTreeMap<String, String>,
    env: &BTreeMap<String, String>,
    budget: &mut InterpBudget,
    diags: &mut DiagSink,
) -> Result<(), ComposeError> {
    if matches!(val, Node::Null) {
        return Ok(());
    }
    if let Some(map) = val.as_map() {
        for (k, v) in map {
            let kpath = format!("{path}.{k}");
            if let Some(s) = scalar_interp_opt(v, env, &kpath, budget, diags)? {
                out.insert(k.clone(), s);
            } else {
                diags.push(Diagnostic::error(
                    kpath,
                    "invalid_label",
                    "label value must be a scalar",
                    "Convert label values to strings.",
                ));
            }
        }
        return Ok(());
    }
    if let Some(seq) = val.as_seq() {
        for (idx, item) in seq.iter().enumerate() {
            let ipath = format!("{path}[{idx}]");
            if let Some(raw) = scalar_interp_opt(item, env, &ipath, budget, diags)? {
                let (k, v) = match raw.split_once('=') {
                    Some((k, v)) => (k.trim(), v.to_owned()),
                    None => (raw.trim(), String::new()),
                };
                if k.len() > MAX_YAML_KEY_BYTES {
                    return Err(ComposeError::LimitExceeded(format!(
                        "label key at {ipath} exceeds maximum length ({MAX_YAML_KEY_BYTES} bytes)"
                    )));
                }
                out.insert(k.to_owned(), v);
            } else {
                diags.push(Diagnostic::error(
                    ipath,
                    "invalid_label",
                    "label list entries must be `key=value` strings",
                    "Example: `- com.example.team=payments`.",
                ));
            }
        }
        return Ok(());
    }
    diags.push(Diagnostic::error(
        path,
        "invalid_label",
        "`labels` must be a mapping or list of `key=value` strings",
        "Example: `labels: { team: payments }`.",
    ));
    Ok(())
}

pub(crate) fn parse_compose_healthcheck(
    path: &str,
    val: &Node,
    env: &BTreeMap<String, String>,
    budget: &mut InterpBudget,
    diags: &mut DiagSink,
) -> Result<Option<HealthcheckSpec>, ComposeError> {
    if matches!(val, Node::Null) {
        return Ok(None);
    }
    let Some(map) = val.as_map() else {
        diags.push(Diagnostic::error(
            path,
            "invalid_healthcheck",
            "`healthcheck` must be a mapping",
            "Example: `healthcheck: { test: [\"CMD\", \"curl\", \"-f\", \"http://localhost:8080/health\"] }`.",
        ));
        return Ok(None);
    };

    let mut disable_flag = false;
    let mut test_none = false;
    let mut probe: Option<HealthProbe> = None;
    let mut saw_test_error = false;
    // Docker Compose defaults: interval 30s, timeout 30s, retries 3, start_period 0s.
    let mut interval_secs = 30u32;
    let mut timeout_secs = 30u32;
    let mut retries = 3u32;
    let mut start_period_secs = 0u32;

    for (k, v) in map {
        let kpath = format!("{path}.{k}");
        match k.as_str() {
            "disable" => {
                if let Some(b) = require_bool_interp(
                    v,
                    env,
                    &kpath,
                    "invalid_healthcheck",
                    "`disable` must be a boolean",
                    "Set `disable: true` or `false`.",
                    budget,
                    diags,
                )? {
                    disable_flag = b;
                }
            }
            "test" => {
                if let Some(s) = scalar_interp_opt(v, env, &kpath, budget, diags)? {
                    if s.trim().is_empty() {
                        saw_test_error = true;
                        diags.push(Diagnostic::error(
                            kpath,
                            "invalid_healthcheck",
                            "`healthcheck.test` must not be empty",
                            "Provide a command string or `[\"CMD\", ...]`.",
                        ));
                    } else {
                        probe = Some(HealthProbe::Exec {
                            command: vec!["sh".to_owned(), "-c".to_owned(), s],
                        });
                    }
                } else if let Some(seq) = v.as_seq() {
                    let mut items = Vec::with_capacity(seq.len());
                    for (idx, it) in seq.iter().enumerate() {
                        let ipath = format!("{kpath}[{idx}]");
                        if let Some(s) = scalar_interp_opt(it, env, &ipath, budget, diags)? {
                            items.push(s);
                        } else {
                            saw_test_error = true;
                            diags.push(Diagnostic::error(
                                ipath,
                                "invalid_healthcheck",
                                "healthcheck `test` entries must be strings",
                                "Use `[\"CMD\", ...]` or `[\"CMD-SHELL\", \"...\"]`.",
                            ));
                        }
                    }
                    match items.first().map(String::as_str) {
                        Some("NONE") => {
                            if items.len() != 1 {
                                saw_test_error = true;
                                diags.push(Diagnostic::error(
                                    kpath,
                                    "invalid_healthcheck",
                                    "`NONE` healthcheck must not have extra arguments",
                                    "Use `test: [\"NONE\"]` or `disable: true`.",
                                ));
                            } else {
                                test_none = true;
                            }
                        }
                        Some("CMD") => {
                            if items.len() < 2 {
                                saw_test_error = true;
                                diags.push(Diagnostic::error(
                                    kpath,
                                    "invalid_healthcheck",
                                    "`CMD` healthcheck requires at least one argument",
                                    "Example: `[\"CMD\", \"pg_isready\"]`.",
                                ));
                            } else {
                                probe = Some(HealthProbe::Exec {
                                    command: items[1..].to_vec(),
                                });
                            }
                        }
                        Some("CMD-SHELL") => {
                            if items.len() != 2 {
                                saw_test_error = true;
                                diags.push(Diagnostic::error(
                                    kpath,
                                    "invalid_healthcheck",
                                    "`CMD-SHELL` expects one shell command string",
                                    "Example: `[\"CMD-SHELL\", \"curl -f http://localhost:8080/health\"]`.",
                                ));
                            } else {
                                probe = Some(HealthProbe::Exec {
                                    command: vec![
                                        "sh".to_owned(),
                                        "-c".to_owned(),
                                        items[1].clone(),
                                    ],
                                });
                            }
                        }
                        _ => {
                            saw_test_error = true;
                            diags.push(Diagnostic::error(
                                kpath,
                                "invalid_healthcheck",
                                "list-form `healthcheck.test` must start with `CMD`, `CMD-SHELL`, or `NONE`",
                                "Example: `[\"CMD\", \"curl\", \"-f\", \"http://localhost:8080/health\"]`.",
                            ));
                        }
                    }
                } else {
                    saw_test_error = true;
                    diags.push(Diagnostic::error(
                        kpath,
                        "invalid_healthcheck",
                        "`healthcheck.test` must be a string or list",
                        "Example: `test: [\"CMD\", \"pg_isready\"]`.",
                    ));
                }
            }
            "interval" => {
                if let Some(s) = require_scalar_interp(
                    v,
                    env,
                    &kpath,
                    "invalid_duration",
                    "`healthcheck.interval` must be a duration string",
                    "Use a duration like `10s`.",
                    budget,
                    diags,
                )? {
                    match parse_duration_secs(&s, false) {
                        Ok(d) => interval_secs = d,
                        Err(msg) => diags.push(Diagnostic::error(
                            kpath,
                            "invalid_duration",
                            msg,
                            "Use a duration like `10s`.",
                        )),
                    }
                }
            }
            "timeout" => {
                if let Some(s) = require_scalar_interp(
                    v,
                    env,
                    &kpath,
                    "invalid_duration",
                    "`healthcheck.timeout` must be a duration string",
                    "Use a duration like `3s`.",
                    budget,
                    diags,
                )? {
                    match parse_duration_secs(&s, false) {
                        Ok(d) => timeout_secs = d,
                        Err(msg) => diags.push(Diagnostic::error(
                            kpath,
                            "invalid_duration",
                            msg,
                            "Use a duration like `3s`.",
                        )),
                    }
                }
            }
            "retries" => {
                if let Some(r) = require_u32_interp(
                    v,
                    env,
                    &kpath,
                    "invalid_healthcheck",
                    "`retries` must be a positive integer",
                    "Example: `retries: 3`.",
                    budget,
                    diags,
                )? {
                    if r == 0 {
                        diags.push(Diagnostic::error(
                            kpath,
                            "invalid_healthcheck",
                            "`retries` must be greater than zero",
                            "Example: `retries: 3`.",
                        ));
                    } else {
                        retries = r;
                    }
                }
            }
            "start_period" => {
                if let Some(s) = require_scalar_interp(
                    v,
                    env,
                    &kpath,
                    "invalid_duration",
                    "`healthcheck.start_period` must be a duration string",
                    "Use a duration like `15s` or `0s`.",
                    budget,
                    diags,
                )? {
                    match parse_duration_secs(&s, true) {
                        Ok(d) => start_period_secs = d,
                        Err(msg) => diags.push(Diagnostic::error(
                            kpath,
                            "invalid_duration",
                            msg,
                            "Use a duration like `15s` or `0s`.",
                        )),
                    }
                }
            }
            "start_interval" => {
                if require_scalar_interp(
                    v,
                    env,
                    &kpath,
                    "invalid_duration",
                    "`start_interval` must be a duration string",
                    "Remove `start_interval` or provide a duration such as `5s`.",
                    budget,
                    diags,
                )?
                .is_some()
                {
                    diags.push(Diagnostic::info(
                        kpath,
                        "start_interval_ignored",
                        "`start_interval` is ignored; Kiri Stacks probes at `interval` throughout `start_period`",
                        None,
                    ));
                }
            }
            other => diags.push(Diagnostic::error(
                kpath,
                "unknown_healthcheck_key",
                format!("unknown `healthcheck` key {other:?}"),
                "Supported keys are test, interval, timeout, retries, start_period, and disable.",
            )),
        }
    }

    if disable_flag || test_none {
        diags.push(Diagnostic::warning(
            path,
            "healthcheck_disabled_note",
            "explicitly disabled healthcheck (`disable: true` / `test: [NONE]`) is omitted from Phase 1 `StackSpec` and does not suppress image-defined Dockerfile `HEALTHCHECK`s",
            Some(
                "Verify the container image has no conflicting built-in `HEALTHCHECK`, or configure an explicit readiness probe."
                    .to_owned(),
            ),
        ));
        return Ok(None);
    }
    let Some(probe) = probe else {
        if !saw_test_error {
            diags.push(Diagnostic::error(
                path,
                "invalid_healthcheck",
                "`healthcheck` requires `test` unless `disable: true`",
                "Provide `test: [\"CMD\", ...]` or set `disable: true`.",
            ));
        }
        return Ok(None);
    };

    Ok(Some(HealthcheckSpec {
        probe,
        interval_secs,
        timeout_secs,
        retries,
        start_period_secs,
    }))
}
