use std::collections::{BTreeMap, BTreeSet};

use kiri_stacks_proto::{HealthProbe, HealthcheckSpec, VolumeMount};

use crate::diagnostic::{ComposeError, Diagnostic, SecretCandidate};
use crate::env::interpolate_str;
use crate::parse_values::{
    is_likely_secret_env, parse_duration_secs, parse_expose_port, parse_short_port,
    split_shell_words, suggest_secret_name,
};
use crate::yaml_util::Node;

pub(crate) fn scalar_interp(
    node: &Node,
    env: &BTreeMap<String, String>,
    path: &str,
) -> Result<Option<String>, ComposeError> {
    let Some(raw) = node.as_scalar_string() else {
        return Ok(None);
    };
    Ok(Some(interpolate_str(&raw, env, path)?))
}

pub(crate) fn parse_argv(
    path: &str,
    val: &Node,
    out: &mut Vec<String>,
    env: &BTreeMap<String, String>,
    diags: &mut Vec<Diagnostic>,
) -> Result<(), ComposeError> {
    if matches!(val, Node::Null) {
        return Ok(());
    }
    if let Some(seq) = val.as_seq() {
        for (idx, item) in seq.iter().enumerate() {
            let ipath = format!("{path}[{idx}]");
            if let Some(s) = scalar_interp(item, env, &ipath)? {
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
    if let Some(s) = scalar_interp(val, env, path)? {
        match split_shell_words(&s) {
            Ok(words) => out.extend(words),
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

pub(crate) fn parse_environment(
    svc_name: &str,
    path: &str,
    val: &Node,
    out: &mut BTreeMap<String, String>,
    env: &BTreeMap<String, String>,
    diags: &mut Vec<Diagnostic>,
    secret_candidates: &mut Vec<SecretCandidate>,
) -> Result<(), ComposeError> {
    if matches!(val, Node::Null) {
        return Ok(());
    }
    if let Some(map) = val.as_map() {
        for (k, v) in map {
            let kpath = format!("{path}.{k}");
            let resolved = if matches!(v, Node::Null) {
                env.get(k).cloned()
            } else if let Some(s) = scalar_interp(v, env, &kpath)? {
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
            let Some(raw) = scalar_interp(item, env, &ipath)? else {
                diags.push(Diagnostic::error(
                    ipath,
                    "invalid_env",
                    "environment list entries must be `KEY=VALUE` or `KEY` strings",
                    "Example: `- PORT=8080`.",
                ));
                continue;
            };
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
                if let Some(v) = env.get(k) {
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
                        format!("environment variable {k:?} has no value in Compose or `.env` and was omitted"),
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

fn record_env(
    svc_name: &str,
    key: &str,
    value: String,
    out: &mut BTreeMap<String, String>,
    path: &str,
    diags: &mut Vec<Diagnostic>,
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
                "Migrate it to a Kiri secret (`kiri secret set {suggested}`) and mount it via `secrets: [{suggested}]`."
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
    diags: &mut Vec<Diagnostic>,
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
        let Some(s) = scalar_interp(item, env, &ipath)? else {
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
                        format!("exposed UDP port {port} recorded as mesh port; verify UDP support in Phase 1"),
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
    diags: &mut Vec<Diagnostic>,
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
        if let Some(s) = scalar_interp(item, env, &ipath)? {
            match parse_short_port(&s) {
                Ok(parsed) => {
                    out.insert(parsed.container_port);
                    if parsed.has_host_publish {
                        diags.push(Diagnostic::warning(
                            ipath,
                            "host_port_converted_to_expose",
                            format!(
                                "host port publishing in {s:?} was converted to internal mesh `expose: [{}]`",
                                parsed.container_port
                            ),
                            Some(format!(
                                "To expose this service publicly with auto-TLS, add `x-kiri: {{ domains: [\"app.example.com:{}\"] }}`.",
                                parsed.container_port
                            )),
                        ));
                    }
                    if parsed.is_udp {
                        diags.push(Diagnostic::warning(
                            format!("{path}[{idx}]"),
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
        for (pk, pv) in pmap {
            let ppath = format!("{ipath}.{pk}");
            match pk.as_str() {
                "target" => {
                    if let Some(s) = scalar_interp(pv, env, &ppath)?
                        && let Ok(p) = s.trim().parse::<u16>()
                        && p > 0
                    {
                        target = Some(p);
                    } else {
                        diags.push(Diagnostic::error(
                            ppath,
                            "invalid_port",
                            "long-syntax port `target` must be a non-zero integer",
                            "Set `target: 8080`.",
                        ));
                    }
                }
                "published" | "host_ip" | "mode" | "protocol" | "app_protocol" | "name" => {
                    if pk == "published" {
                        published = true;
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
            out.insert(t);
            if published {
                diags.push(Diagnostic::warning(
                    ipath,
                    "host_port_converted_to_expose",
                    format!("published host port was converted to internal mesh `expose: [{t}]`"),
                    Some(format!(
                        "Add `x-kiri: {{ domains: [\"app.example.com:{t}\"] }}` for public HTTPS ingress."
                    )),
                ));
            }
        } else {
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

pub(crate) fn parse_service_volumes(
    path: &str,
    val: &Node,
    declared_volumes: &BTreeSet<String>,
    out: &mut Vec<VolumeMount>,
    env: &BTreeMap<String, String>,
    diags: &mut Vec<Diagnostic>,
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
        if let Some(raw) = scalar_interp(item, env, &ipath)? {
            let parts: Vec<&str> = raw.split(':').collect();
            let (source, target, mode) = match parts.as_slice() {
                [src, tgt] => (*src, *tgt, ""),
                [src, tgt, m] => (*src, *tgt, *m),
                _ => {
                    diags.push(Diagnostic::error(
                        ipath,
                        "invalid_volume_mount",
                        format!("volume mount {raw:?} must be `volume_name:/container/path[:ro|rw]`"),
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
        let mut kind = "volume".to_owned();
        let mut source = None;
        let mut target = None;
        let mut read_only = false;
        for (vk, vv) in vmap {
            let vpath = format!("{ipath}.{vk}");
            match vk.as_str() {
                "type" => {
                    if let Some(s) = scalar_interp(vv, env, &vpath)? {
                        kind = s.trim().to_ascii_lowercase();
                    }
                }
                "source" => source = scalar_interp(vv, env, &vpath)?,
                "target" => target = scalar_interp(vv, env, &vpath)?,
                "read_only" => {
                    if let Some(b) = vv.as_bool_strict() {
                        read_only = b;
                    } else {
                        diags.push(Diagnostic::error(
                            vpath,
                            "invalid_volume_mount",
                            "`read_only` must be a boolean",
                            "Set `read_only: true` or `false`.",
                        ));
                    }
                }
                "volume" | "consistency" => {}
                other => diags.push(Diagnostic::error(
                    vpath,
                    "unknown_volume_mount_key",
                    format!("unsupported long-syntax volume key {other:?}"),
                    "Supported keys are type, source, target, and read_only.",
                )),
            }
        }
        match kind.as_str() {
            "bind" => diags.push(Diagnostic::error(
                ipath,
                "bind_mount_unsupported",
                "host bind mounts (`type: bind`) are not supported in multi-node stacks",
                "Use `type: volume` with a declared named volume or bake assets into the image.",
            )),
            "tmpfs" => diags.push(Diagnostic::error(
                ipath,
                "tmpfs_unsupported",
                "`type: tmpfs` mounts are not supported in Phase 1 Kiri Stacks",
                "Use `/tmp` inside the container or remove the `tmpfs` mount.",
            )),
            "volume" => match (source, target) {
                (Some(src), Some(tgt)) => {
                    if !declared_volumes.contains(&src) {
                        diags.push(Diagnostic::error(
                            ipath,
                            "undeclared_volume",
                            format!("named volume {src:?} is not declared under top-level `volumes:`"),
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
                _ => diags.push(Diagnostic::error(
                    ipath,
                    "invalid_volume_mount",
                    "volume mount requires both `source` and `target`",
                    "Set `source` to a declared volume name and `target` to an absolute container path.",
                )),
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

pub(crate) fn parse_service_secrets(
    path: &str,
    val: &Node,
    declared_secrets: &BTreeSet<String>,
    out: &mut Vec<String>,
    env: &BTreeMap<String, String>,
    diags: &mut Vec<Diagnostic>,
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
        let name = if let Some(s) = scalar_interp(item, env, &ipath)? {
            Some(s)
        } else if let Some(smap) = item.as_map() {
            let mut src = None;
            let mut tgt = None;
            for (sk, sv) in smap {
                let spath = format!("{ipath}.{sk}");
                match sk.as_str() {
                    "source" => src = scalar_interp(sv, env, &spath)?,
                    "target" => tgt = scalar_interp(sv, env, &spath)?,
                    "uid" | "gid" | "mode" => {
                        diags.push(Diagnostic::warning(
                            spath,
                            "secret_mount_option_ignored",
                            format!("secret mount option `{sk}` is ignored; Kiri mounts secrets read-only at `/run/secrets/<name>`"),
                            None,
                        ));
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
    diags: &mut Vec<Diagnostic>,
) -> Result<(), ComposeError> {
    if matches!(val, Node::Null) {
        return Ok(());
    }
    if let Some(map) = val.as_map() {
        for (k, v) in map {
            let kpath = format!("{path}.{k}");
            if let Some(s) = scalar_interp(v, env, &kpath)? {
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
            if let Some(raw) = scalar_interp(item, env, &ipath)? {
                if let Some((k, v)) = raw.split_once('=') {
                    out.insert(k.trim().to_owned(), v.to_owned());
                } else {
                    out.insert(raw.trim().to_owned(), String::new());
                }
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
    diags: &mut Vec<Diagnostic>,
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

    let mut disabled = false;
    let mut probe: Option<HealthProbe> = None;
    let mut interval_secs = 5u32;
    let mut timeout_secs = 2u32;
    let mut retries = 3u32;
    let mut start_period_secs = 0u32;

    for (k, v) in map {
        let kpath = format!("{path}.{k}");
        match k.as_str() {
            "disable" => {
                if let Some(b) = v.as_bool_strict() {
                    disabled = b;
                } else {
                    diags.push(Diagnostic::error(
                        kpath,
                        "invalid_healthcheck",
                        "`disable` must be a boolean",
                        "Set `disable: true` or `false`.",
                    ));
                }
            }
            "test" => {
                if let Some(s) = scalar_interp(v, env, &kpath)? {
                    if !s.trim().is_empty() {
                        probe = Some(HealthProbe::Exec {
                            command: vec!["sh".to_owned(), "-c".to_owned(), s],
                        });
                    }
                } else if let Some(seq) = v.as_seq() {
                    let mut items = Vec::with_capacity(seq.len());
                    for (idx, it) in seq.iter().enumerate() {
                        let ipath = format!("{kpath}[{idx}]");
                        if let Some(s) = scalar_interp(it, env, &ipath)? {
                            items.push(s);
                        } else {
                            diags.push(Diagnostic::error(
                                ipath,
                                "invalid_healthcheck",
                                "healthcheck `test` entries must be strings",
                                "Use `[\"CMD\", ...]` or `[\"CMD-SHELL\", \"...\"]`.",
                            ));
                        }
                    }
                    match items.first().map(String::as_str) {
                        Some("NONE") => disabled = true,
                        Some("CMD") => {
                            if items.len() < 2 {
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
                        _ => diags.push(Diagnostic::error(
                            kpath,
                            "invalid_healthcheck",
                            "list-form `healthcheck.test` must start with `CMD`, `CMD-SHELL`, or `NONE`",
                            "Example: `[\"CMD\", \"curl\", \"-f\", \"http://localhost:8080/health\"]`.",
                        )),
                    }
                } else {
                    diags.push(Diagnostic::error(
                        kpath,
                        "invalid_healthcheck",
                        "`healthcheck.test` must be a string or list",
                        "Example: `test: [\"CMD\", \"pg_isready\"]`.",
                    ));
                }
            }
            "interval" => {
                if let Some(s) = scalar_interp(v, env, &kpath)? {
                    match parse_duration_secs(&s) {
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
                if let Some(s) = scalar_interp(v, env, &kpath)? {
                    match parse_duration_secs(&s) {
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
                if let Some(r) = v.as_u32_strict() {
                    retries = r;
                } else {
                    diags.push(Diagnostic::error(
                        kpath,
                        "invalid_healthcheck",
                        "`retries` must be a positive integer",
                        "Example: `retries: 3`.",
                    ));
                }
            }
            "start_period" => {
                if let Some(s) = scalar_interp(v, env, &kpath)? {
                    if s.trim() == "0" || s.trim() == "0s" {
                        start_period_secs = 0;
                    } else {
                        match parse_duration_secs(&s) {
                            Ok(d) => start_period_secs = d,
                            Err(msg) => diags.push(Diagnostic::error(
                                kpath,
                                "invalid_duration",
                                msg,
                                "Use a duration like `15s`.",
                            )),
                        }
                    }
                }
            }
            "start_interval" => {
                diags.push(Diagnostic::info(
                    kpath,
                    "start_interval_ignored",
                    "`start_interval` is ignored; Kiri Stacks probes at `interval` throughout `start_period`",
                    None,
                ));
            }
            other => diags.push(Diagnostic::error(
                kpath,
                "unknown_healthcheck_key",
                format!("unknown `healthcheck` key {other:?}"),
                "Supported keys are test, interval, timeout, retries, start_period, and disable.",
            )),
        }
    }

    if disabled {
        return Ok(None);
    }
    let Some(probe) = probe else {
        diags.push(Diagnostic::error(
            path,
            "invalid_healthcheck",
            "`healthcheck` requires `test` unless `disable: true`",
            "Provide `test: [\"CMD\", ...]` or set `disable: true`.",
        ));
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
