use std::collections::{BTreeMap, BTreeSet};

use kiri_stacks_proto::{
    GpuRequirement, HealthcheckSpec, PlacementSpec, ResourceSpec, ServiceSpec, StackSpec,
    UpdateOrder, UpdatePolicy,
};

use crate::deploy::parse_deploy;
use crate::diagnostic::{
    ComposeError, Diagnostic, DiagnosticSeverity, MigrationReport, SecretCandidate,
    TranslateOptions, TranslateResult,
};
use crate::parse_values::{normalize_stack_name, parse_duration_secs, parse_platform_arch};
use crate::service_fields::{
    parse_argv, parse_compose_healthcheck, parse_environment, parse_expose, parse_labels,
    parse_ports, parse_service_secrets, parse_service_volumes, scalar_interp,
};
use crate::x_kiri::apply_service_x_kiri;
use crate::yaml_util::{Node, load_compose_yaml};

/// Translates a Docker Compose or Swarm YAML document into a validated [`StackSpec`].
///
/// Any blocking unsupported feature (such as `build:`, `privileged:`, host bind mounts, or
/// unknown keys) returns [`ComposeError::Unsupported`] listing every diagnostic rather than
/// silently ignoring fields.
pub fn translate_compose(
    yaml: &str,
    opts: &TranslateOptions,
) -> Result<TranslateResult, ComposeError> {
    let report = analyze_migration_inner(yaml, opts)?;
    let errors: Vec<Diagnostic> = report
        .diagnostics
        .iter()
        .filter(|d| d.severity == DiagnosticSeverity::Error)
        .cloned()
        .collect();
    if !errors.is_empty() {
        return Err(ComposeError::Unsupported {
            diagnostics: errors,
        });
    }
    let spec = report.spec.ok_or_else(|| {
        ComposeError::Yaml("compose translation produced no stack spec".to_owned())
    })?;
    Ok(TranslateResult {
        spec,
        diagnostics: report.diagnostics,
        secret_candidates: report.secret_candidates,
    })
}

/// Analyzes a Compose or Swarm YAML document for migration to Kiri Stacks without stopping at
/// the first unsupported field.
///
/// Returns every error, warning, informational note, and detected plaintext secret candidate.
/// If zero blocking errors occurred and Phase 1 validation succeeds, `report.spec` is `Some`.
pub fn analyze_migration(yaml: &str, opts: &TranslateOptions) -> MigrationReport {
    match analyze_migration_inner(yaml, opts) {
        Ok(report) => report,
        Err(err) => MigrationReport {
            spec: None,
            diagnostics: vec![Diagnostic::error(
                "<root>",
                "fatal_parse_error",
                err.to_string(),
                "Fix the YAML syntax, size/depth limit, or missing required variable first.",
            )],
            secret_candidates: Vec::new(),
        },
    }
}

fn analyze_migration_inner(
    yaml: &str,
    opts: &TranslateOptions,
) -> Result<MigrationReport, ComposeError> {
    let root = load_compose_yaml(yaml)?;
    let root_map = root
        .as_map()
        .ok_or_else(|| ComposeError::Yaml("compose YAML root must be a mapping".to_owned()))?;

    let mut diags = Vec::new();
    let mut secret_candidates = Vec::new();

    // 1. Audit all top-level keys explicitly (zero silent drops).
    let mut file_stack_name: Option<String> = None;
    let mut declared_volumes = BTreeSet::new();
    let mut declared_secrets = BTreeSet::new();

    for (key, val) in root_map {
        match key.as_str() {
            "name" => {
                if let Some(s) = scalar_interp(val, &opts.env, "name")? {
                    file_stack_name = Some(s);
                } else {
                    diags.push(Diagnostic::error(
                        "name",
                        "invalid_stack_name",
                        "top-level `name` must be a string",
                        "Use a DNS-safe lowercase stack name such as `name: billing`.",
                    ));
                }
            }
            "version" => {
                diags.push(Diagnostic::info(
                    "version",
                    "obsolete_version_key",
                    "top-level `version` is obsolete in the Compose specification and ignored",
                    Some("You can remove the `version:` line safely.".to_owned()),
                ));
            }
            "services" => {}
            "volumes" => parse_top_volumes(val, &mut declared_volumes, &mut diags),
            "secrets" => parse_top_secrets(val, &mut declared_secrets, &opts.env, &mut diags)?,
            "networks" => {
                diags.push(Diagnostic::info(
                    "networks",
                    "networks_automatic",
                    "Kiri Stacks automatically attaches all services in a stack to the Fleet mesh with private service DNS",
                    Some("Custom top-level `networks:` definitions are not required in Phase 1.".to_owned()),
                ));
            }
            "configs" => {
                diags.push(Diagnostic::error(
                    "configs",
                    "unsupported_configs",
                    "Swarm `configs:` are not supported in Phase 1",
                    "Bake immutable config files into the image, pass settings via `environment:`, or use `secrets:` for sensitive files.",
                ));
            }
            "include" => {
                diags.push(Diagnostic::error(
                    "include",
                    "unsupported_include",
                    "Compose `include:` is not supported in pure single-file translation",
                    "Merge included Compose files first (`docker compose config`) before importing.",
                ));
            }
            k if k.starts_with("x-") => {}
            other => {
                diags.push(Diagnostic::error(
                    other,
                    "unknown_top_level_key",
                    format!("unknown or unsupported top-level key {other:?}"),
                    "Remove this key or move Kiri-specific settings under `x-kiri`.",
                ));
            }
        }
    }

    // 2. Resolve stack name.
    let raw_name = opts
        .stack_name
        .clone()
        .or(file_stack_name)
        .unwrap_or_default();
    let stack_name = if raw_name.is_empty() {
        diags.push(Diagnostic::error(
            "name",
            "missing_stack_name",
            "stack name is required (set top-level `name:` or pass `--name`)",
            "Add `name: my-app` at the top of compose.yml or pass `kiri stack deploy --name my-app`.",
        ));
        "unnamed".to_owned()
    } else {
        let normalized = normalize_stack_name(&raw_name);
        if normalized != raw_name {
            diags.push(Diagnostic::warning(
                "name",
                "stack_name_normalized",
                format!("normalized stack name {raw_name:?} to DNS-safe {normalized:?}"),
                None,
            ));
        }
        normalized
    };

    // 3. Parse services.
    let mut services = BTreeMap::new();
    match root.get("services") {
        Some(svcs_node) => {
            if let Some(smap) = svcs_node.as_map() {
                if smap.is_empty() {
                    diags.push(Diagnostic::error(
                        "services",
                        "empty_services",
                        "`services` must declare at least one service",
                        "Add at least one service under `services:`.",
                    ));
                }
                for (svc_name, svc_node) in smap {
                    if let Some(svc) = translate_service(
                        svc_name,
                        svc_node,
                        &declared_volumes,
                        &declared_secrets,
                        &opts.env,
                        &mut diags,
                        &mut secret_candidates,
                    )? {
                        services.insert(svc_name.clone(), svc);
                    }
                }
            } else {
                diags.push(Diagnostic::error(
                    "services",
                    "invalid_services",
                    "`services` must be a mapping of service names to definitions",
                    "Define services as `services:\\n  web:\\n    image: ...`.",
                ));
            }
        }
        None => {
            diags.push(Diagnostic::error(
                "services",
                "missing_services",
                "compose file is missing required `services:` mapping",
                "Add a `services:` section with at least one service.",
            ));
        }
    }

    let has_errors = diags
        .iter()
        .any(|d| d.severity == DiagnosticSeverity::Error);
    if has_errors {
        return Ok(MigrationReport {
            spec: None,
            diagnostics: diags,
            secret_candidates,
        });
    }

    let spec = StackSpec {
        name: stack_name,
        services,
        volumes: declared_volumes,
        secrets: declared_secrets,
    };

    if let Err(verr) = spec.validate() {
        let hint = validation_hint(&verr);
        diags.push(Diagnostic::error(
            "<validation>",
            "phase1_invariant_violation",
            verr.to_string(),
            hint,
        ));
        return Ok(MigrationReport {
            spec: None,
            diagnostics: diags,
            secret_candidates,
        });
    }

    Ok(MigrationReport {
        spec: Some(spec),
        diagnostics: diags,
        secret_candidates,
    })
}

fn validation_hint(err: &kiri_stacks_proto::ValidationError) -> String {
    let s = err.to_string();
    if s.contains("placement.node") {
        "Pin the stateful service to one node via `deploy.placement.constraints: [\"node.hostname == worker-1\"]` or `x-kiri: { node: worker-1 }`.".to_owned()
    } else if s.contains("more than 1 replica") {
        "Phase 1 enforces single-writer persistent volumes: set `deploy.replicas: 1` for stateful services.".to_owned()
    } else if s.contains("stop-first") {
        "Set `deploy.update_config.order: stop-first` for services mounting writable persistent volumes.".to_owned()
    } else if s.contains("duplicate domain host") {
        "Assign each public hostname to a single service in the stack.".to_owned()
    } else {
        "Fix the field reported above so it satisfies Phase 1 Kiri Stacks invariants.".to_owned()
    }
}

fn parse_top_volumes(node: &Node, out: &mut BTreeSet<String>, diags: &mut Vec<Diagnostic>) {
    if matches!(node, Node::Null) {
        return;
    }
    let Some(map) = node.as_map() else {
        diags.push(Diagnostic::error(
            "volumes",
            "invalid_volumes",
            "top-level `volumes` must be a mapping",
            "Declare named volumes as `volumes:\\n  pgdata: {}`.",
        ));
        return;
    };
    for (vname, vval) in map {
        out.insert(vname.clone());
        if let Some(vmap) = vval.as_map() {
            for (vk, _) in vmap {
                match vk.as_str() {
                    "driver" | "driver_opts" | "labels" => {
                        diags.push(Diagnostic::warning(
                            format!("volumes.{vname}.{vk}"),
                            "volume_option_ignored",
                            format!("volume option `{vk}` is ignored; Kiri Stacks manages local persistent volumes natively"),
                            None,
                        ));
                    }
                    "external" | "name" => {
                        diags.push(Diagnostic::info(
                            format!("volumes.{vname}.{vk}"),
                            "volume_external_info",
                            format!(
                                "volume `{vname}` will be mounted by its Kiri Stacks volume name"
                            ),
                            None,
                        ));
                    }
                    other => diags.push(Diagnostic::error(
                        format!("volumes.{vname}.{other}"),
                        "unknown_volume_key",
                        format!("unsupported top-level volume key {other:?}"),
                        "Use empty mapping `{}` for Kiri Stacks named volumes.",
                    )),
                }
            }
        }
    }
}

fn parse_top_secrets(
    node: &Node,
    out: &mut BTreeSet<String>,
    env: &BTreeMap<String, String>,
    diags: &mut Vec<Diagnostic>,
) -> Result<(), ComposeError> {
    if matches!(node, Node::Null) {
        return Ok(());
    }
    let Some(map) = node.as_map() else {
        diags.push(Diagnostic::error(
            "secrets",
            "invalid_secrets",
            "top-level `secrets` must be a mapping",
            "Declare external secrets as `secrets:\\n  db_password:\\n    external: true`.",
        ));
        return Ok(());
    };
    for (sname, sval) in map {
        out.insert(sname.clone());
        if let Some(smap) = sval.as_map() {
            for (sk, sv) in smap {
                let spath = format!("secrets.{sname}.{sk}");
                match sk.as_str() {
                    "external" => {}
                    "file" => {
                        let file_hint =
                            scalar_interp(sv, env, &spath)?.unwrap_or_else(|| "<path>".to_owned());
                        diags.push(Diagnostic::warning(
                            spath,
                            "secret_file_upload_required",
                            format!("local secret file {file_hint:?} is not read from worker nodes"),
                            Some(format!(
                                "Upload this secret to the control plane before deploying: `kiri secret set {sname} < {file_hint}`."
                            )),
                        ));
                    }
                    "environment" => {
                        let var_hint =
                            scalar_interp(sv, env, &spath)?.unwrap_or_else(|| "VAR".to_owned());
                        diags.push(Diagnostic::warning(
                            spath,
                            "secret_env_upload_required",
                            format!("secret sourced from host env `{var_hint}` must be stored in Kiri Stacks"),
                            Some(format!(
                                "Store it once via `printf '%s' \"${var_hint}\" | kiri secret set {sname}`."
                            )),
                        ));
                    }
                    "name" => {
                        diags.push(Diagnostic::info(
                            spath,
                            "secret_name_info",
                            format!(
                                "secret `{sname}` is referenced by its key name in Kiri Stacks"
                            ),
                            None,
                        ));
                    }
                    other => diags.push(Diagnostic::error(
                        spath,
                        "unknown_secret_key",
                        format!("unsupported top-level secret key {other:?}"),
                        "Declare Kiri Stacks secrets with `external: true`.",
                    )),
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn translate_service(
    svc_name: &str,
    node: &Node,
    declared_volumes: &BTreeSet<String>,
    declared_secrets: &BTreeSet<String>,
    env: &BTreeMap<String, String>,
    diags: &mut Vec<Diagnostic>,
    secret_candidates: &mut Vec<SecretCandidate>,
) -> Result<Option<ServiceSpec>, ComposeError> {
    let base = format!("services.{svc_name}");
    let Some(map) = node.as_map() else {
        diags.push(Diagnostic::error(
            base,
            "invalid_service",
            "service definition must be a mapping",
            "Provide at least `image:` under this service.",
        ));
        return Ok(None);
    };

    let mut image: Option<String> = None;
    let mut entrypoint = Vec::new();
    let mut command = Vec::new();
    let mut svc_env = BTreeMap::new();
    let mut expose_set = BTreeSet::new();
    let mut secrets = Vec::new();
    let mut volumes = Vec::new();
    let mut labels = BTreeMap::new();
    let mut replicas = 1u32;
    let mut healthcheck: Option<HealthcheckSpec> = None;
    let mut gpu: Option<GpuRequirement> = None;
    let mut placement = PlacementSpec::default();
    let mut update = UpdatePolicy::default();
    let mut resources = ResourceSpec::default();
    let mut arch: Option<String> = None;
    let mut explicit_update_order = false;
    let mut x_kiri_node: Option<&Node> = None;

    for (key, val) in map {
        let path = format!("{base}.{key}");
        match key.as_str() {
            "image" => {
                if let Some(s) = scalar_interp(val, env, &path)? {
                    image = Some(s);
                } else {
                    diags.push(Diagnostic::error(
                        path,
                        "invalid_image",
                        "`image` must be a string image reference",
                        "Example: `image: ghcr.io/acme/api:1.4.2`.",
                    ));
                }
            }
            "entrypoint" => parse_argv(&path, val, &mut entrypoint, env, diags)?,
            "command" => parse_argv(&path, val, &mut command, env, diags)?,
            "environment" => {
                parse_environment(
                    svc_name,
                    &path,
                    val,
                    &mut svc_env,
                    env,
                    diags,
                    secret_candidates,
                )?;
            }
            "env_file" => {
                diags.push(Diagnostic::warning(
                    path,
                    "env_file_external",
                    "`env_file` is not read automatically by the pure translator",
                    Some("Load `.env` via `kiri stack deploy --env-file` or `parse_dotenv()`, and move credentials to Kiri `secrets:`.".to_owned()),
                ));
            }
            "expose" => parse_expose(&path, val, &mut expose_set, env, diags)?,
            "ports" => parse_ports(&path, val, &mut expose_set, env, diags)?,
            "volumes" => {
                parse_service_volumes(&path, val, declared_volumes, &mut volumes, env, diags)?
            }
            "secrets" => {
                parse_service_secrets(&path, val, declared_secrets, &mut secrets, env, diags)?
            }
            "labels" => parse_labels(&path, val, &mut labels, env, diags)?,
            "healthcheck" => {
                healthcheck = parse_compose_healthcheck(&path, val, env, diags)?;
            }
            "deploy" => parse_deploy(
                &path,
                val,
                &mut replicas,
                &mut resources,
                &mut gpu,
                &mut placement,
                &mut update,
                &mut explicit_update_order,
                &mut arch,
                env,
                diags,
            )?,
            "scale" => {
                if let Some(n) = val.as_u32_strict() {
                    replicas = n;
                    diags.push(Diagnostic::info(
                        path,
                        "deprecated_scale_key",
                        "mapped Compose `scale:` to `replicas`",
                        Some("Prefer `deploy.replicas` in new files.".to_owned()),
                    ));
                } else {
                    diags.push(Diagnostic::error(
                        path,
                        "invalid_scale",
                        "`scale` must be a non-negative integer",
                        "Use `deploy.replicas: 2`.",
                    ));
                }
            }
            "platform" => {
                if let Some(s) = scalar_interp(val, env, &path)? {
                    match parse_platform_arch(&s) {
                        Ok(a) => arch = Some(a),
                        Err(msg) => diags.push(Diagnostic::error(
                            path,
                            "unsupported_platform",
                            msg,
                            "Use `linux/amd64` or `linux/arm64`.",
                        )),
                    }
                }
            }
            "stop_grace_period" => {
                if let Some(s) = scalar_interp(val, env, &path)? {
                    if s.trim() == "0" || s.trim() == "0s" {
                        update.drain_timeout_secs = 0;
                    } else {
                        match parse_duration_secs(&s) {
                            Ok(d) => update.drain_timeout_secs = d,
                            Err(msg) => diags.push(Diagnostic::error(
                                path,
                                "invalid_duration",
                                msg,
                                "Use a duration such as `30s`.",
                            )),
                        }
                    }
                }
            }
            "restart" => {
                diags.push(Diagnostic::info(
                    path,
                    "restart_managed",
                    "Kiri Stacks always reconciles crashed containers automatically with exponential backoff",
                    None,
                ));
            }
            "depends_on" => {
                diags.push(Diagnostic::info(
                    path,
                    "depends_on_info",
                    "`depends_on` startup ordering is not enforced across distributed nodes",
                    Some("Configure readiness `healthcheck:` probes and retry connections on startup.".to_owned()),
                ));
            }
            "networks" => {
                diags.push(Diagnostic::info(
                    path,
                    "networks_automatic",
                    "all services in the stack share Fleet mesh DNS automatically",
                    None,
                ));
            }
            "logging" => {
                diags.push(Diagnostic::info(
                    path,
                    "logging_managed",
                    "Kiri Stacks captures container stdout/stderr automatically; custom Docker log drivers are ignored",
                    None,
                ));
            }
            "container_name" => {
                diags.push(Diagnostic::warning(
                    path,
                    "container_name_ignored",
                    "`container_name` is ignored because Kiri Stacks assigns deterministic task IDs and routes via service DNS",
                    Some(format!("Other services can reach this service at `{svc_name}`.")),
                ));
            }
            "x-kiri" => {
                x_kiri_node = Some(val);
            }
            k if k.starts_with("x-") => {}
            "build" => {
                diags.push(Diagnostic::error(
                    path,
                    "unsupported_build",
                    "`build:` cannot run during multi-node stack deploy",
                    "Build and push an immutable image tag or digest first (`kiri build --push ...`), then set `image:`.",
                ));
            }
            "privileged" => {
                diags.push(Diagnostic::error(
                    path,
                    "unsupported_privileged",
                    "`privileged: true` is forbidden in Kiri Stacks for host isolation",
                    "Remove `privileged` and request specific capabilities or hook-free GPUs instead.",
                ));
            }
            "network_mode" | "pid" | "ipc" | "uts" | "userns_mode" => {
                diags.push(Diagnostic::error(
                    path,
                    "unsupported_host_namespace",
                    format!("`{key}` is not allowed in multi-node Kiri Stacks"),
                    "Remove host namespace sharing and use Fleet mesh networking + `x-kiri.domains`.",
                ));
            }
            "cap_add" | "cap_drop" | "security_opt" | "sysctls" | "device_cgroup_rules" => {
                diags.push(Diagnostic::error(
                    path,
                    "unsupported_security_option",
                    format!("`{key}` is not supported in Phase 1 Kiri Stacks"),
                    "Remove host kernel/capability overrides to run inside Kiri's standard sandbox.",
                ));
            }
            "devices" => {
                diags.push(Diagnostic::error(
                    path,
                    "unsupported_raw_devices",
                    "raw host `devices:` mounts are not portable across nodes",
                    "For GPUs, use `deploy.resources.reservations.devices` (capabilities: [gpu]) or `x-kiri.gpu` for hook-free CDI scheduling.",
                ));
            }
            "configs" => {
                diags.push(Diagnostic::error(
                    path,
                    "unsupported_configs",
                    "Swarm service `configs:` are not supported in Phase 1",
                    "Bake immutable config files into the image or use `environment:` / `secrets:`.",
                ));
            }
            "extends" | "profiles" | "links" | "external_links" | "extra_hosts" => {
                diags.push(Diagnostic::error(
                    path,
                    "unsupported_compose_feature",
                    format!("Compose `{key}` is not supported in Phase 1 Kiri Stacks"),
                    "Flatten or remove this field before deploying (`docker compose config` can expand `extends`).",
                ));
            }
            other => {
                diags.push(Diagnostic::error(
                    path,
                    "unknown_service_key",
                    format!("unsupported or unknown service key {other:?}"),
                    "Remove this key or check the Kiri Stacks Compose migration guide.",
                ));
            }
        }
    }

    let Some(image) = image else {
        diags.push(Diagnostic::error(
            format!("{base}.image"),
            "missing_image",
            format!("service {svc_name:?} is missing required `image:`"),
            "Specify a registry image such as `image: ghcr.io/acme/app:1.0`.",
        ));
        return Ok(None);
    };

    let mut spec = ServiceSpec {
        image,
        entrypoint,
        command,
        env: svc_env,
        expose: expose_set.into_iter().collect(),
        secrets,
        volumes,
        labels,
        replicas,
        domains: Vec::new(),
        healthcheck,
        gpu,
        placement,
        scale: None,
        schedule: None,
        update,
        resources,
        arch,
    };

    if let Some(xk) = x_kiri_node {
        apply_service_x_kiri(
            svc_name,
            xk,
            &mut spec,
            &mut explicit_update_order,
            env,
            diags,
        )?;
    }

    // Automatically default writable-volume services to `stop-first` when the user did not
    // explicitly choose an update order, while still enforcing single-writer pin & replicas <= 1.
    if spec.has_writable_volume()
        && !explicit_update_order
        && spec.update.order != UpdateOrder::StopFirst
    {
        spec.update.order = UpdateOrder::StopFirst;
        diags.push(Diagnostic::info(
            format!("{base}.deploy.update_config.order"),
            "stateful_stop_first_default",
            "defaulted `update.order` to `stop-first` because this service mounts a writable persistent volume",
            None,
        ));
    }

    Ok(Some(spec))
}
