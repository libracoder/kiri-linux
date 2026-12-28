use std::collections::{BTreeMap, BTreeSet};

use kiri_stacks_proto::{
    GpuRequirement, HealthcheckSpec, PlacementSpec, ResourceSpec, ServiceSpec, StackSpec,
    UpdateOrder, UpdatePolicy, validate_name, validate_secret_name,
};

use crate::deploy::{UpdateSetFlags, parse_deploy};
use crate::diagnostic::{
    ComposeError, DiagSink, Diagnostic, DiagnosticSeverity, MigrationReport, SecretCandidate,
    TranslateOptions, TranslateResult,
};
use crate::env::{InterpBudget, is_valid_env_name};
use crate::parse_values::{
    normalize_stack_name, parse_duration_secs, parse_platform_arch, shell_quote,
};
use crate::service_fields::{
    parse_argv, parse_compose_healthcheck, parse_environment, parse_expose, parse_extra_hosts,
    parse_labels, parse_links, parse_ports, parse_profiles, parse_service_secrets,
    parse_service_volumes, parse_tmpfs, require_bool_interp, require_scalar_interp,
    require_u32_interp, scalar_interp_opt,
};
use crate::x_kiri::apply_service_x_kiri;
use crate::yaml_util::{Node, load_compose_yaml};

/// Translates a Docker Compose or Swarm YAML document into a validated [`StackSpec`].
///
/// Any blocking unsupported feature (such as `build:`, `privileged: true`, host bind mounts, or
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
/// Returns every error, warning, informational note, and detected plaintext secret candidate,
/// including Phase 1 invariant violations even when earlier unsupported Compose fields are present.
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

    let mut budget = InterpBudget::default();
    let mut diags = DiagSink::default();
    let mut secret_candidates = Vec::new();

    // 1. Resolve top-level `name:` first so `COMPOSE_PROJECT_NAME` is available during
    //    interpolation of `secrets:` and `services:` regardless of YAML key order.
    let mut file_stack_name: Option<String> = None;
    if let Some(name_node) = root.get("name") {
        file_stack_name = require_scalar_interp(
            name_node,
            &opts.env,
            "name",
            "invalid_stack_name",
            "top-level `name` must be a string",
            "Use a DNS-safe lowercase stack name such as `name: billing`.",
            &mut budget,
            &mut diags,
        )?;
    }

    // Match Docker Compose project-name precedence:
    // 1. explicit `--name` (`opts.stack_name`),
    // 2. non-empty `COMPOSE_PROJECT_NAME` in `opts.env`,
    // 3. top-level `name:` in `compose.yml`.
    let env_project_name = opts
        .env
        .get("COMPOSE_PROJECT_NAME")
        .filter(|s| !s.is_empty())
        .cloned();
    let raw_name = opts
        .stack_name
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or(env_project_name)
        .or_else(|| file_stack_name.filter(|s| !s.is_empty()))
        .unwrap_or_default();
    let mut missing_name = false;
    let stack_name = if raw_name.is_empty() {
        missing_name = true;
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

    // Match Docker Compose behavior: always bind `COMPOSE_PROJECT_NAME` to the normalized
    // stack name so `spec.name` and `${COMPOSE_PROJECT_NAME}` never disagree.
    let effective_env_owned;
    let effective_env = if !missing_name {
        let mut cloned = opts.env.clone();
        cloned.insert("COMPOSE_PROJECT_NAME".to_owned(), stack_name.clone());
        effective_env_owned = cloned;
        &effective_env_owned
    } else {
        &opts.env
    };

    // 2. Audit all top-level keys explicitly (zero silent drops).
    let mut declared_volumes = BTreeSet::new();
    let mut declared_secrets = BTreeSet::new();

    for (key, val) in root_map {
        match key.as_str() {
            "name" => {}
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
            "secrets" => parse_top_secrets(
                val,
                &mut declared_secrets,
                effective_env,
                &mut budget,
                &mut diags,
            )?,
            "networks" => {
                diags.push(Diagnostic::info(
                    "networks",
                    "networks_automatic",
                    "Phase 1 services run on the node network and communicate over the Fleet WireGuard mesh",
                    Some(
                        "Custom top-level `networks:` definitions are not required in Phase 1; private per-stack mesh DNS is planned for a later milestone."
                            .to_owned(),
                    ),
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
            "x-kiri" => {
                diags.push(Diagnostic::error(
                    "x-kiri",
                    "misplaced_top_level_x_kiri",
                    "top-level `x-kiri:` is not supported; Kiri extensions belong under each service",
                    "Move `x-kiri:` under `services.<name>.x-kiri`.",
                ));
            }
            k if k.starts_with("x-") => {}
            other => {
                diags.push(Diagnostic::error(
                    other,
                    "unknown_top_level_key",
                    format!("unknown or unsupported top-level key {other:?}"),
                    "Remove this key or move Kiri-specific settings under `services.<name>.x-kiri`.",
                ));
            }
        }
    }

    // Match Docker Compose precedence: explicit `--profile` flags override `COMPOSE_PROFILES`;
    // fall back to `COMPOSE_PROFILES` (comma-separated) only when `opts.profiles` is empty.
    let mut active_profiles = opts.profiles.clone();
    if active_profiles.is_empty()
        && let Some(raw_profiles) = effective_env.get("COMPOSE_PROFILES")
    {
        for p in raw_profiles.split(',') {
            let trimmed = p.trim();
            if !trimmed.is_empty() {
                active_profiles.insert(trimmed.to_owned());
            }
        }
    }

    // 3. Parse services.
    let mut services = BTreeMap::new();
    let mut skipped_by_profile = BTreeSet::new();
    let mut peer_refs: Vec<(String, &'static str, String)> = Vec::new();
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
                    match translate_service(
                        svc_name,
                        svc_node,
                        &declared_volumes,
                        &declared_secrets,
                        &active_profiles,
                        effective_env,
                        &mut budget,
                        &mut diags,
                        &mut secret_candidates,
                        &mut peer_refs,
                    )? {
                        ServiceOutcome::Included(svc) => {
                            services.insert(svc_name.clone(), *svc);
                        }
                        ServiceOutcome::SkippedByProfile => {
                            skipped_by_profile.insert(svc_name.clone());
                        }
                        ServiceOutcome::Failed => {}
                    }
                }
                for (ref_path, field_name, target_svc) in &peer_refs {
                    if skipped_by_profile.contains(target_svc) {
                        diags.push(Diagnostic::warning(
                            ref_path.clone(),
                            "skipped_profile_dependency",
                            format!(
                                "`{field_name}` references service {target_svc:?}, which was skipped by active `profiles`"
                            ),
                            Some(
                                "Enable that service's profile with `--profile` or remove the reference."
                                    .to_owned(),
                            ),
                        ));
                    }
                }
                if services.is_empty() && !skipped_by_profile.is_empty() {
                    diags.push(Diagnostic::error(
                        "services",
                        "no_services_matched_profiles",
                        "all services declare `profiles:` and none matched the active profile selection",
                        "Pass `--profile <name>` matching one of the declared service profiles.",
                    ));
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

    let spec = StackSpec {
        name: stack_name,
        services,
        volumes: declared_volumes,
        secrets: declared_secrets,
    };

    // 4. Always run Phase 1 invariant validation so `analyze_migration` surfaces all issues
    //    (e.g. unpinned writable volumes, duplicate domains, shared writable volumes) in one pass
    //    even when earlier Compose errors like `build:` are present.
    collect_phase1_validation_diagnostics(&spec, missing_name, &mut diags);

    if diags.has_errors() {
        return Ok(MigrationReport {
            spec: None,
            diagnostics: diags.into_vec(),
            secret_candidates,
        });
    }

    // Authoritative final gate against `StackSpec::validate()`.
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
            diagnostics: diags.into_vec(),
            secret_candidates,
        });
    }

    Ok(MigrationReport {
        spec: Some(spec),
        diagnostics: diags.into_vec(),
        secret_candidates,
    })
}

fn collect_phase1_validation_diagnostics(
    spec: &StackSpec,
    missing_name: bool,
    diags: &mut DiagSink,
) {
    if !missing_name && let Err(verr) = validate_name("stack", &spec.name) {
        diags.push(Diagnostic::error(
            "name",
            "phase1_invariant_violation",
            verr.to_string(),
            validation_hint(&verr),
        ));
    }
    for vol in &spec.volumes {
        if let Err(verr) = validate_name("volume", vol) {
            diags.push(Diagnostic::error(
                format!("volumes.{vol}"),
                "phase1_invariant_violation",
                verr.to_string(),
                validation_hint(&verr),
            ));
        }
    }
    for secret in &spec.secrets {
        if let Err(verr) = validate_secret_name(secret) {
            diags.push(Diagnostic::error(
                format!("secrets.{secret}"),
                "phase1_invariant_violation",
                verr.to_string(),
                validation_hint(&verr),
            ));
        }
    }

    let mut claimed_hosts = BTreeSet::new();
    let mut writable_volumes: BTreeMap<String, String> = BTreeMap::new();
    for (svc_name, svc) in &spec.services {
        let svc_path = format!("services.{svc_name}");
        if let Err(verr) = validate_name("service", svc_name) {
            diags.push(Diagnostic::error(
                svc_path.clone(),
                "phase1_invariant_violation",
                verr.to_string(),
                validation_hint(&verr),
            ));
        }
        let mut reported_msg = String::new();
        if let Err(verr) = svc.validate(svc_name, &spec.volumes, &spec.secrets) {
            reported_msg = verr.to_string();
            diags.push(Diagnostic::error(
                svc_path.clone(),
                "phase1_invariant_violation",
                reported_msg.clone(),
                validation_hint(&verr),
            ));
        }
        // Surface all key Phase 1 stateful-volume invariants even when an earlier field on the
        // same service (e.g. `scale` bounds) caused `svc.validate()` to return early.
        if svc.has_writable_volume() {
            if svc.placement.node.is_none() && !reported_msg.contains("placement.node") {
                diags.push(Diagnostic::error(
                    format!("{svc_path}.volumes"),
                    "phase1_invariant_violation",
                    format!(
                        "service {svc_name:?} mounts a writable persistent volume and must pin `placement.node`"
                    ),
                    "Pin the stateful service to one node via `deploy.placement.constraints: [\"node.hostname == worker-1\"]` or `x-kiri: { node: worker-1 }`.",
                ));
            }
            if svc.replicas > 1 && !reported_msg.contains("more than 1 replica") {
                diags.push(Diagnostic::error(
                    format!("{svc_path}.deploy.replicas"),
                    "phase1_invariant_violation",
                    format!(
                        "service {svc_name:?} mounts a writable persistent volume and cannot run more than 1 replica"
                    ),
                    "Phase 1 enforces single-writer persistent volumes: set `deploy.replicas: 1` for stateful services.",
                ));
            }
            if svc.update.order != UpdateOrder::StopFirst && !reported_msg.contains("stop-first") {
                diags.push(Diagnostic::error(
                    format!("{svc_path}.deploy.update_config.order"),
                    "phase1_invariant_violation",
                    format!(
                        "service {svc_name:?} mounts a writable persistent volume and requires `update.order: stop-first`"
                    ),
                    "Set `deploy.update_config.order: stop-first` for services mounting writable persistent volumes.",
                ));
            }
        }
        for domain in &svc.domains {
            if !claimed_hosts.insert(domain.host.clone()) {
                diags.push(Diagnostic::error(
                    format!("{svc_path}.x-kiri.domains"),
                    "phase1_invariant_violation",
                    format!("duplicate domain host {:?} across services", domain.host),
                    "Assign each public hostname to a single service in the stack.",
                ));
            }
        }
        for vol in &svc.volumes {
            if !vol.read_only
                && let Some(prev_svc) =
                    writable_volumes.insert(vol.volume.clone(), svc_name.clone())
            {
                diags.push(Diagnostic::error(
                    format!("{svc_path}.volumes"),
                    "phase1_invariant_violation",
                    format!(
                        "writable volume {:?} cannot be mounted by both {:?} and {:?} (single-writer invariant)",
                        vol.volume, prev_svc, svc_name
                    ),
                    "Mount the volume read-only on secondary services or use separate named volumes.",
                ));
            }
        }
    }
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

fn parse_top_volumes(node: &Node, out: &mut BTreeSet<String>, diags: &mut DiagSink) {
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
        if matches!(vval, Node::Null) {
            continue;
        }
        let Some(vmap) = vval.as_map() else {
            diags.push(Diagnostic::error(
                format!("volumes.{vname}"),
                "invalid_volumes",
                format!("top-level volume `{vname}` must be a mapping or null"),
                format!("Declare it as `{vname}: {{}}`."),
            ));
            continue;
        };
        for (vk, _) in vmap {
            match vk.as_str() {
                "driver" | "driver_opts" | "labels" => {
                    diags.push(Diagnostic::warning(
                        format!("volumes.{vname}.{vk}"),
                        "volume_option_ignored",
                        format!(
                            "volume option `{vk}` is ignored; Kiri Stacks manages local persistent volumes natively"
                        ),
                        None,
                    ));
                }
                "external" | "name" => {
                    diags.push(Diagnostic::info(
                        format!("volumes.{vname}.{vk}"),
                        "volume_external_info",
                        format!("volume `{vname}` will be mounted by its Kiri Stacks volume name"),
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

fn parse_top_secrets(
    node: &Node,
    out: &mut BTreeSet<String>,
    env: &BTreeMap<String, String>,
    budget: &mut InterpBudget,
    diags: &mut DiagSink,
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
        if matches!(sval, Node::Null) {
            continue;
        }
        let Some(smap) = sval.as_map() else {
            diags.push(Diagnostic::error(
                format!("secrets.{sname}"),
                "invalid_secrets",
                format!("top-level secret `{sname}` must be a mapping or null"),
                format!("Declare it as `{sname}: {{ external: true }}`."),
            ));
            continue;
        };
        let mut external_val: Option<bool> = None;
        let mut has_source = false;
        for (sk, sv) in smap {
            let spath = format!("secrets.{sname}.{sk}");
            match sk.as_str() {
                "external" => {
                    external_val = require_bool_interp(
                        sv,
                        env,
                        &spath,
                        "invalid_secrets",
                        "`secrets.<name>.external` must be a boolean",
                        "Set `external: true`.",
                        budget,
                        diags,
                    )?;
                }
                "file" => {
                    has_source = true;
                    if let Some(file_hint) = require_scalar_interp(
                        sv,
                        env,
                        &spath,
                        "invalid_secrets",
                        "`secrets.<name>.file` must be a file path string",
                        "Set `external: true` and upload the secret via `kirictl stack secret set <name> --from-stdin`.",
                        budget,
                        diags,
                    )? {
                        let quoted_file = shell_quote(&file_hint);
                        let quoted_name = shell_quote(sname);
                        diags.push(Diagnostic::warning(
                            spath,
                            "secret_file_upload_required",
                            format!("local secret file {file_hint:?} is not read from worker nodes"),
                            Some(format!(
                                "Upload this secret to the control plane before deploying: `kirictl stack secret set {quoted_name} --from-stdin < {quoted_file}`."
                            )),
                        ));
                    }
                }
                "environment" => {
                    has_source = true;
                    if let Some(var_hint) = require_scalar_interp(
                        sv,
                        env,
                        &spath,
                        "invalid_secrets",
                        "`secrets.<name>.environment` must be an environment variable name string",
                        "Set `external: true` and upload the secret via `kirictl stack secret set <name> --from-stdin`.",
                        budget,
                        diags,
                    )? {
                        if !is_valid_env_name(&var_hint) {
                            diags.push(Diagnostic::error(
                                spath,
                                "invalid_secrets",
                                format!(
                                    "`secrets.{sname}.environment` value {var_hint:?} is not a valid POSIX environment variable name"
                                ),
                                "Use a valid environment variable identifier such as `DB_PASSWORD`.",
                            ));
                        } else {
                            let quoted_name = shell_quote(sname);
                            diags.push(Diagnostic::warning(
                                spath,
                                "secret_env_upload_required",
                                format!(
                                    "secret sourced from host env `{var_hint}` must be stored in Kiri Stacks"
                                ),
                                Some(format!(
                                    "Store it once via `printf '%s' \"${{{var_hint}}}\" | kirictl stack secret set {quoted_name} --from-stdin`."
                                )),
                            ));
                        }
                    }
                }
                "name" => {
                    if require_scalar_interp(
                        sv,
                        env,
                        &spath,
                        "invalid_secrets",
                        "`secrets.<name>.name` must be a string",
                        "Use the secret key name or remove `name`.",
                        budget,
                        diags,
                    )?
                    .is_some()
                    {
                        diags.push(Diagnostic::info(
                            spath,
                            "secret_name_info",
                            format!(
                                "secret `{sname}` is referenced by its key name in Kiri Stacks"
                            ),
                            None,
                        ));
                    }
                }
                other => diags.push(Diagnostic::error(
                    spath,
                    "unknown_secret_key",
                    format!("unsupported top-level secret key {other:?}"),
                    "Declare Kiri Stacks secrets with `external: true`.",
                )),
            }
        }
        if external_val == Some(false) && !has_source {
            diags.push(Diagnostic::error(
                format!("secrets.{sname}.external"),
                "invalid_secrets",
                format!("secret `{sname}` sets `external: false` without `file` or `environment`"),
                "Set `external: true` and upload the secret via `kirictl stack secret set <name> --from-stdin`.",
            ));
        }
    }
    Ok(())
}

enum ServiceOutcome {
    Included(Box<ServiceSpec>),
    SkippedByProfile,
    Failed,
}

#[allow(clippy::too_many_arguments)]
fn translate_service(
    svc_name: &str,
    node: &Node,
    declared_volumes: &BTreeSet<String>,
    declared_secrets: &BTreeSet<String>,
    active_profiles: &BTreeSet<String>,
    env: &BTreeMap<String, String>,
    budget: &mut InterpBudget,
    diags: &mut DiagSink,
    secret_candidates: &mut Vec<SecretCandidate>,
    peer_refs: &mut Vec<(String, &'static str, String)>,
) -> Result<ServiceOutcome, ComposeError> {
    let base = format!("services.{svc_name}");
    let Some(map) = node.as_map() else {
        diags.push(Diagnostic::error(
            base,
            "invalid_service",
            "service definition must be a mapping",
            "Provide at least `image:` under this service.",
        ));
        return Ok(ServiceOutcome::Failed);
    };

    // Check `profiles:` first (matching Docker Compose: inactive profile services are skipped
    // without failing validation on their remaining keys; `*` matches every profile).
    if let Some(prof_node) = node.get("profiles") {
        let profiles_path = format!("{base}.profiles");
        let svc_profiles = parse_profiles(&profiles_path, prof_node, env, budget, diags)?;
        let wildcard_active = active_profiles.contains("*");
        if !svc_profiles.is_empty()
            && !wildcard_active
            && !svc_profiles.iter().any(|p| active_profiles.contains(p))
        {
            diags.push(Diagnostic::info(
                profiles_path,
                "service_skipped_by_profile",
                format!(
                    "service {svc_name:?} skipped because none of its profiles ({}) is active",
                    svc_profiles.join(", ")
                ),
                Some("Pass `--profile <name>` to include this service.".to_owned()),
            ));
            return Ok(ServiceOutcome::SkippedByProfile);
        }
    }

    let mut image: Option<String> = None;
    let mut saw_image_key = false;
    let mut entrypoint = Vec::new();
    let mut command = Vec::new();
    let mut svc_env = BTreeMap::new();
    let mut expose_set = BTreeSet::new();
    let mut secrets = Vec::new();
    let mut volumes = Vec::new();
    let mut tmpfs = Vec::new();
    let mut extra_hosts = Vec::new();
    let mut labels = BTreeMap::new();
    let mut scale_replicas: Option<u32> = None;
    let mut deploy_replicas: Option<u32> = None;
    let mut healthcheck: Option<HealthcheckSpec> = None;
    let mut gpu: Option<GpuRequirement> = None;
    let mut placement = PlacementSpec::default();
    let mut update = UpdatePolicy::default();
    let mut resources = ResourceSpec::default();
    let mut arch: Option<String> = None;
    let mut update_flags = UpdateSetFlags::default();
    let mut x_kiri_node: Option<&Node> = None;

    for (key, val) in map {
        let path = format!("{base}.{key}");
        match key.as_str() {
            "image" => {
                saw_image_key = true;
                image = require_scalar_interp(
                    val,
                    env,
                    &path,
                    "invalid_image",
                    "`image` must be a string image reference",
                    "Example: `image: ghcr.io/acme/api:1.4.2`.",
                    budget,
                    diags,
                )?;
            }
            "entrypoint" => parse_argv(&path, val, &mut entrypoint, env, budget, diags)?,
            "command" => parse_argv(&path, val, &mut command, env, budget, diags)?,
            "environment" => {
                parse_environment(
                    svc_name,
                    &path,
                    val,
                    &mut svc_env,
                    env,
                    budget,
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
            "expose" => parse_expose(&path, val, &mut expose_set, env, budget, diags)?,
            "ports" => parse_ports(&path, val, &mut expose_set, env, budget, diags)?,
            "volumes" => parse_service_volumes(
                &path,
                val,
                declared_volumes,
                &mut volumes,
                &mut tmpfs,
                env,
                budget,
                diags,
            )?,
            "tmpfs" => parse_tmpfs(&path, val, &mut tmpfs, env, budget, diags)?,
            "extra_hosts" => parse_extra_hosts(&path, val, &mut extra_hosts, env, budget, diags)?,
            "links" => {
                let mut targets = Vec::new();
                parse_links(&path, val, &mut targets, env, budget, diags)?;
                for (tpath, target) in targets {
                    peer_refs.push((tpath, "links", target));
                }
            }
            "profiles" => {}
            "secrets" => parse_service_secrets(
                &path,
                val,
                declared_secrets,
                &mut secrets,
                env,
                budget,
                diags,
            )?,
            "labels" => parse_labels(&path, val, &mut labels, env, budget, diags)?,
            "healthcheck" => {
                healthcheck = parse_compose_healthcheck(&path, val, env, budget, diags)?;
            }
            "deploy" => parse_deploy(
                &path,
                val,
                &mut deploy_replicas,
                &mut resources,
                &mut gpu,
                &mut placement,
                &mut update,
                &mut update_flags,
                &mut arch,
                env,
                budget,
                diags,
            )?,
            "scale" => {
                if let Some(n) = require_u32_interp(
                    val,
                    env,
                    &path,
                    "invalid_scale",
                    "`scale` must be a non-negative integer",
                    "Use `deploy.replicas: 2`.",
                    budget,
                    diags,
                )? {
                    scale_replicas = Some(n);
                    diags.push(Diagnostic::info(
                        path,
                        "deprecated_scale_key",
                        "mapped Compose `scale:` to `replicas`",
                        Some("Prefer `deploy.replicas` in new files.".to_owned()),
                    ));
                }
            }
            "platform" => {
                if let Some(s) = require_scalar_interp(
                    val,
                    env,
                    &path,
                    "unsupported_platform",
                    "`platform` must be a string such as `linux/amd64` or `linux/arm64`",
                    "Use `linux/amd64` or `linux/arm64`.",
                    budget,
                    diags,
                )? {
                    match parse_platform_arch(&s) {
                        Ok(a) => {
                            if let Some(existing) = arch.as_deref()
                                && existing != a
                            {
                                diags.push(Diagnostic::error(
                                    path,
                                    "conflicting_arch",
                                    format!(
                                        "`platform` ({a:?}) conflicts with `deploy.placement` arch ({existing:?})"
                                    ),
                                    "Keep `platform` and `node.platform.arch` consistent.",
                                ));
                            } else {
                                arch = Some(a);
                            }
                        }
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
                if let Some(s) = require_scalar_interp(
                    val,
                    env,
                    &path,
                    "invalid_duration",
                    "`stop_grace_period` must be a duration string",
                    "Use a duration such as `30s` or `0s`.",
                    budget,
                    diags,
                )? {
                    match parse_duration_secs(&s, true) {
                        Ok(d) => {
                            update.drain_timeout_secs = d;
                            update_flags.drain_timeout_secs = true;
                        }
                        Err(msg) => diags.push(Diagnostic::error(
                            path,
                            "invalid_duration",
                            msg,
                            "Use a duration such as `30s` or `0s`.",
                        )),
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
                if let Some(seq) = val.as_seq() {
                    for (idx, item) in seq.iter().enumerate() {
                        if let Some(s) =
                            scalar_interp_opt(item, env, &format!("{path}[{idx}]"), budget, diags)?
                        {
                            let trimmed = s.trim();
                            if !trimmed.is_empty() {
                                peer_refs.push((
                                    format!("{path}[{idx}]"),
                                    "depends_on",
                                    trimmed.to_owned(),
                                ));
                            }
                        }
                    }
                } else if let Some(dmap) = val.as_map() {
                    for (dep_name, _) in dmap {
                        if !dep_name.trim().is_empty() {
                            peer_refs.push((
                                format!("{path}.{dep_name}"),
                                "depends_on",
                                dep_name.trim().to_owned(),
                            ));
                        }
                    }
                }
                diags.push(Diagnostic::info(
                    path,
                    "depends_on_info",
                    "`depends_on` startup ordering is not enforced across distributed nodes",
                    Some(
                        "Configure readiness `healthcheck:` probes and retry connections on startup."
                            .to_owned(),
                    ),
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
                if let Some(is_priv) = require_bool_interp(
                    val,
                    env,
                    &path,
                    "unsupported_privileged",
                    "`privileged` must be a boolean (`false` only in Kiri Stacks)",
                    "Remove `privileged` or set `privileged: false`.",
                    budget,
                    diags,
                )? && is_priv
                {
                    diags.push(Diagnostic::error(
                        path,
                        "unsupported_privileged",
                        "`privileged: true` is forbidden in Kiri Stacks for host isolation",
                        "Remove `privileged` and request specific capabilities or hook-free GPUs instead.",
                    ));
                }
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
            "extends" | "external_links" => {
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

    if let (Some(s_rep), Some(d_rep)) = (scale_replicas, deploy_replicas)
        && s_rep != d_rep
    {
        diags.push(Diagnostic::error(
            format!("{base}.scale"),
            "conflicting_replicas",
            format!("service `scale: {s_rep}` conflicts with `deploy.replicas: {d_rep}`"),
            "Remove the deprecated `scale:` key and keep `deploy.replicas`.",
        ));
    }
    let replicas = deploy_replicas.or(scale_replicas).unwrap_or(1);

    let effective_image = match image {
        Some(img) => img,
        None => {
            if !saw_image_key {
                diags.push(Diagnostic::error(
                    format!("{base}.image"),
                    "missing_image",
                    format!("service {svc_name:?} is missing required `image:`"),
                    "Specify a registry image such as `image: ghcr.io/acme/app:1.0`.",
                ));
            }
            // Placeholder used only so Phase 1 invariant checks still audit this service's
            // volumes, domains, placement, etc. in `analyze_migration`; `spec` remains `None`
            // because an Error diagnostic has already been emitted above.
            "placeholder:latest".to_owned()
        }
    };

    let mut spec = ServiceSpec {
        image: effective_image,
        entrypoint,
        command,
        env: svc_env,
        expose: expose_set.into_iter().collect(),
        secrets,
        volumes,
        tmpfs,
        extra_hosts,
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
            &mut update_flags,
            env,
            budget,
            diags,
        )?;
    }

    // Automatically default writable-volume services to `stop-first` when the user did not
    // explicitly choose an update order, while still enforcing single-writer pin & replicas <= 1.
    if spec.has_writable_volume()
        && !update_flags.order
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

    Ok(ServiceOutcome::Included(Box::new(spec)))
}
