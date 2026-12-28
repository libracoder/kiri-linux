use std::collections::BTreeMap;

use kiri_stacks_proto::{
    FailureAction, GpuRequirement, PlacementSpec, ResourceSpec, UpdateOrder, UpdatePolicy,
};

use crate::diagnostic::{ComposeError, DiagSink, Diagnostic};
use crate::env::InterpBudget;
use crate::parse_values::{
    ParsedConstraint, parse_cpu_millicores, parse_duration_secs, parse_gpu_vendor,
    parse_memory_mib, parse_placement_constraint, parse_placement_spread,
};
use crate::service_fields::{require_scalar_interp, require_u32_interp};
use crate::yaml_util::Node;

/// Tracks which `UpdatePolicy` fields were explicitly set in standard Compose keys
/// (`deploy.update_config` or `stop_grace_period`) so conflicting `x-kiri.update` values are
/// reported instead of silently overwriting.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct UpdateSetFlags {
    pub(crate) order: bool,
    pub(crate) parallelism: bool,
    pub(crate) monitor_secs: bool,
    pub(crate) drain_timeout_secs: bool,
    pub(crate) failure_action: bool,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn parse_deploy(
    path: &str,
    val: &Node,
    deploy_replicas: &mut Option<u32>,
    resources: &mut ResourceSpec,
    gpu: &mut Option<GpuRequirement>,
    placement: &mut PlacementSpec,
    update: &mut UpdatePolicy,
    update_flags: &mut UpdateSetFlags,
    arch: &mut Option<String>,
    env: &BTreeMap<String, String>,
    budget: &mut InterpBudget,
    diags: &mut DiagSink,
) -> Result<(), ComposeError> {
    if matches!(val, Node::Null) {
        return Ok(());
    }
    let Some(map) = val.as_map() else {
        diags.push(Diagnostic::error(
            path,
            "invalid_deploy",
            "`deploy` must be a mapping",
            "Use keys such as replicas, resources, placement, and update_config.",
        ));
        return Ok(());
    };

    for (k, v) in map {
        let kpath = format!("{path}.{k}");
        match k.as_str() {
            "replicas" => {
                if let Some(n) = require_u32_interp(
                    v,
                    env,
                    &kpath,
                    "invalid_replicas",
                    "`deploy.replicas` must be a non-negative integer",
                    "Example: `replicas: 3`.",
                    budget,
                    diags,
                )? {
                    *deploy_replicas = Some(n);
                }
            }
            "mode" => {
                if let Some(s) = require_scalar_interp(
                    v,
                    env,
                    &kpath,
                    "invalid_deploy_mode",
                    "`deploy.mode` must be a string (`replicated`)",
                    "Use `mode: replicated`.",
                    budget,
                    diags,
                )? {
                    match s.trim().to_ascii_lowercase().as_str() {
                        "replicated" => {}
                        "global" => diags.push(Diagnostic::error(
                            kpath,
                            "unsupported_global_mode",
                            "`deploy.mode: global` is not supported in Phase 1",
                            "Use `deploy.replicas: <node_count>` with `x-kiri: { spread: node }`.",
                        )),
                        other => diags.push(Diagnostic::error(
                            kpath,
                            "invalid_deploy_mode",
                            format!("unsupported deploy mode {other:?}"),
                            "Use `replicated`.",
                        )),
                    }
                }
            }
            "resources" => parse_deploy_resources(&kpath, v, resources, gpu, env, budget, diags)?,
            "placement" => parse_deploy_placement(&kpath, v, placement, arch, env, budget, diags)?,
            "update_config" => {
                parse_update_config(&kpath, v, update, update_flags, env, budget, diags)?
            }
            "rollback_config" | "restart_policy" => {
                diags.push(Diagnostic::info(
                    kpath,
                    "deploy_policy_managed",
                    format!(
                        "`deploy.{k}` is managed by Kiri Stacks automatic rollback and crash-loop backoff"
                    ),
                    None,
                ));
            }
            "endpoint_mode" => {
                diags.push(Diagnostic::info(
                    kpath,
                    "endpoint_mode_info",
                    "Kiri Stacks uses Fleet mesh DNS and `kiri-edge` routing instead of Swarm VIP/DNSRR endpoint modes",
                    None,
                ));
            }
            "labels" => {
                diags.push(Diagnostic::info(
                    kpath,
                    "deploy_labels_info",
                    "move service labels to top-level `services.<name>.labels` if needed on containers",
                    None,
                ));
            }
            other => diags.push(Diagnostic::error(
                kpath,
                "unknown_deploy_key",
                format!("unsupported `deploy` key {other:?}"),
                "Supported `deploy` keys are replicas, mode, resources, placement, and update_config.",
            )),
        }
    }
    Ok(())
}

fn parse_deploy_resources(
    path: &str,
    val: &Node,
    resources: &mut ResourceSpec,
    gpu: &mut Option<GpuRequirement>,
    env: &BTreeMap<String, String>,
    budget: &mut InterpBudget,
    diags: &mut DiagSink,
) -> Result<(), ComposeError> {
    let Some(map) = val.as_map() else {
        diags.push(Diagnostic::error(
            path,
            "invalid_resources",
            "`deploy.resources` must be a mapping",
            "Use `reservations: { cpus: \"1.0\", memory: 512M }`.",
        ));
        return Ok(());
    };
    for (k, v) in map {
        let kpath = format!("{path}.{k}");
        match k.as_str() {
            "reservations" => {
                let Some(rmap) = v.as_map() else {
                    diags.push(Diagnostic::error(
                        kpath,
                        "invalid_resources",
                        "`reservations` must be a mapping",
                        "Supported keys are cpus, memory, and devices.",
                    ));
                    continue;
                };
                for (rk, rv) in rmap {
                    let rpath = format!("{kpath}.{rk}");
                    match rk.as_str() {
                        "cpus" => {
                            if let Some(s) = require_scalar_interp(
                                rv,
                                env,
                                &rpath,
                                "invalid_cpu",
                                "`reservations.cpus` must be a scalar CPU value",
                                "Example: `cpus: \"0.5\"` or `\"2\"`.",
                                budget,
                                diags,
                            )? {
                                match parse_cpu_millicores(&s) {
                                    Ok(m) => resources.cpu_millicores = Some(m),
                                    Err(msg) => diags.push(Diagnostic::error(
                                        rpath,
                                        "invalid_cpu",
                                        msg,
                                        "Example: `cpus: \"0.5\"` or `\"2\"`.",
                                    )),
                                }
                            }
                        }
                        "memory" => {
                            if let Some(s) = require_scalar_interp(
                                rv,
                                env,
                                &rpath,
                                "invalid_memory",
                                "`reservations.memory` must be a scalar memory size",
                                "Example: `memory: 512M` or `2G`.",
                                budget,
                                diags,
                            )? {
                                match parse_memory_mib(&s) {
                                    Ok(m) => resources.memory_mib = Some(m),
                                    Err(msg) => diags.push(Diagnostic::error(
                                        rpath,
                                        "invalid_memory",
                                        msg,
                                        "Example: `memory: 512M` or `2G`.",
                                    )),
                                }
                            }
                        }
                        "devices" => {
                            parse_device_reservations(&rpath, rv, gpu, env, budget, diags)?
                        }
                        "generic_resources" => diags.push(Diagnostic::error(
                            rpath,
                            "unsupported_generic_resources",
                            "Swarm `generic_resources` is not supported",
                            "For GPUs, use `reservations.devices` with `capabilities: [gpu]` or `x-kiri.gpu`.",
                        )),
                        other => diags.push(Diagnostic::error(
                            rpath,
                            "unknown_reservation_key",
                            format!("unknown `reservations` key {other:?}"),
                            "Supported keys are cpus, memory, and devices.",
                        )),
                    }
                }
            }
            "limits" => {
                let Some(lmap) = v.as_map() else {
                    diags.push(Diagnostic::error(
                        kpath,
                        "invalid_resources",
                        "`limits` must be a mapping",
                        "Supported keys are cpus and memory.",
                    ));
                    continue;
                };
                for (lk, lv) in lmap {
                    let lpath = format!("{kpath}.{lk}");
                    match lk.as_str() {
                        "cpus" => {
                            if let Some(s) = require_scalar_interp(
                                lv,
                                env,
                                &lpath,
                                "invalid_cpu",
                                "`limits.cpus` must be a scalar CPU value",
                                "Example: `cpus: \"2.0\"`.",
                                budget,
                                diags,
                            )? {
                                match parse_cpu_millicores(&s) {
                                    Ok(m) => resources.cpu_limit_millicores = Some(m),
                                    Err(msg) => diags.push(Diagnostic::error(
                                        lpath,
                                        "invalid_cpu",
                                        msg,
                                        "Example: `cpus: \"2.0\"`.",
                                    )),
                                }
                            }
                        }
                        "memory" => {
                            if let Some(s) = require_scalar_interp(
                                lv,
                                env,
                                &lpath,
                                "invalid_memory",
                                "`limits.memory` must be a scalar memory size",
                                "Example: `memory: 1G`.",
                                budget,
                                diags,
                            )? {
                                match parse_memory_mib(&s) {
                                    Ok(m) => resources.memory_limit_mib = Some(m),
                                    Err(msg) => diags.push(Diagnostic::error(
                                        lpath,
                                        "invalid_memory",
                                        msg,
                                        "Example: `memory: 1G`.",
                                    )),
                                }
                            }
                        }
                        "pids" => {
                            diags.push(Diagnostic::warning(
                                lpath,
                                "resource_limit_pids_ignored",
                                "`limits.pids` is ignored; Kiri enforces default worker PID limits",
                                None,
                            ));
                        }
                        other => diags.push(Diagnostic::error(
                            lpath,
                            "unknown_limit_key",
                            format!("unknown `limits` key {other:?}"),
                            "Supported keys are cpus and memory.",
                        )),
                    }
                }
            }
            other => diags.push(Diagnostic::error(
                kpath,
                "unknown_resources_key",
                format!("unknown `deploy.resources` key {other:?}"),
                "Supported keys are reservations and limits.",
            )),
        }
    }
    Ok(())
}

fn parse_device_reservations(
    path: &str,
    val: &Node,
    gpu: &mut Option<GpuRequirement>,
    env: &BTreeMap<String, String>,
    budget: &mut InterpBudget,
    diags: &mut DiagSink,
) -> Result<(), ComposeError> {
    let Some(seq) = val.as_seq() else {
        diags.push(Diagnostic::error(
            path,
            "invalid_devices",
            "`reservations.devices` must be a list",
            "Example: `devices: [{ driver: nvidia, count: 1, capabilities: [gpu] }]`.",
        ));
        return Ok(());
    };
    for (idx, item) in seq.iter().enumerate() {
        let ipath = format!("{path}[{idx}]");
        let Some(dmap) = item.as_map() else {
            diags.push(Diagnostic::error(
                ipath,
                "invalid_devices",
                "device reservation entry must be a mapping",
                "Example: `{ driver: nvidia, count: 1, capabilities: [gpu] }`.",
            ));
            continue;
        };
        let mut driver: Option<String> = None;
        let mut count: Option<u32> = None;
        let mut saw_count_key = false;
        let mut saw_device_ids = false;
        let mut has_gpu_cap = false;

        for (dk, dv) in dmap {
            let dpath = format!("{ipath}.{dk}");
            match dk.as_str() {
                "driver" => {
                    driver = require_scalar_interp(
                        dv,
                        env,
                        &dpath,
                        "invalid_gpu",
                        "`reservations.devices[].driver` must be a string",
                        "Set `driver: nvidia`, `amd`, or `intel`.",
                        budget,
                        diags,
                    )?;
                }
                "count" => {
                    saw_count_key = true;
                    if let Some(s) = require_scalar_interp(
                        dv,
                        env,
                        &dpath,
                        "invalid_gpu",
                        "`reservations.devices[].count` must be a positive integer",
                        "Specify a positive integer count such as `count: 1`.",
                        budget,
                        diags,
                    )? {
                        let trimmed = s.trim();
                        if trimmed.eq_ignore_ascii_case("all") || trimmed == "-1" {
                            diags.push(Diagnostic::error(
                                dpath,
                                "gpu_count_all_unsupported",
                                "`count: all` is rejected in Kiri Stacks for exclusive multi-node GPU scheduling",
                                "Use an explicit integer count such as `count: 1`.",
                            ));
                        } else if !trimmed.is_empty()
                            && trimmed.bytes().all(|b| b.is_ascii_digit())
                            && let Ok(n) = trimmed.parse::<u32>()
                            && n > 0
                        {
                            count = Some(n);
                        } else {
                            diags.push(Diagnostic::error(
                                dpath,
                                "invalid_gpu",
                                format!("invalid GPU count {s:?}"),
                                "Specify a positive integer count.",
                            ));
                        }
                    }
                }
                "capabilities" => {
                    if let Some(cseq) = dv.as_seq() {
                        for (cidx, cap) in cseq.iter().enumerate() {
                            let cpath = format!("{dpath}[{cidx}]");
                            if let Some(s) = require_scalar_interp(
                                cap,
                                env,
                                &cpath,
                                "invalid_devices",
                                "`capabilities` entries must be strings",
                                "Set `capabilities: [gpu]`.",
                                budget,
                                diags,
                            )? {
                                if s.trim().eq_ignore_ascii_case("gpu") {
                                    has_gpu_cap = true;
                                } else {
                                    diags.push(Diagnostic::error(
                                        cpath,
                                        "unsupported_device_capability",
                                        format!(
                                            "unsupported device capability {s:?}; Phase 1 only supports `gpu`"
                                        ),
                                        "Remove unsupported capabilities and keep `capabilities: [gpu]`.",
                                    ));
                                }
                            }
                        }
                    } else {
                        diags.push(Diagnostic::error(
                            dpath,
                            "invalid_devices",
                            "`capabilities` must be a list such as `[gpu]`",
                            "Set `capabilities: [gpu]`.",
                        ));
                    }
                }
                "device_ids" => {
                    saw_device_ids = true;
                    diags.push(Diagnostic::error(
                        dpath,
                        "gpu_device_ids_unsupported",
                        "hardcoded `device_ids` are not portable across nodes",
                        "Request GPUs by `count` (and optional `x-kiri.gpu.model` / `min_vram_mib`) so Kiri schedules hook-free CDI devices cleanly.",
                    ));
                }
                "options" => {
                    if matches!(dv, Node::Null)
                        || dv.as_map().is_some_and(|entries| entries.is_empty())
                    {
                        continue;
                    }
                    diags.push(Diagnostic::error(
                        dpath,
                        "unsupported_device_options",
                        "`reservations.devices[].options` is not supported in Phase 1 Kiri Stacks",
                        "Remove driver-specific `options` and request GPUs by `driver` and `count`.",
                    ));
                }
                other => diags.push(Diagnostic::error(
                    dpath,
                    "unknown_device_key",
                    format!("unknown device reservation key {other:?}"),
                    "Supported keys are driver, count, and capabilities.",
                )),
            }
        }

        if !has_gpu_cap {
            diags.push(Diagnostic::error(
                ipath,
                "unsupported_device_capability",
                "only GPU device reservations (`capabilities: [gpu]`) are supported in Phase 1",
                "Include `gpu` in `capabilities`.",
            ));
            continue;
        }
        if !saw_count_key && !saw_device_ids {
            diags.push(Diagnostic::error(
                ipath.clone(),
                "gpu_count_required",
                "omitting `count` requests all host GPUs in Docker Compose; Kiri Stacks requires an explicit GPU `count`",
                "Set an explicit integer count such as `count: 1`.",
            ));
            continue;
        }
        let Some(count) = count else {
            continue;
        };

        let vendor_str = driver.as_deref().unwrap_or("nvidia");
        match parse_gpu_vendor(vendor_str) {
            Ok(vendor) => {
                if gpu.is_some() {
                    diags.push(Diagnostic::error(
                        ipath,
                        "multiple_gpu_reservations",
                        "a service can declare at most one GPU reservation entry",
                        "Combine into one entry with `count: N`.",
                    ));
                } else {
                    *gpu = Some(GpuRequirement {
                        vendor,
                        model: None,
                        min_vram_mib: None,
                        count,
                    });
                }
            }
            Err(msg) => diags.push(Diagnostic::error(
                ipath,
                "invalid_gpu",
                msg,
                "Set `driver: nvidia`, `amd`, or `intel`.",
            )),
        }
    }
    Ok(())
}

fn parse_deploy_placement(
    path: &str,
    val: &Node,
    placement: &mut PlacementSpec,
    arch: &mut Option<String>,
    env: &BTreeMap<String, String>,
    budget: &mut InterpBudget,
    diags: &mut DiagSink,
) -> Result<(), ComposeError> {
    let Some(map) = val.as_map() else {
        diags.push(Diagnostic::error(
            path,
            "invalid_placement",
            "`deploy.placement` must be a mapping",
            "Use `constraints:` or `preferences:`.",
        ));
        return Ok(());
    };
    for (k, v) in map {
        let kpath = format!("{path}.{k}");
        match k.as_str() {
            "constraints" => {
                let Some(seq) = v.as_seq() else {
                    diags.push(Diagnostic::error(
                        kpath,
                        "invalid_placement",
                        "`constraints` must be a list of strings",
                        "Example: `constraints: [\"node.hostname == worker-1\"]`.",
                    ));
                    continue;
                };
                for (idx, item) in seq.iter().enumerate() {
                    let ipath = format!("{kpath}[{idx}]");
                    let Some(s) = require_scalar_interp(
                        item,
                        env,
                        &ipath,
                        "invalid_placement",
                        "placement constraint must be a string",
                        "Example: `node.labels.gpu == true`.",
                        budget,
                        diags,
                    )?
                    else {
                        continue;
                    };
                    match parse_placement_constraint(&s) {
                        Ok(ParsedConstraint::Node(n)) => {
                            if let Some(existing) = &placement.node
                                && existing != &n
                            {
                                diags.push(Diagnostic::error(
                                    ipath,
                                    "conflicting_placement_node",
                                    format!(
                                        "conflicting node constraints: {existing:?} and {n:?}"
                                    ),
                                    "Pin the service to a single machine ID.",
                                ));
                            } else {
                                placement.node = Some(n);
                            }
                        }
                        Ok(ParsedConstraint::Label(lk, lv)) => {
                            if let Some(existing) = placement.labels.get(&lk)
                                && existing != &lv
                            {
                                diags.push(Diagnostic::error(
                                    ipath,
                                    "conflicting_placement_label",
                                    format!(
                                        "conflicting constraints for label {lk:?}: {existing:?} and {lv:?}"
                                    ),
                                    "Specify one value per node label constraint.",
                                ));
                            } else {
                                placement.labels.insert(lk, lv);
                            }
                        }
                        Ok(ParsedConstraint::Arch(a)) => {
                            if let Some(existing) = arch.as_deref()
                                && existing != a
                            {
                                diags.push(Diagnostic::error(
                                    ipath,
                                    "conflicting_arch",
                                    format!(
                                        "conflicting architecture constraints: {existing:?} and {a:?}"
                                    ),
                                    "Keep `platform` and `node.platform.arch` consistent.",
                                ));
                            } else {
                                *arch = Some(a);
                            }
                        }
                        Err(msg) => diags.push(Diagnostic::error(
                            ipath,
                            "unsupported_constraint",
                            msg,
                            "Use `node.hostname == <id>`, `node.labels.<k> == <v>`, or `node.platform.arch == amd64|arm64`.",
                        )),
                    }
                }
            }
            "preferences" => {
                let Some(seq) = v.as_seq() else {
                    diags.push(Diagnostic::error(
                        kpath,
                        "invalid_placement",
                        "`preferences` must be a list",
                        "Example: `preferences: [{ spread: node.labels.zone }]`.",
                    ));
                    continue;
                };
                for (idx, item) in seq.iter().enumerate() {
                    let ipath = format!("{kpath}[{idx}]");
                    let Some(pmap) = item.as_map() else {
                        diags.push(Diagnostic::error(
                            ipath,
                            "invalid_placement",
                            "placement preference must be `{ spread: ... }`",
                            "Example: `{ spread: node.labels.zone }`.",
                        ));
                        continue;
                    };
                    for (pk, pv) in pmap {
                        let ppath = format!("{ipath}.{pk}");
                        if pk == "spread" {
                            if let Some(s) = require_scalar_interp(
                                pv,
                                env,
                                &ppath,
                                "invalid_spread",
                                "`preferences[].spread` must be a string",
                                "Use `node` or `node.labels.<key>`.",
                                budget,
                                diags,
                            )? {
                                match parse_placement_spread(&s) {
                                    Ok(sp) => {
                                        if let Some(existing) = &placement.spread
                                            && existing != &sp
                                        {
                                            diags.push(Diagnostic::error(
                                                ppath,
                                                "conflicting_spread",
                                                "conflicting placement spread preferences",
                                                "Declare a single spread strategy per service.",
                                            ));
                                        } else {
                                            placement.spread = Some(sp);
                                        }
                                    }
                                    Err(msg) => diags.push(Diagnostic::error(
                                        ppath,
                                        "invalid_spread",
                                        msg,
                                        "Use `node` or `node.labels.<key>`.",
                                    )),
                                }
                            }
                        } else {
                            diags.push(Diagnostic::error(
                                ppath,
                                "unknown_placement_preference",
                                format!("unsupported placement preference {pk:?}"),
                                "Only `spread` is supported.",
                            ));
                        }
                    }
                }
            }
            "max_replicas_per_node" => {
                diags.push(Diagnostic::warning(
                    kpath,
                    "max_replicas_per_node_warning",
                    "`max_replicas_per_node` is not enforced strictly in Phase 1; use `x-kiri.spread: node` for spreading",
                    None,
                ));
            }
            other => diags.push(Diagnostic::error(
                kpath,
                "unknown_placement_key",
                format!("unknown `deploy.placement` key {other:?}"),
                "Supported keys are constraints and preferences.",
            )),
        }
    }
    Ok(())
}

fn parse_update_config(
    path: &str,
    val: &Node,
    update: &mut UpdatePolicy,
    update_flags: &mut UpdateSetFlags,
    env: &BTreeMap<String, String>,
    budget: &mut InterpBudget,
    diags: &mut DiagSink,
) -> Result<(), ComposeError> {
    let Some(map) = val.as_map() else {
        diags.push(Diagnostic::error(
            path,
            "invalid_update_config",
            "`deploy.update_config` must be a mapping",
            "Supported keys are order, parallelism, monitor, and failure_action.",
        ));
        return Ok(());
    };
    for (k, v) in map {
        let kpath = format!("{path}.{k}");
        match k.as_str() {
            "parallelism" => {
                if let Some(n) = require_u32_interp(
                    v,
                    env,
                    &kpath,
                    "invalid_update_config",
                    "`parallelism` must be a positive integer",
                    "Example: `parallelism: 1`.",
                    budget,
                    diags,
                )? {
                    if n == 0 {
                        diags.push(Diagnostic::error(
                            kpath,
                            "invalid_update_config",
                            "`parallelism` must be greater than zero",
                            "Example: `parallelism: 1`.",
                        ));
                    } else {
                        update.parallelism = n;
                        update_flags.parallelism = true;
                    }
                }
            }
            "order" => {
                if let Some(s) = require_scalar_interp(
                    v,
                    env,
                    &kpath,
                    "invalid_update_config",
                    "`update_config.order` must be `start-first` or `stop-first`",
                    "Use `start-first` or `stop-first`.",
                    budget,
                    diags,
                )? {
                    match s.trim().to_ascii_lowercase().as_str() {
                        "start-first" => {
                            update.order = UpdateOrder::StartFirst;
                            update_flags.order = true;
                        }
                        "stop-first" => {
                            update.order = UpdateOrder::StopFirst;
                            update_flags.order = true;
                        }
                        other => diags.push(Diagnostic::error(
                            kpath,
                            "invalid_update_config",
                            format!("unsupported `order` {other:?}"),
                            "Use `start-first` or `stop-first`.",
                        )),
                    }
                }
            }
            "monitor" => {
                if let Some(s) = require_scalar_interp(
                    v,
                    env,
                    &kpath,
                    "invalid_duration",
                    "`update_config.monitor` must be a duration string",
                    "Use a duration like `30s` or `0s`.",
                    budget,
                    diags,
                )? {
                    match parse_duration_secs(&s, true) {
                        Ok(d) => {
                            update.monitor_secs = d;
                            update_flags.monitor_secs = true;
                        }
                        Err(msg) => diags.push(Diagnostic::error(
                            kpath,
                            "invalid_duration",
                            msg,
                            "Use a duration like `30s` or `0s`.",
                        )),
                    }
                }
            }
            "failure_action" => {
                if let Some(s) = require_scalar_interp(
                    v,
                    env,
                    &kpath,
                    "invalid_update_config",
                    "`update_config.failure_action` must be `rollback` or `pause`",
                    "Use `rollback` or `pause`.",
                    budget,
                    diags,
                )? {
                    match s.trim().to_ascii_lowercase().as_str() {
                        "rollback" => {
                            update.failure_action = FailureAction::Rollback;
                            update_flags.failure_action = true;
                        }
                        "pause" => {
                            update.failure_action = FailureAction::Pause;
                            update_flags.failure_action = true;
                        }
                        "continue" => diags.push(Diagnostic::error(
                            kpath,
                            "unsupported_failure_action",
                            "`failure_action: continue` is not supported for safe rollouts",
                            "Use `rollback` or `pause`.",
                        )),
                        other => diags.push(Diagnostic::error(
                            kpath,
                            "invalid_update_config",
                            format!("unsupported `failure_action` {other:?}"),
                            "Use `rollback` or `pause`.",
                        )),
                    }
                }
            }
            "delay" | "max_failure_ratio" => {
                diags.push(Diagnostic::info(
                    kpath,
                    "update_config_option_info",
                    format!(
                        "`update_config.{k}` is ignored; Kiri Stacks gates waves on readiness and `monitor`"
                    ),
                    None,
                ));
            }
            other => diags.push(Diagnostic::error(
                kpath,
                "unknown_update_config_key",
                format!("unknown `update_config` key {other:?}"),
                "Supported keys are order, parallelism, monitor, and failure_action.",
            )),
        }
    }
    Ok(())
}
