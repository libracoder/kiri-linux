use std::collections::BTreeMap;

use kiri_stacks_proto::{
    FailureAction, GpuRequirement, PlacementSpec, ResourceSpec, UpdateOrder, UpdatePolicy,
};

use crate::diagnostic::{ComposeError, Diagnostic};
use crate::parse_values::{
    ParsedConstraint, parse_cpu_millicores, parse_duration_secs, parse_gpu_vendor,
    parse_memory_mib, parse_placement_constraint, parse_placement_spread,
};
use crate::service_fields::scalar_interp;
use crate::yaml_util::Node;

#[allow(clippy::too_many_arguments)]
pub(crate) fn parse_deploy(
    path: &str,
    val: &Node,
    replicas: &mut u32,
    resources: &mut ResourceSpec,
    gpu: &mut Option<GpuRequirement>,
    placement: &mut PlacementSpec,
    update: &mut UpdatePolicy,
    explicit_update_order: &mut bool,
    arch: &mut Option<String>,
    env: &BTreeMap<String, String>,
    diags: &mut Vec<Diagnostic>,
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
                if let Some(s) = scalar_interp(v, env, &kpath)?
                    && let Ok(n) = s.trim().parse::<u32>()
                {
                    *replicas = n;
                } else {
                    diags.push(Diagnostic::error(
                        kpath,
                        "invalid_replicas",
                        "`deploy.replicas` must be a non-negative integer",
                        "Example: `replicas: 3`.",
                    ));
                }
            }
            "mode" => {
                if let Some(s) = scalar_interp(v, env, &kpath)? {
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
            "resources" => parse_deploy_resources(&kpath, v, resources, gpu, env, diags)?,
            "placement" => parse_deploy_placement(&kpath, v, placement, arch, env, diags)?,
            "update_config" => {
                parse_update_config(&kpath, v, update, explicit_update_order, env, diags)?
            }
            "rollback_config" | "restart_policy" => {
                diags.push(Diagnostic::info(
                    kpath,
                    "deploy_policy_managed",
                    format!("`deploy.{k}` is managed by Kiri Stacks automatic rollback and crash-loop backoff"),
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
    diags: &mut Vec<Diagnostic>,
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
    let mut has_reservations = false;
    for (k, v) in map {
        let kpath = format!("{path}.{k}");
        match k.as_str() {
            "reservations" => {
                has_reservations = true;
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
                            if let Some(s) = scalar_interp(rv, env, &rpath)? {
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
                            if let Some(s) = scalar_interp(rv, env, &rpath)? {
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
                        "devices" => parse_device_reservations(&rpath, rv, gpu, env, diags)?,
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
                diags.push(Diagnostic::warning(
                    kpath,
                    "resource_limits_warning",
                    "`deploy.resources.limits` is noted; Kiri Stacks schedules strictly on `reservations`",
                    Some("Set `deploy.resources.reservations.{cpus, memory}` to reserve capacity on worker nodes.".to_owned()),
                ));
            }
            other => diags.push(Diagnostic::error(
                kpath,
                "unknown_resources_key",
                format!("unknown `deploy.resources` key {other:?}"),
                "Supported keys are reservations and limits.",
            )),
        }
    }
    let _ = has_reservations;
    Ok(())
}

fn parse_device_reservations(
    path: &str,
    val: &Node,
    gpu: &mut Option<GpuRequirement>,
    env: &BTreeMap<String, String>,
    diags: &mut Vec<Diagnostic>,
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
        let mut count: u32 = 1;
        let mut has_gpu_cap = false;

        for (dk, dv) in dmap {
            let dpath = format!("{ipath}.{dk}");
            match dk.as_str() {
                "driver" => driver = scalar_interp(dv, env, &dpath)?,
                "count" => {
                    if let Some(s) = scalar_interp(dv, env, &dpath)? {
                        if s.trim().eq_ignore_ascii_case("all") {
                            diags.push(Diagnostic::error(
                                dpath,
                                "gpu_count_all_unsupported",
                                "`count: all` is rejected in Kiri Stacks for exclusive multi-node GPU scheduling",
                                "Use an explicit integer count such as `count: 1`.",
                            ));
                        } else if let Ok(n) = s.trim().parse::<u32>() {
                            count = n;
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
                        for cap in cseq {
                            if let Some(s) = scalar_interp(cap, env, &dpath)?
                                && s.trim().eq_ignore_ascii_case("gpu")
                            {
                                has_gpu_cap = true;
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
                    diags.push(Diagnostic::error(
                        dpath,
                        "gpu_device_ids_unsupported",
                        "hardcoded `device_ids` are not portable across nodes",
                        "Request GPUs by `count` (and optional `x-kiri.gpu.model` / `min_vram_mib`) so Kiri schedules hook-free CDI devices cleanly.",
                    ));
                }
                "options" => {}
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
    diags: &mut Vec<Diagnostic>,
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
                    let Some(s) = scalar_interp(item, env, &ipath)? else {
                        diags.push(Diagnostic::error(
                            ipath,
                            "invalid_placement",
                            "placement constraint must be a string",
                            "Example: `node.labels.gpu == true`.",
                        ));
                        continue;
                    };
                    match parse_placement_constraint(&s) {
                        Ok(ParsedConstraint::Node(n)) => placement.node = Some(n),
                        Ok(ParsedConstraint::Label(lk, lv)) => {
                            placement.labels.insert(lk, lv);
                        }
                        Ok(ParsedConstraint::Arch(a)) => *arch = Some(a),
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
                            if let Some(s) = scalar_interp(pv, env, &ppath)? {
                                match parse_placement_spread(&s) {
                                    Ok(sp) => placement.spread = Some(sp),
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
    explicit_update_order: &mut bool,
    env: &BTreeMap<String, String>,
    diags: &mut Vec<Diagnostic>,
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
                if let Some(n) = v.as_u32_strict() {
                    update.parallelism = n;
                } else {
                    diags.push(Diagnostic::error(
                        kpath,
                        "invalid_update_config",
                        "`parallelism` must be a positive integer",
                        "Example: `parallelism: 1`.",
                    ));
                }
            }
            "order" => {
                if let Some(s) = scalar_interp(v, env, &kpath)? {
                    match s.trim().to_ascii_lowercase().as_str() {
                        "start-first" => {
                            update.order = UpdateOrder::StartFirst;
                            *explicit_update_order = true;
                        }
                        "stop-first" => {
                            update.order = UpdateOrder::StopFirst;
                            *explicit_update_order = true;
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
                if let Some(s) = scalar_interp(v, env, &kpath)? {
                    if s.trim() == "0" || s.trim() == "0s" {
                        update.monitor_secs = 0;
                    } else {
                        match parse_duration_secs(&s) {
                            Ok(d) => update.monitor_secs = d,
                            Err(msg) => diags.push(Diagnostic::error(
                                kpath,
                                "invalid_duration",
                                msg,
                                "Use a duration like `30s`.",
                            )),
                        }
                    }
                }
            }
            "failure_action" => {
                if let Some(s) = scalar_interp(v, env, &kpath)? {
                    match s.trim().to_ascii_lowercase().as_str() {
                        "rollback" => update.failure_action = FailureAction::Rollback,
                        "pause" => update.failure_action = FailureAction::Pause,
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
                    format!("`update_config.{k}` is ignored; Kiri Stacks gates waves on readiness and `monitor`"),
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
