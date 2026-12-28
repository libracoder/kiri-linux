use std::collections::BTreeMap;

use kiri_stacks_proto::{
    ConcurrencyPolicy, DomainSpec, FailureAction, GpuRequirement, HealthProbe, HealthcheckSpec,
    ScaleBounds, ScheduleSpec, ServiceSpec, SpreadStrategy, TlsMode, UpdateOrder,
};

use crate::deploy::UpdateSetFlags;
use crate::diagnostic::{ComposeError, DiagSink, Diagnostic};
use crate::env::InterpBudget;
use crate::parse_values::{parse_duration_secs, parse_gpu_vendor, split_shell_words};
use crate::service_fields::{
    require_bool_interp, require_scalar_interp, require_u16_nonzero_interp, require_u32_interp,
    require_u64_interp, scalar_interp_opt,
};
use crate::yaml_util::Node;

#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_service_x_kiri(
    svc_name: &str,
    node: &Node,
    svc: &mut ServiceSpec,
    update_flags: &mut UpdateSetFlags,
    env: &BTreeMap<String, String>,
    budget: &mut InterpBudget,
    diags: &mut DiagSink,
) -> Result<(), ComposeError> {
    let base = format!("services.{svc_name}.x-kiri");
    let Some(map) = node.as_map() else {
        diags.push(Diagnostic::error(
            base,
            "invalid_x_kiri",
            "x-kiri must be a mapping",
            "Use keys such as domains, gpu, schedule, scale, spread, node, labels, healthcheck, or update under x-kiri.",
        ));
        return Ok(());
    };

    for (key, val) in map {
        let path = format!("{base}.{key}");
        match key.as_str() {
            "domains" => parse_domains(&path, val, &mut svc.domains, env, budget, diags)?,
            "gpu" => parse_x_kiri_gpu(&path, val, &mut svc.gpu, env, budget, diags)?,
            "schedule" => parse_schedule(&path, val, &mut svc.schedule, env, budget, diags)?,
            "scale" => parse_scale(&path, val, &mut svc.scale, env, budget, diags)?,
            "spread" => parse_spread(&path, val, &mut svc.placement.spread, env, budget, diags)?,
            "node" => {
                if let Some(s) = require_scalar_interp(
                    val,
                    env,
                    &path,
                    "invalid_x_kiri_node",
                    "x-kiri.node must be a string machine ID",
                    "Set x-kiri.node to a worker machine ID such as \"worker-1\".",
                    budget,
                    diags,
                )? {
                    if let Some(existing) = &svc.placement.node
                        && existing != &s
                    {
                        diags.push(Diagnostic::error(
                            path,
                            "conflicting_placement_node",
                            format!(
                                "`x-kiri.node` ({s:?}) conflicts with `deploy.placement` node constraint ({existing:?})"
                            ),
                            "Use the same node ID or remove the duplicate constraint.",
                        ));
                    } else {
                        svc.placement.node = Some(s);
                    }
                }
            }
            "labels" => {
                let Some(lmap) = val.as_map() else {
                    diags.push(Diagnostic::error(
                        path,
                        "invalid_x_kiri_labels",
                        "x-kiri.labels must be a key/value mapping",
                        "Provide node placement labels as `key: value` entries.",
                    ));
                    continue;
                };
                for (lk, lv) in lmap {
                    let lpath = format!("{path}.{lk}");
                    if let Some(v) = require_scalar_interp(
                        lv,
                        env,
                        &lpath,
                        "invalid_x_kiri_labels",
                        "placement label value must be a scalar",
                        "Provide a string or scalar label value.",
                        budget,
                        diags,
                    )? {
                        if let Some(existing) = svc.placement.labels.get(lk)
                            && existing != &v
                        {
                            diags.push(Diagnostic::error(
                                lpath,
                                "conflicting_placement_label",
                                format!(
                                    "`x-kiri.labels.{lk}` ({v:?}) conflicts with `deploy.placement` label ({existing:?})"
                                ),
                                "Keep placement label values consistent.",
                            ));
                        } else {
                            svc.placement.labels.insert(lk.clone(), v);
                        }
                    }
                }
            }
            "healthcheck" => {
                let had_hc = svc.healthcheck.is_some();
                if let Some(hc) = parse_x_kiri_healthcheck(&path, val, env, budget, diags)? {
                    if had_hc {
                        diags.push(Diagnostic::info(
                            path,
                            "healthcheck_overridden",
                            "x-kiri.healthcheck overrides the Compose healthcheck",
                            None,
                        ));
                    }
                    svc.healthcheck = Some(hc);
                }
            }
            "update" => parse_x_kiri_update(
                &path,
                val,
                &mut svc.update,
                update_flags,
                env,
                budget,
                diags,
            )?,
            other => {
                diags.push(Diagnostic::error(
                    path,
                    "unknown_x_kiri_key",
                    format!("unknown x-kiri key {other:?}"),
                    "Supported x-kiri keys are domains, gpu, schedule, scale, spread, node, labels, healthcheck, and update.",
                ));
            }
        }
    }
    Ok(())
}

fn parse_domains(
    path: &str,
    val: &Node,
    out: &mut Vec<DomainSpec>,
    env: &BTreeMap<String, String>,
    budget: &mut InterpBudget,
    diags: &mut DiagSink,
) -> Result<(), ComposeError> {
    let Some(seq) = val.as_seq() else {
        diags.push(Diagnostic::error(
            path,
            "invalid_domains",
            "x-kiri.domains must be a list of domain entries",
            "Use `domains: [\"api.example.com:8080\"]` or object entries `{ host, port, tls, proxy_protocol }`.",
        ));
        return Ok(());
    };

    for (idx, item) in seq.iter().enumerate() {
        let ipath = format!("{path}[{idx}]");
        if let Some(raw) = scalar_interp_opt(item, env, &ipath, budget, diags)? {
            let Some((host, port_str)) = raw.rsplit_once(':') else {
                diags.push(Diagnostic::error(
                    ipath,
                    "invalid_domain",
                    format!("short-form domain {raw:?} must be formatted as `host:port`"),
                    "Example: `api.example.com:8080`.",
                ));
                continue;
            };
            let trimmed_port = port_str.trim();
            let port =
                if !trimmed_port.is_empty() && trimmed_port.bytes().all(|b| b.is_ascii_digit()) {
                    trimmed_port.parse::<u16>().ok().filter(|p| *p > 0)
                } else {
                    None
                };
            let Some(port) = port else {
                diags.push(Diagnostic::error(
                    ipath,
                    "invalid_domain",
                    format!("invalid port in domain {raw:?}"),
                    "Provide a valid TCP port number (1..=65535).",
                ));
                continue;
            };
            out.push(DomainSpec {
                host: host.trim().to_owned(),
                port,
                tls: TlsMode::Auto,
                proxy_protocol: false,
            });
            continue;
        }

        let Some(dmap) = item.as_map() else {
            diags.push(Diagnostic::error(
                ipath,
                "invalid_domain",
                "domain entry must be a `host:port` string or a mapping",
                "Example: `{ host: api.example.com, port: 8080, tls: auto }`.",
            ));
            continue;
        };
        let mut host = None;
        let mut port = None;
        let mut tls = TlsMode::Auto;
        let mut proxy_protocol = false;
        let mut saw_host_key = false;
        let mut saw_port_key = false;

        for (dk, dv) in dmap {
            let dpath = format!("{ipath}.{dk}");
            match dk.as_str() {
                "host" => {
                    saw_host_key = true;
                    host = require_scalar_interp(
                        dv,
                        env,
                        &dpath,
                        "invalid_domain",
                        "domain `host` must be a hostname string",
                        "Example: `host: api.example.com`.",
                        budget,
                        diags,
                    )?;
                }
                "port" => {
                    saw_port_key = true;
                    port = require_u16_nonzero_interp(
                        dv,
                        env,
                        &dpath,
                        "invalid_domain",
                        "domain port must be an integer (1..=65535)",
                        "Set `port: 8080`.",
                        budget,
                        diags,
                    )?;
                }
                "tls" => {
                    if let Some(s) = require_scalar_interp(
                        dv,
                        env,
                        &dpath,
                        "invalid_domain",
                        "tls must be `auto` or `off`",
                        "Use `tls: auto` or `tls: off`.",
                        budget,
                        diags,
                    )? {
                        match s.trim().to_ascii_lowercase().as_str() {
                            "auto" | "true" => tls = TlsMode::Auto,
                            "off" | "false" => tls = TlsMode::Off,
                            other => diags.push(Diagnostic::error(
                                dpath,
                                "invalid_domain",
                                format!("unsupported tls mode {other:?}"),
                                "Use `auto` or `off`.",
                            )),
                        }
                    }
                }
                "proxy_protocol" => {
                    if let Some(b) = require_bool_interp(
                        dv,
                        env,
                        &dpath,
                        "invalid_domain",
                        "proxy_protocol must be a boolean",
                        "Set `proxy_protocol: true` or `false`.",
                        budget,
                        diags,
                    )? {
                        proxy_protocol = b;
                    }
                }
                other => {
                    diags.push(Diagnostic::error(
                        dpath,
                        "unknown_domain_key",
                        format!("unknown domain key {other:?}"),
                        "Supported domain keys are host, port, tls, and proxy_protocol.",
                    ));
                }
            }
        }
        match (host, port) {
            (Some(h), Some(p)) => out.push(DomainSpec {
                host: h,
                port: p,
                tls,
                proxy_protocol,
            }),
            _ if !saw_host_key || !saw_port_key => diags.push(Diagnostic::error(
                ipath,
                "invalid_domain",
                "domain object requires both `host` and `port`",
                "Example: `{ host: api.example.com, port: 8080 }`.",
            )),
            _ => {}
        }
    }
    Ok(())
}

fn parse_x_kiri_gpu(
    path: &str,
    val: &Node,
    out: &mut Option<GpuRequirement>,
    env: &BTreeMap<String, String>,
    budget: &mut InterpBudget,
    diags: &mut DiagSink,
) -> Result<(), ComposeError> {
    let Some(map) = val.as_map() else {
        diags.push(Diagnostic::error(
            path,
            "invalid_gpu",
            "x-kiri.gpu must be a mapping",
            "Example: `{ vendor: nvidia, count: 1, model: \"RTX 4090\", min_vram_mib: 16384 }`.",
        ));
        return Ok(());
    };
    let mut vendor = None;
    let mut model = None;
    let mut min_vram_mib = None;
    let mut count: Option<u32> = None;
    let mut saw_vendor_key = false;

    for (k, v) in map {
        let kpath = format!("{path}.{k}");
        match k.as_str() {
            "vendor" => {
                saw_vendor_key = true;
                if let Some(s) = require_scalar_interp(
                    v,
                    env,
                    &kpath,
                    "invalid_gpu",
                    "gpu vendor must be a string",
                    "Use nvidia, amd, or intel.",
                    budget,
                    diags,
                )? {
                    match parse_gpu_vendor(&s) {
                        Ok(gv) => vendor = Some(gv),
                        Err(msg) => {
                            diags.push(Diagnostic::error(
                                kpath,
                                "invalid_gpu",
                                msg,
                                "Use nvidia, amd, or intel.",
                            ));
                        }
                    }
                }
            }
            "model" => {
                model = require_scalar_interp(
                    v,
                    env,
                    &kpath,
                    "invalid_gpu",
                    "x-kiri.gpu.model must be a string",
                    "Example: `model: \"RTX 4090\"`.",
                    budget,
                    diags,
                )?;
            }
            "min_vram_mib" => {
                if let Some(n) = require_u64_interp(
                    v,
                    env,
                    &kpath,
                    "invalid_gpu",
                    "min_vram_mib must be a positive integer",
                    "Example: `min_vram_mib: 24576`.",
                    budget,
                    diags,
                )? {
                    if n == 0 {
                        diags.push(Diagnostic::error(
                            kpath,
                            "invalid_gpu",
                            "min_vram_mib must be greater than zero",
                            "Example: `min_vram_mib: 24576`.",
                        ));
                    } else {
                        min_vram_mib = Some(n);
                    }
                }
            }
            "count" => {
                if let Some(s) = require_scalar_interp(
                    v,
                    env,
                    &kpath,
                    "invalid_gpu",
                    "gpu count must be a positive integer",
                    "Example: `count: 1`.",
                    budget,
                    diags,
                )? {
                    let trimmed = s.trim();
                    if trimmed.eq_ignore_ascii_case("all") || trimmed == "-1" {
                        diags.push(Diagnostic::error(
                            kpath,
                            "gpu_count_all_unsupported",
                            "GPU count `all` is not allowed in multi-node stacks",
                            "Specify an explicit integer GPU count such as `count: 1` for exclusive scheduling.",
                        ));
                    } else if !trimmed.is_empty()
                        && trimmed.bytes().all(|b| b.is_ascii_digit())
                        && let Ok(n) = trimmed.parse::<u32>()
                        && n > 0
                    {
                        count = Some(n);
                    } else {
                        diags.push(Diagnostic::error(
                            kpath,
                            "invalid_gpu",
                            format!("invalid GPU count {s:?}"),
                            "Specify a positive integer GPU count.",
                        ));
                    }
                }
            }
            other => diags.push(Diagnostic::error(
                kpath,
                "unknown_gpu_key",
                format!("unknown x-kiri.gpu key {other:?}"),
                "Supported keys are vendor, model, min_vram_mib, and count.",
            )),
        }
    }

    // Merge cleanly with any existing `deploy.resources.reservations.devices` GPU reservation,
    // rejecting conflicts rather than silently changing vendor or quantity.
    if let Some(existing) = out.as_ref() {
        let mut had_conflict = false;
        if let Some(v) = vendor
            && v != existing.vendor
        {
            had_conflict = true;
            diags.push(Diagnostic::error(
                format!("{path}.vendor"),
                "conflicting_gpu_vendor",
                format!(
                    "`x-kiri.gpu.vendor` ({v:?}) conflicts with `deploy.resources.reservations.devices` driver ({:?})",
                    existing.vendor
                ),
                "Use the same GPU vendor in `deploy` and `x-kiri.gpu`.",
            ));
        }
        if let Some(c) = count
            && c != existing.count
        {
            had_conflict = true;
            diags.push(Diagnostic::error(
                format!("{path}.count"),
                "conflicting_gpu_count",
                format!(
                    "`x-kiri.gpu.count` ({c}) conflicts with `deploy.resources.reservations.devices` count ({})",
                    existing.count
                ),
                "Keep GPU count consistent between `deploy` and `x-kiri.gpu`, or omit `count` in `x-kiri.gpu` to inherit it.",
            ));
        }
        if had_conflict {
            return Ok(());
        }
        let merged_vendor = vendor.unwrap_or(existing.vendor);
        let merged_count = count.unwrap_or(existing.count);
        *out = Some(GpuRequirement {
            vendor: merged_vendor,
            model: model.or_else(|| existing.model.clone()),
            min_vram_mib: min_vram_mib.or(existing.min_vram_mib),
            count: merged_count,
        });
        return Ok(());
    }

    if let Some(v) = vendor {
        *out = Some(GpuRequirement {
            vendor: v,
            model,
            min_vram_mib,
            count: count.unwrap_or(1),
        });
    } else if !saw_vendor_key {
        diags.push(Diagnostic::error(
            path,
            "invalid_gpu",
            "x-kiri.gpu requires `vendor`",
            "Set `vendor: nvidia`, `amd`, or `intel`.",
        ));
    }
    Ok(())
}

fn parse_schedule(
    path: &str,
    val: &Node,
    out: &mut Option<ScheduleSpec>,
    env: &BTreeMap<String, String>,
    budget: &mut InterpBudget,
    diags: &mut DiagSink,
) -> Result<(), ComposeError> {
    if let Some(cron) = scalar_interp_opt(val, env, path, budget, diags)? {
        *out = Some(ScheduleSpec {
            cron,
            concurrency: ConcurrencyPolicy::Forbid,
        });
        return Ok(());
    }
    let Some(map) = val.as_map() else {
        diags.push(Diagnostic::error(
            path,
            "invalid_schedule",
            "x-kiri.schedule must be a 5-field cron string or `{ cron, concurrency }` mapping",
            "Example: `schedule: \"0 3 * * *\"`.",
        ));
        return Ok(());
    };
    let mut cron = None;
    let mut saw_cron_key = false;
    let mut concurrency = ConcurrencyPolicy::Forbid;
    for (k, v) in map {
        let kpath = format!("{path}.{k}");
        match k.as_str() {
            "cron" => {
                saw_cron_key = true;
                cron = require_scalar_interp(
                    v,
                    env,
                    &kpath,
                    "invalid_schedule",
                    "x-kiri.schedule.cron must be a 5-field cron string",
                    "Example: `cron: \"*/15 * * * *\"`.",
                    budget,
                    diags,
                )?;
            }
            "concurrency" => {
                if let Some(s) = require_scalar_interp(
                    v,
                    env,
                    &kpath,
                    "invalid_schedule",
                    "x-kiri.schedule.concurrency must be `forbid` or `replace`",
                    "Use `forbid` or `replace`.",
                    budget,
                    diags,
                )? {
                    match s.trim().to_ascii_lowercase().as_str() {
                        "forbid" => concurrency = ConcurrencyPolicy::Forbid,
                        "replace" => concurrency = ConcurrencyPolicy::Replace,
                        other => diags.push(Diagnostic::error(
                            kpath,
                            "invalid_schedule",
                            format!("unsupported schedule concurrency {other:?}"),
                            "Use `forbid` or `replace`.",
                        )),
                    }
                }
            }
            other => diags.push(Diagnostic::error(
                kpath,
                "unknown_schedule_key",
                format!("unknown x-kiri.schedule key {other:?}"),
                "Supported keys are cron and concurrency.",
            )),
        }
    }
    if let Some(c) = cron {
        *out = Some(ScheduleSpec {
            cron: c,
            concurrency,
        });
    } else if !saw_cron_key {
        diags.push(Diagnostic::error(
            path,
            "invalid_schedule",
            "x-kiri.schedule mapping requires `cron`",
            "Example: `{ cron: \"*/15 * * * *\", concurrency: forbid }`.",
        ));
    }
    Ok(())
}

fn parse_scale(
    path: &str,
    val: &Node,
    out: &mut Option<ScaleBounds>,
    env: &BTreeMap<String, String>,
    budget: &mut InterpBudget,
    diags: &mut DiagSink,
) -> Result<(), ComposeError> {
    let Some(map) = val.as_map() else {
        diags.push(Diagnostic::error(
            path,
            "invalid_scale",
            "x-kiri.scale must be a mapping with `min` and `max`",
            "Example: `{ min: 1, max: 10 }`.",
        ));
        return Ok(());
    };
    let mut min = None;
    let mut max = None;
    let mut saw_min_key = false;
    let mut saw_max_key = false;
    for (k, v) in map {
        let kpath = format!("{path}.{k}");
        match k.as_str() {
            "min" => {
                saw_min_key = true;
                min = require_u32_interp(
                    v,
                    env,
                    &kpath,
                    "invalid_scale",
                    "x-kiri.scale.min must be a positive integer",
                    "Example: `min: 1`.",
                    budget,
                    diags,
                )?;
            }
            "max" => {
                saw_max_key = true;
                max = require_u32_interp(
                    v,
                    env,
                    &kpath,
                    "invalid_scale",
                    "x-kiri.scale.max must be a positive integer",
                    "Example: `max: 10`.",
                    budget,
                    diags,
                )?;
            }
            other => diags.push(Diagnostic::error(
                kpath,
                "unknown_scale_key",
                format!("unknown x-kiri.scale key {other:?}"),
                "Supported keys are min and max.",
            )),
        }
    }
    match (min, max) {
        (Some(mn), Some(mx)) => *out = Some(ScaleBounds { min: mn, max: mx }),
        _ if !saw_min_key || !saw_max_key => diags.push(Diagnostic::error(
            path,
            "invalid_scale",
            "x-kiri.scale requires integer `min` and `max`",
            "Example: `{ min: 1, max: 10 }`.",
        )),
        _ => {}
    }
    Ok(())
}

fn parse_spread(
    path: &str,
    val: &Node,
    out: &mut Option<SpreadStrategy>,
    env: &BTreeMap<String, String>,
    budget: &mut InterpBudget,
    diags: &mut DiagSink,
) -> Result<(), ComposeError> {
    let parsed = if let Some(s) = scalar_interp_opt(val, env, path, budget, diags)? {
        if s.trim().eq_ignore_ascii_case("node") {
            Some(SpreadStrategy::Node)
        } else {
            diags.push(Diagnostic::error(
                path,
                "invalid_spread",
                format!("unsupported x-kiri.spread value {s:?}"),
                "Use `node` or `{ by: label, key: zone }`.",
            ));
            None
        }
    } else if let Some(map) = val.as_map() {
        let mut by = None;
        let mut key = None;
        let mut saw_by_key = false;
        let mut saw_key_key = false;
        for (k, v) in map {
            let kpath = format!("{path}.{k}");
            match k.as_str() {
                "by" => {
                    saw_by_key = true;
                    by = require_scalar_interp(
                        v,
                        env,
                        &kpath,
                        "invalid_spread",
                        "x-kiri.spread.by must be `node` or `label`",
                        "Use `by: node` or `by: label`.",
                        budget,
                        diags,
                    )?;
                }
                "key" => {
                    saw_key_key = true;
                    key = require_scalar_interp(
                        v,
                        env,
                        &kpath,
                        "invalid_spread",
                        "x-kiri.spread.key must be a label key string",
                        "Example: `key: zone`.",
                        budget,
                        diags,
                    )?;
                }
                other => diags.push(Diagnostic::error(
                    kpath,
                    "unknown_spread_key",
                    format!("unknown x-kiri.spread key {other:?}"),
                    "Supported keys are by and key.",
                )),
            }
        }
        match by
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            Some("node") => {
                if saw_key_key {
                    diags.push(Diagnostic::error(
                        format!("{path}.key"),
                        "invalid_spread",
                        "spread `by: node` does not accept `key`",
                        "Remove `key` or switch to `by: label`.",
                    ));
                    None
                } else {
                    Some(SpreadStrategy::Node)
                }
            }
            Some("label") => {
                if let Some(k) = key {
                    Some(SpreadStrategy::Label { key: k })
                } else {
                    if !saw_key_key {
                        diags.push(Diagnostic::error(
                            path,
                            "invalid_spread",
                            "spread `by: label` requires `key`",
                            "Example: `{ by: label, key: zone }`.",
                        ));
                    }
                    None
                }
            }
            Some(other) => {
                diags.push(Diagnostic::error(
                    path,
                    "invalid_spread",
                    format!("unsupported x-kiri.spread `by: {other}`"),
                    "Example: `{ by: label, key: zone }`.",
                ));
                None
            }
            None => {
                if !saw_by_key {
                    diags.push(Diagnostic::error(
                        path,
                        "invalid_spread",
                        "x-kiri.spread requires `by: node` or `by: label`",
                        "Example: `{ by: label, key: zone }`.",
                    ));
                }
                None
            }
        }
    } else {
        diags.push(Diagnostic::error(
            path,
            "invalid_spread",
            "x-kiri.spread must be `node` or `{ by: label, key: <label> }`",
            "Example: `spread: node`.",
        ));
        None
    };

    if let Some(sp) = parsed {
        if let Some(existing) = out.as_ref()
            && existing != &sp
        {
            diags.push(Diagnostic::error(
                path,
                "conflicting_spread",
                "`x-kiri.spread` conflicts with `deploy.placement.preferences` spread",
                "Keep the spread strategy consistent or specify it in only one place.",
            ));
        } else {
            *out = Some(sp);
        }
    }
    Ok(())
}

fn parse_x_kiri_healthcheck(
    path: &str,
    val: &Node,
    env: &BTreeMap<String, String>,
    budget: &mut InterpBudget,
    diags: &mut DiagSink,
) -> Result<Option<HealthcheckSpec>, ComposeError> {
    let Some(map) = val.as_map() else {
        diags.push(Diagnostic::error(
            path,
            "invalid_healthcheck",
            "x-kiri.healthcheck must be a mapping",
            "Example: `{ http: { path: /healthz, port: 8080 }, interval: 5s }`.",
        ));
        return Ok(None);
    };

    let mut probe = None;
    let mut saw_probe_error = false;
    let mut interval_secs = 5u32;
    let mut timeout_secs = 2u32;
    let mut retries = 3u32;
    let mut start_period_secs = 0u32;
    let mut saw_interval = false;
    let mut saw_timeout = false;
    let mut saw_start_period = false;

    for (k, v) in map {
        let kpath = format!("{path}.{k}");
        match k.as_str() {
            "http" => {
                if probe.is_some() {
                    diags.push(Diagnostic::error(
                        kpath,
                        "invalid_healthcheck",
                        "healthcheck must declare only one probe (http, tcp, or exec)",
                        "Keep only one probe variant.",
                    ));
                    continue;
                }
                let Some(hmap) = v.as_map() else {
                    saw_probe_error = true;
                    diags.push(Diagnostic::error(
                        kpath,
                        "invalid_healthcheck",
                        "http healthcheck must be `{ path, port }`",
                        "Example: `http: { path: /healthz, port: 8080 }`.",
                    ));
                    continue;
                };
                let mut hpath = None;
                let mut hport = None;
                let mut saw_path_key = false;
                let mut saw_port_key = false;
                for (hk, hv) in hmap {
                    let hkpath = format!("{kpath}.{hk}");
                    match hk.as_str() {
                        "path" => {
                            saw_path_key = true;
                            hpath = require_scalar_interp(
                                hv,
                                env,
                                &hkpath,
                                "invalid_healthcheck",
                                "http probe `path` must be a string",
                                "Example: `path: /healthz`.",
                                budget,
                                diags,
                            )?;
                        }
                        "port" => {
                            saw_port_key = true;
                            hport = require_u16_nonzero_interp(
                                hv,
                                env,
                                &hkpath,
                                "invalid_healthcheck",
                                "http probe `port` must be an integer (1..=65535)",
                                "Example: `port: 8080`.",
                                budget,
                                diags,
                            )?;
                        }
                        other => diags.push(Diagnostic::error(
                            hkpath,
                            "unknown_healthcheck_key",
                            format!("unknown http probe key {other:?}"),
                            "Supported keys are path and port.",
                        )),
                    }
                }
                match (hpath, hport) {
                    (Some(p), Some(port)) => probe = Some(HealthProbe::Http { path: p, port }),
                    _ => {
                        saw_probe_error = true;
                        if !saw_path_key || !saw_port_key {
                            diags.push(Diagnostic::error(
                                kpath,
                                "invalid_healthcheck",
                                "http probe requires `path` and `port`",
                                "Example: `{ path: /healthz, port: 8080 }`.",
                            ));
                        }
                    }
                }
            }
            "tcp" => {
                if probe.is_some() {
                    diags.push(Diagnostic::error(
                        kpath,
                        "invalid_healthcheck",
                        "healthcheck must declare only one probe (http, tcp, or exec)",
                        "Keep only one probe variant.",
                    ));
                    continue;
                }
                let port = if let Some(s) = scalar_interp_opt(v, env, &kpath, budget, diags)? {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
                        trimmed.parse::<u16>().ok().filter(|p| *p > 0)
                    } else {
                        None
                    }
                } else if let Some(tmap) = v.as_map() {
                    let mut p = None;
                    let mut saw_port_key = false;
                    for (tk, tv) in tmap {
                        let tkpath = format!("{kpath}.{tk}");
                        match tk.as_str() {
                            "port" => {
                                saw_port_key = true;
                                p = require_u16_nonzero_interp(
                                    tv,
                                    env,
                                    &tkpath,
                                    "invalid_healthcheck",
                                    "tcp probe `port` must be an integer (1..=65535)",
                                    "Example: `port: 5432`.",
                                    budget,
                                    diags,
                                )?;
                            }
                            other => diags.push(Diagnostic::error(
                                tkpath,
                                "unknown_healthcheck_key",
                                format!("unknown tcp probe key {other:?}"),
                                "Supported key is port.",
                            )),
                        }
                    }
                    if p.is_none() && saw_port_key {
                        saw_probe_error = true;
                        continue;
                    }
                    p
                } else {
                    None
                };
                if let Some(port) = port {
                    probe = Some(HealthProbe::Tcp { port });
                } else {
                    saw_probe_error = true;
                    diags.push(Diagnostic::error(
                        kpath,
                        "invalid_healthcheck",
                        "tcp probe requires a valid port (1..=65535)",
                        "Example: `tcp: { port: 5432 }`.",
                    ));
                }
            }
            "exec" => {
                if probe.is_some() {
                    diags.push(Diagnostic::error(
                        kpath,
                        "invalid_healthcheck",
                        "healthcheck must declare only one probe (http, tcp, or exec)",
                        "Keep only one probe variant.",
                    ));
                    continue;
                }
                if let Some(seq) = v.as_seq() {
                    let mut cmd = Vec::with_capacity(seq.len());
                    for (idx, item) in seq.iter().enumerate() {
                        let ipath = format!("{kpath}[{idx}]");
                        if let Some(s) = scalar_interp_opt(item, env, &ipath, budget, diags)? {
                            cmd.push(s);
                        } else {
                            saw_probe_error = true;
                            diags.push(Diagnostic::error(
                                ipath,
                                "invalid_healthcheck",
                                "exec command elements must be strings",
                                "Provide a string array such as `[\"pg_isready\"]`.",
                            ));
                        }
                    }
                    probe = Some(HealthProbe::Exec { command: cmd });
                } else if let Some(s) = scalar_interp_opt(v, env, &kpath, budget, diags)? {
                    match split_shell_words(&s) {
                        Ok(cmd) => probe = Some(HealthProbe::Exec { command: cmd }),
                        Err(msg) => {
                            saw_probe_error = true;
                            diags.push(Diagnostic::error(
                                kpath,
                                "invalid_healthcheck",
                                msg,
                                "Use an array of arguments.",
                            ));
                        }
                    }
                } else {
                    saw_probe_error = true;
                    diags.push(Diagnostic::error(
                        kpath,
                        "invalid_healthcheck",
                        "exec probe must be a string or list of strings",
                        "Example: `exec: [\"pg_isready\", \"-U\", \"postgres\"]`.",
                    ));
                }
            }
            "interval" | "interval_secs" => {
                if saw_interval {
                    diags.push(Diagnostic::error(
                        kpath,
                        "conflicting_duplicate_key",
                        "cannot specify both `interval` and `interval_secs` on `x-kiri.healthcheck`",
                        "Keep only one spelling (prefer `interval`).",
                    ));
                    continue;
                }
                saw_interval = true;
                if let Some(s) = require_scalar_interp(
                    v,
                    env,
                    &kpath,
                    "invalid_duration",
                    "`x-kiri.healthcheck.interval` must be a duration string or integer seconds",
                    "Use a duration like `5s`.",
                    budget,
                    diags,
                )? {
                    match parse_duration_secs(&s, false) {
                        Ok(d) => interval_secs = d,
                        Err(msg) => diags.push(Diagnostic::error(
                            kpath,
                            "invalid_duration",
                            msg,
                            "Use a duration like `5s`.",
                        )),
                    }
                }
            }
            "timeout" | "timeout_secs" => {
                if saw_timeout {
                    diags.push(Diagnostic::error(
                        kpath,
                        "conflicting_duplicate_key",
                        "cannot specify both `timeout` and `timeout_secs` on `x-kiri.healthcheck`",
                        "Keep only one spelling (prefer `timeout`).",
                    ));
                    continue;
                }
                saw_timeout = true;
                if let Some(s) = require_scalar_interp(
                    v,
                    env,
                    &kpath,
                    "invalid_duration",
                    "`x-kiri.healthcheck.timeout` must be a duration string or integer seconds",
                    "Use a duration like `2s`.",
                    budget,
                    diags,
                )? {
                    match parse_duration_secs(&s, false) {
                        Ok(d) => timeout_secs = d,
                        Err(msg) => diags.push(Diagnostic::error(
                            kpath,
                            "invalid_duration",
                            msg,
                            "Use a duration like `2s`.",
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
                    "retries must be a positive integer",
                    "Example: `retries: 3`.",
                    budget,
                    diags,
                )? {
                    if r == 0 {
                        diags.push(Diagnostic::error(
                            kpath,
                            "invalid_healthcheck",
                            "retries must be greater than zero",
                            "Example: `retries: 3`.",
                        ));
                    } else {
                        retries = r;
                    }
                }
            }
            "start_period" | "start_period_secs" => {
                if saw_start_period {
                    diags.push(Diagnostic::error(
                        kpath,
                        "conflicting_duplicate_key",
                        "cannot specify both `start_period` and `start_period_secs` on `x-kiri.healthcheck`",
                        "Keep only one spelling (prefer `start_period`).",
                    ));
                    continue;
                }
                saw_start_period = true;
                if let Some(s) = require_scalar_interp(
                    v,
                    env,
                    &kpath,
                    "invalid_duration",
                    "`x-kiri.healthcheck.start_period` must be a duration string or integer seconds",
                    "Use a duration like `10s` or `0s`.",
                    budget,
                    diags,
                )? {
                    match parse_duration_secs(&s, true) {
                        Ok(d) => start_period_secs = d,
                        Err(msg) => diags.push(Diagnostic::error(
                            kpath,
                            "invalid_duration",
                            msg,
                            "Use a duration like `10s` or `0s`.",
                        )),
                    }
                }
            }
            other => diags.push(Diagnostic::error(
                kpath,
                "unknown_healthcheck_key",
                format!("unknown x-kiri.healthcheck key {other:?}"),
                "Supported keys are http, tcp, exec, interval, timeout, retries, and start_period.",
            )),
        }
    }

    let Some(probe) = probe else {
        if !saw_probe_error {
            diags.push(Diagnostic::error(
                path,
                "invalid_healthcheck",
                "x-kiri.healthcheck requires one of `http`, `tcp`, or `exec`",
                "Example: `{ http: { path: /healthz, port: 8080 } }`.",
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

fn parse_x_kiri_update(
    path: &str,
    val: &Node,
    out: &mut kiri_stacks_proto::UpdatePolicy,
    update_flags: &mut UpdateSetFlags,
    env: &BTreeMap<String, String>,
    budget: &mut InterpBudget,
    diags: &mut DiagSink,
) -> Result<(), ComposeError> {
    let Some(map) = val.as_map() else {
        diags.push(Diagnostic::error(
            path,
            "invalid_update",
            "x-kiri.update must be a mapping",
            "Supported keys are order, parallelism, monitor_secs, drain_timeout_secs, and failure_action.",
        ));
        return Ok(());
    };
    let mut saw_monitor = false;
    let mut saw_drain = false;
    for (k, v) in map {
        let kpath = format!("{path}.{k}");
        match k.as_str() {
            "order" => {
                if let Some(s) = require_scalar_interp(
                    v,
                    env,
                    &kpath,
                    "invalid_update",
                    "x-kiri.update.order must be `start-first` or `stop-first`",
                    "Use `start-first` or `stop-first`.",
                    budget,
                    diags,
                )? {
                    let parsed = match s.trim().to_ascii_lowercase().as_str() {
                        "start-first" => Some(UpdateOrder::StartFirst),
                        "stop-first" => Some(UpdateOrder::StopFirst),
                        other => {
                            diags.push(Diagnostic::error(
                                kpath.clone(),
                                "invalid_update",
                                format!("unsupported update order {other:?}"),
                                "Use `start-first` or `stop-first`.",
                            ));
                            None
                        }
                    };
                    if let Some(ord) = parsed {
                        if update_flags.order && out.order != ord {
                            diags.push(Diagnostic::error(
                                kpath,
                                "conflicting_update_config",
                                "`x-kiri.update.order` conflicts with `deploy.update_config.order`",
                                "Set `order` consistently or configure it in only one place.",
                            ));
                        } else {
                            out.order = ord;
                            update_flags.order = true;
                        }
                    }
                }
            }
            "parallelism" => {
                if let Some(n) = require_u32_interp(
                    v,
                    env,
                    &kpath,
                    "invalid_update",
                    "parallelism must be a positive integer",
                    "Example: `parallelism: 1`.",
                    budget,
                    diags,
                )? {
                    if n == 0 {
                        diags.push(Diagnostic::error(
                            kpath,
                            "invalid_update",
                            "parallelism must be greater than zero",
                            "Example: `parallelism: 1`.",
                        ));
                    } else if update_flags.parallelism && out.parallelism != n {
                        diags.push(Diagnostic::error(
                            kpath,
                            "conflicting_update_config",
                            format!(
                                "`x-kiri.update.parallelism` ({n}) conflicts with `deploy.update_config.parallelism` ({})",
                                out.parallelism
                            ),
                            "Set `parallelism` consistently or configure it in only one place.",
                        ));
                    } else {
                        out.parallelism = n;
                        update_flags.parallelism = true;
                    }
                }
            }
            "monitor" | "monitor_secs" => {
                if saw_monitor {
                    diags.push(Diagnostic::error(
                        kpath,
                        "conflicting_duplicate_key",
                        "cannot specify both `monitor` and `monitor_secs` on `x-kiri.update`",
                        "Keep only one spelling.",
                    ));
                    continue;
                }
                saw_monitor = true;
                if let Some(s) = require_scalar_interp(
                    v,
                    env,
                    &kpath,
                    "invalid_duration",
                    "x-kiri.update.monitor must be a duration string or integer seconds",
                    "Use a duration like `30s` or `0s`.",
                    budget,
                    diags,
                )? {
                    match parse_duration_secs(&s, true) {
                        Ok(d) => {
                            if update_flags.monitor_secs && out.monitor_secs != d {
                                diags.push(Diagnostic::error(
                                    kpath,
                                    "conflicting_update_config",
                                    format!(
                                        "`x-kiri.update.{k}` ({d}s) conflicts with `deploy.update_config.monitor` ({}s)",
                                        out.monitor_secs
                                    ),
                                    "Set `monitor` consistently or configure it in only one place.",
                                ));
                            } else {
                                out.monitor_secs = d;
                                update_flags.monitor_secs = true;
                            }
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
            "drain_timeout" | "drain_timeout_secs" => {
                if saw_drain {
                    diags.push(Diagnostic::error(
                        kpath,
                        "conflicting_duplicate_key",
                        "cannot specify both `drain_timeout` and `drain_timeout_secs` on `x-kiri.update`",
                        "Keep only one spelling.",
                    ));
                    continue;
                }
                saw_drain = true;
                if let Some(s) = require_scalar_interp(
                    v,
                    env,
                    &kpath,
                    "invalid_duration",
                    "x-kiri.update.drain_timeout must be a duration string or integer seconds",
                    "Use a duration like `30s` or `0s`.",
                    budget,
                    diags,
                )? {
                    match parse_duration_secs(&s, true) {
                        Ok(d) => {
                            if update_flags.drain_timeout_secs && out.drain_timeout_secs != d {
                                diags.push(Diagnostic::error(
                                    kpath,
                                    "conflicting_update_config",
                                    format!(
                                        "`x-kiri.update.{k}` ({d}s) conflicts with `stop_grace_period` ({}s)",
                                        out.drain_timeout_secs
                                    ),
                                    "Keep `stop_grace_period` and `x-kiri.update.drain_timeout` consistent.",
                                ));
                            } else {
                                out.drain_timeout_secs = d;
                                update_flags.drain_timeout_secs = true;
                            }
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
                    "invalid_update",
                    "x-kiri.update.failure_action must be `rollback` or `pause`",
                    "Use `rollback` or `pause`.",
                    budget,
                    diags,
                )? {
                    let parsed = match s.trim().to_ascii_lowercase().as_str() {
                        "rollback" => Some(FailureAction::Rollback),
                        "pause" => Some(FailureAction::Pause),
                        other => {
                            diags.push(Diagnostic::error(
                                kpath.clone(),
                                "invalid_update",
                                format!("unsupported failure_action {other:?}"),
                                "Use `rollback` or `pause`.",
                            ));
                            None
                        }
                    };
                    if let Some(act) = parsed {
                        if update_flags.failure_action && out.failure_action != act {
                            diags.push(Diagnostic::error(
                                kpath,
                                "conflicting_update_config",
                                "`x-kiri.update.failure_action` conflicts with `deploy.update_config.failure_action`",
                                "Set `failure_action` consistently or configure it in only one place.",
                            ));
                        } else {
                            out.failure_action = act;
                            update_flags.failure_action = true;
                        }
                    }
                }
            }
            other => diags.push(Diagnostic::error(
                kpath,
                "unknown_update_key",
                format!("unknown x-kiri.update key {other:?}"),
                "Supported keys are order, parallelism, monitor_secs, drain_timeout_secs, and failure_action.",
            )),
        }
    }
    Ok(())
}
