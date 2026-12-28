use std::collections::BTreeMap;

use kiri_stacks_proto::{
    ConcurrencyPolicy, DomainSpec, FailureAction, GpuRequirement, HealthProbe, HealthcheckSpec,
    ScaleBounds, ScheduleSpec, ServiceSpec, SpreadStrategy, TlsMode, UpdateOrder,
};

use crate::diagnostic::{ComposeError, Diagnostic};
use crate::env::interpolate_str;
use crate::parse_values::{parse_duration_secs, parse_gpu_vendor, split_shell_words};
use crate::yaml_util::Node;

pub(crate) fn apply_service_x_kiri(
    svc_name: &str,
    node: &Node,
    svc: &mut ServiceSpec,
    explicit_update_order: &mut bool,
    env: &BTreeMap<String, String>,
    diags: &mut Vec<Diagnostic>,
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
            "domains" => parse_domains(&path, val, &mut svc.domains, env, diags)?,
            "gpu" => parse_x_kiri_gpu(&path, val, &mut svc.gpu, env, diags)?,
            "schedule" => parse_schedule(&path, val, &mut svc.schedule, env, diags)?,
            "scale" => parse_scale(&path, val, &mut svc.scale, env, diags)?,
            "spread" => parse_spread(&path, val, &mut svc.placement.spread, env, diags)?,
            "node" => {
                if let Some(s) = scalar_interp(val, env, &path)? {
                    svc.placement.node = Some(s);
                } else {
                    diags.push(Diagnostic::error(
                        path,
                        "invalid_x_kiri_node",
                        "x-kiri.node must be a string machine ID",
                        "Set x-kiri.node to a worker machine ID such as \"worker-1\".",
                    ));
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
                    if let Some(v) = scalar_interp(lv, env, &lpath)? {
                        svc.placement.labels.insert(lk.clone(), v);
                    } else {
                        diags.push(Diagnostic::error(
                            lpath,
                            "invalid_x_kiri_labels",
                            "placement label value must be a scalar",
                            "Provide a string or scalar label value.",
                        ));
                    }
                }
            }
            "healthcheck" => {
                let had_hc = svc.healthcheck.is_some();
                if let Some(hc) = parse_x_kiri_healthcheck(&path, val, env, diags)? {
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
                explicit_update_order,
                env,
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

fn scalar_interp(
    node: &Node,
    env: &BTreeMap<String, String>,
    path: &str,
) -> Result<Option<String>, ComposeError> {
    let Some(raw) = node.as_scalar_string() else {
        return Ok(None);
    };
    Ok(Some(interpolate_str(&raw, env, path)?))
}

fn parse_domains(
    path: &str,
    val: &Node,
    out: &mut Vec<DomainSpec>,
    env: &BTreeMap<String, String>,
    diags: &mut Vec<Diagnostic>,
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
        if let Some(raw) = scalar_interp(item, env, &ipath)? {
            let Some((host, port_str)) = raw.rsplit_once(':') else {
                diags.push(Diagnostic::error(
                    ipath,
                    "invalid_domain",
                    format!("short-form domain {raw:?} must be formatted as `host:port`"),
                    "Example: `api.example.com:8080`.",
                ));
                continue;
            };
            let Ok(port) = port_str.trim().parse::<u16>() else {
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

        for (dk, dv) in dmap {
            let dpath = format!("{ipath}.{dk}");
            match dk.as_str() {
                "host" => host = scalar_interp(dv, env, &dpath)?,
                "port" => {
                    if let Some(s) = scalar_interp(dv, env, &dpath)?
                        && let Ok(p) = s.trim().parse::<u16>()
                    {
                        port = Some(p);
                    } else {
                        diags.push(Diagnostic::error(
                            dpath,
                            "invalid_domain",
                            "domain port must be an integer (1..=65535)",
                            "Set `port: 8080`.",
                        ));
                    }
                }
                "tls" => {
                    if let Some(s) = scalar_interp(dv, env, &dpath)? {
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
                    } else {
                        diags.push(Diagnostic::error(
                            dpath,
                            "invalid_domain",
                            "tls must be `auto` or `off`",
                            "Use `tls: auto` or `tls: off`.",
                        ));
                    }
                }
                "proxy_protocol" => {
                    if let Some(b) = dv.as_bool_strict() {
                        proxy_protocol = b;
                    } else {
                        diags.push(Diagnostic::error(
                            dpath,
                            "invalid_domain",
                            "proxy_protocol must be a boolean",
                            "Set `proxy_protocol: true` or `false`.",
                        ));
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
            _ => diags.push(Diagnostic::error(
                ipath,
                "invalid_domain",
                "domain object requires both `host` and `port`",
                "Example: `{ host: api.example.com, port: 8080 }`.",
            )),
        }
    }
    Ok(())
}

fn parse_x_kiri_gpu(
    path: &str,
    val: &Node,
    out: &mut Option<GpuRequirement>,
    env: &BTreeMap<String, String>,
    diags: &mut Vec<Diagnostic>,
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
    let mut count = 1u32;

    for (k, v) in map {
        let kpath = format!("{path}.{k}");
        match k.as_str() {
            "vendor" => {
                if let Some(s) = scalar_interp(v, env, &kpath)? {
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
                } else {
                    diags.push(Diagnostic::error(
                        kpath,
                        "invalid_gpu",
                        "gpu vendor must be a string",
                        "Use nvidia, amd, or intel.",
                    ));
                }
            }
            "model" => model = scalar_interp(v, env, &kpath)?,
            "min_vram_mib" => {
                if let Some(n) = v.as_u64_strict() {
                    min_vram_mib = Some(n);
                } else {
                    diags.push(Diagnostic::error(
                        kpath,
                        "invalid_gpu",
                        "min_vram_mib must be a positive integer",
                        "Example: `min_vram_mib: 24576`.",
                    ));
                }
            }
            "count" => {
                if let Some(s) = scalar_interp(v, env, &kpath)? {
                    if s.trim().eq_ignore_ascii_case("all") {
                        diags.push(Diagnostic::error(
                            kpath,
                            "gpu_count_all_unsupported",
                            "GPU count `all` is not allowed in multi-node stacks",
                            "Specify an explicit integer GPU count such as `count: 1` for exclusive scheduling.",
                        ));
                    } else if let Ok(n) = s.trim().parse::<u32>() {
                        count = n;
                    } else {
                        diags.push(Diagnostic::error(
                            kpath,
                            "invalid_gpu",
                            format!("invalid GPU count {s:?}"),
                            "Specify a positive integer GPU count.",
                        ));
                    }
                } else {
                    diags.push(Diagnostic::error(
                        kpath,
                        "invalid_gpu",
                        "gpu count must be a positive integer",
                        "Example: `count: 1`.",
                    ));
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

    if let Some(v) = vendor {
        *out = Some(GpuRequirement {
            vendor: v,
            model,
            min_vram_mib,
            count,
        });
    } else {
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
    diags: &mut Vec<Diagnostic>,
) -> Result<(), ComposeError> {
    if let Some(cron) = scalar_interp(val, env, path)? {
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
    let mut concurrency = ConcurrencyPolicy::Forbid;
    for (k, v) in map {
        let kpath = format!("{path}.{k}");
        match k.as_str() {
            "cron" => cron = scalar_interp(v, env, &kpath)?,
            "concurrency" => {
                if let Some(s) = scalar_interp(v, env, &kpath)? {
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
    } else {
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
    _env: &BTreeMap<String, String>,
    diags: &mut Vec<Diagnostic>,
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
    for (k, v) in map {
        let kpath = format!("{path}.{k}");
        match k.as_str() {
            "min" => min = v.as_u32_strict(),
            "max" => max = v.as_u32_strict(),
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
        _ => diags.push(Diagnostic::error(
            path,
            "invalid_scale",
            "x-kiri.scale requires integer `min` and `max`",
            "Example: `{ min: 1, max: 10 }`.",
        )),
    }
    Ok(())
}

fn parse_spread(
    path: &str,
    val: &Node,
    out: &mut Option<SpreadStrategy>,
    env: &BTreeMap<String, String>,
    diags: &mut Vec<Diagnostic>,
) -> Result<(), ComposeError> {
    if let Some(s) = scalar_interp(val, env, path)? {
        if s.trim().eq_ignore_ascii_case("node") {
            *out = Some(SpreadStrategy::Node);
        } else {
            diags.push(Diagnostic::error(
                path,
                "invalid_spread",
                format!("unsupported x-kiri.spread value {s:?}"),
                "Use `node` or `{ by: label, key: zone }`.",
            ));
        }
        return Ok(());
    }
    let Some(map) = val.as_map() else {
        diags.push(Diagnostic::error(
            path,
            "invalid_spread",
            "x-kiri.spread must be `node` or `{ by: label, key: <label> }`",
            "Example: `spread: node`.",
        ));
        return Ok(());
    };
    let mut by = None;
    let mut key = None;
    for (k, v) in map {
        let kpath = format!("{path}.{k}");
        match k.as_str() {
            "by" => by = scalar_interp(v, env, &kpath)?,
            "key" => key = scalar_interp(v, env, &kpath)?,
            other => diags.push(Diagnostic::error(
                kpath,
                "unknown_spread_key",
                format!("unknown x-kiri.spread key {other:?}"),
                "Supported keys are by and key.",
            )),
        }
    }
    match by.as_deref() {
        Some("node") => *out = Some(SpreadStrategy::Node),
        Some("label") => {
            if let Some(k) = key {
                *out = Some(SpreadStrategy::Label { key: k });
            } else {
                diags.push(Diagnostic::error(
                    path,
                    "invalid_spread",
                    "spread `by: label` requires `key`",
                    "Example: `{ by: label, key: zone }`.",
                ));
            }
        }
        _ => diags.push(Diagnostic::error(
            path,
            "invalid_spread",
            "x-kiri.spread requires `by: node` or `by: label`",
            "Example: `{ by: label, key: zone }`.",
        )),
    }
    Ok(())
}

fn parse_x_kiri_healthcheck(
    path: &str,
    val: &Node,
    env: &BTreeMap<String, String>,
    diags: &mut Vec<Diagnostic>,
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
    let mut interval_secs = 5u32;
    let mut timeout_secs = 2u32;
    let mut retries = 3u32;
    let mut start_period_secs = 0u32;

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
                for (hk, hv) in hmap {
                    let hkpath = format!("{kpath}.{hk}");
                    match hk.as_str() {
                        "path" => hpath = scalar_interp(hv, env, &hkpath)?,
                        "port" => {
                            if let Some(s) = scalar_interp(hv, env, &hkpath)?
                                && let Ok(p) = s.trim().parse::<u16>()
                            {
                                hport = Some(p);
                            }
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
                    _ => diags.push(Diagnostic::error(
                        kpath,
                        "invalid_healthcheck",
                        "http probe requires `path` and `port`",
                        "Example: `{ path: /healthz, port: 8080 }`.",
                    )),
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
                let port = if let Some(s) = scalar_interp(v, env, &kpath)? {
                    s.trim().parse::<u16>().ok()
                } else if let Some(tmap) = v.as_map() {
                    let mut p = None;
                    for (tk, tv) in tmap {
                        let tkpath = format!("{kpath}.{tk}");
                        match tk.as_str() {
                            "port" => {
                                if let Some(s) = scalar_interp(tv, env, &tkpath)? {
                                    p = s.trim().parse::<u16>().ok();
                                }
                            }
                            other => diags.push(Diagnostic::error(
                                tkpath,
                                "unknown_healthcheck_key",
                                format!("unknown tcp probe key {other:?}"),
                                "Supported key is port.",
                            )),
                        }
                    }
                    p
                } else {
                    None
                };
                if let Some(port) = port {
                    probe = Some(HealthProbe::Tcp { port });
                } else {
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
                        if let Some(s) = scalar_interp(item, env, &ipath)? {
                            cmd.push(s);
                        } else {
                            diags.push(Diagnostic::error(
                                ipath,
                                "invalid_healthcheck",
                                "exec command elements must be strings",
                                "Provide a string array such as `[\"pg_isready\"]`.",
                            ));
                        }
                    }
                    probe = Some(HealthProbe::Exec { command: cmd });
                } else if let Some(s) = scalar_interp(v, env, &kpath)? {
                    match split_shell_words(&s) {
                        Ok(cmd) => probe = Some(HealthProbe::Exec { command: cmd }),
                        Err(msg) => {
                            diags.push(Diagnostic::error(
                                kpath,
                                "invalid_healthcheck",
                                msg,
                                "Use an array of arguments.",
                            ));
                        }
                    }
                } else {
                    diags.push(Diagnostic::error(
                        kpath,
                        "invalid_healthcheck",
                        "exec probe must be a string or list of strings",
                        "Example: `exec: [\"pg_isready\", \"-U\", \"postgres\"]`.",
                    ));
                }
            }
            "interval" | "interval_secs" => {
                if let Some(s) = scalar_interp(v, env, &kpath)? {
                    match parse_duration_secs(&s) {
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
                if let Some(s) = scalar_interp(v, env, &kpath)? {
                    match parse_duration_secs(&s) {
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
                if let Some(r) = v.as_u32_strict() {
                    retries = r;
                } else {
                    diags.push(Diagnostic::error(
                        kpath,
                        "invalid_healthcheck",
                        "retries must be a positive integer",
                        "Example: `retries: 3`.",
                    ));
                }
            }
            "start_period" | "start_period_secs" => {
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
                                "Use a duration like `10s`.",
                            )),
                        }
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
        diags.push(Diagnostic::error(
            path,
            "invalid_healthcheck",
            "x-kiri.healthcheck requires one of `http`, `tcp`, or `exec`",
            "Example: `{ http: { path: /healthz, port: 8080 } }`.",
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

fn parse_x_kiri_update(
    path: &str,
    val: &Node,
    out: &mut kiri_stacks_proto::UpdatePolicy,
    explicit_update_order: &mut bool,
    env: &BTreeMap<String, String>,
    diags: &mut Vec<Diagnostic>,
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
    for (k, v) in map {
        let kpath = format!("{path}.{k}");
        match k.as_str() {
            "order" => {
                if let Some(s) = scalar_interp(v, env, &kpath)? {
                    match s.trim().to_ascii_lowercase().as_str() {
                        "start-first" => {
                            out.order = UpdateOrder::StartFirst;
                            *explicit_update_order = true;
                        }
                        "stop-first" => {
                            out.order = UpdateOrder::StopFirst;
                            *explicit_update_order = true;
                        }
                        other => diags.push(Diagnostic::error(
                            kpath,
                            "invalid_update",
                            format!("unsupported update order {other:?}"),
                            "Use `start-first` or `stop-first`.",
                        )),
                    }
                }
            }
            "parallelism" => {
                if let Some(n) = v.as_u32_strict() {
                    out.parallelism = n;
                } else {
                    diags.push(Diagnostic::error(
                        kpath,
                        "invalid_update",
                        "parallelism must be a positive integer",
                        "Example: `parallelism: 1`.",
                    ));
                }
            }
            "monitor" | "monitor_secs" => {
                if let Some(s) = scalar_interp(v, env, &kpath)? {
                    if s.trim() == "0" || s.trim() == "0s" {
                        out.monitor_secs = 0;
                    } else {
                        match parse_duration_secs(&s) {
                            Ok(d) => out.monitor_secs = d,
                            Err(msg) => diags.push(Diagnostic::error(kpath, "invalid_duration", msg, "Use a duration like `30s`.")),
                        }
                    }
                }
            }
            "drain_timeout" | "drain_timeout_secs" => {
                if let Some(s) = scalar_interp(v, env, &kpath)? {
                    if s.trim() == "0" || s.trim() == "0s" {
                        out.drain_timeout_secs = 0;
                    } else {
                        match parse_duration_secs(&s) {
                            Ok(d) => out.drain_timeout_secs = d,
                            Err(msg) => diags.push(Diagnostic::error(kpath, "invalid_duration", msg, "Use a duration like `30s`.")),
                        }
                    }
                }
            }
            "failure_action" => {
                if let Some(s) = scalar_interp(v, env, &kpath)? {
                    match s.trim().to_ascii_lowercase().as_str() {
                        "rollback" => out.failure_action = FailureAction::Rollback,
                        "pause" => out.failure_action = FailureAction::Pause,
                        other => diags.push(Diagnostic::error(
                            kpath,
                            "invalid_update",
                            format!("unsupported failure_action {other:?}"),
                            "Use `rollback` or `pause`.",
                        )),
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
