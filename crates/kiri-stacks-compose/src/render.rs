use std::fmt::Write as _;

use kiri_stacks_proto::{
    ConcurrencyPolicy, FailureAction, GpuVendor, HealthProbe, ServiceSpec, SpreadStrategy,
    StackSpec, TlsMode, UpdateOrder, UpdatePolicy,
};

/// Renders a validated [`StackSpec`] into a deterministic Docker Compose YAML document with
/// `x-kiri:` extensions for Kiri-native features.
///
/// The emitted YAML uses Docker Compose-valid resource syntax (decimal `cpus` such as `"0.75"`
/// and `M`-suffixed `memory` such as `"512M"`) and escapes literal `$` signs as `$$`. For any
/// validated Phase 1 spec using standard `amd64`/`arm64` architecture, non-zero resource
/// reservations when set, sorted unique `expose` ports, and deduplicated `secrets`, re-running
/// [`crate::translate_compose`] on the rendered output round-trips back to an equal [`StackSpec`].
pub fn render_compose_yaml(spec: &StackSpec) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "name: {}", yaml_str(&spec.name));
    let _ = writeln!(out, "services:");

    for (svc_name, svc) in &spec.services {
        render_service(&mut out, svc_name, svc);
    }

    if !spec.volumes.is_empty() {
        let _ = writeln!(out, "volumes:");
        for vol in &spec.volumes {
            let _ = writeln!(out, "  {}: {{}}", yaml_key(vol));
        }
    }

    if !spec.secrets.is_empty() {
        let _ = writeln!(out, "secrets:");
        for name in &spec.secrets {
            let _ = writeln!(out, "  {}:", yaml_key(name));
            let _ = writeln!(out, "    external: true");
        }
    }

    out
}

fn format_cpus_decimal(millicores: u32) -> String {
    let whole = millicores / 1000;
    let frac = millicores % 1000;
    if frac == 0 {
        return whole.to_string();
    }
    let frac_str = format!("{frac:03}");
    let trimmed = frac_str.trim_end_matches('0');
    format!("{whole}.{trimmed}")
}

fn needs_x_kiri_placement(svc: &ServiceSpec) -> bool {
    let unsafe_token = |s: &str| {
        s.contains("==") || s.contains("!=") || s.trim() != s || s.chars().any(char::is_whitespace)
    };
    if svc.placement.node.as_deref().is_some_and(unsafe_token) {
        return true;
    }
    svc.placement
        .labels
        .iter()
        .any(|(k, v)| unsafe_token(k) || unsafe_token(v))
}

fn needs_x_kiri_spread(svc: &ServiceSpec) -> bool {
    match &svc.placement.spread {
        Some(SpreadStrategy::Label { key }) => {
            key.trim() != key || key.chars().any(char::is_whitespace)
        }
        _ => false,
    }
}

fn render_service(out: &mut String, name: &str, svc: &ServiceSpec) {
    let _ = writeln!(out, "  {}:", yaml_key(name));
    let _ = writeln!(out, "    image: {}", yaml_str(&svc.image));

    if let Some(arch) = &svc.arch {
        let _ = writeln!(out, "    platform: {}", yaml_str(&format!("linux/{arch}")));
    }

    if !svc.entrypoint.is_empty() {
        let _ = writeln!(out, "    entrypoint:");
        for arg in &svc.entrypoint {
            let _ = writeln!(out, "      - {}", yaml_str(arg));
        }
    }

    if !svc.command.is_empty() {
        let _ = writeln!(out, "    command:");
        for arg in &svc.command {
            let _ = writeln!(out, "      - {}", yaml_str(arg));
        }
    }

    if !svc.env.is_empty() {
        let _ = writeln!(out, "    environment:");
        for (k, v) in &svc.env {
            write_yaml_kv(out, "      ", k, &yaml_str(v));
        }
    }

    if !svc.expose.is_empty() {
        let _ = writeln!(out, "    expose:");
        for port in &svc.expose {
            let _ = writeln!(out, "      - \"{port}\"");
        }
    }

    if !svc.secrets.is_empty() {
        let _ = writeln!(out, "    secrets:");
        for name in &svc.secrets {
            let _ = writeln!(out, "      - {}", yaml_str(name));
        }
    }

    if !svc.volumes.is_empty() {
        let _ = writeln!(out, "    volumes:");
        for vol in &svc.volumes {
            let _ = writeln!(out, "      - type: volume");
            let _ = writeln!(out, "        source: {}", yaml_str(&vol.volume));
            let _ = writeln!(out, "        target: {}", yaml_str(&vol.target));
            if vol.read_only {
                let _ = writeln!(out, "        read_only: true");
            }
        }
    }

    if !svc.tmpfs.is_empty() {
        let _ = writeln!(out, "    tmpfs:");
        for t in &svc.tmpfs {
            let _ = writeln!(out, "      - {}", yaml_str(t));
        }
    }

    if !svc.extra_hosts.is_empty() {
        let _ = writeln!(out, "    extra_hosts:");
        for eh in &svc.extra_hosts {
            let _ = writeln!(out, "      - {}", yaml_str(eh));
        }
    }

    if !svc.labels.is_empty() {
        let _ = writeln!(out, "    labels:");
        for (k, v) in &svc.labels {
            write_yaml_kv(out, "      ", k, &yaml_str(v));
        }
    }

    let default_update = UpdatePolicy::default();
    if svc.update.drain_timeout_secs != default_update.drain_timeout_secs {
        let _ = writeln!(
            out,
            "    stop_grace_period: \"{}s\"",
            svc.update.drain_timeout_secs
        );
    }

    // Exec healthchecks emit as standard Compose `healthcheck:`; HTTP/TCP go under `x-kiri:`.
    let mut x_kiri_hc = false;
    if let Some(hc) = &svc.healthcheck {
        match &hc.probe {
            HealthProbe::Exec { command } => {
                let _ = writeln!(out, "    healthcheck:");
                let _ = writeln!(out, "      test:");
                let _ = writeln!(out, "        - \"CMD\"");
                for arg in command {
                    let _ = writeln!(out, "        - {}", yaml_str(arg));
                }
                let _ = writeln!(out, "      interval: \"{}s\"", hc.interval_secs);
                let _ = writeln!(out, "      timeout: \"{}s\"", hc.timeout_secs);
                let _ = writeln!(out, "      retries: {}", hc.retries);
                if hc.start_period_secs > 0 {
                    let _ = writeln!(out, "      start_period: \"{}s\"", hc.start_period_secs);
                }
            }
            HealthProbe::Http { .. } | HealthProbe::Tcp { .. } => {
                x_kiri_hc = true;
            }
        }
    }

    // Deploy section (replicas, resources, placement, update_config).
    let use_x_kiri_gpu = svc
        .gpu
        .as_ref()
        .is_some_and(|g| g.model.is_some() || g.min_vram_mib.is_some());
    let has_compose_gpu = svc.gpu.is_some() && !use_x_kiri_gpu;
    let has_reservations = svc.resources.cpu_millicores.is_some()
        || svc.resources.memory_mib.is_some()
        || has_compose_gpu;
    let has_limits =
        svc.resources.cpu_limit_millicores.is_some() || svc.resources.memory_limit_mib.is_some();
    let has_resources = has_reservations || has_limits;
    let use_x_kiri_placement = needs_x_kiri_placement(svc);
    let use_x_kiri_spread = needs_x_kiri_spread(svc);
    let has_deploy_constraints =
        !use_x_kiri_placement && (svc.placement.node.is_some() || !svc.placement.labels.is_empty());
    let has_deploy_spread = !use_x_kiri_spread && svc.placement.spread.is_some();
    let has_deploy_placement = has_deploy_constraints || has_deploy_spread;
    let has_update_cfg = svc.update.order != default_update.order
        || svc.update.parallelism != default_update.parallelism
        || svc.update.monitor_secs != default_update.monitor_secs
        || svc.update.failure_action != default_update.failure_action;

    if svc.replicas != 1 || has_resources || has_deploy_placement || has_update_cfg {
        let _ = writeln!(out, "    deploy:");
        if svc.replicas != 1 {
            let _ = writeln!(out, "      replicas: {}", svc.replicas);
        }
        if has_resources {
            let _ = writeln!(out, "      resources:");
            if has_reservations {
                let _ = writeln!(out, "        reservations:");
                if let Some(cpu) = svc.resources.cpu_millicores {
                    let _ = writeln!(out, "          cpus: \"{}\"", format_cpus_decimal(cpu));
                }
                if let Some(mem) = svc.resources.memory_mib {
                    let _ = writeln!(out, "          memory: \"{mem}M\"");
                }
                if has_compose_gpu && let Some(gpu) = &svc.gpu {
                    let _ = writeln!(out, "          devices:");
                    let _ = writeln!(out, "            - driver: {}", gpu_vendor_str(gpu.vendor));
                    let _ = writeln!(out, "              count: {}", gpu.count);
                    let _ = writeln!(out, "              capabilities: [\"gpu\"]");
                }
            }
            if has_limits {
                let _ = writeln!(out, "        limits:");
                if let Some(cpu) = svc.resources.cpu_limit_millicores {
                    let _ = writeln!(out, "          cpus: \"{}\"", format_cpus_decimal(cpu));
                }
                if let Some(mem) = svc.resources.memory_limit_mib {
                    let _ = writeln!(out, "          memory: \"{mem}M\"");
                }
            }
        }
        if has_deploy_placement {
            let _ = writeln!(out, "      placement:");
            if has_deploy_constraints {
                let _ = writeln!(out, "        constraints:");
                if let Some(node) = &svc.placement.node {
                    let _ = writeln!(
                        out,
                        "          - {}",
                        yaml_str(&format!("node.hostname == {node}"))
                    );
                }
                for (k, v) in &svc.placement.labels {
                    let _ = writeln!(
                        out,
                        "          - {}",
                        yaml_str(&format!("node.labels.{k} == {v}"))
                    );
                }
            }
            if has_deploy_spread && let Some(spread) = &svc.placement.spread {
                let _ = writeln!(out, "        preferences:");
                let spread_str = match spread {
                    SpreadStrategy::Node => "node.id".to_owned(),
                    SpreadStrategy::Label { key } => format!("node.labels.{key}"),
                };
                let _ = writeln!(out, "          - spread: {}", yaml_str(&spread_str));
            }
        }
        if has_update_cfg {
            let _ = writeln!(out, "      update_config:");
            let order = match svc.update.order {
                UpdateOrder::StartFirst => "start-first",
                UpdateOrder::StopFirst => "stop-first",
            };
            let action = match svc.update.failure_action {
                FailureAction::Rollback => "rollback",
                FailureAction::Pause => "pause",
            };
            let _ = writeln!(out, "        order: \"{order}\"");
            let _ = writeln!(out, "        parallelism: {}", svc.update.parallelism);
            let _ = writeln!(out, "        monitor: \"{}s\"", svc.update.monitor_secs);
            let _ = writeln!(out, "        failure_action: \"{action}\"");
        }
    }

    // `x-kiri:` block for Kiri-native upgrades (and lossless placement tokens containing `==`/`!=`).
    let has_x_kiri = !svc.domains.is_empty()
        || svc.scale.is_some()
        || svc.schedule.is_some()
        || use_x_kiri_gpu
        || use_x_kiri_placement
        || use_x_kiri_spread
        || x_kiri_hc;
    if has_x_kiri {
        let _ = writeln!(out, "    x-kiri:");
        if use_x_kiri_placement {
            if let Some(node) = &svc.placement.node {
                let _ = writeln!(out, "      node: {}", yaml_str(node));
            }
            if !svc.placement.labels.is_empty() {
                let _ = writeln!(out, "      labels:");
                for (k, v) in &svc.placement.labels {
                    write_yaml_kv(out, "        ", k, &yaml_str(v));
                }
            }
        }
        if use_x_kiri_spread && let Some(SpreadStrategy::Label { key }) = &svc.placement.spread {
            let _ = writeln!(out, "      spread:");
            let _ = writeln!(out, "        by: \"label\"");
            let _ = writeln!(out, "        key: {}", yaml_str(key));
        }
        if !svc.domains.is_empty() {
            let _ = writeln!(out, "      domains:");
            for d in &svc.domains {
                let tls = match d.tls {
                    TlsMode::Auto => "auto",
                    TlsMode::Off => "off",
                };
                let _ = writeln!(out, "        - host: {}", yaml_str(&d.host));
                let _ = writeln!(out, "          port: {}", d.port);
                if d.tls != TlsMode::Auto {
                    let _ = writeln!(out, "          tls: \"{tls}\"");
                }
                if d.proxy_protocol {
                    let _ = writeln!(out, "          proxy_protocol: true");
                }
            }
        }
        if use_x_kiri_gpu && let Some(gpu) = &svc.gpu {
            let _ = writeln!(out, "      gpu:");
            let _ = writeln!(out, "        vendor: \"{}\"", gpu_vendor_str(gpu.vendor));
            let _ = writeln!(out, "        count: {}", gpu.count);
            if let Some(model) = &gpu.model {
                let _ = writeln!(out, "        model: {}", yaml_str(model));
            }
            if let Some(vram) = gpu.min_vram_mib {
                let _ = writeln!(out, "        min_vram_mib: {vram}");
            }
        }
        if let Some(scale) = &svc.scale {
            let _ = writeln!(out, "      scale:");
            let _ = writeln!(out, "        min: {}", scale.min);
            let _ = writeln!(out, "        max: {}", scale.max);
        }
        if let Some(sched) = &svc.schedule {
            let conc = match sched.concurrency {
                ConcurrencyPolicy::Forbid => "forbid",
                ConcurrencyPolicy::Replace => "replace",
            };
            let _ = writeln!(out, "      schedule:");
            let _ = writeln!(out, "        cron: {}", yaml_str(&sched.cron));
            let _ = writeln!(out, "        concurrency: \"{conc}\"");
        }
        if x_kiri_hc && let Some(hc) = &svc.healthcheck {
            let _ = writeln!(out, "      healthcheck:");
            match &hc.probe {
                HealthProbe::Http { path, port } => {
                    let _ = writeln!(out, "        http:");
                    let _ = writeln!(out, "          path: {}", yaml_str(path));
                    let _ = writeln!(out, "          port: {port}");
                }
                HealthProbe::Tcp { port } => {
                    let _ = writeln!(out, "        tcp:");
                    let _ = writeln!(out, "          port: {port}");
                }
                HealthProbe::Exec { .. } => {}
            }
            let _ = writeln!(out, "        interval: \"{}s\"", hc.interval_secs);
            let _ = writeln!(out, "        timeout: \"{}s\"", hc.timeout_secs);
            let _ = writeln!(out, "        retries: {}", hc.retries);
            if hc.start_period_secs > 0 {
                let _ = writeln!(out, "        start_period: \"{}s\"", hc.start_period_secs);
            }
        }
    }
}

fn gpu_vendor_str(v: GpuVendor) -> &'static str {
    match v {
        GpuVendor::Nvidia => "nvidia",
        GpuVendor::Amd => "amd",
        GpuVendor::Intel => "intel",
    }
}

fn write_yaml_kv(out: &mut String, indent: &str, key: &str, value_rendered: &str) {
    let rendered_key = yaml_key(key);
    // YAML 1.2 limits implicit mapping keys to 1024 characters; use explicit `?` syntax if
    // quoting/escaping pushes the rendered key near that limit.
    if rendered_key.len() <= 1000 {
        let _ = writeln!(out, "{indent}{rendered_key}: {value_rendered}");
    } else {
        let _ = writeln!(out, "{indent}? {rendered_key}");
        let _ = writeln!(out, "{indent}: {value_rendered}");
    }
}

fn yaml_key(raw: &str) -> String {
    let bytes = raw.as_bytes();
    if !bytes.is_empty()
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        && !matches!(
            raw.to_ascii_lowercase().as_str(),
            "true" | "false" | "null" | "yes" | "no" | "on" | "off" | "y" | "n"
        )
    {
        raw.to_owned()
    } else {
        yaml_raw_quoted(raw)
    }
}

/// Double-quotes a YAML string and escapes `$` as `$$` so Compose variable interpolation
/// round-trips literal dollar signs losslessly.
fn yaml_str(raw: &str) -> String {
    let escaped_dollar = raw.replace('$', "$$");
    yaml_raw_quoted(&escaped_dollar)
}

fn yaml_raw_quoted(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || matches!(c as u32, 0x7f..=0x9f | 0x2028 | 0x2029) => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            other => out.push(other),
        }
    }
    out.push('"');
    out
}
