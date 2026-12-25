//! Pure observability aggregation and unified audit search logic for `kiri-fleetd`.
//!
//! Operates on rows queried from [`crate::db::FleetDb`] to produce:
//! - Fleet-wide observability and security overviews ([`ObserveOverviewResponse`])
//! - Deduplicated zero-instrumentation L4 network flow maps ([`ObserveFlowsResponse`])
//! - Latest per-GPU telemetry + historical series ([`ObserveGpusResponse`])
//! - Unified Fleet control-plane + runtime security audit search ([`UnifiedAuditSearchResponse`])

use crate::db::LatestMachineObserve;
use kiri_node_proto::fleet::AuditEvent;
use kiri_node_proto::observe::{
    AlertSeverity, FlowMapEdge, FlowVerdict, MachineGpuTelemetry, MachineNetworkFlow,
    ObserveFlowsResponse, ObserveGpusResponse, ObserveOverviewResponse, RuntimeSecurityAlert,
    SecurityAction, UnifiedAuditEntry, UnifiedAuditSearchResponse,
};
use std::collections::BTreeMap;

/// Filter and pagination parameters for [`search_unified_audit`].
#[derive(Debug, Clone, Default)]
pub struct UnifiedAuditQuery<'a> {
    pub q: Option<&'a str>,
    pub source: Option<&'a str>,
    pub severity: Option<&'a str>,
    pub actor: Option<&'a str>,
    pub action: Option<&'a str>,
    pub machine: Option<&'a str>,
    pub since: Option<u64>,
    pub until: Option<u64>,
    pub limit: usize,
}

/// Computes the Fleet-wide observability and runtime security overview.
pub fn build_overview(
    total_machines: usize,
    latest_machines: &[LatestMachineObserve],
    gpu_rows: &[MachineGpuTelemetry],
    alerts: &[RuntimeSecurityAlert],
    fleet_audit_count: usize,
) -> ObserveOverviewResponse {
    let ebpf_active_machines = latest_machines.iter().filter(|m| m.ebpf_active).count();
    let enforcing_machines = latest_machines
        .iter()
        .filter(|m| m.security_mode.eq_ignore_ascii_case("enforce"))
        .count();
    let active_flows: usize = latest_machines
        .iter()
        .map(|m| m.active_flows)
        .fold(0usize, usize::saturating_add);
    let dropped_packets: u64 = latest_machines
        .iter()
        .map(|m| m.dropped_packets)
        .fold(0u64, u64::saturating_add);

    let latest_gpus = extract_latest_gpus(gpu_rows);
    let total_gpus = latest_gpus.len();
    let total_gpu_power_watts: f32 = latest_gpus
        .iter()
        .filter_map(|g| g.gpu.power_watts)
        .sum();
    let mut temp_sum = 0.0f32;
    let mut temp_count = 0usize;
    for g in &latest_gpus {
        if let Some(t) = g.gpu.temp_celsius {
            temp_sum += t;
            temp_count += 1;
        }
    }
    let avg_gpu_temp_celsius = (temp_count > 0).then_some(temp_sum / (temp_count as f32));
    let total_vram_used_mib: u64 = latest_gpus
        .iter()
        .filter_map(|g| g.gpu.vram_used_mib)
        .fold(0u64, u64::saturating_add);
    let total_vram_total_mib: u64 = latest_gpus
        .iter()
        .filter_map(|g| g.gpu.vram_total_mib)
        .fold(0u64, u64::saturating_add);

    let mut open_alerts = 0usize;
    let mut critical_alerts = 0usize;
    let mut high_alerts = 0usize;
    let mut blocked_from_alerts = 0u64;
    for a in alerts {
        if !a.acknowledged {
            open_alerts += 1;
            match a.severity {
                AlertSeverity::Critical => critical_alerts += 1,
                AlertSeverity::High => high_alerts += 1,
                AlertSeverity::Medium | AlertSeverity::Low => {}
            }
        }
        if matches!(a.action, SecurityAction::Blocked | SecurityAction::Killed) {
            blocked_from_alerts = blocked_from_alerts.saturating_add(1);
        }
    }
    let blocked_from_machines: u64 = latest_machines
        .iter()
        .map(|m| m.sec_enforced_blocks)
        .fold(0u64, u64::saturating_add);
    let total_blocked_anomalies = blocked_from_machines.max(blocked_from_alerts);

    ObserveOverviewResponse {
        total_machines: total_machines.max(latest_machines.len()),
        ebpf_active_machines,
        enforcing_machines,
        active_flows,
        dropped_packets,
        total_gpus,
        total_gpu_power_watts,
        avg_gpu_temp_celsius,
        total_vram_used_mib,
        total_vram_total_mib,
        open_alerts,
        critical_alerts,
        high_alerts,
        total_blocked_anomalies,
        total_audit_entries: fleet_audit_count.saturating_add(alerts.len()),
    }
}

/// Filters raw flows by optional case-insensitive substring `q_filter` and computes
/// deduplicated [`FlowMapEdge`]s grouped by
/// `(machine_id, src_ip, dst_ip, dst_port, proto, direction, process_name, container_id)`.
pub fn build_flows_response(
    rows: Vec<MachineNetworkFlow>,
    q_filter: Option<&str>,
) -> ObserveFlowsResponse {
    let q_lower = q_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());

    let flows: Vec<MachineNetworkFlow> = match q_lower.as_deref() {
        Some(needle) => rows
            .into_iter()
            .filter(|r| flow_matches_query(r, needle))
            .collect(),
        None => rows,
    };

    type EdgeKey = (
        String,
        String,
        String,
        u16,
        String,
        &'static str,
        String,
        Option<String>,
    );

    let mut edge_map: BTreeMap<EdgeKey, FlowMapEdge> = BTreeMap::new();
    let mut total_packets = 0u64;
    let mut total_bytes = 0u64;
    let mut total_dropped = 0u64;

    for r in &flows {
        total_packets = total_packets.saturating_add(r.flow.packets);
        total_bytes = total_bytes.saturating_add(r.flow.bytes);
        total_dropped = total_dropped.saturating_add(r.flow.dropped_packets);

        let key: EdgeKey = (
            r.machine_id.clone(),
            r.flow.src_ip.clone(),
            r.flow.dst_ip.clone(),
            r.flow.dst_port,
            r.flow.proto.to_ascii_lowercase(),
            r.flow.direction.as_str(),
            r.flow.process_name.clone(),
            r.flow.container_id.clone(),
        );

        edge_map
            .entry(key)
            .and_modify(|edge| {
                edge.packets = edge.packets.saturating_add(r.flow.packets);
                edge.bytes = edge.bytes.saturating_add(r.flow.bytes);
                edge.dropped_packets = edge.dropped_packets.saturating_add(r.flow.dropped_packets);
                if r.flow.verdict == FlowVerdict::Drop || r.flow.dropped_packets > 0 {
                    edge.verdict = FlowVerdict::Drop;
                }
                if r.flow.last_seen_epoch_secs >= edge.last_seen_epoch_secs {
                    edge.last_seen_epoch_secs = r.flow.last_seen_epoch_secs;
                    if !r.hostname.is_empty() {
                        edge.hostname = r.hostname.clone();
                    }
                }
            })
            .or_insert_with(|| FlowMapEdge {
                machine_id: r.machine_id.clone(),
                hostname: r.hostname.clone(),
                src_ip: r.flow.src_ip.clone(),
                dst_ip: r.flow.dst_ip.clone(),
                dst_port: r.flow.dst_port,
                proto: r.flow.proto.to_ascii_lowercase(),
                direction: r.flow.direction,
                process_name: r.flow.process_name.clone(),
                container_id: r.flow.container_id.clone(),
                packets: r.flow.packets,
                bytes: r.flow.bytes,
                dropped_packets: r.flow.dropped_packets,
                verdict: if r.flow.dropped_packets > 0 {
                    FlowVerdict::Drop
                } else {
                    r.flow.verdict
                },
                last_seen_epoch_secs: r.flow.last_seen_epoch_secs,
            });
    }

    let mut edges: Vec<FlowMapEdge> = edge_map.into_values().collect();
    edges.sort_by(|a, b| {
        b.bytes
            .cmp(&a.bytes)
            .then_with(|| b.packets.cmp(&a.packets))
            .then_with(|| b.last_seen_epoch_secs.cmp(&a.last_seen_epoch_secs))
            .then_with(|| a.machine_id.cmp(&b.machine_id))
            .then_with(|| a.src_ip.cmp(&b.src_ip))
            .then_with(|| a.dst_ip.cmp(&b.dst_ip))
            .then_with(|| a.dst_port.cmp(&b.dst_port))
    });

    ObserveFlowsResponse {
        edges,
        flows,
        total_packets,
        total_bytes,
        total_dropped,
    }
}

fn flow_matches_query(r: &MachineNetworkFlow, needle: &str) -> bool {
    let contains = |s: &str| s.to_ascii_lowercase().contains(needle);
    contains(&r.machine_id)
        || contains(&r.hostname)
        || contains(&r.flow.src_ip)
        || contains(&r.flow.dst_ip)
        || contains(&r.flow.src_port.to_string())
        || contains(&r.flow.dst_port.to_string())
        || contains(&r.flow.proto)
        || contains(r.flow.direction.as_str())
        || contains(r.flow.verdict.as_str())
        || contains(&r.flow.process_name)
        || r.flow.container_id.as_deref().is_some_and(contains)
}

/// Extracts the latest telemetry sample per `(machine_id, bdf)` and returns both
/// current GPU cards (`gpus`) and the full time-series `history`.
pub fn build_gpus_response(history: Vec<MachineGpuTelemetry>) -> ObserveGpusResponse {
    let gpus = extract_latest_gpus(&history);
    ObserveGpusResponse { gpus, history }
}

/// Extracts the latest sample per `(machine_id, bdf)` sorted deterministically by `(machine_id, bdf)`.
pub fn extract_latest_gpus(rows: &[MachineGpuTelemetry]) -> Vec<MachineGpuTelemetry> {
    let mut latest: BTreeMap<(String, String), MachineGpuTelemetry> = BTreeMap::new();
    for sample in rows {
        let key = (sample.machine_id.clone(), sample.gpu.bdf.clone());
        match latest.get(&key) {
            Some(existing) if existing.epoch_secs > sample.epoch_secs => {}
            _ => {
                latest.insert(key, sample.clone());
            }
        }
    }
    latest.into_values().collect()
}

/// Unifies Fleet control-plane `audit_events` and runtime `observe_security_alerts` into a
/// single newest-first searchable log stream.
pub fn search_unified_audit(
    fleet_audits: &[AuditEvent],
    sec_alerts: &[RuntimeSecurityAlert],
    query: &UnifiedAuditQuery<'_>,
) -> UnifiedAuditSearchResponse {
    let source_filter = query
        .source
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"))
        .map(|s| s.to_ascii_lowercase());
    let include_fleet = source_filter
        .as_deref()
        .is_none_or(|src| src == "fleet");
    let include_security = source_filter
        .as_deref()
        .is_none_or(|src| src == "security");

    let q_lower = query
        .q
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());
    let sev_filter = query
        .severity
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"))
        .map(|s| s.to_ascii_lowercase());
    let actor_filter = query
        .actor
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());
    let action_filter = query
        .action
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());
    let machine_filter = query
        .machine
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());

    let mut entries = Vec::new();

    if include_fleet {
        for (idx, ev) in fleet_audits.iter().enumerate() {
            let machine_id = ev
                .target
                .starts_with("km-")
                .then(|| ev.target.clone());
            entries.push(UnifiedAuditEntry {
                id: format!("fleet-{}-{idx}", ev.epoch_secs),
                epoch_secs: ev.epoch_secs,
                source: "fleet".to_string(),
                severity: "info".to_string(),
                actor: ev.actor.clone(),
                action: ev.action.clone(),
                target: ev.target.clone(),
                machine_id,
                hostname: None,
                detail: ev.detail.clone(),
            });
        }
    }

    if include_security {
        for a in sec_alerts {
            let actor = if !a.comm.is_empty() {
                a.comm.clone()
            } else {
                format!("pid:{}", a.pid)
            };
            let action = format!("{}:{}", a.action.as_str(), a.rule_id);
            let target = a
                .target_path
                .clone()
                .filter(|s| !s.is_empty())
                .or_else(|| a.container_id.clone().filter(|s| !s.is_empty()))
                .unwrap_or_else(|| {
                    if !a.exe.is_empty() {
                        a.exe.clone()
                    } else {
                        a.syscall.clone()
                    }
                });
            let mut detail = a.detail.clone();
            if !a.syscall.is_empty() && !detail.contains(&a.syscall) {
                if !detail.is_empty() {
                    detail.push_str(" | ");
                }
                detail.push_str(&format!("syscall={} pid={}", a.syscall, a.pid));
            }
            if !a.cmdline.is_empty() && !detail.contains(&a.cmdline) {
                if !detail.is_empty() {
                    detail.push(' ');
                }
                detail.push_str(&format!("cmd={}", a.cmdline));
            }

            entries.push(UnifiedAuditEntry {
                id: a.id.clone(),
                epoch_secs: a.epoch_secs,
                source: "security".to_string(),
                severity: a.severity.as_str().to_string(),
                actor,
                action,
                target,
                machine_id: (!a.machine_id.is_empty()).then(|| a.machine_id.clone()),
                hostname: (!a.hostname.is_empty()).then(|| a.hostname.clone()),
                detail,
            });
        }
    }

    entries.retain(|entry| {
        if let Some(src) = source_filter.as_deref()
            && !entry.source.eq_ignore_ascii_case(src)
        {
            return false;
        }
        if let Some(sev) = sev_filter.as_deref()
            && !entry.severity.eq_ignore_ascii_case(sev)
        {
            return false;
        }
        if let Some(actor) = actor_filter.as_deref()
            && !entry.actor.to_ascii_lowercase().contains(actor)
        {
            return false;
        }
        if let Some(action) = action_filter.as_deref()
            && !entry.action.to_ascii_lowercase().contains(action)
        {
            return false;
        }
        if let Some(machine) = machine_filter.as_deref() {
            let matches_machine = entry
                .machine_id
                .as_deref()
                .is_some_and(|v| v.eq_ignore_ascii_case(machine))
                || entry
                    .hostname
                    .as_deref()
                    .is_some_and(|v| v.eq_ignore_ascii_case(machine))
                || entry.target.eq_ignore_ascii_case(machine);
            if !matches_machine {
                return false;
            }
        }
        if let Some(since) = query.since
            && entry.epoch_secs < since
        {
            return false;
        }
        if let Some(until) = query.until
            && entry.epoch_secs > until
        {
            return false;
        }
        if let Some(needle) = q_lower.as_deref() {
            let has = |s: &str| s.to_ascii_lowercase().contains(needle);
            let matched = has(&entry.id)
                || has(&entry.source)
                || has(&entry.severity)
                || has(&entry.actor)
                || has(&entry.action)
                || has(&entry.target)
                || entry.machine_id.as_deref().is_some_and(has)
                || entry.hostname.as_deref().is_some_and(has)
                || has(&entry.detail);
            if !matched {
                return false;
            }
        }
        true
    });

    entries.sort_by(|a, b| {
        b.epoch_secs
            .cmp(&a.epoch_secs)
            .then_with(|| b.id.cmp(&a.id))
    });

    let total_matched = entries.len();
    if query.limit > 0 && entries.len() > query.limit {
        entries.truncate(query.limit);
    }

    UnifiedAuditSearchResponse {
        entries,
        total_matched,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kiri_node_proto::observe::{FlowDirection, GpuTelemetrySample, NetworkFlow};

    #[allow(clippy::too_many_arguments)]
    fn flow_row(
        machine_id: &str,
        src_ip: &str,
        dst_ip: &str,
        dst_port: u16,
        proto: &str,
        packets: u64,
        bytes: u64,
        dropped: u64,
        verdict: FlowVerdict,
        epoch: u64,
    ) -> MachineNetworkFlow {
        MachineNetworkFlow {
            machine_id: machine_id.into(),
            hostname: format!("host-{machine_id}"),
            flow: NetworkFlow {
                src_ip: src_ip.into(),
                src_port: 40_000,
                dst_ip: dst_ip.into(),
                dst_port,
                proto: proto.into(),
                direction: FlowDirection::Egress,
                packets,
                bytes,
                dropped_packets: dropped,
                pid: 1000,
                process_name: "k3s-agent".into(),
                container_id: Some("ctr-1".into()),
                verdict,
                last_seen_epoch_secs: epoch,
            },
        }
    }

    #[test]
    fn build_flows_response_aggregates_edges_and_applies_query_filter() {
        let rows = vec![
            flow_row(
                "km-1",
                "100.88.0.10",
                "100.88.0.11",
                6443,
                "TCP",
                10,
                1000,
                0,
                FlowVerdict::Allow,
                100,
            ),
            flow_row(
                "km-1",
                "100.88.0.10",
                "100.88.0.11",
                6443,
                "tcp",
                25,
                4000,
                2,
                FlowVerdict::Drop,
                120,
            ),
            flow_row(
                "km-2",
                "100.88.0.12",
                "1.1.1.1",
                53,
                "udp",
                5,
                500,
                0,
                FlowVerdict::Allow,
                110,
            ),
        ];

        let resp = build_flows_response(rows.clone(), None);
        assert_eq!(resp.flows.len(), 3);
        assert_eq!(resp.edges.len(), 2);
        assert_eq!(resp.total_packets, 40);
        assert_eq!(resp.total_bytes, 5500);
        assert_eq!(resp.total_dropped, 2);

        // Largest-bytes edge comes first and sums packets/bytes/drops with Drop verdict.
        let top = &resp.edges[0];
        assert_eq!(top.machine_id, "km-1");
        assert_eq!(top.dst_port, 6443);
        assert_eq!(top.packets, 35);
        assert_eq!(top.bytes, 5000);
        assert_eq!(top.dropped_packets, 2);
        assert_eq!(top.verdict, FlowVerdict::Drop);
        assert_eq!(top.last_seen_epoch_secs, 120);

        // Substring q_filter matches case-insensitively on dst_ip / proto / machine.
        let filtered = build_flows_response(rows, Some("1.1.1.1"));
        assert_eq!(filtered.flows.len(), 1);
        assert_eq!(filtered.edges.len(), 1);
        assert_eq!(filtered.edges[0].machine_id, "km-2");
        assert_eq!(filtered.total_bytes, 500);
    }

    #[test]
    fn build_gpus_response_extracts_latest_per_machine_and_bdf() {
        let make_gpu = |epoch: u64, m: &str, bdf: &str, temp: f32, vram: u64| MachineGpuTelemetry {
            epoch_secs: epoch,
            machine_id: m.into(),
            hostname: format!("h-{m}"),
            gpu: GpuTelemetrySample {
                bdf: bdf.into(),
                vendor: "NVIDIA".into(),
                model: "H100".into(),
                driver: "nvidia".into(),
                temp_celsius: Some(temp),
                power_watts: Some(300.0),
                power_limit_watts: Some(350.0),
                vram_used_mib: Some(vram),
                vram_total_mib: Some(81_920),
                utilization_pct: Some(80),
                fan_pct: Some(50),
            },
        };

        let history = vec![
            make_gpu(100, "km-1", "0000:82:00.0", 60.0, 10_000),
            make_gpu(200, "km-1", "0000:82:00.0", 72.0, 42_000),
            make_gpu(150, "km-1", "0000:83:00.0", 55.0, 8_000),
            make_gpu(180, "km-2", "0000:01:00.0", 66.0, 20_000),
        ];

        let resp = build_gpus_response(history);
        assert_eq!(resp.history.len(), 4);
        assert_eq!(resp.gpus.len(), 3);

        let g0 = resp
            .gpus
            .iter()
            .find(|g| g.machine_id == "km-1" && g.gpu.bdf == "0000:82:00.0")
            .unwrap();
        assert_eq!(g0.epoch_secs, 200);
        assert_eq!(g0.gpu.temp_celsius, Some(72.0));
        assert_eq!(g0.gpu.vram_used_mib, Some(42_000));
    }

    #[test]
    fn build_overview_aggregates_machines_gpus_and_alerts() {
        let machines = vec![
            LatestMachineObserve {
                machine_id: "km-1".into(),
                hostname: "gpu-01".into(),
                epoch_secs: 200,
                ebpf_active: true,
                security_mode: "enforce".into(),
                active_flows: 12,
                dropped_packets: 5,
                sec_enforced_blocks: 4,
            },
            LatestMachineObserve {
                machine_id: "km-2".into(),
                hostname: "edge-02".into(),
                epoch_secs: 200,
                ebpf_active: false,
                security_mode: "audit".into(),
                active_flows: 3,
                dropped_packets: 2,
                sec_enforced_blocks: 0,
            },
        ];
        let gpus = vec![
            MachineGpuTelemetry {
                epoch_secs: 200,
                machine_id: "km-1".into(),
                hostname: "gpu-01".into(),
                gpu: GpuTelemetrySample {
                    bdf: "0000:82:00.0".into(),
                    vendor: "NVIDIA".into(),
                    model: "H100".into(),
                    driver: "nvidia".into(),
                    temp_celsius: Some(60.0),
                    power_watts: Some(250.0),
                    power_limit_watts: Some(350.0),
                    vram_used_mib: Some(20_000),
                    vram_total_mib: Some(80_000),
                    utilization_pct: Some(70),
                    fan_pct: Some(40),
                },
            },
            MachineGpuTelemetry {
                epoch_secs: 200,
                machine_id: "km-1".into(),
                hostname: "gpu-01".into(),
                gpu: GpuTelemetrySample {
                    bdf: "0000:83:00.0".into(),
                    vendor: "NVIDIA".into(),
                    model: "H100".into(),
                    driver: "nvidia".into(),
                    temp_celsius: Some(70.0),
                    power_watts: Some(300.0),
                    power_limit_watts: Some(350.0),
                    vram_used_mib: Some(30_000),
                    vram_total_mib: Some(80_000),
                    utilization_pct: Some(90),
                    fan_pct: Some(60),
                },
            },
        ];
        let alerts = vec![
            RuntimeSecurityAlert {
                id: "a1".into(),
                epoch_secs: 200,
                machine_id: "km-1".into(),
                hostname: "gpu-01".into(),
                rule_id: "KIRI-SEC-001".into(),
                severity: AlertSeverity::Critical,
                action: SecurityAction::Blocked,
                syscall: "init_module".into(),
                pid: 99,
                ppid: 1,
                uid: 0,
                comm: "insmod".into(),
                exe: "/sbin/insmod".into(),
                cmdline: "insmod rootkit.ko".into(),
                container_id: None,
                target_path: None,
                detail: "blocked kernel module load".into(),
                acknowledged: false,
            },
            RuntimeSecurityAlert {
                id: "a2".into(),
                epoch_secs: 190,
                machine_id: "km-1".into(),
                hostname: "gpu-01".into(),
                rule_id: "KIRI-SEC-002".into(),
                severity: AlertSeverity::High,
                action: SecurityAction::Alerted,
                syscall: "openat".into(),
                pid: 100,
                ppid: 1,
                uid: 0,
                comm: "cat".into(),
                exe: "/bin/cat".into(),
                cmdline: "cat /etc/shadow".into(),
                container_id: None,
                target_path: Some("/etc/shadow".into()),
                detail: "shadow read".into(),
                acknowledged: true,
            },
        ];

        let ov = build_overview(3, &machines, &gpus, &alerts, 10);
        assert_eq!(ov.total_machines, 3);
        assert_eq!(ov.ebpf_active_machines, 1);
        assert_eq!(ov.enforcing_machines, 1);
        assert_eq!(ov.active_flows, 15);
        assert_eq!(ov.dropped_packets, 7);
        assert_eq!(ov.total_gpus, 2);
        assert!((ov.total_gpu_power_watts - 550.0).abs() < 0.01);
        assert!((ov.avg_gpu_temp_celsius.unwrap() - 65.0).abs() < 0.01);
        assert_eq!(ov.total_vram_used_mib, 50_000);
        assert_eq!(ov.total_vram_total_mib, 160_000);
        assert_eq!(ov.open_alerts, 1);
        assert_eq!(ov.critical_alerts, 1);
        assert_eq!(ov.high_alerts, 0);
        assert_eq!(ov.total_blocked_anomalies, 4);
        assert_eq!(ov.total_audit_entries, 12);
    }

    #[test]
    fn search_unified_audit_merges_sorts_and_filters_both_streams() {
        let fleet = vec![
            AuditEvent {
                epoch_secs: 100,
                actor: "admin".into(),
                action: "TOKEN_CREATE".into(),
                target: "tok_abc".into(),
                detail: "Created join token".into(),
            },
            AuditEvent {
                epoch_secs: 300,
                actor: "ops-alice".into(),
                action: "APPROVE".into(),
                target: "km-1".into(),
                detail: "Approved machine gpu-01".into(),
            },
        ];
        let sec = vec![
            RuntimeSecurityAlert {
                id: "sec-1".into(),
                epoch_secs: 200,
                machine_id: "km-1".into(),
                hostname: "gpu-01".into(),
                rule_id: "KIRI-SEC-001".into(),
                severity: AlertSeverity::Critical,
                action: SecurityAction::Blocked,
                syscall: "ptrace".into(),
                pid: 777,
                ppid: 1,
                uid: 0,
                comm: "gdb".into(),
                exe: "/usr/bin/gdb".into(),
                cmdline: "gdb -p 1".into(),
                container_id: Some("ctr-app".into()),
                target_path: Some("/proc/1/mem".into()),
                detail: "Blocked ptrace injection".into(),
                acknowledged: false,
            },
            RuntimeSecurityAlert {
                id: "sec-2".into(),
                epoch_secs: 400,
                machine_id: "km-2".into(),
                hostname: "edge-02".into(),
                rule_id: "KIRI-SEC-004".into(),
                severity: AlertSeverity::Low,
                action: SecurityAction::Alerted,
                syscall: "execve".into(),
                pid: 888,
                ppid: 1,
                uid: 1000,
                comm: "curl".into(),
                exe: "/usr/bin/curl".into(),
                cmdline: "curl https://example.com".into(),
                container_id: None,
                target_path: None,
                detail: "Outbound curl detected".into(),
                acknowledged: false,
            },
        ];

        // 1. All sources sorted newest-first with limit pagination.
        let all = search_unified_audit(
            &fleet,
            &sec,
            &UnifiedAuditQuery {
                limit: 2,
                ..Default::default()
            },
        );
        assert_eq!(all.total_matched, 4);
        assert_eq!(all.entries.len(), 2);
        assert_eq!(all.entries[0].epoch_secs, 400);
        assert_eq!(all.entries[0].source, "security");
        assert_eq!(all.entries[1].epoch_secs, 300);
        assert_eq!(all.entries[1].source, "fleet");

        // 2. Source filter = fleet only.
        let fleet_only = search_unified_audit(
            &fleet,
            &sec,
            &UnifiedAuditQuery {
                source: Some("fleet"),
                ..Default::default()
            },
        );
        assert_eq!(fleet_only.total_matched, 2);
        assert!(fleet_only.entries.iter().all(|e| e.source == "fleet"));

        // 3. Severity + machine + time window + substring q filter.
        let filtered = search_unified_audit(
            &fleet,
            &sec,
            &UnifiedAuditQuery {
                source: Some("security"),
                severity: Some("CRITICAL"),
                machine: Some("gpu-01"),
                actor: Some("GDB"),
                action: Some("blocked"),
                q: Some("ptrace"),
                since: Some(150),
                until: Some(250),
                limit: 10,
            },
        );
        assert_eq!(filtered.total_matched, 1);
        assert_eq!(filtered.entries[0].id, "sec-1");
    }
}
