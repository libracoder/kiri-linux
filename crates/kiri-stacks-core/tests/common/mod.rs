#![allow(dead_code, unused_imports)]
pub use std::collections::{BTreeMap, BTreeSet};

pub use kiri_stacks_core::{
    ApplyError, ClusterSnapshot, Command, Effect, InMemoryStateMachine, RolloutStatus,
    StackStateMachine, TaskRecord, compute_plan,
};
pub use kiri_stacks_proto::{
    ConcurrencyPolicy, DomainSpec, EventKind, FailureAction, GpuDevice, GpuRequirement, GpuVendor,
    HealthProbe, HealthState, HealthcheckSpec, NodeInfo, PlacementSpec, PublishedRoute,
    ResourceSpec, ScaleBounds, ScheduleSpec, ServiceSpec, SpreadStrategy, StackSpec,
    TaskObservation, TaskState, TlsMode, UpdateOrder, UpdatePolicy, VolumeMount,
    validate_cron_5field,
};

pub fn sha(ch: char) -> String {
    format!("sha256:{}", ch.to_string().repeat(64))
}

pub fn node(id: &str) -> NodeInfo {
    NodeInfo {
        machine_id: id.into(),
        approved: true,
        cordoned: false,
        healthy: true,
        lease_expires_at_ms: 60_000,
        arch: "amd64".into(),
        labels: BTreeMap::new(),
        cpu_millicores_total: 4000,
        memory_mib_total: 8192,
        gpus: vec![],
    }
}

pub fn gpu(i: u32) -> GpuDevice {
    GpuDevice {
        physical_id: format!("pci{i}"),
        cdi_id: format!("nvidia.com/gpu={i}"),
        vendor: GpuVendor::Nvidia,
        model: "X".into(),
        vram_mib: Some(1000),
        hooks_free: true,
        vfio_bound: false,
    }
}

pub fn svc(img: &str, n: u32, dom: Option<&str>) -> ServiceSpec {
    svc_port(img, n, dom, 8080)
}

pub fn svc_port(img: &str, n: u32, dom: Option<&str>, port: u16) -> ServiceSpec {
    let probe = if dom.is_some() {
        serde_json::json!({ "kind": "tcp", "port": port })
    } else {
        serde_json::json!({ "kind": "exec", "command": ["true"] })
    };
    let mut s: ServiceSpec = serde_json::from_value(serde_json::json!({
        "image": img,
        "replicas": n,
        "healthcheck": { "probe": probe }
    }))
    .unwrap();
    if let Some(d) = dom {
        s.domains.push(DomainSpec {
            host: d.into(),
            port,
            tls: TlsMode::Auto,
            proxy_protocol: false,
        });
    }
    s
}

pub fn db(img: &str, n: &str) -> ServiceSpec {
    let mut s = svc(img, 1, None);
    s.placement.node = Some(n.into());
    s.update.order = UpdateOrder::StopFirst;
    s.volumes.push(VolumeMount {
        volume: "pg".into(),
        target: "/data".into(),
        read_only: false,
    });
    s
}

pub fn stack(name: &str, v: Vec<(&str, ServiceSpec)>) -> StackSpec {
    StackSpec {
        name: name.into(),
        services: v.into_iter().map(|(k, s)| (k.into(), s)).collect(),
        volumes: ["pg".to_string()].into(),
        secrets: BTreeSet::new(),
    }
}

pub fn dep(
    sm: &mut InMemoryStateMachine,
    t: u64,
    k: &str,
    s: StackSpec,
) -> Result<Vec<Effect>, ApplyError> {
    sm.apply(
        t,
        Command::DeployStack {
            idempotency_key: k.into(),
            expected_revision: None,
            spec: s,
        },
    )
}

pub fn obs(
    sm: &mut InMemoryStateMachine,
    t: u64,
    id: &str,
    st: TaskState,
    h: HealthState,
) -> Result<Vec<Effect>, ApplyError> {
    let r = sm.state().tasks[id].clone();
    sm.apply(
        t,
        Command::ReportObservation {
            machine_id: r.machine_id,
            observation: TaskObservation {
                task_id: r.task_id,
                attempt_id: r.attempt_id,
                generation: r.generation,
                container_id: None,
                mesh_ip: Some(format!("10.44.0.{}", (r.generation % 200) + 10)),
                state: st,
                health: h,
                exit_code: Some(1),
                oom_killed: false,
                error: None,
                last_logs: vec![],
            },
        },
    )
}

pub fn ok(sm: &mut InMemoryStateMachine, t: u64, id: &str) -> Vec<Effect> {
    obs(sm, t, id, TaskState::Running, HealthState::Healthy).unwrap()
}

pub fn ack(sm: &mut InMemoryStateMachine, t: u64) -> Vec<Effect> {
    let g = sm.state().route_generation;
    sm.apply(
        t,
        Command::AckRouteGeneration {
            route_generation: g,
        },
    )
    .unwrap()
}

pub fn live(sm: &InMemoryStateMachine, s: &str, v: &str) -> Vec<TaskRecord> {
    sm.state()
        .tasks
        .values()
        .filter(|t| t.stack == s && t.service == v && t.holds_reservation())
        .cloned()
        .collect()
}

pub fn all_ok(sm: &mut InMemoryStateMachine, t: u64, s: &str, v: &str) {
    for x in live(sm, s, v) {
        if !x.stop_requested {
            ok(sm, t, &x.task_id);
        }
    }
    ack(sm, t);
}

pub fn dispatched(e: &[Effect]) -> Vec<(String, String)> {
    e.iter()
        .filter_map(|x| match x {
            Effect::DispatchAssignment {
                machine_id,
                assignment,
            } => Some((machine_id.clone(), assignment.task_id.clone())),
            _ => None,
        })
        .collect()
}

pub fn routes(e: &[Effect]) -> Option<Vec<PublishedRoute>> {
    e.iter().rev().find_map(|x| match x {
        Effect::PublishRouteGeneration { routes, .. } => Some(routes.clone()),
        _ => None,
    })
}

pub fn newsm(ns: &[&str]) -> InMemoryStateMachine {
    let mut s = InMemoryStateMachine::new(1);
    for n in ns {
        s.apply(1000, Command::UpsertNode(node(n))).unwrap();
    }
    s
}

pub fn scale(
    sm: &mut InMemoryStateMachine,
    t: u64,
    k: &str,
    s: &str,
    v: &str,
    n: u32,
) -> Result<Vec<Effect>, ApplyError> {
    sm.apply(
        t,
        Command::ScaleService {
            idempotency_key: k.into(),
            stack: s.into(),
            service: v.into(),
            replicas: n,
        },
    )
}

// ---- Volume single-writer fencing regressions

pub fn stops(e: &[Effect]) -> Vec<String> {
    e.iter()
        .filter_map(|x| match x {
            Effect::StopTask { task_id, .. } => Some(task_id.clone()),
            _ => None,
        })
        .collect()
}

pub fn long_node(sm: &mut InMemoryStateMachine, t: u64, id: &str) {
    let mut n = node(id);
    n.lease_expires_at_ms = u64::MAX;
    sm.apply(t, Command::UpsertNode(n)).unwrap();
}

pub fn big_sm(ns: &[&str]) -> InMemoryStateMachine {
    let mut s = InMemoryStateMachine::new(1);
    for n in ns {
        long_node(&mut s, 1000, n);
    }
    s
}

pub fn stopped(e: &[Effect]) -> Vec<String> {
    e.iter()
        .filter_map(|x| match x {
            Effect::StopTask { task_id, .. } => Some(task_id.clone()),
            _ => None,
        })
        .collect()
}
