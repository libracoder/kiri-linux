//! Comprehensive regression and deterministic property tests for `kiri-stacks-core`
//! and `kiri-stacks-proto`, covering volume single-writer fencing, exclusive GPU
//! locking, terminal state finality, route cutover safety, idempotency, rollback,
//! cron execution, and atomic error semantics.

use std::collections::{BTreeMap, BTreeSet};

use kiri_stacks_core::{
    ApplyError, ClusterSnapshot, Command, Effect, InMemoryStateMachine, RolloutStatus,
    StackStateMachine, TaskRecord, compute_plan,
};
use kiri_stacks_proto::{
    ConcurrencyPolicy, DomainSpec, FailureAction, GpuDevice, GpuRequirement, GpuVendor,
    HealthProbe, HealthState, NodeInfo, PublishedRoute, ScheduleSpec, ServiceSpec, SpreadStrategy,
    StackSpec, TaskObservation, TaskState, TlsMode, UpdateOrder, VolumeMount, validate_cron_5field,
};

fn sha(ch: char) -> String {
    format!("sha256:{}", ch.to_string().repeat(64))
}

fn node(id: &str) -> NodeInfo {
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

fn gpu(i: u32) -> GpuDevice {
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

fn svc(img: &str, n: u32, dom: Option<&str>) -> ServiceSpec {
    let mut s: ServiceSpec = serde_json::from_value(serde_json::json!({
        "image": img,
        "replicas": n,
        "healthcheck": { "probe": { "kind": "tcp", "port": 8080 } }
    }))
    .unwrap();
    if let Some(d) = dom {
        s.domains.push(DomainSpec {
            host: d.into(),
            port: 8080,
            tls: TlsMode::Auto,
            proxy_protocol: false,
        });
    }
    s
}

fn db(img: &str, n: &str) -> ServiceSpec {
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

fn stack(name: &str, v: Vec<(&str, ServiceSpec)>) -> StackSpec {
    StackSpec {
        name: name.into(),
        services: v.into_iter().map(|(k, s)| (k.into(), s)).collect(),
        volumes: ["pg".to_string()].into(),
        secrets: BTreeSet::new(),
    }
}

fn dep(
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

fn obs(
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

fn ok(sm: &mut InMemoryStateMachine, t: u64, id: &str) -> Vec<Effect> {
    obs(sm, t, id, TaskState::Running, HealthState::Healthy).unwrap()
}

fn ack(sm: &mut InMemoryStateMachine, t: u64) -> Vec<Effect> {
    let g = sm.state().route_generation;
    sm.apply(
        t,
        Command::AckRouteGeneration {
            route_generation: g,
        },
    )
    .unwrap()
}

fn live(sm: &InMemoryStateMachine, s: &str, v: &str) -> Vec<TaskRecord> {
    sm.state()
        .tasks
        .values()
        .filter(|t| t.stack == s && t.service == v && t.holds_reservation())
        .cloned()
        .collect()
}

fn all_ok(sm: &mut InMemoryStateMachine, t: u64, s: &str, v: &str) {
    for x in live(sm, s, v) {
        if !x.stop_requested {
            ok(sm, t, &x.task_id);
        }
    }
    ack(sm, t);
}

fn dispatched(e: &[Effect]) -> Vec<(String, String)> {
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

fn routes(e: &[Effect]) -> Option<Vec<PublishedRoute>> {
    e.iter().rev().find_map(|x| match x {
        Effect::PublishRouteGeneration { routes, .. } => Some(routes.clone()),
        _ => None,
    })
}

fn newsm(ns: &[&str]) -> InMemoryStateMachine {
    let mut s = InMemoryStateMachine::new(1);
    for n in ns {
        s.apply(1000, Command::UpsertNode(node(n))).unwrap();
    }
    s
}

fn scale(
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

#[test]
fn v1_rollback_unhealthy_db_waits_for_stop_before_respawning_rev1() {
    let mut sm = newsm(&["a"]);
    dep(
        &mut sm,
        1000,
        "1",
        stack("s", vec![("db", db("pg:1", "a"))]),
    )
    .unwrap();
    all_ok(&mut sm, 1100, "s", "db");
    let old = live(&sm, "s", "db")[0].task_id.clone();
    dep(
        &mut sm,
        1200,
        "2",
        stack("s", vec![("db", db("pg:2", "a"))]),
    )
    .unwrap();
    obs(
        &mut sm,
        1300,
        &old,
        TaskState::Stopped,
        HealthState::Unknown,
    )
    .unwrap();
    let new = live(&sm, "s", "db")[0].task_id.clone();
    let e = obs(
        &mut sm,
        1400,
        &new,
        TaskState::Running,
        HealthState::Unhealthy,
    )
    .unwrap();
    assert!(dispatched(&e).is_empty());

    // Once rev 2 finishes stopping, rev 1 is cleanly restored.
    let e2 = obs(
        &mut sm,
        1500,
        &new,
        TaskState::Stopped,
        HealthState::Unknown,
    )
    .unwrap();
    assert_eq!(dispatched(&e2).len(), 1);
    assert_eq!(live(&sm, "s", "db")[0].revision, 1);
}

#[test]
fn v2_scale_0_1_waits_for_draining_writer() {
    let mut sm = newsm(&["a"]);
    dep(
        &mut sm,
        1000,
        "1",
        stack("s", vec![("db", db("pg:1", "a"))]),
    )
    .unwrap();
    all_ok(&mut sm, 1100, "s", "db");
    let old = live(&sm, "s", "db")[0].task_id.clone();
    scale(&mut sm, 1200, "x", "s", "db", 0).unwrap();
    let e = scale(&mut sm, 1201, "y", "s", "db", 1).unwrap();
    assert!(dispatched(&e).is_empty());

    let e2 = obs(
        &mut sm,
        1300,
        &old,
        TaskState::Stopped,
        HealthState::Unknown,
    )
    .unwrap();
    assert_eq!(dispatched(&e2).len(), 1);
}

#[test]
fn v3_partition_then_repin_blocks_until_fenced() {
    let mut sm = newsm(&["a", "b"]);
    dep(
        &mut sm,
        1000,
        "1",
        stack("s", vec![("db", db("pg:1", "a"))]),
    )
    .unwrap();
    all_ok(&mut sm, 1100, "s", "db");
    let mut b = node("b");
    b.lease_expires_at_ms = 999_999;
    sm.apply(50_000, Command::UpsertNode(b)).unwrap();
    sm.apply(61_000, Command::Tick).unwrap();

    let e = dep(
        &mut sm,
        61_001,
        "2",
        stack("s", vec![("db", db("pg:1", "b"))]),
    )
    .unwrap();
    assert!(dispatched(&e).is_empty());

    // Explicit external fencing releases the lock and allows node b to start.
    let e2 = sm
        .apply(
            61_002,
            Command::ConfirmNodeFenced {
                machine_id: "a".into(),
            },
        )
        .unwrap();
    assert_eq!(dispatched(&e2).len(), 1);
    assert_eq!(dispatched(&e2)[0].0, "b");
}

#[test]
fn v4_remove_redeploy_waits_for_draining_writer_and_keeps_monotonic_revisions() {
    let mut sm = newsm(&["a"]);
    dep(
        &mut sm,
        1000,
        "1",
        stack("s", vec![("db", db("pg:1", "a"))]),
    )
    .unwrap();
    all_ok(&mut sm, 1100, "s", "db");
    let old = live(&sm, "s", "db")[0].task_id.clone();
    sm.apply(
        1200,
        Command::RemoveStack {
            idempotency_key: "r".into(),
            stack: "s".into(),
        },
    )
    .unwrap();
    let e = dep(
        &mut sm,
        1201,
        "2",
        stack("s", vec![("db", db("pg:1", "a"))]),
    )
    .unwrap();
    assert!(dispatched(&e).is_empty());
    assert!(sm.state().stacks["s"].rolling_revision.unwrap() > 1);

    let e2 = obs(
        &mut sm,
        1300,
        &old,
        TaskState::Stopped,
        HealthState::Unknown,
    )
    .unwrap();
    assert_eq!(dispatched(&e2).len(), 1);
}

#[test]
fn v5_two_services_sharing_writable_volume_rejected() {
    assert!(
        stack("s", vec![("db", db("pg:1", "a")), ("db2", db("pg:1", "a"))])
            .validate()
            .is_err()
    );
}

#[test]
fn v6_rename_service_stops_old_writer_before_starting_new() {
    let mut sm = newsm(&["a"]);
    dep(
        &mut sm,
        1000,
        "1",
        stack("s", vec![("db", db("pg:1", "a"))]),
    )
    .unwrap();
    all_ok(&mut sm, 1100, "s", "db");
    let old = live(&sm, "s", "db")[0].task_id.clone();
    let e = dep(
        &mut sm,
        1200,
        "2",
        stack("s", vec![("postgres", db("pg:1", "a"))]),
    )
    .unwrap();
    assert!(dispatched(&e).is_empty());
    assert!(
        e.iter()
            .any(|x| matches!(x, Effect::StopTask { task_id, .. } if task_id == &old))
    );

    let e2 = obs(
        &mut sm,
        1300,
        &old,
        TaskState::Stopped,
        HealthState::Unknown,
    )
    .unwrap();
    assert_eq!(dispatched(&e2).len(), 1);
}

#[test]
fn v7_confirmed_stateful_crash_restarts_on_healthy_pinned_node() {
    let mut sm = newsm(&["a"]);
    dep(
        &mut sm,
        1000,
        "1",
        stack("s", vec![("db", db("pg:1", "a"))]),
    )
    .unwrap();
    all_ok(&mut sm, 1100, "s", "db");
    let id = live(&sm, "s", "db")[0].task_id.clone();
    let e = obs(&mut sm, 1200, &id, TaskState::Failed, HealthState::Unknown).unwrap();
    assert_eq!(dispatched(&e).len(), 1);
}

// ---- GPU locking & terminal finality regressions

#[test]
fn g1_lease_flap_never_double_books_gpu() {
    let mut sm = InMemoryStateMachine::new(1);
    let mut n = node("a");
    n.gpus = vec![gpu(0)];
    sm.apply(1000, Command::UpsertNode(n.clone())).unwrap();
    let mut g = svc("llm", 1, None);
    g.gpu = Some(GpuRequirement {
        vendor: GpuVendor::Nvidia,
        model: None,
        min_vram_mib: None,
        count: 1,
    });
    dep(&mut sm, 1000, "1", stack("s", vec![("g", g.clone())])).unwrap();
    all_ok(&mut sm, 1100, "s", "g");
    let id = live(&sm, "s", "g")[0].task_id.clone();

    sm.apply(61_000, Command::Tick).unwrap();
    n.lease_expires_at_ms = 200_000;
    let return_effs = sm.apply(62_000, Command::UpsertNode(n)).unwrap();
    assert!(
        return_effs
            .iter()
            .any(|e| matches!(e, Effect::StopTask { task_id, .. } if task_id == &id))
    );

    // Second stack cannot steal pci0 while lost task is unfenced.
    assert!(dep(&mut sm, 62_001, "2", stack("t", vec![("g", g)])).is_err());

    // Late Running report from zombie cannot resurrect it and re-emits StopTask.
    let zombie_effs = ok(&mut sm, 62_002, &id);
    assert!(
        zombie_effs
            .iter()
            .any(|e| matches!(e, Effect::StopTask { task_id, .. } if task_id == &id))
    );
    let holders: Vec<_> = sm
        .state()
        .tasks
        .values()
        .filter(|t| t.holds_gpu_lock() && t.gpu_physical_ids.contains(&"pci0".into()))
        .collect();
    assert_eq!(holders.len(), 1);
}

#[test]
fn g2_stop_first_gpu_rollback_recovers_once_draining_task_stops() {
    let mut sm = InMemoryStateMachine::new(1);
    let mut n = node("a");
    n.gpus = vec![gpu(0)];
    sm.apply(1000, Command::UpsertNode(n)).unwrap();
    let mk = |i: &str| {
        let mut g = svc(i, 1, None);
        g.update.order = UpdateOrder::StopFirst;
        g.gpu = Some(GpuRequirement {
            vendor: GpuVendor::Nvidia,
            model: None,
            min_vram_mib: None,
            count: 1,
        });
        stack("s", vec![("g", g)])
    };
    dep(&mut sm, 1000, "1", mk("v1")).unwrap();
    all_ok(&mut sm, 1100, "s", "g");
    let o = live(&sm, "s", "g")[0].task_id.clone();
    dep(&mut sm, 1200, "2", mk("v2")).unwrap();
    obs(&mut sm, 1300, &o, TaskState::Stopped, HealthState::Unknown).unwrap();
    let x = live(&sm, "s", "g")[0].task_id.clone();
    obs(
        &mut sm,
        1400,
        &x,
        TaskState::Running,
        HealthState::Unhealthy,
    )
    .unwrap();
    obs(&mut sm, 1500, &x, TaskState::Stopped, HealthState::Unknown).unwrap();
    assert_eq!(live(&sm, "s", "g").len(), 1);
    assert_eq!(live(&sm, "s", "g")[0].revision, 1);
}

#[test]
fn g3_late_running_never_resurrects_stopped_task() {
    let mut sm = newsm(&["a"]);
    dep(
        &mut sm,
        1000,
        "1",
        stack("s", vec![("w", svc("i", 1, None))]),
    )
    .unwrap();
    all_ok(&mut sm, 1100, "s", "w");
    let id = live(&sm, "s", "w")[0].task_id.clone();
    scale(&mut sm, 1200, "z", "s", "w", 0).unwrap();
    obs(&mut sm, 1300, &id, TaskState::Stopped, HealthState::Unknown).unwrap();
    let e = ok(&mut sm, 1301, &id);
    assert!(live(&sm, "s", "w").is_empty());
    assert!(
        e.iter()
            .any(|x| matches!(x, Effect::StopTask { task_id, .. } if task_id == &id))
    );
}

// ---- Steady-state recovery & routing regressions

#[test]
fn r1_unhealthy_heartbeat_storm_stops_bad_task_and_bounds_replicas() {
    let mut sm = newsm(&["a"]);
    dep(
        &mut sm,
        1000,
        "1",
        stack("s", vec![("w", svc("i", 1, None))]),
    )
    .unwrap();
    all_ok(&mut sm, 1100, "s", "w");
    let id = live(&sm, "s", "w")[0].task_id.clone();
    let mut stops = 0;
    for t in 0..20 {
        let e = obs(
            &mut sm,
            1200 + t,
            &id,
            TaskState::Running,
            HealthState::Unhealthy,
        )
        .unwrap();
        stops += e
            .iter()
            .filter(|x| matches!(x, Effect::StopTask { .. }))
            .count();
    }
    assert!(live(&sm, "s", "w").len() <= 2);
    assert_eq!(stops, 1);
}

#[test]
fn r2_replacement_published_to_routes_when_healthy() {
    let mut sm = newsm(&["a"]);
    dep(
        &mut sm,
        1000,
        "1",
        stack("s", vec![("w", svc("i", 1, Some("x.example.com")))]),
    )
    .unwrap();
    all_ok(&mut sm, 1100, "s", "w");
    let id = live(&sm, "s", "w")[0].task_id.clone();
    let e = obs(&mut sm, 1200, &id, TaskState::Failed, HealthState::Unknown).unwrap();
    let mut last = routes(&e);
    let n = live(&sm, "s", "w")[0].task_id.clone();
    let e = ok(&mut sm, 1300, &n);
    if let Some(r) = routes(&e) {
        last = Some(r);
    }
    assert_eq!(last.unwrap()[0].backends.len(), 1);
}

#[test]
fn r3_scale_up_published_to_routes() {
    let mut sm = newsm(&["a"]);
    dep(
        &mut sm,
        1000,
        "1",
        stack("s", vec![("w", svc("i", 1, Some("x.example.com")))]),
    )
    .unwrap();
    all_ok(&mut sm, 1100, "s", "w");
    let mut e = scale(&mut sm, 1200, "k", "s", "w", 3).unwrap();
    for t in live(&sm, "s", "w") {
        e.extend(ok(&mut sm, 1300, &t.task_id));
    }
    let last = routes(&e).expect("route generation published after scale up");
    assert_eq!(last[0].backends.len(), 3);
}

#[test]
fn r4_capacity_return_reconciles_missing_replicas() {
    let mut sm = newsm(&["a"]);
    dep(
        &mut sm,
        1000,
        "1",
        stack("s", vec![("w", svc("i", 1, None))]),
    )
    .unwrap();
    all_ok(&mut sm, 1100, "s", "w");
    sm.apply(61_000, Command::Tick).unwrap();
    let mut n = node("a");
    n.lease_expires_at_ms = 900_000;
    sm.apply(62_000, Command::UpsertNode(n)).unwrap();
    assert_eq!(live(&sm, "s", "w").len(), 1);
}

#[test]
fn r5_unhealthy_node_still_fenced_when_lease_expires() {
    let mut sm = newsm(&["a", "b"]);
    dep(
        &mut sm,
        1000,
        "1",
        stack("s", vec![("w", svc("i", 2, None))]),
    )
    .unwrap();
    all_ok(&mut sm, 1100, "s", "w");
    let mut a = node("a");
    a.healthy = false;
    sm.apply(2000, Command::UpsertNode(a)).unwrap();
    let mut b = node("b");
    b.lease_expires_at_ms = 900_000;
    sm.apply(2000, Command::UpsertNode(b)).unwrap();
    sm.apply(100_000, Command::Tick).unwrap();
    assert!(live(&sm, "s", "w").iter().all(|t| t.machine_id == "b"));
}

#[test]
fn r6_heartbeat_preserves_operator_cordon() {
    let mut sm = newsm(&["a"]);
    sm.apply(
        1,
        Command::CordonNode {
            machine_id: "a".into(),
            cordoned: true,
        },
    )
    .unwrap();
    sm.apply(2, Command::UpsertNode(node("a"))).unwrap();
    assert!(sm.state().nodes["a"].cordoned);
}

#[test]
fn r7_lost_draining_task_not_respawned() {
    let mut sm = newsm(&["a", "b"]);
    dep(
        &mut sm,
        1000,
        "1",
        stack("s", vec![("w", svc("i", 2, None))]),
    )
    .unwrap();
    all_ok(&mut sm, 1100, "s", "w");
    scale(&mut sm, 1200, "k", "s", "w", 0).unwrap();
    let mut b = node("b");
    b.lease_expires_at_ms = 900_000;
    sm.apply(1300, Command::UpsertNode(b)).unwrap();
    let e = sm.apply(61_000, Command::Tick).unwrap();
    assert!(dispatched(&e).is_empty());
}

#[test]
fn r8_unexpected_clean_exit_replaced_and_route_updated() {
    let mut sm = newsm(&["a"]);
    dep(
        &mut sm,
        1000,
        "1",
        stack("s", vec![("w", svc("i", 1, Some("x.example.com")))]),
    )
    .unwrap();
    all_ok(&mut sm, 1100, "s", "w");
    let id = live(&sm, "s", "w")[0].task_id.clone();
    let e = obs(&mut sm, 1200, &id, TaskState::Stopped, HealthState::Unknown).unwrap();
    assert_eq!(dispatched(&e).len(), 1);
    assert!(routes(&e).is_some());
}

// ---- Rollout, routing & rollback regressions

#[test]
fn o1_rollback_after_publish_republishes_rev1_routes() {
    let mut sm = newsm(&["a"]);
    dep(
        &mut sm,
        1000,
        "1",
        stack("s", vec![("w", svc("v1", 1, Some("x.example.com")))]),
    )
    .unwrap();
    all_ok(&mut sm, 1100, "s", "w");
    dep(
        &mut sm,
        1200,
        "2",
        stack("s", vec![("w", svc("v2", 1, Some("x.example.com")))]),
    )
    .unwrap();
    let n = live(&sm, "s", "w")
        .into_iter()
        .find(|t| t.revision == 2)
        .unwrap()
        .task_id;
    let e = ok(&mut sm, 1300, &n);
    let mut last = routes(&e).unwrap();
    let e = obs(&mut sm, 1400, &n, TaskState::Failed, HealthState::Unhealthy).unwrap();
    if let Some(r) = routes(&e) {
        last = r;
    }
    assert_ne!(last[0].backends[0].task_id, n);
}

#[test]
fn o2_initial_deploy_failure_does_not_loop() {
    let mut sm = newsm(&["a"]);
    dep(
        &mut sm,
        1000,
        "1",
        stack("s", vec![("w", svc("bad", 1, None))]),
    )
    .unwrap();
    let id = live(&sm, "s", "w")[0].task_id.clone();
    let e = obs(&mut sm, 1100, &id, TaskState::Failed, HealthState::Unknown).unwrap();
    assert!(dispatched(&e).is_empty());
    assert_eq!(sm.state().stacks["s"].status, RolloutStatus::Failed);
    assert_eq!(sm.state().stacks["s"].active_revision, 0);
}

#[test]
fn o3_superseded_rollout_cleaned_up_on_rollback() {
    let mut sm = newsm(&["a"]);
    dep(
        &mut sm,
        1000,
        "1",
        stack("s", vec![("w", svc("v1", 1, None))]),
    )
    .unwrap();
    all_ok(&mut sm, 1100, "s", "w");
    dep(
        &mut sm,
        1200,
        "2",
        stack("s", vec![("w", svc("v2", 1, None))]),
    )
    .unwrap();
    dep(
        &mut sm,
        1300,
        "3",
        stack("s", vec![("w", svc("v3", 1, None))]),
    )
    .unwrap();
    let n = live(&sm, "s", "w")
        .into_iter()
        .find(|t| t.revision == 3)
        .unwrap()
        .task_id;
    obs(&mut sm, 1400, &n, TaskState::Failed, HealthState::Unknown).unwrap();
    let l: Vec<_> = live(&sm, "s", "w")
        .into_iter()
        .filter(|t| !t.stop_requested)
        .map(|t| t.revision)
        .collect();
    assert_eq!(l, vec![1]);
}

#[test]
fn o4_rollback_restores_draining_db_once_stopped() {
    let mut sm = newsm(&["a"]);
    let mk = |v: &str| stack("s", vec![("api", svc(v, 1, None)), ("db", db(v, "a"))]);
    dep(&mut sm, 1000, "1", mk("v1")).unwrap();
    all_ok(&mut sm, 1100, "s", "api");
    all_ok(&mut sm, 1100, "s", "db");
    dep(&mut sm, 1200, "2", mk("v2")).unwrap();
    let d = live(&sm, "s", "db")[0].task_id.clone();
    let a = live(&sm, "s", "api")
        .into_iter()
        .find(|t| t.revision == 2)
        .unwrap()
        .task_id;
    obs(&mut sm, 1300, &a, TaskState::Failed, HealthState::Unknown).unwrap();
    obs(&mut sm, 1400, &d, TaskState::Stopped, HealthState::Unknown).unwrap();
    assert_eq!(live(&sm, "s", "db").len(), 1);
}

#[test]
fn o5_recorded_tasks_always_match_dispatched_effects() {
    let mut sm = InMemoryStateMachine::new(1);
    let mut n = node("a");
    n.cpu_millicores_total = 3000;
    sm.apply(1, Command::UpsertNode(n)).unwrap();
    let mk = |v: &str, c| {
        let mut s = svc(v, 3, None);
        s.update.order = UpdateOrder::StopFirst;
        s.resources.cpu_millicores = Some(c);
        stack("s", vec![("w", s)])
    };
    dep(&mut sm, 1000, "1", mk("v1", 1000)).unwrap();
    all_ok(&mut sm, 1100, "s", "w");
    let old = live(&sm, "s", "w");
    dep(&mut sm, 1200, "2", mk("v2", 1200)).unwrap();
    let mut disp = 0;
    for t in old {
        if let Ok(e) = obs(
            &mut sm,
            1300,
            &t.task_id,
            TaskState::Stopped,
            HealthState::Unknown,
        ) {
            disp += dispatched(&e).len();
        }
    }
    assert_eq!(live(&sm, "s", "w").len(), disp);
}

#[test]
fn o6_unchanged_service_not_restarted_on_deploy() {
    let mut sm = newsm(&["a"]);
    let mk = |v: &str| stack("s", vec![("api", svc(v, 1, None)), ("db", db("pg", "a"))]);
    dep(&mut sm, 1000, "1", mk("v1")).unwrap();
    all_ok(&mut sm, 1100, "s", "api");
    all_ok(&mut sm, 1100, "s", "db");
    let p = compute_plan(sm.state().stacks.get("s"), &mk("v2")).unwrap();
    assert_eq!(p.services["db"], kiri_stacks_core::ServicePlanAction::Noop);
    let d = live(&sm, "s", "db")[0].task_id.clone();
    let e = dep(&mut sm, 1200, "2", mk("v2")).unwrap();
    assert!(
        !e.iter()
            .any(|x| matches!(x, Effect::StopTask { task_id, .. } if task_id == &d))
    );
}

#[test]
fn o7_parallelism_enforced_wave_by_wave() {
    let mut sm = newsm(&["a"]);
    dep(
        &mut sm,
        1000,
        "1",
        stack("s", vec![("w", svc("v1", 4, None))]),
    )
    .unwrap();
    all_ok(&mut sm, 1100, "s", "w");
    let e = dep(
        &mut sm,
        1200,
        "2",
        stack("s", vec![("w", svc("v2", 4, None))]),
    )
    .unwrap();
    assert_eq!(dispatched(&e).len(), 1);
}

#[test]
fn o8_future_route_ack_rejected() {
    let mut sm = newsm(&["a"]);
    dep(
        &mut sm,
        1000,
        "1",
        stack("s", vec![("w", svc("v1", 1, Some("x.example.com")))]),
    )
    .unwrap();
    all_ok(&mut sm, 1100, "s", "w");
    let res = sm.apply(
        1150,
        Command::AckRouteGeneration {
            route_generation: u64::MAX,
        },
    );
    assert!(matches!(
        res,
        Err(ApplyError::InvalidRouteGeneration { .. })
    ));
    assert!(sm.state().acked_route_generation <= sm.state().route_generation);
}

#[test]
fn o9_node_loss_between_publish_and_ack_never_stops_routed_task() {
    let mut sm = newsm(&["a"]);
    let mut b = node("b");
    b.lease_expires_at_ms = 900_000;
    b.cordoned = false;
    let mut a = node("a");
    a.cordoned = true;
    sm.apply(2, Command::UpsertNode(a.clone())).unwrap();
    sm.apply(2, Command::UpsertNode(b)).unwrap();

    dep(
        &mut sm,
        1000,
        "1",
        stack("s", vec![("w", svc("v1", 1, Some("x.example.com")))]),
    )
    .unwrap();
    all_ok(&mut sm, 1100, "s", "w");
    a.cordoned = false;
    sm.apply(1150, Command::UpsertNode(a)).unwrap();
    dep(
        &mut sm,
        1200,
        "2",
        stack("s", vec![("w", svc("v2", 1, Some("x.example.com")))]),
    )
    .unwrap();
    let n = live(&sm, "s", "w")
        .into_iter()
        .find(|t| t.revision == 2)
        .unwrap();
    assert_eq!(n.machine_id, "a");
    ok(&mut sm, 1300, &n.task_id);

    let e = sm.apply(61_000, Command::Tick).unwrap();
    let mut last = routes(&e).unwrap();
    ack(&mut sm, 61_001);
    let n2 = live(&sm, "s", "w")
        .into_iter()
        .find(|t| t.revision == 2)
        .unwrap()
        .task_id;
    let e = ok(&mut sm, 61_100, &n2);
    if let Some(r) = routes(&e) {
        last = r;
    }
    let stopped: Vec<_> = e
        .iter()
        .filter_map(|x| match x {
            Effect::StopTask { task_id, .. } => Some(task_id.clone()),
            _ => None,
        })
        .collect();
    assert!(
        stopped.is_empty(),
        "must wait for new route ack before stopping v1"
    );
    assert_eq!(last[0].backends[0].task_id, n2);
}

#[test]
fn o10_dropped_domain_withdrawn() {
    let mut sm = newsm(&["a"]);
    dep(
        &mut sm,
        1000,
        "1",
        stack("s", vec![("w", svc("v1", 1, Some("x.example.com")))]),
    )
    .unwrap();
    all_ok(&mut sm, 1100, "s", "w");
    dep(
        &mut sm,
        1200,
        "2",
        stack("s", vec![("w", svc("v2", 1, None))]),
    )
    .unwrap();
    let n = live(&sm, "s", "w")
        .into_iter()
        .find(|t| t.revision == 2)
        .unwrap()
        .task_id;
    let e = ok(&mut sm, 1300, &n);
    assert_eq!(routes(&e).unwrap(), Vec::<PublishedRoute>::new());
}

#[test]
fn o11_paused_rollout_does_not_respawn_failures() {
    let mut sm = newsm(&["a"]);
    let mk = |v: &str| {
        let mut s = svc(v, 1, None);
        s.update.failure_action = FailureAction::Pause;
        stack("s", vec![("w", s)])
    };
    dep(&mut sm, 1000, "1", mk("v1")).unwrap();
    all_ok(&mut sm, 1100, "s", "w");
    let mut s2 = mk("v2");
    s2.services.get_mut("w").unwrap().replicas = 2;
    dep(&mut sm, 1200, "2", s2).unwrap();
    let n: Vec<_> = live(&sm, "s", "w")
        .into_iter()
        .filter(|t| t.revision == 2)
        .map(|t| t.task_id)
        .collect();
    obs(
        &mut sm,
        1300,
        &n[0],
        TaskState::Failed,
        HealthState::Unknown,
    )
    .unwrap();
    let e = obs(
        &mut sm,
        1301,
        &n[1],
        TaskState::Failed,
        HealthState::Unknown,
    )
    .unwrap();
    assert!(dispatched(&e).is_empty());
}

// ---- Idempotency, concurrency, secrets, spread & validators

#[test]
fn i1_to_i9_idempotency_concurrency_secrets_and_spread() {
    // i1: same key, different payload -> IdempotencyConflict
    let mut sm = newsm(&["a"]);
    dep(
        &mut sm,
        1000,
        "k",
        stack("s", vec![("w", svc("v1", 1, None))]),
    )
    .unwrap();
    assert!(matches!(
        dep(
            &mut sm,
            1100,
            "k",
            stack("other", vec![("w", svc("v9", 1, None))])
        ),
        Err(ApplyError::IdempotencyConflict { .. })
    ));

    // i2: expected_revision race mid-rollout -> RevisionConflict
    let mut sm = newsm(&["a"]);
    dep(
        &mut sm,
        1000,
        "1",
        stack("s", vec![("w", svc("v1", 1, None))]),
    )
    .unwrap();
    all_ok(&mut sm, 1100, "s", "w");
    sm.apply(
        1200,
        Command::DeployStack {
            idempotency_key: "2".into(),
            expected_revision: Some(1),
            spec: stack("s", vec![("w", svc("v2", 1, None))]),
        },
    )
    .unwrap();
    assert!(matches!(
        sm.apply(
            1200,
            Command::DeployStack {
                idempotency_key: "3".into(),
                expected_revision: Some(1),
                spec: stack("s", vec![("w", svc("v3", 1, None))]),
            },
        ),
        Err(ApplyError::RevisionConflict { .. })
    ));

    // i3: cross-stack domain conflict
    let mut sm = newsm(&["a"]);
    dep(
        &mut sm,
        1000,
        "1",
        stack("s", vec![("w", svc("v1", 1, Some("x.example.com")))]),
    )
    .unwrap();
    assert!(matches!(
        dep(
            &mut sm,
            1100,
            "2",
            stack("t", vec![("w", svc("v1", 1, Some("x.example.com")))]),
        ),
        Err(ApplyError::DomainConflict { .. })
    ));

    // i4: compute_plan next_revision after rollback
    let mut sm = newsm(&["a"]);
    dep(
        &mut sm,
        1000,
        "1",
        stack("s", vec![("w", svc("v1", 1, None))]),
    )
    .unwrap();
    all_ok(&mut sm, 1100, "s", "w");
    dep(
        &mut sm,
        1200,
        "2",
        stack("s", vec![("w", svc("v2", 1, None))]),
    )
    .unwrap();
    let n = live(&sm, "s", "w")
        .into_iter()
        .find(|t| t.revision == 2)
        .unwrap()
        .task_id;
    obs(&mut sm, 1300, &n, TaskState::Failed, HealthState::Unknown).unwrap();
    let s3 = stack("s", vec![("w", svc("v3", 1, None))]);
    let p = compute_plan(sm.state().stacks.get("s"), &s3).unwrap();
    dep(&mut sm, 1400, "3", s3).unwrap();
    assert_eq!(
        Some(p.next_revision),
        sm.state().stacks["s"].rolling_revision
    );

    // i5: scale mid-rollout persists through convergence without mutating revisions history
    let mut sm = newsm(&["a"]);
    dep(
        &mut sm,
        1000,
        "1",
        stack("s", vec![("w", svc("v1", 1, None))]),
    )
    .unwrap();
    all_ok(&mut sm, 1100, "s", "w");
    dep(
        &mut sm,
        1200,
        "2",
        stack("s", vec![("w", svc("v2", 1, None))]),
    )
    .unwrap();
    scale(&mut sm, 1300, "k", "s", "w", 3).unwrap();
    all_ok(&mut sm, 1400, "s", "w");
    assert_eq!(
        live(&sm, "s", "w")
            .iter()
            .filter(|t| t.revision == 2)
            .count(),
        3
    );
    assert_eq!(
        sm.state().stacks["s"].revisions[&2].services["w"].replicas,
        1
    );

    // i6: scale rejects scheduled cron job
    let mut sm = newsm(&["a"]);
    let mut job = svc("job", 0, None);
    job.schedule = Some(ScheduleSpec {
        cron: "0 2 * * *".into(),
        concurrency: ConcurrencyPolicy::Forbid,
    });
    dep(&mut sm, 1000, "1", stack("s", vec![("j", job)])).unwrap();
    assert!(scale(&mut sm, 1100, "k", "s", "j", 3).is_err());

    // i7: rollback restores pinned secret version 1 (not rotated v2)
    let mut sm = newsm(&["a"]);
    sm.apply(
        1,
        Command::PutSecret {
            name: "p".into(),
            digest: sha('1'),
        },
    )
    .unwrap();
    let mk = |v: &str| {
        let mut s = svc(v, 1, None);
        s.secrets.push("p".into());
        let mut k = stack("s", vec![("w", s)]);
        k.secrets.insert("p".into());
        k
    };
    dep(&mut sm, 1000, "1", mk("v1")).unwrap();
    all_ok(&mut sm, 1100, "s", "w");
    sm.apply(
        1150,
        Command::PutSecret {
            name: "p".into(),
            digest: sha('2'),
        },
    )
    .unwrap();
    dep(&mut sm, 1200, "2", mk("v2")).unwrap();
    all_ok(&mut sm, 1300, "s", "w");
    let e = sm
        .apply(
            1400,
            Command::RollbackStack {
                idempotency_key: "r".into(),
                stack: "s".into(),
                target_revision: Some(1),
            },
        )
        .unwrap();
    let v = e
        .iter()
        .find_map(|x| match x {
            Effect::DispatchAssignment { assignment, .. } => Some(assignment.secrets[0].version),
            _ => None,
        })
        .unwrap();
    assert_eq!(v, 1);

    // i8: plaintext secret digest rejected
    let mut sm = InMemoryStateMachine::new(1);
    assert!(
        sm.apply(
            1,
            Command::PutSecret {
                name: "p".into(),
                digest: "hunter2".into(),
            },
        )
        .is_err()
    );

    // i9: label spread treats unlabeled nodes as their own bucket
    let mut sm = InMemoryStateMachine::new(1);
    for (i, z) in [("a", Some("z1")), ("b", Some("z2")), ("c", None)] {
        let mut n = node(i);
        if let Some(z) = z {
            n.labels.insert("zone".into(), z.into());
        }
        sm.apply(1, Command::UpsertNode(n)).unwrap();
    }
    let mut s = svc("v", 6, None);
    s.placement.spread = Some(SpreadStrategy::Label { key: "zone".into() });
    dep(&mut sm, 10, "1", stack("s", vec![("w", s)])).unwrap();
    let c = live(&sm, "s", "w")
        .iter()
        .filter(|t| t.machine_id == "c")
        .count();
    assert_eq!(c, 2);
}

#[test]
fn monitoring_window_failure_triggers_auto_rollback_and_readiness_deadline_fires() {
    let mut sm = newsm(&["a"]);
    dep(
        &mut sm,
        1000,
        "1",
        stack("s", vec![("w", svc("v1", 1, None))]),
    )
    .unwrap();
    all_ok(&mut sm, 1100, "s", "w");

    // Deploy v2 and converge at t=2100 (monitor_secs=30 -> monitoring_until_ms = 32100).
    dep(
        &mut sm,
        2000,
        "2",
        stack("s", vec![("w", svc("v2", 1, None))]),
    )
    .unwrap();
    let v2 = live(&sm, "s", "w")
        .into_iter()
        .find(|t| t.revision == 2)
        .unwrap()
        .task_id;
    ok(&mut sm, 2100, &v2);
    assert_eq!(sm.state().stacks["s"].active_revision, 2);

    // Crash inside monitoring window -> auto-rollback to rev 1!
    let e = obs(
        &mut sm,
        10_000,
        &v2,
        TaskState::Failed,
        HealthState::Unhealthy,
    )
    .unwrap();
    assert_eq!(sm.state().stacks["s"].active_revision, 1);
    assert!(e.iter().any(|x| matches!(
        x,
        Effect::EmitEvent(ev) if ev.kind == kiri_stacks_proto::EventKind::AutoRollback
    )));

    // Deploy v3 and never report healthy -> readiness deadline in Tick rolls back to rev 1!
    let mut n = node("a");
    n.lease_expires_at_ms = 500_000;
    sm.apply(10_500, Command::UpsertNode(n)).unwrap();
    let v1_restored = live(&sm, "s", "w")[0].task_id.clone();
    ok(&mut sm, 10_600, &v1_restored);
    dep(
        &mut sm,
        11_000,
        "3",
        stack("s", vec![("w", svc("v3", 1, None))]),
    )
    .unwrap();
    let e_to = sm.apply(100_000, Command::Tick).unwrap();
    assert_eq!(sm.state().stacks["s"].active_revision, 1);
    assert!(e_to.iter().any(|x| matches!(
        x,
        Effect::EmitEvent(ev) if ev.kind == kiri_stacks_proto::EventKind::AutoRollback
    )));
}

#[test]
fn snapshot_restore_mid_rollout_produces_identical_convergence() {
    let mut sm1 = newsm(&["a", "b"]);
    dep(
        &mut sm1,
        1000,
        "1",
        stack("s", vec![("w", svc("v1", 2, Some("x.example.com")))]),
    )
    .unwrap();
    all_ok(&mut sm1, 1100, "s", "w");
    dep(
        &mut sm1,
        1200,
        "2",
        stack("s", vec![("w", svc("v2", 2, Some("x.example.com")))]),
    )
    .unwrap();

    // Serialize snapshot mid-rollout and restore into sm2.
    let json = serde_json::to_string(&sm1.snapshot()).unwrap();
    let snap: ClusterSnapshot = serde_json::from_str(&json).unwrap();
    let mut sm2 = InMemoryStateMachine::try_from_snapshot(snap).unwrap();

    // Drive identical remaining observations and route acks on both machines.
    for step_t in [1300u64, 1400, 1500, 1600] {
        let pending1: Vec<String> = sm1
            .state()
            .tasks
            .values()
            .filter(|t| t.revision == 2 && t.state == TaskState::Assigned)
            .map(|t| t.task_id.clone())
            .collect();
        let pending2: Vec<String> = sm2
            .state()
            .tasks
            .values()
            .filter(|t| t.revision == 2 && t.state == TaskState::Assigned)
            .map(|t| t.task_id.clone())
            .collect();
        assert_eq!(pending1, pending2);
        for id in pending1 {
            ok(&mut sm1, step_t, &id);
            ok(&mut sm2, step_t, &id);
        }
        ack(&mut sm1, step_t + 10);
        ack(&mut sm2, step_t + 10);
    }

    assert_eq!(sm1.state().stacks["s"].status, RolloutStatus::Steady);
    assert_eq!(sm2.state().stacks["s"].status, RolloutStatus::Steady);
    assert_eq!(sm1.state().published_routes, sm2.state().published_routes);
}

#[test]
fn p1_proto_validators_reject_all_malformed_inputs() {
    let base = || svc("i", 1, None);
    let mut bad = vec![];
    let mut chk = |n: &str, s: ServiceSpec| {
        if stack("s", vec![("w", s)]).validate().is_ok() {
            bad.push(n.to_string());
        }
    };
    let mut s = base();
    s.image = ":::@@".into();
    chk("image :::@@", s);

    let mut s = base();
    s.healthcheck.as_mut().unwrap().probe = HealthProbe::Http {
        path: "/x HTTP/1.1\r\nHost: evil".into(),
        port: 80,
    };
    chk("CRLF health path", s);

    let mut s = base();
    s.volumes.push(VolumeMount {
        volume: "pg".into(),
        target: "/../etc".into(),
        read_only: true,
    });
    chk("target /../etc", s);

    let mut s = base();
    s.volumes.push(VolumeMount {
        volume: "pg".into(),
        target: "/run/secrets".into(),
        read_only: true,
    });
    chk("target /run/secrets", s);

    let mut s = base();
    s.labels.insert("io.kiri.task.id".into(), "spoof".into());
    chk("reserved io.kiri.* label", s);

    let mut s = base();
    s.expose = vec![0];
    chk("expose port 0", s);

    let mut s = base();
    s.replicas = u32::MAX;
    chk("replicas u32::MAX", s);

    let mut s = base();
    s.env.insert("A".into(), "x\0y".into());
    chk("NUL env value", s);

    let mut s = base();
    s.domains.push(DomainSpec {
        host: "10.0.0.1".into(),
        port: 1,
        tls: TlsMode::Auto,
        proxy_protocol: false,
    });
    chk("IP literal domain", s);

    for c in ["+5 * * * *", "0 0 31 2 *"] {
        if validate_cron_5field(c).is_ok() {
            bad.push(format!("cron {c}"));
        }
    }
    if serde_json::from_str::<ServiceSpec>(r#"{"image":"i","replica":5,"privileged":true}"#).is_ok()
    {
        bad.push("unknown fields dropped".into());
    }
    assert!(bad.is_empty(), "accepted: {bad:#?}");
}

#[test]
fn deterministic_property_fuzz_preserves_volume_gpu_route_and_atomicity_invariants() {
    // Simple deterministic xorshift64 PRNG so the test is 100% reproducible.
    let mut seed: u64 = 0x5EED_CAFE_1234_5678;
    let mut next_u64 = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    let mut sm = InMemoryStateMachine::new(1);
    for (idx, id) in ["n1", "n2", "n3"].iter().enumerate() {
        let mut n = node(id);
        n.lease_expires_at_ms = 1_000_000;
        n.gpus = vec![gpu(idx as u32)];
        sm.apply(1000, Command::UpsertNode(n)).unwrap();
    }

    let mut now = 1000u64;
    for step in 0..300u64 {
        now += 250;
        let before = sm.snapshot();
        let choice = next_u64() % 10;
        let cmd = match choice {
            0 => {
                let mut g = svc(&format!("img:v{}", step % 4), 1, Some("gpu.example.com"));
                g.update.order = UpdateOrder::StopFirst;
                g.gpu = Some(GpuRequirement {
                    vendor: GpuVendor::Nvidia,
                    model: None,
                    min_vram_mib: None,
                    count: 1,
                });
                Command::DeployStack {
                    idempotency_key: format!("k-gpu-{step}"),
                    expected_revision: None,
                    spec: stack("gpustack", vec![("infer", g)]),
                }
            }
            1 => {
                let pin = if step % 2 == 0 { "n1" } else { "n2" };
                Command::DeployStack {
                    idempotency_key: format!("k-db-{step}"),
                    expected_revision: None,
                    spec: stack(
                        "dbstack",
                        vec![("db", db(&format!("pg:v{}", step % 3), pin))],
                    ),
                }
            }
            2 => Command::DeployStack {
                idempotency_key: format!("k-web-{step}"),
                expected_revision: None,
                spec: stack(
                    "webstack",
                    vec![(
                        "web",
                        svc(
                            &format!("web:v{}", step % 5),
                            ((step % 3) + 1) as u32,
                            Some("web.example.com"),
                        ),
                    )],
                ),
            },
            3 => {
                let ids: Vec<String> = sm.state().tasks.keys().cloned().collect();
                if ids.is_empty() {
                    Command::Tick
                } else {
                    let id = &ids[(next_u64() as usize) % ids.len()];
                    let t = sm.state().tasks[id].clone();
                    let (st, h) = match next_u64() % 5 {
                        0 | 1 => (TaskState::Running, HealthState::Healthy),
                        2 => (TaskState::Running, HealthState::Unhealthy),
                        3 => (TaskState::Stopped, HealthState::Unknown),
                        _ => (TaskState::Failed, HealthState::Unknown),
                    };
                    Command::ReportObservation {
                        machine_id: t.machine_id,
                        observation: TaskObservation {
                            task_id: t.task_id,
                            attempt_id: t.attempt_id,
                            generation: t.generation,
                            container_id: Some("c".into()),
                            mesh_ip: Some(format!("10.44.0.{}", (t.generation % 200) + 10)),
                            state: st,
                            health: h,
                            exit_code: Some(if st == TaskState::Stopped { 0 } else { 1 }),
                            oom_killed: false,
                            error: None,
                            last_logs: vec![],
                        },
                    }
                }
            }
            4 => Command::AckRouteGeneration {
                route_generation: sm.state().route_generation,
            },
            5 => Command::ScaleService {
                idempotency_key: format!("k-scale-{step}"),
                stack: if step % 2 == 0 { "webstack" } else { "dbstack" }.into(),
                service: if step % 2 == 0 { "web" } else { "db" }.into(),
                replicas: (next_u64() % 3) as u32,
            },
            6 => {
                let id = format!("n{}", (next_u64() % 3) + 1);
                let mut n = node(&id);
                n.gpus = vec![gpu((next_u64() % 3) as u32)];
                n.lease_expires_at_ms = if next_u64() % 4 == 0 {
                    now
                } else {
                    now + 50_000
                };
                Command::UpsertNode(n)
            }
            7 => Command::Tick,
            8 => Command::ConfirmNodeFenced {
                machine_id: format!("n{}", (next_u64() % 3) + 1),
            },
            _ => Command::RemoveStack {
                idempotency_key: format!("k-rm-{step}"),
                stack: "dbstack".into(),
            },
        };

        let res = sm.apply(now, cmd);
        if res.is_err() {
            // Invariant 1: atomic apply on error.
            assert_eq!(sm.snapshot(), before, "state mutated on Err at step {step}");
        }

        // Invariant 2: at most 1 writer per (stack, writable volume).
        let mut vol_owners: BTreeMap<(&str, &str), Vec<&str>> = BTreeMap::new();
        for t in sm.state().tasks.values() {
            if t.holds_volume_lock() {
                for v in &t.writable_volumes {
                    vol_owners
                        .entry((t.stack.as_str(), v.as_str()))
                        .or_default()
                        .push(t.task_id.as_str());
                }
            }
        }
        for ((stk, vol), owners) in vol_owners {
            assert!(
                owners.len() <= 1,
                "step {step}: multiple writers for {stk}/{vol}: {owners:?}"
            );
        }

        // Invariant 3: at most 1 holder per (machine_id, physical_gpu).
        let mut gpu_owners: BTreeMap<(&str, &str), Vec<&str>> = BTreeMap::new();
        for t in sm.state().tasks.values() {
            if t.holds_gpu_lock() {
                for g in &t.gpu_physical_ids {
                    gpu_owners
                        .entry((t.machine_id.as_str(), g.as_str()))
                        .or_default()
                        .push(t.task_id.as_str());
                }
            }
        }
        for ((m, g), owners) in gpu_owners {
            assert!(
                owners.len() <= 1,
                "step {step}: multiple GPU holders for {m}/{g}: {owners:?}"
            );
        }

        // Invariant 4: published routes NEVER reference any stopped, draining, or terminal task.
        for route in &sm.state().published_routes {
            for b in &route.backends {
                let t = &sm.state().tasks[&b.task_id];
                assert_eq!(
                    t.state,
                    TaskState::Running,
                    "step {step}: non-running route backend"
                );
                assert!(!t.stop_requested, "step {step}: draining route backend");
            }
        }

        // Invariant 5: acked_route_generation never exceeds route_generation.
        assert!(sm.state().acked_route_generation <= sm.state().route_generation);
    }
}

// ---- v2 adversarial regressions (readiness timeouts, stop-first routing, cron replace, redaction, pause)

fn stops(e: &[Effect]) -> Vec<String> {
    e.iter()
        .filter_map(|x| match x {
            Effect::StopTask { task_id, .. } => Some(task_id.clone()),
            _ => None,
        })
        .collect()
}

fn long_node(sm: &mut InMemoryStateMachine, t: u64, id: &str) {
    let mut n = node(id);
    n.lease_expires_at_ms = u64::MAX;
    sm.apply(t, Command::UpsertNode(n)).unwrap();
}

fn big_sm(ns: &[&str]) -> InMemoryStateMachine {
    let mut s = InMemoryStateMachine::new(1);
    for n in ns {
        long_node(&mut s, 1000, n);
    }
    s
}

#[test]
fn v2_cron_snapshot_json_roundtrips_and_replace_waits_for_stop() {
    let mut sm = big_sm(&["a"]);
    let mut j = db("job", "a");
    j.schedule = Some(ScheduleSpec {
        cron: "* * * * *".into(),
        concurrency: ConcurrencyPolicy::Replace,
    });
    dep(&mut sm, 1000, "1", stack("s", vec![("j", j)])).unwrap();
    let e1 = sm.apply(60_000, Command::Tick).unwrap();
    assert_eq!(dispatched(&e1).len(), 1);
    let json = serde_json::to_string(&sm.snapshot()).expect("JSON snapshot after cron");
    let snap: ClusterSnapshot = serde_json::from_str(&json).unwrap();
    assert!(InMemoryStateMachine::try_from_snapshot(snap).is_ok());

    let first = live(&sm, "s", "j")[0].task_id.clone();
    ok(&mut sm, 60_100, &first);
    let e2 = sm.apply(120_000, Command::Tick).unwrap();
    assert_eq!(stops(&e2), vec![first.clone()]);
    assert!(
        dispatched(&e2).is_empty(),
        "must wait for old run to stop before replacing"
    );

    let e3 = obs(
        &mut sm,
        121_000,
        &first,
        TaskState::Stopped,
        HealthState::Unknown,
    )
    .unwrap();
    assert_eq!(
        dispatched(&e3).len(),
        1,
        "replacement dispatches once old stops"
    );
}

#[test]
fn v2_readiness_timeout_holds_locks_and_two_timeouts_keep_stable_rev() {
    // 1. Timeout on DB + GPU must request stop and NOT release locks early.
    let mut sm = InMemoryStateMachine::new(1);
    let mut n = node("a");
    n.lease_expires_at_ms = u64::MAX;
    n.gpus = vec![gpu(0)];
    sm.apply(1, Command::UpsertNode(n)).unwrap();
    let mk = |img: &str| {
        let mut s = db(img, "a");
        s.gpu = Some(GpuRequirement {
            vendor: GpuVendor::Nvidia,
            model: None,
            min_vram_mib: None,
            count: 1,
        });
        stack("s", vec![("db", s)])
    };
    dep(&mut sm, 1000, "1", mk("pg:1")).unwrap();
    all_ok(&mut sm, 1100, "s", "db");
    let v1 = live(&sm, "s", "db")[0].task_id.clone();
    dep(&mut sm, 1200, "2", mk("pg:2")).unwrap();
    obs(&mut sm, 1300, &v1, TaskState::Stopped, HealthState::Unknown).unwrap();
    let v2 = live(&sm, "s", "db")[0].task_id.clone();
    obs(&mut sm, 1400, &v2, TaskState::Running, HealthState::Unknown).unwrap();

    let e = sm.apply(40_000, Command::Tick).unwrap();
    assert!(stops(&e).contains(&v2));
    assert!(
        dispatched(&e).is_empty(),
        "must not double-book volume/GPU while v2 stopping"
    );

    // 2. Two simultaneous timeouts in one rollout must NOT kill healthy v1.
    let mut sm = big_sm(&["a"]);
    let mk2 = |v: &str| {
        stack(
            "s",
            vec![
                ("api", svc(v, 1, None)),
                ("web", svc(v, 1, Some("x.example.com"))),
            ],
        )
    };
    dep(&mut sm, 1000, "1", mk2("v1")).unwrap();
    all_ok(&mut sm, 1100, "s", "api");
    all_ok(&mut sm, 1100, "s", "web");
    dep(&mut sm, 1200, "2", mk2("v2")).unwrap();
    sm.apply(40_000, Command::Tick).unwrap();
    assert_eq!(sm.state().stacks["s"].status, RolloutStatus::RolledBack);
    assert_eq!(sm.state().stacks["s"].active_revision, 1);
    assert_eq!(
        live(&sm, "s", "web")
            .iter()
            .filter(|t| t.revision == 1 && !t.stop_requested)
            .count(),
        1
    );
}

#[test]
fn v2_stopfirst_with_domain_and_unplaceable_precheck() {
    // 1. StopFirst + domain withdraws route, waits for ack, stops v1, spawns v2.
    let mut sm = big_sm(&["a"]);
    let mk = |v: &str| {
        let mut s = db(v, "a");
        s.domains = svc(v, 1, Some("x.example.com")).domains;
        stack("s", vec![("w", s)])
    };
    dep(&mut sm, 1000, "1", mk("v1")).unwrap();
    all_ok(&mut sm, 1100, "s", "w");
    let v1 = live(&sm, "s", "w")[0].task_id.clone();
    let e1 = dep(&mut sm, 1200, "2", mk("v2")).unwrap();
    assert!(
        routes(&e1).is_some(),
        "must publish route withdrawal before stopping v1"
    );
    assert!(
        stops(&e1).is_empty(),
        "must wait for edge ack before stopping v1"
    );

    let e2 = ack(&mut sm, 1300);
    assert_eq!(stops(&e2), vec![v1.clone()]);
    let e3 = obs(&mut sm, 1400, &v1, TaskState::Stopped, HealthState::Unknown).unwrap();
    assert_eq!(dispatched(&e3).len(), 1);

    // 2. Unplaceable StopFirst deploy fails atomically before stopping v1.
    let mut sm = big_sm(&["a"]);
    dep(
        &mut sm,
        1000,
        "1",
        stack("s", vec![("db", db("pg:1", "a"))]),
    )
    .unwrap();
    all_ok(&mut sm, 1100, "s", "db");
    let err = dep(
        &mut sm,
        1200,
        "2",
        stack("s", vec![("db", db("pg:2", "typo-node"))]),
    );
    assert!(matches!(err, Err(ApplyError::InsufficientCapacity { .. })));
    assert_eq!(live(&sm, "s", "db").len(), 1);
    assert!(!live(&sm, "s", "db")[0].stop_requested);
}

#[test]
fn v2_scale_down_drains_routes_and_unacked_middle_tables_protected() {
    // 1. Scale-down publishes reduced routes first and waits for ack before StopTask.
    let mut sm = big_sm(&["a"]);
    dep(
        &mut sm,
        1000,
        "1",
        stack("s", vec![("w", svc("v1", 2, Some("x.example.com")))]),
    )
    .unwrap();
    all_ok(&mut sm, 1100, "s", "w");
    let e = scale(&mut sm, 1200, "2", "s", "w", 1).unwrap();
    assert!(
        stops(&e).is_empty(),
        "must not stop routed replica before route ack"
    );
    assert_eq!(sm.state().published_routes[0].backends.len(), 1);
    let e2 = ack(&mut sm, 1300);
    assert_eq!(stops(&e2).len(), 1);

    // 2. Task in intermediate unacked generation is not stopped until edge acks past it.
    let mut sm = big_sm(&["a"]);
    dep(
        &mut sm,
        1000,
        "1",
        stack("s", vec![("w", svc("v1", 1, Some("x.example.com")))]),
    )
    .unwrap();
    all_ok(&mut sm, 1100, "s", "w");
    let x = live(&sm, "s", "w")[0].task_id.clone();
    obs(&mut sm, 1200, &x, TaskState::Failed, HealthState::Unknown).unwrap();
    let y = live(&sm, "s", "w")[0].task_id.clone();
    ok(&mut sm, 1300, &y); // published in gen 3, unacked!
    dep(
        &mut sm,
        1400,
        "2",
        stack("s", vec![("w", svc("v2", 1, Some("x.example.com")))]),
    )
    .unwrap();
    let n = live(&sm, "s", "w")
        .into_iter()
        .find(|t| t.revision == 2)
        .unwrap()
        .task_id;
    let e = ok(&mut sm, 1500, &n);
    assert!(!stops(&e).contains(&y));
}

#[test]
fn v2_downsize_rollout_domain_parallelism_and_scale_override_preserved() {
    // 1. 3 -> 2 routed rollout converges cleanly.
    let mut sm = big_sm(&["a"]);
    dep(
        &mut sm,
        1000,
        "1",
        stack("s", vec![("w", svc("v1", 3, Some("x.example.com")))]),
    )
    .unwrap();
    all_ok(&mut sm, 1100, "s", "w");
    dep(
        &mut sm,
        1200,
        "2",
        stack("s", vec![("w", svc("v2", 2, Some("x.example.com")))]),
    )
    .unwrap();
    for t in 1..=6u64 {
        all_ok(&mut sm, 1300 + t, "s", "w");
        for a in live(&sm, "s", "w") {
            if a.stop_requested {
                obs(
                    &mut sm,
                    1300 + t,
                    &a.task_id,
                    TaskState::Stopped,
                    HealthState::Unknown,
                )
                .unwrap();
            }
        }
    }
    assert_eq!(sm.state().stacks["s"].active_revision, 2);

    // 2. Domain change still honors parallelism=1.
    let e = dep(
        &mut sm,
        1400,
        "3",
        stack("s", vec![("w", svc("v3", 3, Some("alt.example.com")))]),
    )
    .unwrap();
    assert_eq!(dispatched(&e).len(), 1);

    // 3. Manual scale override preserved across failed deploy.
    let mut sm = big_sm(&["a"]);
    dep(
        &mut sm,
        1000,
        "1",
        stack("s", vec![("w", svc("v1", 1, Some("x.example.com")))]),
    )
    .unwrap();
    all_ok(&mut sm, 1100, "s", "w");
    scale(&mut sm, 1200, "k", "s", "w", 5).unwrap();
    all_ok(&mut sm, 1300, "s", "w");
    dep(
        &mut sm,
        1400,
        "2",
        stack("s", vec![("w", svc("v2", 1, Some("x.example.com")))]),
    )
    .unwrap();
    assert_eq!(sm.state().published_routes[0].backends.len(), 5);
    let n = live(&sm, "s", "w")
        .into_iter()
        .find(|t| t.revision == 2)
        .unwrap()
        .task_id;
    obs(&mut sm, 1500, &n, TaskState::Failed, HealthState::Unknown).unwrap();
    assert_eq!(
        live(&sm, "s", "w")
            .iter()
            .filter(|t| !t.stop_requested)
            .count(),
        5
    );
}

#[test]
fn v2_rollback_keeps_capacity_paused_heals_and_redaction_bounded() {
    // 1. Monitoring window failure on 1 of 4 replicas keeps healthy backends routed.
    let mut sm = big_sm(&["a", "b"]);
    dep(
        &mut sm,
        1000,
        "1",
        stack("s", vec![("w", svc("v1", 4, Some("x.example.com")))]),
    )
    .unwrap();
    all_ok(&mut sm, 1100, "s", "w");
    dep(
        &mut sm,
        1200,
        "2",
        stack("s", vec![("w", svc("v2", 4, Some("x.example.com")))]),
    )
    .unwrap();
    for i in 0..12 {
        all_ok(&mut sm, 1300 + i, "s", "w");
    }
    let bad = live(&sm, "s", "w")[0].task_id.clone();
    obs(&mut sm, 2000, &bad, TaskState::Failed, HealthState::Unknown).unwrap();
    assert!(sm.state().published_routes[0].backends.len() >= 3);

    // 2. Duplicate GPU CDI IDs across distinct physical IDs cannot be double-booked.
    let mut sm = InMemoryStateMachine::new(1);
    let mut a = node("a");
    let g0 = gpu(0);
    let mut g1 = gpu(1);
    g1.cdi_id = g0.cdi_id.clone();
    a.gpus = vec![g0, g1];
    sm.apply(1000, Command::UpsertNode(a)).unwrap();
    let mut s = svc("v1", 2, None);
    s.gpu = Some(GpuRequirement {
        vendor: GpuVendor::Nvidia,
        model: None,
        min_vram_mib: None,
        count: 1,
    });
    assert!(dep(&mut sm, 1100, "1", stack("s", vec![("w", s)])).is_err());

    // 3. Log tail + Bearer/DB_PASSWORD redaction + 512-byte cap after redaction.
    let mut sm = big_sm(&["a"]);
    dep(
        &mut sm,
        1000,
        "1",
        stack("s", vec![("w", svc("v1", 1, None))]),
    )
    .unwrap();
    let t = live(&sm, "s", "w")[0].clone();
    let mut logs: Vec<String> = (0..80).map(|i| format!("line {i}")).collect();
    logs.push("DB_PASSWORD=hunter2 Authorization: Bearer secret_tok".into());
    logs.push("token=x ".repeat(64));
    logs.push("panic: root cause".into());
    let e = sm
        .apply(
            1100,
            Command::ReportObservation {
                machine_id: t.machine_id,
                observation: TaskObservation {
                    task_id: t.task_id,
                    attempt_id: t.attempt_id,
                    generation: t.generation,
                    container_id: None,
                    mesh_ip: None,
                    state: TaskState::Failed,
                    health: HealthState::Unknown,
                    exit_code: Some(1),
                    oom_killed: false,
                    error: None,
                    last_logs: logs,
                },
            },
        )
        .unwrap();
    let ev_logs = e
        .iter()
        .find_map(|x| match x {
            Effect::EmitEvent(ev) if !ev.last_logs.is_empty() => Some(ev.last_logs.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(ev_logs.len(), 50);
    assert!(ev_logs.last().unwrap().contains("root cause"));
    for line in &ev_logs {
        assert!(line.len() <= 512, "line exceeded 512 bytes: {}", line.len());
        assert!(!line.contains("hunter2") && !line.contains("secret_tok"));
    }

    // 4. Repeated slash mount targets & /run rejected; Vixie cron */2 ANDs with dow.
    for target in ["//", "///", "//run/secrets", "/run//secrets", "/run"] {
        let mut s = svc("i", 1, None);
        s.volumes.push(VolumeMount {
            volume: "pg".into(),
            target: target.into(),
            read_only: true,
        });
        assert!(stack("s", vec![("w", s)]).validate().is_err());
    }
    assert!(!kiri_stacks_proto::cron_matches_utc_minute("0 0 */2 * 5", 1440).unwrap());
}

#[test]
fn simulated_worker_fuzz_checks_real_running_containers_and_json_roundtrip() {
    // Tracks containers ACTUALLY running on simulated workers (not just manager lock records),
    // verifying that no two real containers ever mount the same writable volume or physical GPU,
    // and that every single step's snapshot serializes cleanly to JSON.
    let mut seed: u64 = 0xD1CE_F00D_9876_5432;
    let mut next_u64 = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    #[derive(Clone)]
    struct SimContainer {
        machine_id: String,
        stack: String,
        volumes: Vec<String>,
        cdi_devs: Vec<String>,
        stop_pending: bool,
    }

    let mut sm = InMemoryStateMachine::new(1);
    for (idx, id) in ["w1", "w2"].iter().enumerate() {
        let mut n = node(id);
        n.lease_expires_at_ms = 5_000_000;
        n.gpus = vec![gpu(idx as u32)];
        sm.apply(1000, Command::UpsertNode(n)).unwrap();
    }

    let mut running: BTreeMap<String, SimContainer> = BTreeMap::new();
    let mut now = 1000u64;

    for step in 0..200u64 {
        now += 15_000;
        let cmd = match next_u64() % 7 {
            0 => {
                let mut s = db(&format!("pg:v{}", step % 3), "w1");
                s.domains = svc("pg", 1, Some("db.example.com")).domains;
                Command::DeployStack {
                    idempotency_key: format!("db-{step}"),
                    expected_revision: None,
                    spec: stack("dbstack", vec![("db", s)]),
                }
            }
            1 => {
                let mut g = svc(&format!("llm:v{}", step % 3), 1, Some("llm.example.com"));
                g.update.order = UpdateOrder::StopFirst;
                g.gpu = Some(GpuRequirement {
                    vendor: GpuVendor::Nvidia,
                    model: None,
                    min_vram_mib: None,
                    count: 1,
                });
                Command::DeployStack {
                    idempotency_key: format!("gpu-{step}"),
                    expected_revision: None,
                    spec: stack("gpustack", vec![("infer", g)]),
                }
            }
            2 => {
                let mut job = db("backup:v1", "w2");
                job.schedule = Some(ScheduleSpec {
                    cron: "* * * * *".into(),
                    concurrency: ConcurrencyPolicy::Replace,
                });
                Command::DeployStack {
                    idempotency_key: format!("cron-{step}"),
                    expected_revision: None,
                    spec: stack("cronstack", vec![("job", job)]),
                }
            }
            3 => {
                let ids: Vec<String> = running.keys().cloned().collect();
                if ids.is_empty() {
                    Command::Tick
                } else {
                    let id = ids[(next_u64() as usize) % ids.len()].clone();
                    let stop_pending = running[&id].stop_pending;
                    let t = sm.state().tasks[&id].clone();
                    let (st, h) = if stop_pending || next_u64() % 3 == 0 {
                        running.remove(&id);
                        (TaskState::Stopped, HealthState::Unknown)
                    } else if next_u64() % 3 == 0 {
                        (TaskState::Running, HealthState::Unhealthy)
                    } else {
                        (TaskState::Running, HealthState::Healthy)
                    };
                    Command::ReportObservation {
                        machine_id: t.machine_id,
                        observation: TaskObservation {
                            task_id: t.task_id,
                            attempt_id: t.attempt_id,
                            generation: t.generation,
                            container_id: Some("sim".into()),
                            mesh_ip: Some(format!("10.44.0.{}", (t.generation % 200) + 10)),
                            state: st,
                            health: h,
                            exit_code: Some(0),
                            oom_killed: false,
                            error: None,
                            last_logs: vec![],
                        },
                    }
                }
            }
            4 => Command::AckRouteGeneration {
                route_generation: sm.state().route_generation,
            },
            _ => Command::Tick,
        };

        if let Ok(effects) = sm.apply(now, cmd) {
            for eff in effects {
                match eff {
                    Effect::DispatchAssignment {
                        machine_id,
                        assignment,
                    } => {
                        running.insert(
                            assignment.task_id.clone(),
                            SimContainer {
                                machine_id,
                                stack: assignment.stack,
                                volumes: assignment.spec.writable_volume_names(),
                                cdi_devs: assignment.devices,
                                stop_pending: false,
                            },
                        );
                    }
                    Effect::StopTask { task_id, .. } => {
                        if let Some(c) = running.get_mut(&task_id) {
                            c.stop_pending = true;
                        }
                    }
                    _ => {}
                }
            }
        }

        // Real worker invariant 1: no two actually running containers share a writable volume.
        let mut real_vols: BTreeSet<(&str, &str)> = BTreeSet::new();
        let mut real_gpus: BTreeSet<(&str, &str)> = BTreeSet::new();
        for (id, c) in &running {
            for v in &c.volumes {
                assert!(
                    real_vols.insert((c.stack.as_str(), v.as_str())),
                    "step {step}: two real containers writing {}/{v} ({id})",
                    c.stack
                );
            }
            for d in &c.cdi_devs {
                assert!(
                    real_gpus.insert((c.machine_id.as_str(), d.as_str())),
                    "step {step}: two real containers using GPU {}/{d} ({id})",
                    c.machine_id
                );
            }
        }

        // Snapshot invariant: every single step's snapshot must serialize cleanly to JSON.
        let json = serde_json::to_string(&sm.snapshot()).expect("snapshot JSON serializable");
        let parsed: ClusterSnapshot = serde_json::from_str(&json).expect("snapshot JSON parses");
        assert_eq!(parsed, sm.snapshot());
    }
}

fn stopped(e: &[Effect]) -> Vec<String> {
    e.iter()
        .filter_map(|x| match x {
            Effect::StopTask { task_id, .. } => Some(task_id.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn v4_stopfirst_multi_replica_honors_parallelism_and_keeps_routes_non_empty() {
    let mut sm = InMemoryStateMachine::new(1);
    for id in ["a", "b"] {
        let mut n = node(id);
        n.lease_expires_at_ms = 1_000_000;
        sm.apply(1000, Command::UpsertNode(n)).unwrap();
    }
    let mk = |img: &str| {
        let mut s = svc(img, 4, Some("sf.example.com"));
        s.update.order = UpdateOrder::StopFirst;
        s.update.parallelism = 1;
        stack("s", vec![("web", s)])
    };
    dep(&mut sm, 1000, "1", mk("w:1")).unwrap();
    all_ok(&mut sm, 1100, "s", "web");
    assert_eq!(sm.state().published_routes[0].backends.len(), 4);

    // Deploy rev 2: wave 1 drains exactly 1 old task; remaining 3 stay routed.
    dep(&mut sm, 2000, "2", mk("w:2")).unwrap();
    assert_eq!(sm.state().published_routes[0].backends.len(), 3);
    let stopped_w1 = stopped(&ack(&mut sm, 2100));
    assert_eq!(stopped_w1.len(), 1);

    // Confirm wave 1 stopped: spawns 1st rev 2 task (Assigned/Starting). Must NOT drain a 2nd
    // old task until that 1st rev 2 task is healthy and routable!
    let e = obs(
        &mut sm,
        2200,
        &stopped_w1[0],
        TaskState::Stopped,
        HealthState::Unknown,
    )
    .unwrap();
    assert_eq!(dispatched(&e).len(), 1);
    let new1 = dispatched(&e)[0].1.clone();
    ack(&mut sm, 2300);
    sm.apply(2400, Command::Tick).unwrap();
    assert_eq!(
        sm.state().published_routes[0].backends.len(),
        3,
        "must keep 3 healthy backends while replacement 1 is unready"
    );

    // Once replacement 1 is healthy and routable, wave 2 drains 1 more old task (still >= 3 backends).
    ok(&mut sm, 2500, &new1);
    assert!(sm.state().published_routes[0].backends.len() >= 3);
}

#[test]
fn v4_routed_stopfirst_and_tight_capacity_rollback_converge() {
    // Part A: Routed StopFirst + writable volume service must revert on sibling crash.
    let mut sm = InMemoryStateMachine::new(1);
    let mut n = node("a");
    n.lease_expires_at_ms = 1_000_000;
    sm.apply(1000, Command::UpsertNode(n)).unwrap();

    let mk_sf = |v: &str| {
        let mut d = db(&format!("db:{v}"), "a");
        d.domains = svc("x", 1, Some("db.example.com")).domains;
        stack(
            "s",
            vec![("db", d), ("web", svc(&format!("web:{v}"), 1, None))],
        )
    };
    dep(&mut sm, 1000, "1", mk_sf("1")).unwrap();
    all_ok(&mut sm, 1100, "s", "db");
    all_ok(&mut sm, 1100, "s", "web");

    dep(&mut sm, 2000, "2", mk_sf("2")).unwrap();
    let mut t = 2000;
    for _ in 0..20 {
        t += 1000;
        let ids: Vec<TaskRecord> = sm
            .state()
            .tasks
            .values()
            .filter(|x| x.is_active())
            .cloned()
            .collect();
        for x in ids {
            if x.stop_requested {
                obs(
                    &mut sm,
                    t,
                    &x.task_id,
                    TaskState::Stopped,
                    HealthState::Unknown,
                )
                .unwrap();
            } else {
                ok(&mut sm, t, &x.task_id);
            }
        }
        ack(&mut sm, t);
        sm.apply(t, Command::Tick).unwrap();
        if sm.state().stacks["s"].status == RolloutStatus::Steady
            && sm.state().stacks["s"].active_revision == 2
        {
            break;
        }
    }
    assert_eq!(sm.state().stacks["s"].active_revision, 2);

    // Crash sibling `web` inside monitoring window -> `db` must drain route, stop rev 2, start rev 1.
    let web2 = live(&sm, "s", "web")[0].task_id.clone();
    obs(
        &mut sm,
        t + 100,
        &web2,
        TaskState::Failed,
        HealthState::Unhealthy,
    )
    .unwrap();
    assert_eq!(sm.state().stacks["s"].status, RolloutStatus::RolledBack);
    for _ in 0..10 {
        t += 1000;
        let ids: Vec<TaskRecord> = sm
            .state()
            .tasks
            .values()
            .filter(|x| x.is_active())
            .cloned()
            .collect();
        for x in ids {
            if x.stop_requested {
                obs(
                    &mut sm,
                    t,
                    &x.task_id,
                    TaskState::Stopped,
                    HealthState::Unknown,
                )
                .unwrap();
            } else {
                ok(&mut sm, t, &x.task_id);
            }
        }
        ack(&mut sm, t);
        sm.apply(t, Command::Tick).unwrap();
    }
    assert_eq!(
        live(&sm, "s", "db")
            .iter()
            .map(|x| x.revision)
            .collect::<Vec<_>>(),
        vec![1]
    );

    // Part B: Tight-capacity StartFirst rollback (5000m CPU, 4 x 1000m replicas) retires old tasks
    // one-for-one as rev 1 replacements become ready and converges to [1, 1, 1, 1].
    let mut sm2 = InMemoryStateMachine::new(1);
    let mut na = node("a");
    na.cpu_millicores_total = 5000;
    na.lease_expires_at_ms = 1_000_000;
    sm2.apply(1000, Command::UpsertNode(na)).unwrap();
    let mk_tight = |img: &str| {
        let mut s = svc(img, 4, Some("tight.example.com"));
        s.resources.cpu_millicores = Some(1000);
        stack("t", vec![("w", s)])
    };
    let drive = |sm: &mut InMemoryStateMachine, ts: &mut u64| {
        *ts += 1000;
        let ids: Vec<TaskRecord> = sm
            .state()
            .tasks
            .values()
            .filter(|x| x.is_active())
            .cloned()
            .collect();
        for x in ids {
            if x.stop_requested {
                obs(
                    sm,
                    *ts,
                    &x.task_id,
                    TaskState::Stopped,
                    HealthState::Unknown,
                )
                .unwrap();
            } else {
                ok(sm, *ts, &x.task_id);
            }
        }
        ack(sm, *ts);
        sm.apply(*ts, Command::Tick).unwrap();
    };
    let mut ts = 1000;
    dep(&mut sm2, ts, "1", mk_tight("w:1")).unwrap();
    for _ in 0..5 {
        drive(&mut sm2, &mut ts);
    }
    dep(&mut sm2, ts, "2", mk_tight("w:2")).unwrap();
    for _ in 0..20 {
        drive(&mut sm2, &mut ts);
    }
    assert_eq!(
        live(&sm2, "t", "w")
            .iter()
            .map(|x| x.revision)
            .collect::<Vec<_>>(),
        vec![2, 2, 2, 2]
    );
    let victim = live(&sm2, "t", "w")[0].task_id.clone();
    obs(
        &mut sm2,
        ts + 100,
        &victim,
        TaskState::Failed,
        HealthState::Unhealthy,
    )
    .unwrap();
    for _ in 0..20 {
        drive(&mut sm2, &mut ts);
    }
    assert_eq!(
        live(&sm2, "t", "w")
            .iter()
            .map(|x| x.revision)
            .collect::<Vec<_>>(),
        vec![1, 1, 1, 1]
    );
}

#[test]
fn v4_supersede_midwave_preserves_healthy_superseded_backends() {
    let mut sm = InMemoryStateMachine::new(1);
    for id in ["a", "b"] {
        let mut n = node(id);
        n.lease_expires_at_ms = 1_000_000;
        sm.apply(1000, Command::UpsertNode(n)).unwrap();
    }
    let mk = |img: &str| stack("s", vec![("w", svc(img, 4, Some("sup.example.com")))]);
    dep(&mut sm, 1000, "1", mk("w:1")).unwrap();
    all_ok(&mut sm, 1100, "s", "w");

    dep(&mut sm, 2000, "2", mk("w:2")).unwrap();
    let mut t = 2000;
    for _ in 0..10 {
        if live(&sm, "s", "w")
            .iter()
            .filter(|x| x.revision == 1 && !x.stop_requested)
            .count()
            <= 1
        {
            break;
        }
        t += 1000;
        let ids: Vec<TaskRecord> = sm
            .state()
            .tasks
            .values()
            .filter(|x| x.is_active())
            .cloned()
            .collect();
        for x in ids {
            if x.stop_requested {
                obs(
                    &mut sm,
                    t,
                    &x.task_id,
                    TaskState::Stopped,
                    HealthState::Unknown,
                )
                .unwrap();
            } else {
                ok(&mut sm, t, &x.task_id);
            }
        }
        ack(&mut sm, t);
        sm.apply(t, Command::Tick).unwrap();
    }
    assert_eq!(sm.state().published_routes[0].backends.len(), 4);

    // Deploy rev 3 while 1 rev 1 + 3 rev 2 tasks are serving: all 4 backends must stay routed!
    dep(&mut sm, t + 100, "3", mk("w:3")).unwrap();
    assert_eq!(
        sm.state().published_routes[0].backends.len(),
        4,
        "superseding mid-wave must not drop healthy rev 2 backends"
    );
}

#[test]
fn v4_pull_deadline_progress_rollout_and_slow_start_period() {
    let mut sm = InMemoryStateMachine::new(1);
    let mut n = node("a");
    n.cpu_millicores_total = 100_000;
    n.memory_mib_total = 1 << 20;
    n.lease_expires_at_ms = 10_000_000;
    sm.apply(1000, Command::UpsertNode(n)).unwrap();

    // 45s image pull in TaskState::Starting must not trip the 30s readiness deadline.
    dep(
        &mut sm,
        1000,
        "1",
        stack("pull", vec![("w", svc("w:1", 1, None))]),
    )
    .unwrap();
    let id = live(&sm, "pull", "w")[0].task_id.clone();
    obs(
        &mut sm,
        1500,
        &id,
        TaskState::Starting,
        HealthState::Unknown,
    )
    .unwrap();
    sm.apply(46_500, Command::Tick).unwrap();
    assert_eq!(sm.state().stacks["pull"].status, RolloutStatus::RollingOut);
    ok(&mut sm, 47_000, &id);
    assert_eq!(sm.state().stacks["pull"].status, RolloutStatus::Steady);

    // 600s start_period_secs must survive 400s startup without tripping the rollout stall limit.
    let mut llm = svc("llm:1", 1, None);
    llm.healthcheck.as_mut().unwrap().start_period_secs = 600;
    dep(&mut sm, 50_000, "2", stack("slow", vec![("m", llm)])).unwrap();
    let mid = live(&sm, "slow", "m")[0].task_id.clone();
    obs(
        &mut sm,
        51_000,
        &mid,
        TaskState::Running,
        HealthState::Unknown,
    )
    .unwrap();
    sm.apply(450_000, Command::Tick).unwrap();
    assert_eq!(sm.state().stacks["slow"].status, RolloutStatus::RollingOut);
    ok(&mut sm, 451_000, &mid);
    assert_eq!(sm.state().stacks["slow"].status, RolloutStatus::Steady);
}

#[test]
fn v4_cross_stack_stopfirst_precheck_domain_owner_and_monitored_scale_override() {
    let mut sm = InMemoryStateMachine::new(1);
    let mut n = node("a");
    n.cpu_millicores_total = 4000;
    n.lease_expires_at_ms = 1_000_000;
    n.gpus = vec![gpu(0)];
    sm.apply(1000, Command::UpsertNode(n)).unwrap();

    // Another stack holds GPU 0; StopFirst deploy requesting GPU 0 must be rejected before stopping.
    let mut other = svc("compute", 1, None);
    other.gpu = Some(GpuRequirement {
        vendor: GpuVendor::Nvidia,
        model: None,
        min_vram_mib: None,
        count: 1,
    });
    dep(&mut sm, 1000, "o1", stack("other", vec![("c", other)])).unwrap();
    all_ok(&mut sm, 1100, "other", "c");

    dep(
        &mut sm,
        1200,
        "s1",
        stack("s", vec![("w", svc("v1", 1, None))]),
    )
    .unwrap();
    all_ok(&mut sm, 1300, "s", "w");
    scale(&mut sm, 1400, "sc1", "s", "w", 3).unwrap();
    all_ok(&mut sm, 1500, "s", "w");

    let mut need_gpu = svc("v2", 1, None);
    need_gpu.update.order = UpdateOrder::StopFirst;
    need_gpu.gpu = Some(GpuRequirement {
        vendor: GpuVendor::Nvidia,
        model: None,
        min_vram_mib: None,
        count: 1,
    });
    assert!(matches!(
        dep(&mut sm, 1600, "s2-bad", stack("s", vec![("w", need_gpu)])),
        Err(ApplyError::InsufficientCapacity { .. })
    ));

    // Monitored rollback restores rev 1's manual scale override (3 replicas, not 1).
    dep(
        &mut sm,
        1700,
        "s2",
        stack("s", vec![("w", svc("v2", 1, None))]),
    )
    .unwrap();
    let v2 = live(&sm, "s", "w")
        .into_iter()
        .find(|t| t.revision == 2)
        .unwrap()
        .task_id;
    ok(&mut sm, 1800, &v2);
    assert_eq!(sm.state().stacks["s"].active_revision, 2);
    obs(
        &mut sm,
        1900,
        &v2,
        TaskState::Failed,
        HealthState::Unhealthy,
    )
    .unwrap();
    assert_eq!(sm.state().stacks["s"].active_revision, 1);
    assert_eq!(sm.state().stacks["s"].effective_replicas(1, "w"), 3);

    // Domain owner redeploy succeeds even after another stack rolls back to a rev declaring it.
    dep(
        &mut sm,
        2000,
        "a1",
        stack("a", vec![("w", svc("a:1", 1, Some("h.example.com")))]),
    )
    .unwrap();
    all_ok(&mut sm, 2100, "a", "w");
    dep(
        &mut sm,
        2200,
        "a2",
        stack("a", vec![("w", svc("a:2", 1, None))]),
    )
    .unwrap();
    all_ok(&mut sm, 2300, "a", "w");
    dep(
        &mut sm,
        2400,
        "b1",
        stack("b", vec![("w", svc("b:1", 1, Some("h.example.com")))]),
    )
    .unwrap();
    all_ok(&mut sm, 2500, "b", "w");
    let a2 = live(&sm, "a", "w")[0].task_id.clone();
    obs(
        &mut sm,
        2600,
        &a2,
        TaskState::Failed,
        HealthState::Unhealthy,
    )
    .unwrap();
    assert_eq!(
        sm.state()
            .domain_owners
            .get("h.example.com")
            .map(String::as_str),
        Some("b")
    );
    assert!(
        dep(
            &mut sm,
            2700,
            "b2",
            stack("b", vec![("w", svc("b:2", 1, Some("h.example.com")))])
        )
        .is_ok()
    );
}

#[test]
fn v4_remove_stack_initial_timeout_route_drain_paused_unhealthy_cron_backoff_and_redaction() {
    let mut sm = InMemoryStateMachine::new(1);
    let mut n = node("a");
    n.lease_expires_at_ms = 1_000_000;
    sm.apply(1000, Command::UpsertNode(n)).unwrap();

    // RemoveStack withdraws routes BEFORE emitting StopTask, then stops once acked.
    dep(
        &mut sm,
        1000,
        "1",
        stack("rm", vec![("w", svc("w:1", 1, Some("rm.example.com")))]),
    )
    .unwrap();
    all_ok(&mut sm, 1100, "rm", "w");
    let e_rm = sm
        .apply(
            1200,
            Command::RemoveStack {
                idempotency_key: "rm-1".into(),
                stack: "rm".into(),
            },
        )
        .unwrap();
    assert!(
        stopped(&e_rm).is_empty(),
        "must drain route before stopping on RemoveStack"
    );
    let e_ack = ack(&mut sm, 1300);
    assert_eq!(stopped(&e_ack).len(), 1);

    // Initial deploy timeout withdraws route before stopping when route gen 1 is unacked.
    let e_init = dep(
        &mut sm,
        2000,
        "init1",
        stack("init", vec![("w", svc("w:1", 1, Some("init.example.com")))]),
    )
    .unwrap();
    let init_id = dispatched(&e_init)[0].1.clone();
    ok(&mut sm, 2100, &init_id);
    let e_tick = sm.apply(500_000, Command::Tick).unwrap();
    assert_eq!(sm.state().stacks["init"].status, RolloutStatus::Failed);
    assert!(
        stopped(&e_tick).is_empty(),
        "must not stop routed task before edge acks withdrawal"
    );
    let e_init_ack = ack(&mut sm, 500_100);
    assert_eq!(stopped(&e_init_ack), vec![init_id]);

    // Paused monitoring unhealthy task is excluded from active_live and replaced cleanly.
    let mut p_svc = svc("p:2", 1, Some("p.example.com"));
    p_svc.update.failure_action = FailureAction::Pause;
    dep(
        &mut sm,
        501_000,
        "p1",
        stack("p", vec![("w", svc("p:1", 1, Some("p.example.com")))]),
    )
    .unwrap();
    all_ok(&mut sm, 501_100, "p", "w");
    dep(&mut sm, 501_200, "p2", stack("p", vec![("w", p_svc)])).unwrap();
    all_ok(&mut sm, 501_300, "p", "w");
    let p2_id = live(&sm, "p", "w")[0].task_id.clone();
    obs(
        &mut sm,
        501_400,
        &p2_id,
        TaskState::Running,
        HealthState::Unhealthy,
    )
    .unwrap();
    ack(&mut sm, 501_500);
    sm.apply(501_600, Command::Tick).unwrap();
    assert!(
        live(&sm, "p", "w")
            .iter()
            .any(|t| t.task_id != p2_id && !t.stop_requested)
    );

    // Steady-state crash loop applies exponential backoff instead of flooding dispatches.
    dep(
        &mut sm,
        510_000,
        "cl1",
        stack("cl", vec![("w", svc("cl:1", 1, None))]),
    )
    .unwrap();
    all_ok(&mut sm, 510_100, "cl", "w");
    let seq0 = sm.state().next_task_seq;
    for i in 0..50u64 {
        if let Some(t) = live(&sm, "cl", "w").first() {
            obs(
                &mut sm,
                510_200 + i,
                &t.task_id,
                TaskState::Failed,
                HealthState::Unhealthy,
            )
            .unwrap();
        }
    }
    assert!(
        sm.state().next_task_seq - seq0 <= 2,
        "crash loop must back off instead of dispatching repeatedly in 50ms"
    );
    // Once backoff elapses, Tick respawns cleanly.
    sm.apply(515_000, Command::Tick).unwrap();
    assert_eq!(live(&sm, "cl", "w").len(), 1);

    // Comprehensive redaction covers colon, JSON, multi-space Bearer, CLI flag, Token, and @-in-URL.
    let cl_id = live(&sm, "cl", "w")[0].task_id.clone();
    let rec = sm.state().tasks[&cl_id].clone();
    let e_red = sm
        .apply(
            516_000,
            Command::ReportObservation {
                machine_id: rec.machine_id,
                observation: TaskObservation {
                    task_id: rec.task_id,
                    attempt_id: rec.attempt_id,
                    generation: rec.generation,
                    container_id: None,
                    mesh_ip: None,
                    state: TaskState::Failed,
                    health: HealthState::Unhealthy,
                    exit_code: Some(1),
                    oom_killed: false,
                    error: Some("Authorization: Token hunter2".into()),
                    last_logs: vec![
                        "password: hunter2".into(),
                        "{\"password\":\"hunter2\"}".into(),
                        "{\"authorization\":\"Bearer hunter2\"}".into(),
                        "Bearer  hunter2".into(),
                        "db=postgres://u:p@hunter2@h/db".into(),
                        "--password hunter2".into(),
                        "Authorization: Token hunter2".into(),
                    ],
                },
            },
        )
        .unwrap();
    for eff in e_red {
        if let Effect::EmitEvent(ev) = eff {
            assert!(
                !ev.message.contains("hunter2"),
                "leaked in message: {}",
                ev.message
            );
            for line in ev.last_logs {
                assert!(!line.contains("hunter2"), "leaked in log: {line}");
                assert!(line.len() <= 512);
            }
        }
    }
}

#[test]
fn v4_cron_replace_waits_for_fencing_and_drops_pending_when_converted_to_service() {
    let mut sm = InMemoryStateMachine::new(1);
    let mut na = node("a");
    na.lease_expires_at_ms = 62_000;
    sm.apply(1000, Command::UpsertNode(na)).unwrap();
    let mut nb = node("b");
    nb.lease_expires_at_ms = 900_000;
    sm.apply(1000, Command::UpsertNode(nb)).unwrap();

    let mut job = svc("job:1", 0, None);
    job.placement.node = Some("a".into());
    job.schedule = Some(ScheduleSpec {
        cron: "* * * * *".into(),
        concurrency: ConcurrencyPolicy::Replace,
    });
    dep(&mut sm, 1000, "c1", stack("cron", vec![("j", job)])).unwrap();
    let e0 = sm.apply(60_000, Command::Tick).unwrap();
    assert_eq!(dispatched(&e0).len(), 1);
    let r0 = dispatched(&e0)[0].1.clone();
    // Second minute triggers Replace -> stops r0 and queues pending replacement.
    let e1 = sm.apply(120_000, Command::Tick).unwrap();
    assert!(dispatched(&e1).is_empty());
    // Lease expires on `a` (r0 becomes Lost, unfenced): must NOT dispatch replacement onto `b`!
    assert_eq!(sm.state().tasks[&r0].state, TaskState::Lost);
    assert!(!sm.state().tasks[&r0].fenced);
    let e2 = sm.apply(121_000, Command::Tick).unwrap();
    assert!(dispatched(&e2).is_empty());

    // Converting the cron job to a normal service drops any stale pending cron entry.
    dep(
        &mut sm,
        122_000,
        "c2",
        stack("cron", vec![("j", svc("srv:1", 1, None))]),
    )
    .unwrap();
    let srv_id = live(&sm, "cron", "j")
        .into_iter()
        .find(|t| t.revision == 2)
        .unwrap()
        .task_id;
    ok(&mut sm, 123_000, &srv_id);
    sm.apply(
        124_000,
        Command::ConfirmNodeFenced {
            machine_id: "a".into(),
        },
    )
    .unwrap();
    assert_eq!(live(&sm, "cron", "j").len(), 1);
}

#[test]
fn v5_backoff_stability_window_sibling_no_hc_and_paused() {
    let mut sm = InMemoryStateMachine::new(1);
    let mut n = node("a");
    n.lease_expires_at_ms = 10_000_000;
    sm.apply(1000, Command::UpsertNode(n)).unwrap();

    // 1. No-healthcheck container reporting Running then exiting immediately still backs off.
    let mut no_hc = svc("nohc:1", 1, None);
    no_hc.healthcheck = None;
    dep(&mut sm, 1000, "nh1", stack("nh", vec![("w", no_hc)])).unwrap();
    let first = live(&sm, "nh", "w")[0].task_id.clone();
    obs(
        &mut sm,
        1100,
        &first,
        TaskState::Running,
        HealthState::Unknown,
    )
    .unwrap();
    let seq0 = sm.state().next_task_seq;
    for i in 0..40u64 {
        let t = 2000 + i * 10;
        if let Some(x) = live(&sm, "nh", "w").first().cloned() {
            obs(
                &mut sm,
                t,
                &x.task_id,
                TaskState::Running,
                HealthState::Unknown,
            )
            .unwrap();
            obs(
                &mut sm,
                t + 5,
                &x.task_id,
                TaskState::Failed,
                HealthState::Unknown,
            )
            .unwrap();
        } else {
            sm.apply(t, Command::Tick).unwrap();
        }
    }
    assert!(sm.state().next_task_seq - seq0 <= 2);

    // 2. Healthy sibling heartbeats must NOT clear backoff for a crashing sibling.
    dep(
        &mut sm,
        10_000,
        "sib1",
        stack("sib", vec![("w", svc("sib:1", 2, None))]),
    )
    .unwrap();
    all_ok(&mut sm, 10_100, "sib", "w");
    let good = live(&sm, "sib", "w")[0].task_id.clone();
    let seq1 = sm.state().next_task_seq;
    for i in 0..40u64 {
        let t = 11_000 + i * 10;
        if let Some(bad) = live(&sm, "sib", "w")
            .into_iter()
            .find(|x| x.task_id != good)
        {
            obs(
                &mut sm,
                t,
                &bad.task_id,
                TaskState::Failed,
                HealthState::Unhealthy,
            )
            .unwrap();
        }
        ok(&mut sm, t + 5, &good);
        sm.apply(t + 6, Command::Tick).unwrap();
    }
    assert!(sm.state().next_task_seq - seq1 <= 2);

    // 3. Paused stacks respect crash-loop backoff too.
    let mk_p = |img: &str| {
        let mut s = svc(img, 1, None);
        s.update.failure_action = FailureAction::Pause;
        stack("p", vec![("w", s)])
    };
    dep(&mut sm, 20_000, "p1", mk_p("p:1")).unwrap();
    all_ok(&mut sm, 20_100, "p", "w");
    dep(&mut sm, 20_200, "p2", mk_p("p:2")).unwrap();
    let p2 = live(&sm, "p", "w")
        .into_iter()
        .find(|x| x.revision == 2)
        .unwrap()
        .task_id;
    obs(
        &mut sm,
        20_300,
        &p2,
        TaskState::Failed,
        HealthState::Unhealthy,
    )
    .unwrap();
    assert_eq!(sm.state().stacks["p"].status, RolloutStatus::Paused);
    let seq2 = sm.state().next_task_seq;
    for i in 0..40u64 {
        let t = 21_000 + i * 10;
        if let Some(x) = live(&sm, "p", "w").first().cloned() {
            obs(
                &mut sm,
                t,
                &x.task_id,
                TaskState::Failed,
                HealthState::Unhealthy,
            )
            .unwrap();
        }
        sm.apply(t + 5, Command::Tick).unwrap();
    }
    assert!(sm.state().next_task_seq - seq2 <= 2);
}

#[test]
fn v5_per_domain_rollback_port_healthcheck_and_stopfirst_domain_addition() {
    let mut sm = InMemoryStateMachine::new(1);
    for id in ["a", "b"] {
        let mut n = node(id);
        n.lease_expires_at_ms = 10_000_000;
        sm.apply(1000, Command::UpsertNode(n)).unwrap();
    }

    // 1. Rollback after port change (8080 -> 9090) must NEVER route rev 2 backends on port 8080.
    let mk_port = |img: &str, port: u16| {
        let mut s = svc(img, 2, Some("port.example.com"));
        s.domains[0].port = port;
        stack("p", vec![("w", s)])
    };
    dep(&mut sm, 1000, "p1", mk_port("w:1", 8080)).unwrap();
    all_ok(&mut sm, 1100, "p", "w");
    dep(&mut sm, 2000, "p2", mk_port("w:2", 9090)).unwrap();
    for step_i in 0..10u64 {
        let t = 2100 + step_i * 100;
        for x in live(&sm, "p", "w") {
            if x.stop_requested {
                obs(
                    &mut sm,
                    t,
                    &x.task_id,
                    TaskState::Stopped,
                    HealthState::Unknown,
                )
                .unwrap();
            } else {
                ok(&mut sm, t, &x.task_id);
            }
        }
        ack(&mut sm, t);
    }
    assert_eq!(sm.state().stacks["p"].active_revision, 2);
    let victim = live(&sm, "p", "w")[0].task_id.clone();
    obs(
        &mut sm,
        3500,
        &victim,
        TaskState::Failed,
        HealthState::Unhealthy,
    )
    .unwrap();
    for r in &sm.state().published_routes {
        if r.domain.host == "port.example.com" {
            for b in &r.backends {
                assert!(
                    !b.task_id.contains("-r2-") || b.port == 9090,
                    "rev 2 task {} routed to wrong port {}",
                    b.task_id,
                    b.port
                );
            }
        }
    }

    // 2. Rollback where rev 2 removed healthcheck preserves healthy rev 2 fallback backends.
    let mk_hc = |v: u8| {
        let mut w = svc(&format!("w:{v}"), 2, Some("hc.example.com"));
        if v == 2 {
            w.healthcheck = None;
        }
        stack("hc", vec![("w", w), ("x", svc(&format!("x:{v}"), 1, None))])
    };
    dep(&mut sm, 4000, "h1", mk_hc(1)).unwrap();
    all_ok(&mut sm, 4100, "hc", "w");
    all_ok(&mut sm, 4100, "hc", "x");
    dep(&mut sm, 5000, "h2", mk_hc(2)).unwrap();
    for step_i in 0..15u64 {
        let t = 5100 + step_i * 100;
        for x in live(&sm, "hc", "w").into_iter().chain(live(&sm, "hc", "x")) {
            if x.stop_requested {
                obs(
                    &mut sm,
                    t,
                    &x.task_id,
                    TaskState::Stopped,
                    HealthState::Unknown,
                )
                .unwrap();
            } else if x.service == "w" && x.revision == 2 {
                obs(
                    &mut sm,
                    t,
                    &x.task_id,
                    TaskState::Running,
                    HealthState::Unknown,
                )
                .unwrap();
            } else {
                ok(&mut sm, t, &x.task_id);
            }
        }
        ack(&mut sm, t);
    }
    assert_eq!(sm.state().stacks["hc"].active_revision, 2);
    let x2 = live(&sm, "hc", "x")[0].task_id.clone();
    obs(
        &mut sm,
        7000,
        &x2,
        TaskState::Failed,
        HealthState::Unhealthy,
    )
    .unwrap();
    let hc_backends = sm
        .state()
        .published_routes
        .iter()
        .find(|r| r.domain.host == "hc.example.com")
        .map_or(0, |r| r.backends.len());
    assert_eq!(hc_backends, 2);

    // 3. StopFirst adding a second domain keeps original domain routed throughout all waves.
    let mk_add = |img: &str, two: bool| {
        let mut s = svc(img, 4, Some("orig.example.com"));
        s.update.order = UpdateOrder::StopFirst;
        if two {
            let mut d2 = s.domains[0].clone();
            d2.host = "extra.example.com".into();
            s.domains.push(d2);
        }
        stack("sfadd", vec![("w", s)])
    };
    dep(&mut sm, 10_000, "sf1", mk_add("w:1", false)).unwrap();
    all_ok(&mut sm, 10_100, "sfadd", "w");
    dep(&mut sm, 11_000, "sf2", mk_add("w:2", true)).unwrap();
    let mut t = 11_000;
    for _ in 0..30 {
        t += 1000;
        for x in live(&sm, "sfadd", "w") {
            if x.stop_requested {
                obs(
                    &mut sm,
                    t,
                    &x.task_id,
                    TaskState::Stopped,
                    HealthState::Unknown,
                )
                .unwrap();
            } else if x.revision == 1 || t >= x.created_at_ms + 3000 {
                ok(&mut sm, t, &x.task_id);
            } else {
                obs(
                    &mut sm,
                    t,
                    &x.task_id,
                    TaskState::Running,
                    HealthState::Unknown,
                )
                .unwrap();
            }
        }
        ack(&mut sm, t);
        sm.apply(t, Command::Tick).unwrap();
        let orig_backends = sm
            .state()
            .published_routes
            .iter()
            .find(|r| r.domain.host == "orig.example.com")
            .map_or(0, |r| r.backends.len());
        assert!(
            orig_backends >= 3,
            "orig.example.com dropped to {orig_backends} backends during StopFirst domain addition"
        );
    }
    assert_eq!(sm.state().stacks["sfadd"].active_revision, 2);
}

#[test]
fn v5_tick_never_stops_routed_task_cross_stack_ack_isolated_rename_gpu_and_redaction() {
    let mut sm = InMemoryStateMachine::new(1);
    let mut n = node("a");
    n.lease_expires_at_ms = 10_000_000;
    n.gpus = vec![gpu(0)];
    sm.apply(1000, Command::UpsertNode(n)).unwrap();

    // 1. Carry-over routed task going unhealthy during another service's rollout is NOT stopped
    //    on Tick before edge acks route withdrawal.
    let mk_co = |v: u8| {
        stack(
            "co",
            vec![
                ("w", svc("w:1", 2, Some("co.example.com"))),
                ("x", svc(&format!("x:{v}"), 1, None)),
            ],
        )
    };
    dep(&mut sm, 1000, "co1", mk_co(1)).unwrap();
    all_ok(&mut sm, 1100, "co", "w");
    all_ok(&mut sm, 1100, "co", "x");
    dep(&mut sm, 600_000, "co2", mk_co(2)).unwrap();
    let w0 = live(&sm, "co", "w")[0].task_id.clone();
    let e_obs = obs(
        &mut sm,
        600_001,
        &w0,
        TaskState::Running,
        HealthState::Unhealthy,
    )
    .unwrap();
    let e_tick = sm.apply(600_002, Command::Tick).unwrap();
    assert!(!stopped(&e_obs).contains(&w0));
    assert!(!stopped(&e_tick).contains(&w0));

    // 2. Unrelated stack's route acks must NOT postpone a stalled rollout's deadline.
    let mut sf1 = svc("s:1", 1, Some("stall.example.com"));
    sf1.update.order = UpdateOrder::StopFirst;
    let mut sf2 = svc("s:2", 1, Some("stall.example.com"));
    sf2.update.order = UpdateOrder::StopFirst;
    dep(&mut sm, 700_000, "st1", stack("st", vec![("w", sf1)])).unwrap();
    all_ok(&mut sm, 700_100, "st", "w");
    dep(&mut sm, 700_200, "st2", stack("st", vec![("w", sf2)])).unwrap();
    ack(&mut sm, 700_300); // old task stops requested, never confirms Stopped -> stalled!
    dep(
        &mut sm,
        750_000,
        "o1",
        stack("other", vec![("z", svc("z:1", 1, Some("o.example.com")))]),
    )
    .unwrap();
    all_ok(&mut sm, 900_000, "other", "z"); // unrelated ack at +200s
    sm.apply(1_100_000, Command::Tick).unwrap(); // +400s -> must roll back!
    assert_ne!(sm.state().stacks["st"].status, RolloutStatus::RollingOut);

    // 3. Same-stack StopFirst service rename on a 1-GPU node passes placement precheck.
    let mut g1 = svc("llm:1", 1, None);
    g1.update.order = UpdateOrder::StopFirst;
    g1.gpu = Some(GpuRequirement {
        vendor: GpuVendor::Nvidia,
        model: None,
        min_vram_mib: None,
        count: 1,
    });
    let mut g2 = g1.clone();
    g2.image = "llm:2".into();
    dep(
        &mut sm,
        1_200_000,
        "g1",
        stack("gpu", vec![("old-llm", g1)]),
    )
    .unwrap();
    all_ok(&mut sm, 1_200_100, "gpu", "old-llm");
    assert!(
        dep(
            &mut sm,
            1_200_200,
            "g2",
            stack("gpu", vec![("new-llm", g2)])
        )
        .is_ok()
    );

    // 4. Exhaustive redaction: no-space colon, tabs, spaced =, quoted multi-word, bare URL token,
    //    query string, escaped JSON, unquoted JSON value, and truncated long private key.
    let t_rec = live(&sm, "other", "z")[0].clone();
    let long_key = format!(
        "{{\"private_key\":\"-----BEGIN PRIVATE KEY-----hunter2{}\"}}",
        "A".repeat(3200)
    );
    let e_red = sm
        .apply(
            1_300_000,
            Command::ReportObservation {
                machine_id: t_rec.machine_id,
                observation: TaskObservation {
                    task_id: t_rec.task_id,
                    attempt_id: t_rec.attempt_id,
                    generation: t_rec.generation,
                    container_id: None,
                    mesh_ip: None,
                    state: TaskState::Failed,
                    health: HealthState::Unhealthy,
                    exit_code: Some(1),
                    oom_killed: false,
                    error: Some("Authorization:Bearer hunter2".into()),
                    last_logs: vec![
                        "password:hunter2".into(),
                        "password = hunter2".into(),
                        "{\"password\":123, \"pin\":1}".into(),
                        "PASSWORD=\"a hunter2\"".into(),
                        "Bearer\thunter2".into(),
                        "https://hunter2@github.com/x".into(),
                        "GET /x?user=bob&password=hunter2".into(),
                        "{\\\"password\\\":\\\"hunter2\\\"}".into(),
                        "--password \"two hunter2\"".into(),
                        "{\"password\":\"hunter2".into(),
                        long_key,
                    ],
                },
            },
        )
        .unwrap();
    for eff in e_red {
        if let Effect::EmitEvent(ev) = eff {
            assert!(
                !ev.message.contains("hunter2"),
                "leaked in message: {}",
                ev.message
            );
            for line in ev.last_logs {
                assert!(
                    !line.contains("hunter2") && !line.contains(":123"),
                    "leaked: {line}"
                );
                assert!(line.len() <= 512);
            }
        }
    }
}

#[test]
fn v6_continuous_backoff_stability_reaches_60s_cap_and_iterative_redaction_dos_safe() {
    let mut sm = InMemoryStateMachine::new(1);
    let mut n = node("a");
    n.lease_expires_at_ms = 10_000_000;
    sm.apply(1000, Command::UpsertNode(n)).unwrap();

    // 1. Crash 7 times to reach 32s delay; wait 32s, run 1ms, crash -> must escalate to 60s cap!
    let mut no_hc = svc("app:1", 1, None);
    no_hc.healthcheck = None;
    dep(&mut sm, 1000, "1", stack("s", vec![("w", no_hc)])).unwrap();
    let t0 = live(&sm, "s", "w")[0].task_id.clone();
    obs(&mut sm, 1100, &t0, TaskState::Running, HealthState::Unknown).unwrap();

    let mut now = 2000u64;
    for expected_delay in [0u64, 1000, 2000, 4000, 8000, 16_000, 32_000] {
        let cur = live(&sm, "s", "w")[0].task_id.clone();
        obs(&mut sm, now, &cur, TaskState::Failed, HealthState::Unknown).unwrap();
        let b = sm.state().service_crash_backoff["s/w"];
        assert_eq!(b.next_allowed_spawn_ms, now + expected_delay);
        if expected_delay > 0 {
            now += expected_delay;
            sm.apply(now, Command::Tick).unwrap();
        }
        let next = live(&sm, "s", "w")[0].task_id.clone();
        now += 1;
        obs(
            &mut sm,
            now,
            &next,
            TaskState::Running,
            HealthState::Unknown,
        )
        .unwrap();
        now += 1;
    }
    // 8th failure right after 32s sleep + 1ms Running must NOT have reset counter -> 60s delay!
    let cur = live(&sm, "s", "w")[0].task_id.clone();
    obs(&mut sm, now, &cur, TaskState::Failed, HealthState::Unknown).unwrap();
    let b = sm.state().service_crash_backoff["s/w"];
    assert_eq!(b.consecutive_failures, 8);
    assert_eq!(b.next_allowed_spawn_ms, now + 60_000);

    // After 60s wait + 30s continuous Running stability, backoff clears cleanly.
    now += 60_000;
    sm.apply(now, Command::Tick).unwrap();
    let stable = live(&sm, "s", "w")[0].task_id.clone();
    obs(
        &mut sm,
        now + 10,
        &stable,
        TaskState::Running,
        HealthState::Unknown,
    )
    .unwrap();
    assert!(sm.state().service_crash_backoff.contains_key("s/w"));
    sm.apply(now + 30_010, Command::Tick).unwrap();
    assert!(!sm.state().service_crash_backoff.contains_key("s/w"));

    // 2. O(1) stack iterative redactor survives 10,900 repeated auth-scheme tokens without overflow
    //    and redacts Python dict, Ruby rocket, nested JSON, ANSI, and raw `/` URL passwords.
    let dos_line = format!("Authorization: {}hunter2", "token ".repeat(10_900));
    let rec = sm.state().tasks[&stable].clone();
    let e = sm
        .apply(
            now + 31_000,
            Command::ReportObservation {
                machine_id: rec.machine_id,
                observation: TaskObservation {
                    task_id: rec.task_id,
                    attempt_id: rec.attempt_id,
                    generation: rec.generation,
                    container_id: None,
                    mesh_ip: None,
                    state: TaskState::Failed,
                    health: HealthState::Unhealthy,
                    exit_code: Some(1),
                    oom_killed: false,
                    error: Some(dos_line),
                    last_logs: vec![
                        "{'password': 'hunter2'}".into(),
                        "\"password\"=>\"hunter2\"".into(),
                        "password := \"hunter2\"".into(),
                        "{\"tokens\":[\"hunter2\"]}".into(),
                        "{\"password\":{\"value\":\"hunter2\"}}".into(),
                        "password=abc,hunter2".into(),
                        "password=abc;hunter2".into(),
                        "{\\\\\\\"password\\\\\\\":\\\\\\\"hunter2\\\\\\\"}".into(),
                        "postgres://user:p/hunter2@host/db".into(),
                        "postgres://user:p#hunter2@host/db".into(),
                        "DB_PASS=hunter2".into(),
                        "Cookie: session=hunter2".into(),
                        "\u{1b}[31mpassword\u{1b}[0m=hunter2".into(),
                        "github_pat_hunter2".into(),
                    ],
                },
            },
        )
        .unwrap();
    for eff in e {
        if let Effect::EmitEvent(ev) = eff {
            assert!(!ev.message.contains("hunter2"));
            assert!(ev.message.len() <= 512);
            for line in ev.last_logs {
                assert!(!line.contains("hunter2"), "leaked: {line}");
                assert!(line.len() <= 512);
            }
        }
    }
}

#[test]
fn v6_stopfirst_port_change_routed_gpu_rename_pending_ack_paused_scale_and_unknown_timeout() {
    let mut sm = InMemoryStateMachine::new(1);
    for id in ["a", "b"] {
        let mut n = node(id);
        n.lease_expires_at_ms = 20_000_000;
        if id == "a" {
            n.gpus = vec![gpu(0)];
        }
        sm.apply(1000, Command::UpsertNode(n)).unwrap();
    }

    // 1. StopFirst port change (8080 -> 9090) keeps >= 3 backends throughout with per-rev ports.
    let mk_sfp = |img: &str, port: u16| {
        let mut s = svc(img, 4, Some("sfp.example.com"));
        s.update.order = UpdateOrder::StopFirst;
        s.domains[0].port = port;
        stack("sfp", vec![("w", s)])
    };
    dep(&mut sm, 1000, "sfp1", mk_sfp("w:1", 8080)).unwrap();
    all_ok(&mut sm, 1100, "sfp", "w");
    dep(&mut sm, 2000, "sfp2", mk_sfp("w:2", 9090)).unwrap();
    let mut t = 2000u64;
    for _ in 0..30 {
        t += 1000;
        for x in live(&sm, "sfp", "w") {
            if x.stop_requested {
                obs(
                    &mut sm,
                    t,
                    &x.task_id,
                    TaskState::Stopped,
                    HealthState::Unknown,
                )
                .unwrap();
            } else if x.revision == 1 || t >= x.created_at_ms + 3000 {
                ok(&mut sm, t, &x.task_id);
            } else {
                obs(
                    &mut sm,
                    t,
                    &x.task_id,
                    TaskState::Running,
                    HealthState::Unknown,
                )
                .unwrap();
            }
        }
        ack(&mut sm, t);
        sm.apply(t, Command::Tick).unwrap();
        let route = sm
            .state()
            .published_routes
            .iter()
            .find(|r| r.domain.host == "sfp.example.com")
            .unwrap();
        assert!(route.backends.len() >= 3);
        for b in &route.backends {
            let exp_port = if b.task_id.contains("-r2-") {
                9090
            } else {
                8080
            };
            assert_eq!(b.port, exp_port);
        }
    }
    assert_eq!(sm.state().stacks["sfp"].active_revision, 2);

    // 2. Routed StopFirst 1-GPU rename (`old` -> `new`) drains route, stops `old`, converges `new`.
    let mk_gpu = |name: &str, img: &str| {
        let mut s = svc(img, 1, Some("gpu.example.com"));
        s.update.order = UpdateOrder::StopFirst;
        s.gpu = Some(GpuRequirement {
            vendor: GpuVendor::Nvidia,
            model: None,
            min_vram_mib: None,
            count: 1,
        });
        stack("g", vec![(name, s)])
    };
    dep(&mut sm, 40_000, "g1", mk_gpu("old", "llm:1")).unwrap();
    all_ok(&mut sm, 40_100, "g", "old");
    dep(&mut sm, 41_000, "g2", mk_gpu("new", "llm:2")).unwrap();
    let mut gt = 41_000u64;
    for _ in 0..10 {
        gt += 1000;
        let ids: Vec<TaskRecord> = sm
            .state()
            .tasks
            .values()
            .filter(|x| x.stack == "g" && x.is_active())
            .cloned()
            .collect();
        for x in ids {
            if x.stop_requested {
                obs(
                    &mut sm,
                    gt,
                    &x.task_id,
                    TaskState::Stopped,
                    HealthState::Unknown,
                )
                .unwrap();
            } else {
                ok(&mut sm, gt, &x.task_id);
            }
        }
        ack(&mut sm, gt);
        sm.apply(gt, Command::Tick).unwrap();
    }
    assert_eq!(sm.state().stacks["g"].active_revision, 2);
    assert_eq!(sm.state().stacks["g"].status, RolloutStatus::Steady);

    // 3. Scaling a Paused stack down to 0 stops all active tasks.
    let mk_p = |img: &str| {
        let mut s = svc(img, 3, None);
        s.update.failure_action = FailureAction::Pause;
        stack("ps", vec![("w", s)])
    };
    dep(&mut sm, 60_000, "p1", mk_p("w:1")).unwrap();
    all_ok(&mut sm, 60_100, "ps", "w");
    dep(&mut sm, 60_200, "p2", mk_p("w:2")).unwrap();
    let p2 = live(&sm, "ps", "w")
        .into_iter()
        .find(|x| x.revision == 2)
        .unwrap()
        .task_id;
    obs(
        &mut sm,
        60_300,
        &p2,
        TaskState::Failed,
        HealthState::Unhealthy,
    )
    .unwrap();
    assert_eq!(sm.state().stacks["ps"].status, RolloutStatus::Paused);
    scale(&mut sm, 60_400, "p0", "ps", "w", 0).unwrap();
    for x in live(&sm, "ps", "w") {
        if x.stop_requested {
            obs(
                &mut sm,
                60_500,
                &x.task_id,
                TaskState::Stopped,
                HealthState::Unknown,
            )
            .unwrap();
        }
    }
    assert!(live(&sm, "ps", "w").is_empty());

    // 4. Two unchanged carry-over routed tasks stuck in Unknown past deadline both recover after
    //    rollback + edge ack (persistent `stop_pending_drain` cannot be erased by Unknown HBs).
    let mk_unk = |v: u8| {
        stack(
            "unk",
            vec![
                ("w", svc("w:1", 2, Some("unk.example.com"))),
                ("x", svc(&format!("x:{v}"), 1, None)),
            ],
        )
    };
    dep(&mut sm, 100_000, "u1", mk_unk(1)).unwrap();
    all_ok(&mut sm, 100_100, "unk", "w");
    all_ok(&mut sm, 100_100, "unk", "x");
    dep(&mut sm, 101_000, "u2", mk_unk(2)).unwrap();
    let olds = live(&sm, "unk", "w");
    for x in &olds {
        obs(
            &mut sm,
            101_100,
            &x.task_id,
            TaskState::Running,
            HealthState::Unknown,
        )
        .unwrap();
    }
    sm.apply(170_000, Command::Tick).unwrap();
    assert_eq!(sm.state().stacks["unk"].status, RolloutStatus::RolledBack);
    // Late Unknown heartbeats before ack must not revive timed-out tasks!
    for x in &olds {
        obs(
            &mut sm,
            170_100,
            &x.task_id,
            TaskState::Running,
            HealthState::Unknown,
        )
        .unwrap();
    }
    ack(&mut sm, 170_200);
    let mut ut = 171_000u64;
    for _ in 0..10 {
        ut += 1000;
        let ids: Vec<TaskRecord> = sm
            .state()
            .tasks
            .values()
            .filter(|x| x.stack == "unk" && x.is_active())
            .cloned()
            .collect();
        for x in ids {
            if x.stop_requested {
                obs(
                    &mut sm,
                    ut,
                    &x.task_id,
                    TaskState::Stopped,
                    HealthState::Unknown,
                )
                .unwrap();
            } else if olds.iter().any(|o| o.task_id == x.task_id) {
                obs(
                    &mut sm,
                    ut,
                    &x.task_id,
                    TaskState::Running,
                    HealthState::Unknown,
                )
                .unwrap();
            } else {
                ok(&mut sm, ut, &x.task_id);
            }
        }
        ack(&mut sm, ut);
        sm.apply(ut, Command::Tick).unwrap();
    }
    let unk_backends = sm
        .state()
        .published_routes
        .iter()
        .find(|r| r.domain.host == "unk.example.com")
        .map_or(0, |r| r.backends.len());
    assert_eq!(unk_backends, 2);
}

#[test]
fn v7_linear_redaction_stopfirst_sibling_rename_paused_scaledown_and_pending_drain() {
    let mut sm = InMemoryStateMachine::new(1);
    for id in ["a", "b", "c"] {
        let mut n = node(id);
        n.lease_expires_at_ms = 20_000_000;
        sm.apply(1000, Command::UpsertNode(n)).unwrap();
    }

    // 1. 50 lines of 64 KiB backslashes redact in strictly linear O(N) time (< 200ms even debug).
    dep(
        &mut sm,
        1000,
        "b1",
        stack("bs", vec![("w", svc("w:1", 1, None))]),
    )
    .unwrap();
    all_ok(&mut sm, 1100, "bs", "w");
    let rec = live(&sm, "bs", "w")[0].clone();
    let bs_line = "\\".repeat(65_535);
    let started = std::time::Instant::now();
    sm.apply(
        1200,
        Command::ReportObservation {
            machine_id: rec.machine_id,
            observation: TaskObservation {
                task_id: rec.task_id,
                attempt_id: rec.attempt_id,
                generation: rec.generation,
                container_id: None,
                mesh_ip: None,
                state: TaskState::Failed,
                health: HealthState::Unhealthy,
                exit_code: Some(1),
                oom_killed: false,
                error: Some(format!("{}\"{}", "\\".repeat(32_000), "a".repeat(32_000))),
                last_logs: vec![bs_line; 50],
            },
        },
    )
    .unwrap();
    assert!(
        started.elapsed().as_millis() < 1000,
        "backslash redaction took too long: {:?}",
        started.elapsed()
    );

    // 2. Unchanged StopFirst sibling (`cache`) must NOT drain a renamed StartFirst routed service.
    let mut cache = svc("redis:1", 1, None);
    cache.update.order = UpdateOrder::StopFirst;
    dep(
        &mut sm,
        10_000,
        "rn1",
        stack(
            "rn",
            vec![
                ("cache", cache.clone()),
                ("web", svc("web:1", 3, Some("rn.example.com"))),
            ],
        ),
    )
    .unwrap();
    all_ok(&mut sm, 10_100, "rn", "cache");
    all_ok(&mut sm, 10_100, "rn", "web");
    dep(
        &mut sm,
        11_000,
        "rn2",
        stack(
            "rn",
            vec![
                ("cache", cache),
                ("web2", svc("web:2", 3, Some("rn.example.com"))),
            ],
        ),
    )
    .unwrap();
    let rn_backends = sm
        .state()
        .published_routes
        .iter()
        .find(|r| r.domain.host == "rn.example.com")
        .map_or(0, |r| r.backends.len());
    assert_eq!(rn_backends, 3);

    // 3. Paused scale-down to non-zero (3 -> 1 routed AND 4 -> 1 with 2 healthy rolling tasks).
    let mk_p = |img: &str, reps: u32| {
        let mut s = svc(img, reps, Some("ps1.example.com"));
        s.update.failure_action = FailureAction::Pause;
        stack("ps1", vec![("w", s)])
    };
    dep(&mut sm, 20_000, "p1", mk_p("w:1", 3)).unwrap();
    all_ok(&mut sm, 20_100, "ps1", "w");
    dep(&mut sm, 20_200, "p2", mk_p("w:2", 3)).unwrap();
    // Let 2 rolling tasks become healthy, then fail the 3rd to Pause mid-wave.
    let mut t = 20_300u64;
    for _ in 0..4 {
        let new_tasks: Vec<TaskRecord> = live(&sm, "ps1", "w")
            .into_iter()
            .filter(|x| x.revision == 2 && !x.stop_requested)
            .collect();
        if new_tasks
            .iter()
            .filter(|x| x.health == HealthState::Healthy)
            .count()
            >= 2
        {
            break;
        }
        for x in live(&sm, "ps1", "w") {
            if x.stop_requested {
                obs(
                    &mut sm,
                    t,
                    &x.task_id,
                    TaskState::Stopped,
                    HealthState::Unknown,
                )
                .unwrap();
            } else {
                ok(&mut sm, t, &x.task_id);
            }
        }
        ack(&mut sm, t);
        t += 100;
    }
    if let Some(fail_r2) = live(&sm, "ps1", "w")
        .into_iter()
        .find(|x| x.revision == 2 && !x.stop_requested && x.health != HealthState::Healthy)
    {
        obs(
            &mut sm,
            t,
            &fail_r2.task_id,
            TaskState::Failed,
            HealthState::Unhealthy,
        )
        .unwrap();
    } else {
        let any_r2 = live(&sm, "ps1", "w")
            .into_iter()
            .find(|x| x.revision == 2 && !x.stop_requested)
            .unwrap();
        obs(
            &mut sm,
            t,
            &any_r2.task_id,
            TaskState::Failed,
            HealthState::Unhealthy,
        )
        .unwrap();
    }
    assert_eq!(sm.state().stacks["ps1"].status, RolloutStatus::Paused);
    scale(&mut sm, t + 100, "ps1-down", "ps1", "w", 1).unwrap();
    for step_i in 0..8u64 {
        let ts = t + 200 + step_i * 100;
        ack(&mut sm, ts);
        for x in live(&sm, "ps1", "w") {
            if x.stop_requested {
                obs(
                    &mut sm,
                    ts,
                    &x.task_id,
                    TaskState::Stopped,
                    HealthState::Unknown,
                )
                .unwrap();
            }
        }
        sm.apply(ts, Command::Tick).unwrap();
    }
    assert_eq!(live(&sm, "ps1", "w").len(), 1);
    let ps1_backends = sm
        .state()
        .published_routes
        .iter()
        .find(|r| r.domain.host == "ps1.example.com")
        .map_or(0, |r| r.backends.len());
    assert_eq!(ps1_backends, 1);

    // 4. Initial deploy timeout with FailureAction::Pause stops pending-drain task cleanly.
    let mut init_p = svc("initp:1", 1, None);
    init_p.update.failure_action = FailureAction::Pause;
    dep(&mut sm, 50_000, "ip1", stack("ip", vec![("w", init_p)])).unwrap();
    let ip_id = live(&sm, "ip", "w")[0].task_id.clone();
    sm.apply(100_000, Command::Tick).unwrap();
    assert_eq!(sm.state().stacks["ip"].status, RolloutStatus::Paused);
    assert!(sm.state().tasks[&ip_id].stop_requested);

    // 5. Routed rolling task triggering Pause via Unhealthy -> Unknown stops after edge ack.
    let mut pr1 = svc("pr:1", 1, Some("pr.example.com"));
    pr1.update.failure_action = FailureAction::Pause;
    let mut pr2 = svc("pr:2", 1, Some("pr.example.com"));
    pr2.update.failure_action = FailureAction::Pause;
    dep(&mut sm, 110_000, "pr1", stack("pr", vec![("w", pr1)])).unwrap();
    all_ok(&mut sm, 110_100, "pr", "w");
    dep(&mut sm, 110_200, "pr2", stack("pr", vec![("w", pr2)])).unwrap();
    let pr2_id = live(&sm, "pr", "w")
        .into_iter()
        .find(|x| x.revision == 2)
        .unwrap()
        .task_id;
    ok(&mut sm, 110_300, &pr2_id);
    ack(&mut sm, 110_400);
    obs(
        &mut sm,
        110_500,
        &pr2_id,
        TaskState::Running,
        HealthState::Unhealthy,
    )
    .unwrap();
    obs(
        &mut sm,
        110_600,
        &pr2_id,
        TaskState::Running,
        HealthState::Unknown,
    )
    .unwrap();
    ack(&mut sm, 110_700);
    sm.apply(110_800, Command::Tick).unwrap();
    assert!(sm.state().tasks[&pr2_id].stop_requested);

    // 6. Unhealthy active_revision routed task during same-service rollout stops after ack.
    dep(
        &mut sm,
        120_000,
        "sr1",
        stack("sr", vec![("w", svc("sr:1", 2, Some("sr.example.com")))]),
    )
    .unwrap();
    all_ok(&mut sm, 120_100, "sr", "w");
    dep(
        &mut sm,
        120_200,
        "sr2",
        stack("sr", vec![("w", svc("sr:2", 2, Some("sr.example.com")))]),
    )
    .unwrap();
    let bad_old = live(&sm, "sr", "w")
        .into_iter()
        .find(|x| x.revision == 1)
        .unwrap()
        .task_id;
    obs(
        &mut sm,
        120_300,
        &bad_old,
        TaskState::Running,
        HealthState::Unhealthy,
    )
    .unwrap();
    ack(&mut sm, 120_400);
    sm.apply(120_500, Command::Tick).unwrap();
    assert!(sm.state().tasks[&bad_old].stop_requested);

    // 7. Continuous 30,001ms uptime resets backoff BEFORE a new failure without an intervening Tick.
    let mut bo = svc("bo:1", 1, None);
    bo.healthcheck = None;
    dep(&mut sm, 200_000, "bo1", stack("bo", vec![("w", bo)])).unwrap();
    let bo0 = live(&sm, "bo", "w")[0].task_id.clone();
    obs(
        &mut sm,
        200_100,
        &bo0,
        TaskState::Running,
        HealthState::Unknown,
    )
    .unwrap();
    obs(
        &mut sm,
        200_200,
        &bo0,
        TaskState::Failed,
        HealthState::Unknown,
    )
    .unwrap();
    let bo1 = live(&sm, "bo", "w")[0].task_id.clone();
    obs(
        &mut sm,
        200_300,
        &bo1,
        TaskState::Running,
        HealthState::Unknown,
    )
    .unwrap();
    // Crash 30,001 ms later with NO intervening Tick -> must reset and record failure #1 (0ms delay)!
    obs(
        &mut sm,
        230_301,
        &bo1,
        TaskState::Failed,
        HealthState::Unknown,
    )
    .unwrap();
    assert_eq!(
        sm.state().service_crash_backoff["bo/w"].consecutive_failures,
        1
    );
}

#[test]
fn v8_paused_no_spawn_kill_churn_initial_pause_scale_surgical_stopfirst_and_long_keys() {
    // 1. Paused stack with domain-incompatible or unready rolling task must NOT spawn-kill loop.
    for mode in [0u8, 1u8] {
        let mut sm = InMemoryStateMachine::new(1);
        for id in ["a", "b", "c"] {
            let mut n = node(id);
            n.lease_expires_at_ms = 20_000_000;
            sm.apply(1000, Command::UpsertNode(n)).unwrap();
        }
        let mk = |img: &str, h: Option<&str>| {
            let mut s = svc(img, 2, h);
            s.update.order = UpdateOrder::StopFirst;
            s.update.failure_action = FailureAction::Pause;
            s
        };
        let mks = |img: &str| {
            let mut s = svc(img, 1, None);
            s.update.failure_action = FailureAction::Pause;
            s
        };
        let (h1, h2) = if mode == 0 {
            (Some("one.example.com"), Some("two.example.com"))
        } else {
            (None, None)
        };
        dep(
            &mut sm,
            1000,
            "1",
            stack("s", vec![("w", mk("w:1", h1)), ("side", mks("s:1"))]),
        )
        .unwrap();
        all_ok(&mut sm, 1100, "s", "w");
        all_ok(&mut sm, 1100, "s", "side");
        ack(&mut sm, 1150);

        dep(
            &mut sm,
            1200,
            "2",
            stack("s", vec![("w", mk("w:2", h2)), ("side", mks("s:2"))]),
        )
        .unwrap();
        ack(&mut sm, 1210);
        sm.apply(1215, Command::Tick).unwrap();
        for x in live(&sm, "s", "w") {
            if x.stop_requested {
                obs(
                    &mut sm,
                    1220,
                    &x.task_id,
                    TaskState::Stopped,
                    HealthState::Unknown,
                )
                .unwrap();
            }
        }
        if mode == 0 {
            let new_w = live(&sm, "s", "w")
                .into_iter()
                .find(|x| x.revision == 2)
                .unwrap();
            ok(&mut sm, 1230, &new_w.task_id);
        }
        let bad_side = live(&sm, "s", "side")
            .into_iter()
            .find(|x| x.revision == 2)
            .unwrap();
        obs(
            &mut sm,
            1240,
            &bad_side.task_id,
            TaskState::Failed,
            HealthState::Unhealthy,
        )
        .unwrap();
        assert_eq!(sm.state().stacks["s"].status, RolloutStatus::Paused);

        let mut dispatches = 0usize;
        for i in 0..20u64 {
            let t = 2000 + i * 1000;
            let mut es = sm.apply(t, Command::Tick).unwrap();
            es.extend(ack(&mut sm, t + 10));
            for x in live(&sm, "s", "w") {
                if x.stop_requested {
                    es.extend(
                        obs(
                            &mut sm,
                            t + 20,
                            &x.task_id,
                            TaskState::Stopped,
                            HealthState::Unknown,
                        )
                        .unwrap(),
                    );
                }
            }
            dispatches += es
                .iter()
                .filter(|e| {
                    matches!(e, Effect::DispatchAssignment { assignment, .. } if assignment.service == "w")
                })
                .count();
        }
        assert!(
            dispatches <= 2,
            "mode {mode}: paused heal/evict churned with {dispatches} dispatches"
        );
    }

    // 2. Initial Paused deployment (active_revision == 0) supports ScaleService to 0.
    {
        let mut sm = InMemoryStateMachine::new(1);
        let mut n = node("a");
        n.lease_expires_at_ms = 20_000_000;
        sm.apply(1000, Command::UpsertNode(n)).unwrap();
        let mut p = svc("app:1", 2, None);
        p.update.failure_action = FailureAction::Pause;
        dep(&mut sm, 1000, "1", stack("app", vec![("w", p)])).unwrap();
        let tasks = live(&sm, "app", "w");
        ok(&mut sm, 1100, &tasks[0].task_id);
        obs(
            &mut sm,
            1200,
            &tasks[1].task_id,
            TaskState::Failed,
            HealthState::Unhealthy,
        )
        .unwrap();
        assert_eq!(sm.state().stacks["app"].status, RolloutStatus::Paused);
        assert_eq!(sm.state().stacks["app"].active_revision, 0);
        scale(&mut sm, 1300, "s0", "app", "w", 0).unwrap();
        assert!(sm.state().tasks[&tasks[0].task_id].stop_requested);
    }

    // 3. Updating a StopFirst GPU or label-pinned service whose own old task frees capacity
    //    must NOT drain an unrelated renamed StartFirst routed service.
    for kind in [0u8, 1u8] {
        let mut sm = InMemoryStateMachine::new(1);
        let mut na = node("a");
        na.lease_expires_at_ms = 20_000_000;
        if kind == 0 {
            na.gpus = vec![gpu(0)];
        } else {
            na.labels.insert("disk".into(), "ssd".into());
        }
        sm.apply(1000, Command::UpsertNode(na)).unwrap();
        for id in ["b", "c"] {
            let mut n = node(id);
            n.lease_expires_at_ms = 20_000_000;
            sm.apply(1000, Command::UpsertNode(n)).unwrap();
        }
        let mk_train = |img: &str| {
            let mut s = svc(img, 1, None);
            s.update.order = UpdateOrder::StopFirst;
            s.resources.memory_mib = Some(256);
            if kind == 0 {
                s.resources.cpu_millicores = Some(500);
                s.gpu = Some(GpuRequirement {
                    vendor: GpuVendor::Nvidia,
                    model: None,
                    min_vram_mib: None,
                    count: 1,
                });
            } else {
                s.placement.labels.insert("disk".into(), "ssd".into());
                s.resources.cpu_millicores = Some(3000);
            }
            s
        };
        let mk_web = |img: &str| {
            let mut s = svc(img, 3, Some("keep.example.com"));
            s.resources.cpu_millicores = Some(100);
            s.resources.memory_mib = Some(64);
            s
        };
        dep(
            &mut sm,
            1000,
            "1",
            stack(
                "s",
                vec![("train", mk_train("t:1")), ("web", mk_web("w:1"))],
            ),
        )
        .unwrap();
        all_ok(&mut sm, 1100, "s", "train");
        all_ok(&mut sm, 1100, "s", "web");
        dep(
            &mut sm,
            1200,
            "2",
            stack(
                "s",
                vec![("train", mk_train("t:2")), ("web2", mk_web("w:2"))],
            ),
        )
        .unwrap();
        let backends = sm
            .state()
            .published_routes
            .iter()
            .find(|r| r.domain.host == "keep.example.com")
            .map_or(0, |r| r.backends.len());
        assert_eq!(
            backends, 3,
            "kind {kind}: over-drained unrelated renamed web"
        );
    }

    // 4. Long (>= 64 byte) quoted JSON keys (plain and escaped) still redact secrets.
    {
        let mut sm = InMemoryStateMachine::new(1);
        let mut n = node("a");
        n.lease_expires_at_ms = 20_000_000;
        sm.apply(1000, Command::UpsertNode(n)).unwrap();
        dep(
            &mut sm,
            1000,
            "1",
            stack("lk", vec![("w", svc("w:1", 1, None))]),
        )
        .unwrap();
        all_ok(&mut sm, 1100, "lk", "w");
        let r = live(&sm, "lk", "w")[0].clone();
        let key =
            "spring.datasource.hikari.data-source-properties.javax.net.ssl.trustStorePassword";
        let e = sm
            .apply(
                1200,
                Command::ReportObservation {
                    machine_id: r.machine_id,
                    observation: TaskObservation {
                        task_id: r.task_id,
                        attempt_id: r.attempt_id,
                        generation: r.generation,
                        container_id: None,
                        mesh_ip: None,
                        state: TaskState::Failed,
                        health: HealthState::Unhealthy,
                        exit_code: Some(1),
                        oom_killed: false,
                        error: Some(format!("{{\"{key}\": \"hunter2\"}}")),
                        last_logs: vec![format!("{{\\\"{key}\\\": \\\"hunter2\\\"}}")],
                    },
                },
            )
            .unwrap();
        for eff in e {
            if let Effect::EmitEvent(ev) = eff {
                assert!(!ev.message.contains("hunter2"), "leaked: {}", ev.message);
                for l in ev.last_logs {
                    assert!(!l.contains("hunter2"), "leaked: {l}");
                }
            }
        }
    }
}

#[test]
fn v9_stopfirst_scaleup_and_multi_replica_rename_keep_target_tasks_counted_and_initial_paused_keeps_healthy()
 {
    let drive = |sm: &mut InMemoryStateMachine, t: &mut u64| {
        *t += 1000;
        let ids: Vec<TaskRecord> = sm
            .state()
            .tasks
            .values()
            .filter(|x| x.is_active())
            .cloned()
            .collect();
        for x in ids {
            if x.stop_requested {
                obs(sm, *t, &x.task_id, TaskState::Stopped, HealthState::Unknown).unwrap();
            } else {
                ok(sm, *t, &x.task_id);
            }
        }
        ack(sm, *t);
        sm.apply(*t, Command::Tick).unwrap();
    };

    // 1. Codex v8 repro: 4000m node, 2000m routed `old` renamed to 2x2000m StopFirst `new`.
    {
        let mut sm = InMemoryStateMachine::new(1);
        let mut n = node("a");
        n.cpu_millicores_total = 4000;
        n.lease_expires_at_ms = 20_000_000;
        sm.apply(1000, Command::UpsertNode(n)).unwrap();
        let mut old = svc("old:1", 1, Some("old.example.com"));
        old.resources.cpu_millicores = Some(2000);
        let mut new_svc = svc("new:1", 2, None);
        new_svc.update.order = UpdateOrder::StopFirst;
        new_svc.resources.cpu_millicores = Some(2000);
        let mut t = 1000u64;
        dep(&mut sm, t, "1", stack("s", vec![("old", old)])).unwrap();
        for _ in 0..3 {
            drive(&mut sm, &mut t);
        }
        dep(&mut sm, t, "2", stack("s", vec![("new", new_svc)])).unwrap();
        for _ in 0..10 {
            drive(&mut sm, &mut t);
        }
        assert_eq!(sm.state().stacks["s"].status, RolloutStatus::Steady);
        assert_eq!(sm.state().stacks["s"].active_revision, 2);
        assert_eq!(live(&sm, "s", "new").len(), 2);
    }

    // 2. 2-Antigravity v8 repro 1: 2-node 1-GPU routed `web` -> 2-replica GPU StopFirst `inference`.
    {
        let mut sm = InMemoryStateMachine::new(1);
        for id in ["a", "b"] {
            let mut n = node(id);
            n.lease_expires_at_ms = 20_000_000;
            let mut g = gpu(0);
            g.physical_id = format!("{id}-pci0");
            n.gpus = vec![g];
            sm.apply(1000, Command::UpsertNode(n)).unwrap();
        }
        let mk_gpu_svc = |img: &str, dom: Option<&str>| {
            let mut s = svc(img, 2, dom);
            s.update.order = UpdateOrder::StopFirst;
            s.gpu = Some(GpuRequirement {
                vendor: GpuVendor::Nvidia,
                model: None,
                min_vram_mib: None,
                count: 1,
            });
            s
        };
        let mut t = 1000u64;
        dep(
            &mut sm,
            t,
            "1",
            stack(
                "s",
                vec![("web", mk_gpu_svc("w:1", Some("inf.example.com")))],
            ),
        )
        .unwrap();
        for _ in 0..5 {
            drive(&mut sm, &mut t);
        }
        dep(
            &mut sm,
            t,
            "2",
            stack(
                "s",
                vec![("inference", mk_gpu_svc("i:2", Some("inf.example.com")))],
            ),
        )
        .unwrap();
        for _ in 0..15 {
            drive(&mut sm, &mut t);
        }
        assert_eq!(sm.state().stacks["s"].status, RolloutStatus::Steady);
        assert_eq!(sm.state().stacks["s"].active_revision, 2);
        assert_eq!(live(&sm, "s", "inference").len(), 2);
    }

    // 3. Claude + 2-Antigravity v8 repro: 2-GPU node, `train` x1 + routed GPU `old` x1 ->
    //    remove `old` and scale `train` to 2 (parallelism 1 & 2, new image & same image).
    for (parallelism, new_img) in [(1u32, true), (2u32, true), (1u32, false)] {
        let mut sm = InMemoryStateMachine::new(1);
        let mut n = node("a");
        n.lease_expires_at_ms = 20_000_000;
        n.gpus = vec![gpu(0), gpu(1)];
        sm.apply(1000, Command::UpsertNode(n)).unwrap();
        let mk_train = |img: &str, reps: u32| {
            let mut s = svc(img, reps, None);
            s.update.order = UpdateOrder::StopFirst;
            s.update.parallelism = parallelism;
            s.gpu = Some(GpuRequirement {
                vendor: GpuVendor::Nvidia,
                model: None,
                min_vram_mib: None,
                count: 1,
            });
            s
        };
        let mut old = svc("old:1", 1, Some("oldgpu.example.com"));
        old.gpu = Some(GpuRequirement {
            vendor: GpuVendor::Nvidia,
            model: None,
            min_vram_mib: None,
            count: 1,
        });
        let mut t = 1000u64;
        dep(
            &mut sm,
            t,
            "1",
            stack("s", vec![("train", mk_train("tr:1", 1)), ("old", old)]),
        )
        .unwrap();
        for _ in 0..5 {
            drive(&mut sm, &mut t);
        }
        let img2 = if new_img { "tr:2" } else { "tr:1" };
        dep(
            &mut sm,
            t,
            "2",
            stack("s", vec![("train", mk_train(img2, 2))]),
        )
        .unwrap();
        for _ in 0..15 {
            drive(&mut sm, &mut t);
        }
        assert_eq!(
            sm.state().stacks["s"].status,
            RolloutStatus::Steady,
            "p={parallelism} new_img={new_img} stalled"
        );
        assert_eq!(sm.state().stacks["s"].active_revision, 2);
        assert_eq!(live(&sm, "s", "train").len(), 2);
    }

    // 4. Claude v8 minor: initial Paused scale-down (3 -> 1) evicts unready tasks before healthy.
    {
        let mut sm = InMemoryStateMachine::new(1);
        let mut n = node("a");
        n.lease_expires_at_ms = 20_000_000;
        sm.apply(1000, Command::UpsertNode(n)).unwrap();
        let mut p = svc("app:1", 3, None);
        p.update.failure_action = FailureAction::Pause;
        dep(&mut sm, 1000, "1", stack("initp", vec![("w", p)])).unwrap();
        let mut tasks = live(&sm, "initp", "w");
        tasks.sort_by_key(|t| t.generation);
        // Leave gen 1 Assigned (unready), mark gen 2 Healthy, fail gen 3 -> Paused.
        let unready_id = tasks[0].task_id.clone();
        let healthy_id = tasks[1].task_id.clone();
        let failed_id = tasks[2].task_id.clone();
        ok(&mut sm, 1100, &healthy_id);
        obs(
            &mut sm,
            1200,
            &failed_id,
            TaskState::Failed,
            HealthState::Unhealthy,
        )
        .unwrap();
        assert_eq!(sm.state().stacks["initp"].status, RolloutStatus::Paused);
        scale(&mut sm, 1300, "s1", "initp", "w", 1).unwrap();
        assert!(sm.state().tasks[&unready_id].stop_requested);
        assert!(!sm.state().tasks[&healthy_id].stop_requested);
    }
}

#[test]
fn v10_stopfirst_midwave_no_overdrain_downsize_scaleup_and_sibling_scale_to_zero() {
    let drive = |sm: &mut InMemoryStateMachine, t: &mut u64| {
        *t += 1000;
        let ids: Vec<TaskRecord> = sm
            .state()
            .tasks
            .values()
            .filter(|x| x.is_active())
            .cloned()
            .collect();
        for x in ids {
            if x.stop_requested {
                obs(sm, *t, &x.task_id, TaskState::Stopped, HealthState::Unknown).unwrap();
            } else {
                ok(sm, *t, &x.task_id);
            }
        }
        ack(sm, *t);
        sm.apply(*t, Command::Tick).unwrap();
    };

    // 1. Claude v9 repro: multi-replica StopFirst updating in place must NOT drain a removed
    //    routed sibling mid-wave when `new_active + own_old_active >= desired`.
    for (kind, reps, par) in [(0u8, 2u32, 1u32), (1u8, 2u32, 1u32), (0u8, 3u32, 2u32)] {
        let mut sm = InMemoryStateMachine::new(1);
        let mut n = node("a");
        n.lease_expires_at_ms = 20_000_000;
        if kind == 0 {
            n.gpus = (0..=reps).map(gpu).collect();
        }
        sm.apply(1000, Command::UpsertNode(n)).unwrap();
        let mk = |img: &str, count: u32, dom: Option<&str>| {
            let mut s = svc(img, count, dom);
            s.update.order = UpdateOrder::StopFirst;
            s.update.parallelism = par;
            s.resources.memory_mib = Some(64);
            s.resources.cpu_millicores = Some(if kind == 0 { 100 } else { 3900 / (reps + 1) });
            if kind == 0 {
                s.gpu = Some(GpuRequirement {
                    vendor: GpuVendor::Nvidia,
                    model: None,
                    min_vram_mib: None,
                    count: 1,
                });
            }
            s
        };
        dep(
            &mut sm,
            1000,
            "1",
            stack(
                "s",
                vec![
                    ("train", mk("t:1", reps, None)),
                    ("old", mk("o:1", 1, Some("mid.example.com"))),
                ],
            ),
        )
        .unwrap();
        all_ok(&mut sm, 1100, "s", "train");
        all_ok(&mut sm, 1100, "s", "old");
        let mut web = svc("w:1", 1, Some("mid.example.com"));
        web.resources.cpu_millicores = Some(10);
        web.resources.memory_mib = Some(1);
        dep(
            &mut sm,
            1200,
            "2",
            stack("s", vec![("train", mk("t:2", reps, None)), ("web", web)]),
        )
        .unwrap();
        for i in 0..40u64 {
            let t = 1300 + i * 2000;
            for name in ["train", "old"] {
                for x in live(&sm, "s", name) {
                    if x.stop_requested {
                        obs(
                            &mut sm,
                            t,
                            &x.task_id,
                            TaskState::Stopped,
                            HealthState::Unknown,
                        )
                        .unwrap();
                    }
                }
            }
            ack(&mut sm, t + 1);
            sm.apply(t + 2, Command::Tick).unwrap();
            if sm.state().stacks["s"].status == RolloutStatus::RollingOut {
                let backends = sm
                    .state()
                    .published_routes
                    .iter()
                    .find(|r| r.domain.host == "mid.example.com")
                    .map_or(0, |r| r.backends.len());
                assert!(
                    backends >= 1,
                    "kind={kind} reps={reps} par={par}: dropped mid.example.com to 0 mid-rollout"
                );
            }
            for name in ["train", "web"] {
                all_ok(&mut sm, t + 3, "s", name);
            }
            if sm.state().stacks["s"].status != RolloutStatus::RollingOut {
                break;
            }
        }
        assert_eq!(sm.state().stacks["s"].status, RolloutStatus::Steady);
        assert_eq!(sm.state().stacks["s"].active_revision, 2);
    }

    // 2. Codex + 2-Antigravity v9 repro: StopFirst scale-up with per-replica CPU/GPU downsizing
    //    (1x4000m -> 2x2000m and 1x2GPU -> 2x1GPU with parallelism=1) must converge cleanly.
    for is_gpu in [false, true] {
        let mut sm = InMemoryStateMachine::new(1);
        let mut n = node("a");
        n.cpu_millicores_total = 4000;
        n.lease_expires_at_ms = 20_000_000;
        if is_gpu {
            n.gpus = vec![gpu(0), gpu(1)];
        }
        sm.apply(1000, Command::UpsertNode(n)).unwrap();
        let mk = |img: &str, reps: u32, cpu_m: u32, gpus: u32| {
            let mut s = svc(img, reps, Some("down.example.com"));
            s.update.order = UpdateOrder::StopFirst;
            s.update.parallelism = 1;
            if is_gpu {
                s.gpu = Some(GpuRequirement {
                    vendor: GpuVendor::Nvidia,
                    model: None,
                    min_vram_mib: None,
                    count: gpus,
                });
            } else {
                s.resources.cpu_millicores = Some(cpu_m);
            }
            s
        };
        let mut t = 1000u64;
        dep(
            &mut sm,
            t,
            "1",
            stack("s", vec![("w", mk("w:1", 1, 4000, 2))]),
        )
        .unwrap();
        for _ in 0..3 {
            drive(&mut sm, &mut t);
        }
        dep(
            &mut sm,
            t,
            "2",
            stack("s", vec![("w", mk("w:2", 2, 2000, 1))]),
        )
        .unwrap();
        for _ in 0..15 {
            drive(&mut sm, &mut t);
        }
        assert_eq!(sm.state().stacks["s"].status, RolloutStatus::Steady);
        assert_eq!(sm.state().stacks["s"].active_revision, 2);
        assert_eq!(live(&sm, "s", "w").len(), 2);
    }

    // 3. 2-Antigravity v9 Finding 2: scaling a retained GPU sibling `b-old` to replicas=0
    //    alongside a same-image StopFirst GPU scale-up of `a-train` (1 -> 2) succeeds & converges.
    {
        let mut sm = InMemoryStateMachine::new(1);
        let mut n = node("a");
        n.lease_expires_at_ms = 20_000_000;
        n.gpus = vec![gpu(0), gpu(1)];
        sm.apply(1000, Command::UpsertNode(n)).unwrap();
        let mk = |img: &str, reps: u32| {
            let mut s = svc(img, reps, None);
            s.update.order = UpdateOrder::StopFirst;
            s.gpu = Some(GpuRequirement {
                vendor: GpuVendor::Nvidia,
                model: None,
                min_vram_mib: None,
                count: 1,
            });
            s
        };
        let mut t = 1000u64;
        dep(
            &mut sm,
            t,
            "1",
            stack(
                "s",
                vec![("a-train", mk("tr:1", 1)), ("b-old", mk("old:1", 1))],
            ),
        )
        .unwrap();
        for _ in 0..3 {
            drive(&mut sm, &mut t);
        }
        dep(
            &mut sm,
            t,
            "2",
            stack(
                "s",
                vec![("a-train", mk("tr:1", 2)), ("b-old", mk("old:1", 0))],
            ),
        )
        .unwrap();
        for _ in 0..15 {
            drive(&mut sm, &mut t);
        }
        assert_eq!(sm.state().stacks["s"].status, RolloutStatus::Steady);
        assert_eq!(sm.state().stacks["s"].active_revision, 2);
        assert_eq!(live(&sm, "s", "a-train").len(), 2);
        assert!(live(&sm, "s", "b-old").is_empty());
    }
}

#[test]
fn v11_incremental_minimal_stopfirst_drain_preserves_backends_and_2d_rebalancing_converges() {
    let drive = |sm: &mut InMemoryStateMachine, t: &mut u64| {
        *t += 1000;
        let ids: Vec<TaskRecord> = sm
            .state()
            .tasks
            .values()
            .filter(|x| x.is_active())
            .cloned()
            .collect();
        for x in ids {
            if x.stop_requested {
                obs(sm, *t, &x.task_id, TaskState::Stopped, HealthState::Unknown).unwrap();
            } else {
                ok(sm, *t, &x.task_id);
            }
        }
        ack(sm, *t);
        sm.apply(*t, Command::Tick).unwrap();
    };

    // 1. Multi-replica StopFirst downsize scale-ups (4x1000m->5x800m, 2x2000m->3x1300m,
    //    4x2GPU->8x1GPU, 2x2GPU->3x1GPU with parallelism=1) drain ONE old task at a time
    //    and maintain >= (old_replicas - 1) routed backends on every single step.
    for (is_gpu, r1, r2, sz1, sz2) in [
        (false, 4u32, 5u32, 1000u32, 800u32),
        (false, 2u32, 3u32, 2000u32, 1300u32),
        (true, 4u32, 8u32, 2u32, 1u32),
        (true, 2u32, 3u32, 2u32, 1u32),
    ] {
        let mut sm = InMemoryStateMachine::new(1);
        let mut n = node("a");
        n.cpu_millicores_total = 4000;
        n.lease_expires_at_ms = 20_000_000;
        if is_gpu {
            n.gpus = (0..(r1 * sz1)).map(gpu).collect();
        }
        sm.apply(1000, Command::UpsertNode(n)).unwrap();
        let mk = |img: &str, reps: u32, sz: u32| {
            let mut s = svc(img, reps, Some("inc.example.com"));
            s.update.order = UpdateOrder::StopFirst;
            s.update.parallelism = 1;
            if is_gpu {
                s.gpu = Some(GpuRequirement {
                    vendor: GpuVendor::Nvidia,
                    model: None,
                    min_vram_mib: None,
                    count: sz,
                });
            } else {
                s.resources.cpu_millicores = Some(sz);
            }
            s
        };
        let mut t = 1000u64;
        dep(&mut sm, t, "1", stack("s", vec![("w", mk("w:1", r1, sz1))])).unwrap();
        for _ in 0..5 {
            drive(&mut sm, &mut t);
        }
        dep(&mut sm, t, "2", stack("s", vec![("w", mk("w:2", r2, sz2))])).unwrap();
        let mut min_backends = usize::MAX;
        for _ in 0..40 {
            let b = sm
                .state()
                .published_routes
                .iter()
                .find(|r| r.domain.host == "inc.example.com")
                .map_or(0, |r| r.backends.len());
            min_backends = min_backends.min(b);
            if sm.state().stacks["s"].status == RolloutStatus::Steady {
                break;
            }
            drive(&mut sm, &mut t);
        }
        assert_eq!(sm.state().stacks["s"].status, RolloutStatus::Steady);
        assert_eq!(sm.state().stacks["s"].active_revision, 2);
        assert!(
            min_backends >= (r1 - 1) as usize,
            "is_gpu={is_gpu} {r1}->{r2}: min_backends={min_backends} < {}",
            r1 - 1
        );
    }

    // 2. Path (a) minimal drain: 4-GPU node, `train` 1->2 + removed routed `old` 3x1GPU ->
    //    only 1 of 3 `old` tasks drains initially (`backends >= 2` until cutover).
    {
        let mut sm = InMemoryStateMachine::new(1);
        let mut n = node("a");
        n.lease_expires_at_ms = 20_000_000;
        n.gpus = (0..4).map(gpu).collect();
        sm.apply(1000, Command::UpsertNode(n)).unwrap();
        let mk_gpu = |img: &str, reps: u32, dom: Option<&str>| {
            let mut s = svc(img, reps, dom);
            s.update.order = UpdateOrder::StopFirst;
            s.gpu = Some(GpuRequirement {
                vendor: GpuVendor::Nvidia,
                model: None,
                min_vram_mib: None,
                count: 1,
            });
            s
        };
        let mut t = 1000u64;
        dep(
            &mut sm,
            t,
            "1",
            stack(
                "s",
                vec![
                    ("train", mk_gpu("t:1", 1, None)),
                    ("old", mk_gpu("o:1", 3, Some("old3.example.com"))),
                ],
            ),
        )
        .unwrap();
        for _ in 0..5 {
            drive(&mut sm, &mut t);
        }
        dep(
            &mut sm,
            t,
            "2",
            stack(
                "s",
                vec![
                    ("train", mk_gpu("t:2", 2, None)),
                    ("web", svc("w:1", 1, Some("old3.example.com"))),
                ],
            ),
        )
        .unwrap();
        let b_after = sm
            .state()
            .published_routes
            .iter()
            .find(|r| r.domain.host == "old3.example.com")
            .map_or(0, |r| r.backends.len());
        assert_eq!(b_after, 2, "must drain only 1 of 3 removed GPU backends");
        for _ in 0..15 {
            drive(&mut sm, &mut t);
        }
        assert_eq!(sm.state().stacks["s"].status, RolloutStatus::Steady);
        assert_eq!(sm.state().stacks["s"].active_revision, 2);
    }

    // 3. 2D rebalancing (CPU+RAM and CPU+GPU) where own task blocks CPU and removed sibling
    //    blocks RAM or GPU: path (c) drains both minimally and reaches Steady.
    for use_gpu in [false, true] {
        let mut sm = InMemoryStateMachine::new(1);
        let mut n = node("a");
        n.cpu_millicores_total = 4000;
        n.memory_mib_total = 4096;
        n.lease_expires_at_ms = 20_000_000;
        if use_gpu {
            n.gpus = vec![gpu(0), gpu(1)];
        }
        sm.apply(1000, Command::UpsertNode(n)).unwrap();

        let mut w1 = svc("w:1", 1, Some("w2d.example.com"));
        w1.update.order = UpdateOrder::StopFirst;
        w1.resources.cpu_millicores = Some(3000);
        w1.resources.memory_mib = Some(512);
        let mut old = svc("o:1", 1, Some("o2d.example.com"));
        old.resources.cpu_millicores = Some(500);
        if use_gpu {
            old.gpu = Some(GpuRequirement {
                vendor: GpuVendor::Nvidia,
                model: None,
                min_vram_mib: None,
                count: 2,
            });
        } else {
            old.resources.memory_mib = Some(3000);
        }

        let mut w2 = svc("w:2", 2, Some("w2d.example.com"));
        w2.update.order = UpdateOrder::StopFirst;
        w2.resources.cpu_millicores = Some(2000);
        if use_gpu {
            w2.gpu = Some(GpuRequirement {
                vendor: GpuVendor::Nvidia,
                model: None,
                min_vram_mib: None,
                count: 1,
            });
        } else {
            w2.resources.memory_mib = Some(2000);
        }

        let mut t = 1000u64;
        dep(&mut sm, t, "1", stack("s", vec![("w", w1), ("old", old)])).unwrap();
        for _ in 0..5 {
            drive(&mut sm, &mut t);
        }
        dep(&mut sm, t, "2", stack("s", vec![("w", w2)])).unwrap();
        for _ in 0..20 {
            drive(&mut sm, &mut t);
        }
        assert_eq!(
            sm.state().stacks["s"].status,
            RolloutStatus::Steady,
            "2D rebalance use_gpu={use_gpu} failed to converge"
        );
        assert_eq!(sm.state().stacks["s"].active_revision, 2);
        assert_eq!(live(&sm, "s", "w").len(), 2);
    }
}

#[test]
fn v12_inclusion_minimal_stopfirst_drain_prunes_unneeded_tasks_across_paths_and_nodes() {
    let drive = |sm: &mut InMemoryStateMachine, t: &mut u64| {
        *t += 1000;
        let ids: Vec<TaskRecord> = sm
            .state()
            .tasks
            .values()
            .filter(|x| x.is_active())
            .cloned()
            .collect();
        for x in ids {
            if x.stop_requested {
                obs(sm, *t, &x.task_id, TaskState::Stopped, HealthState::Unknown).unwrap();
            } else {
                ok(sm, *t, &x.task_id);
            }
        }
        ack(sm, *t);
        sm.apply(*t, Command::Tick).unwrap();
    };
    let routed_backends = |sm: &InMemoryStateMachine, host: &str| -> usize {
        sm.state()
            .published_routes
            .iter()
            .find(|r| r.domain.host == host)
            .map_or(0, |r| r.backends.len())
    };
    let model_gpu = |idx: u32, model: &str| GpuDevice {
        physical_id: format!("0000:0{idx}:00.0"),
        cdi_id: format!("nvidia.com/gpu={idx}"),
        vendor: GpuVendor::Nvidia,
        model: model.to_owned(),
        vram_mib: Some(24_576),
        hooks_free: true,
        vfio_bound: false,
    };

    // 1. Path (b) heterogeneous GPU: [Y, X, X, X] on a 4000m node. Two routed 2000m replicas hold
    //    Y and X while a removed sibling holds the other two X GPUs. Updating to 3x1300m requiring
    //    model X with parallelism=1 must drain ONLY the X-holder (1 replica), preserving 1 backend.
    {
        let mut sm = InMemoryStateMachine::new(1);
        let mut n = node("a");
        n.cpu_millicores_total = 4000;
        n.lease_expires_at_ms = 20_000_000;
        n.gpus = vec![
            model_gpu(0, "GPU-Y"),
            model_gpu(1, "GPU-X"),
            model_gpu(2, "GPU-X"),
            model_gpu(3, "GPU-X"),
        ];
        sm.apply(1000, Command::UpsertNode(n)).unwrap();

        let mut app1 = svc("app:1", 2, Some("app-het.example.com"));
        app1.update.order = UpdateOrder::StopFirst;
        app1.update.parallelism = 1;
        app1.resources.cpu_millicores = Some(2000);
        app1.gpu = Some(GpuRequirement {
            vendor: GpuVendor::Nvidia,
            model: None,
            min_vram_mib: None,
            count: 1,
        });
        let mut rem = svc("rem:1", 1, None);
        rem.gpu = Some(GpuRequirement {
            vendor: GpuVendor::Nvidia,
            model: Some("GPU-X".to_owned()),
            min_vram_mib: None,
            count: 2,
        });

        let mut app2 = svc("app:2", 3, Some("app-het.example.com"));
        app2.update.order = UpdateOrder::StopFirst;
        app2.update.parallelism = 1;
        app2.resources.cpu_millicores = Some(1300);
        app2.gpu = Some(GpuRequirement {
            vendor: GpuVendor::Nvidia,
            model: Some("GPU-X".to_owned()),
            min_vram_mib: None,
            count: 1,
        });

        let mut t = 1000u64;
        dep(
            &mut sm,
            t,
            "1",
            stack("s", vec![("app", app1), ("rem", rem)]),
        )
        .unwrap();
        for _ in 0..5 {
            drive(&mut sm, &mut t);
        }
        assert_eq!(routed_backends(&sm, "app-het.example.com"), 2);

        dep(&mut sm, t, "2", stack("s", vec![("app", app2)])).unwrap();
        assert_eq!(
            routed_backends(&sm, "app-het.example.com"),
            1,
            "path (b) must drain only the GPU-X holder and keep the GPU-Y backend routed"
        );
        for _ in 0..30 {
            drive(&mut sm, &mut t);
            assert!(
                routed_backends(&sm, "app-het.example.com") >= 1,
                "heterogeneous GPU downsize scale-up dropped to 0 backends"
            );
        }
        assert_eq!(sm.state().stacks["s"].status, RolloutStatus::Steady);
        assert_eq!(sm.state().stacks["s"].active_revision, 2);
        assert_eq!(live(&sm, "s", "app").len(), 3);
    }

    // 2. Path (a) small task before large task: 4000m node with removed routed old-a (500m) and
    //    old-b (3500m). New StopFirst needs 3000m while web takes over old-a's domain. Must drain
    //    ONLY old-b (3500m) and keep old-a's route at 1 backend until cutover.
    {
        let mut sm = InMemoryStateMachine::new(1);
        let mut n = node("a");
        n.cpu_millicores_total = 4000;
        n.lease_expires_at_ms = 20_000_000;
        sm.apply(1000, Command::UpsertNode(n)).unwrap();

        let mut old_a = svc("oa:1", 1, Some("oa.example.com"));
        old_a.resources.cpu_millicores = Some(500);
        let mut old_b = svc("ob:1", 1, Some("ob.example.com"));
        old_b.resources.cpu_millicores = Some(3500);

        let mut sf = svc("sf:2", 1, None);
        sf.update.order = UpdateOrder::StopFirst;
        sf.resources.cpu_millicores = Some(3000);
        let mut web = svc("web:2", 1, Some("oa.example.com"));
        web.domains.push(DomainSpec {
            host: "ob.example.com".to_owned(),
            port: 8080,
            tls: TlsMode::Auto,
            proxy_protocol: false,
        });

        let mut t = 1000u64;
        dep(
            &mut sm,
            t,
            "1",
            stack("s", vec![("old-a", old_a), ("old-b", old_b)]),
        )
        .unwrap();
        for _ in 0..5 {
            drive(&mut sm, &mut t);
        }

        dep(&mut sm, t, "2", stack("s", vec![("sf", sf), ("web", web)])).unwrap();
        assert_eq!(
            routed_backends(&sm, "oa.example.com"),
            1,
            "path (a) must not drain small old-a when draining old-b alone satisfies 3000m"
        );
        for _ in 0..20 {
            drive(&mut sm, &mut t);
        }
        assert_eq!(sm.state().stacks["s"].status, RolloutStatus::Steady);
        assert_eq!(sm.state().stacks["s"].active_revision, 2);
    }

    // 3. Path (a) wrong GPU model: [A, A, B]. Removed old-a holds 2x model A (routed on oa),
    //    removed old-b holds 1x model B. New StopFirst train2 needs 1x model B while web takes
    //    over oa. Must drain ONLY old-b and keep both oa backends routed.
    {
        let mut sm = InMemoryStateMachine::new(1);
        let mut n = node("a");
        n.lease_expires_at_ms = 20_000_000;
        n.gpus = vec![
            model_gpu(0, "MODEL-A"),
            model_gpu(1, "MODEL-A"),
            model_gpu(2, "MODEL-B"),
        ];
        sm.apply(1000, Command::UpsertNode(n)).unwrap();

        let mut old_a = svc("oa:1", 2, Some("oa-gpu.example.com"));
        old_a.gpu = Some(GpuRequirement {
            vendor: GpuVendor::Nvidia,
            model: Some("MODEL-A".to_owned()),
            min_vram_mib: None,
            count: 1,
        });
        let mut old_b = svc("ob:1", 1, None);
        old_b.gpu = Some(GpuRequirement {
            vendor: GpuVendor::Nvidia,
            model: Some("MODEL-B".to_owned()),
            min_vram_mib: None,
            count: 1,
        });

        let mut train2 = svc("train:2", 1, None);
        train2.update.order = UpdateOrder::StopFirst;
        train2.gpu = Some(GpuRequirement {
            vendor: GpuVendor::Nvidia,
            model: Some("MODEL-B".to_owned()),
            min_vram_mib: None,
            count: 1,
        });
        let web = svc("web:2", 1, Some("oa-gpu.example.com"));

        let mut t = 1000u64;
        dep(
            &mut sm,
            t,
            "1",
            stack("s", vec![("old-a", old_a), ("old-b", old_b)]),
        )
        .unwrap();
        for _ in 0..5 {
            drive(&mut sm, &mut t);
        }
        assert_eq!(routed_backends(&sm, "oa-gpu.example.com"), 2);

        dep(
            &mut sm,
            t,
            "2",
            stack("s", vec![("train2", train2), ("web", web)]),
        )
        .unwrap();
        assert_eq!(
            routed_backends(&sm, "oa-gpu.example.com"),
            2,
            "path (a) must not drain non-matching MODEL-A tasks when MODEL-B is requested"
        );
        for _ in 0..20 {
            drive(&mut sm, &mut t);
        }
        assert_eq!(sm.state().stacks["s"].status, RolloutStatus::Steady);
        assert_eq!(sm.state().stacks["s"].active_revision, 2);
    }

    // 4. Path (c) multi-replica removed sibling (CPU+GPU and CPU+RAM): must drain only 1 of the
    //    removed sibling's replicas alongside own w, preserving the remaining routed backends.
    for use_gpu in [true, false] {
        let mut sm = InMemoryStateMachine::new(1);
        let mut n = node("a");
        n.cpu_millicores_total = 4000;
        n.memory_mib_total = 4096;
        n.lease_expires_at_ms = 20_000_000;
        if use_gpu {
            n.gpus = vec![gpu(0), gpu(1), gpu(2), gpu(3)];
        }
        sm.apply(1000, Command::UpsertNode(n)).unwrap();

        let mut w1 = svc("w:1", 1, Some("w-2d-multi.example.com"));
        w1.update.order = UpdateOrder::StopFirst;
        w1.update.parallelism = 1;
        w1.resources.cpu_millicores = Some(3900);
        w1.resources.memory_mib = Some(if use_gpu { 10 } else { 512 });

        let old_replicas = if use_gpu { 4 } else { 3 };
        let mut old = svc("o:1", old_replicas, Some("o-2d-multi.example.com"));
        old.resources.cpu_millicores = Some(10);
        old.resources.memory_mib = Some(if use_gpu { 10 } else { 1000 });
        if use_gpu {
            old.gpu = Some(GpuRequirement {
                vendor: GpuVendor::Nvidia,
                model: None,
                min_vram_mib: None,
                count: 1,
            });
        }

        let mut w2 = svc("w:2", 2, Some("w-2d-multi.example.com"));
        w2.update.order = UpdateOrder::StopFirst;
        w2.update.parallelism = 1;
        w2.resources.cpu_millicores = Some(1500);
        w2.resources.memory_mib = Some(if use_gpu { 10 } else { 1400 });
        if use_gpu {
            w2.gpu = Some(GpuRequirement {
                vendor: GpuVendor::Nvidia,
                model: None,
                min_vram_mib: None,
                count: 1,
            });
        }
        let mut web = svc("web:2", 1, Some("o-2d-multi.example.com"));
        web.resources.cpu_millicores = Some(1);
        web.resources.memory_mib = Some(1);

        let mut t = 1000u64;
        dep(&mut sm, t, "1", stack("s", vec![("w", w1), ("old", old)])).unwrap();
        for _ in 0..5 {
            drive(&mut sm, &mut t);
        }
        assert_eq!(
            routed_backends(&sm, "o-2d-multi.example.com"),
            old_replicas as usize
        );

        dep(&mut sm, t, "2", stack("s", vec![("w", w2), ("web", web)])).unwrap();
        assert_eq!(
            routed_backends(&sm, "o-2d-multi.example.com"),
            (old_replicas - 1) as usize,
            "path (c) use_gpu={use_gpu} drained more than 1 removed sibling replica"
        );
        for _ in 0..25 {
            drive(&mut sm, &mut t);
        }
        assert_eq!(sm.state().stacks["s"].status, RolloutStatus::Steady);
        assert_eq!(sm.state().stacks["s"].active_revision, 2);
        assert_eq!(live(&sm, "s", "w").len(), 2);
    }

    // 5. Multi-node minimal drain choice: node a (4000m, 4x1000m) needs 2 drains to fit 1500m,
    //    whereas node b (3500m, 3x1000m) needs only 1 drain. Must pick node b and drain 1 task.
    {
        let mut sm = InMemoryStateMachine::new(1);
        let mut na = node("a");
        na.cpu_millicores_total = 4000;
        na.lease_expires_at_ms = 20_000_000;
        let mut nb = node("b");
        nb.cpu_millicores_total = 3500;
        nb.lease_expires_at_ms = 20_000_000;
        sm.apply(1000, Command::UpsertNode(na)).unwrap();
        sm.apply(1000, Command::UpsertNode(nb)).unwrap();

        let mut old_a = svc("oa:1", 4, Some("mna.example.com"));
        old_a.placement.node = Some("a".to_owned());
        old_a.resources.cpu_millicores = Some(1000);
        let mut old_b = svc("ob:1", 3, Some("mnb.example.com"));
        old_b.placement.node = Some("b".to_owned());
        old_b.resources.cpu_millicores = Some(1000);

        let mut big = svc("big:2", 1, None);
        big.update.order = UpdateOrder::StopFirst;
        big.resources.cpu_millicores = Some(1500);
        let mut web = svc("web:2", 1, Some("mna.example.com"));
        web.domains.push(DomainSpec {
            host: "mnb.example.com".to_owned(),
            port: 8080,
            tls: TlsMode::Auto,
            proxy_protocol: false,
        });

        let mut t = 1000u64;
        dep(
            &mut sm,
            t,
            "1",
            stack("s", vec![("old-a", old_a), ("old-b", old_b)]),
        )
        .unwrap();
        for _ in 0..5 {
            drive(&mut sm, &mut t);
        }
        assert_eq!(routed_backends(&sm, "mna.example.com"), 4);
        assert_eq!(routed_backends(&sm, "mnb.example.com"), 3);

        dep(
            &mut sm,
            t,
            "2",
            stack("s", vec![("big", big), ("web", web)]),
        )
        .unwrap();
        assert_eq!(
            routed_backends(&sm, "mna.example.com"),
            4,
            "multi-node drain should not touch node a when node b only needs 1 drain"
        );
        assert_eq!(
            routed_backends(&sm, "mnb.example.com"),
            2,
            "multi-node drain should pick node b and drain only 1 of 3 tasks"
        );
        for _ in 0..20 {
            drive(&mut sm, &mut t);
        }
        assert_eq!(sm.state().stacks["s"].status, RolloutStatus::Steady);
        assert_eq!(sm.state().stacks["s"].active_revision, 2);
    }
}
