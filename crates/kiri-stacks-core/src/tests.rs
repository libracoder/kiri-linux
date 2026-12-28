use super::*;
use kiri_stacks_proto::{
    ConcurrencyPolicy, DomainSpec, EventKind, GpuDevice, GpuRequirement, GpuVendor, HealthProbe,
    HealthState, HealthcheckSpec, NodeInfo, PlacementSpec, ResourceSpec, ScaleBounds, ScheduleSpec,
    ServiceSpec, SpreadStrategy, StackSpec, TaskObservation, TaskState, TlsMode, UpdateOrder,
    UpdatePolicy, VolumeMount,
};

fn digest_hex(ch: char) -> String {
    format!("sha256:{}", ch.to_string().repeat(64))
}

fn worker(id: &str, labels: &[(&str, &str)], gpus: Vec<GpuDevice>) -> NodeInfo {
    NodeInfo {
        machine_id: id.to_owned(),
        approved: true,
        cordoned: false,
        healthy: true,
        lease_expires_at_ms: 60_000,
        arch: "amd64".to_owned(),
        labels: labels
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
        cpu_millicores_total: 4000,
        memory_mib_total: 8192,
        gpus,
    }
}

fn api_service(image: &str, replicas: u32) -> ServiceSpec {
    ServiceSpec {
        image: image.to_owned(),
        entrypoint: Vec::new(),
        command: Vec::new(),
        env: BTreeMap::new(),
        expose: vec![8080],
        secrets: Vec::new(),
        volumes: Vec::new(),
        tmpfs: Vec::new(),
        extra_hosts: Vec::new(),
        labels: BTreeMap::new(),
        replicas,
        domains: vec![DomainSpec {
            host: "api.example.com".to_owned(),
            port: 8080,
            tls: TlsMode::Auto,
            proxy_protocol: false,
        }],
        healthcheck: Some(HealthcheckSpec {
            probe: HealthProbe::Http {
                path: "/healthz".to_owned(),
                port: 8080,
            },
            interval_secs: 5,
            timeout_secs: 2,
            retries: 3,
            start_period_secs: 5,
        }),
        gpu: None,
        placement: PlacementSpec {
            node: None,
            labels: BTreeMap::new(),
            spread: Some(SpreadStrategy::Node),
        },
        scale: Some(ScaleBounds { min: 1, max: 6 }),
        schedule: None,
        update: UpdatePolicy::default(),
        resources: ResourceSpec {
            cpu_millicores: Some(500),
            memory_mib: Some(512),
            cpu_limit_millicores: None,
            memory_limit_mib: None,
        },
        arch: Some("amd64".to_owned()),
    }
}

fn stack_with(name: &str, svc_name: &str, svc: ServiceSpec) -> StackSpec {
    let mut services = BTreeMap::new();
    services.insert(svc_name.to_owned(), svc);
    StackSpec {
        name: name.to_owned(),
        services,
        volumes: BTreeSet::new(),
        secrets: BTreeSet::new(),
    }
}

#[test]
fn spreads_replicas_across_three_workers_and_recovers_on_node_loss() {
    let mut sm = InMemoryStateMachine::new(1);
    for id in ["km-a", "km-b", "km-c"] {
        sm.apply(1_000, Command::UpsertNode(worker(id, &[], Vec::new())))
            .unwrap();
    }

    let effects = sm
        .apply(
            1_000,
            Command::DeployStack {
                idempotency_key: "dep-1".to_owned(),
                expected_revision: None,
                spec: stack_with("shop", "api", api_service("ghcr.io/shop/api:1.0", 3)),
            },
        )
        .unwrap();

    let dispatched_nodes: BTreeSet<String> = effects
        .iter()
        .filter_map(|e| match e {
            Effect::DispatchAssignment { machine_id, .. } => Some(machine_id.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        dispatched_nodes.len(),
        3,
        "3 replicas must spread across 3 nodes"
    );

    let tasks: Vec<TaskRecord> = sm.state().tasks.values().cloned().collect();
    let mut last_gen = None;
    for t in tasks {
        let effs = sm
            .apply(
                2_000,
                Command::ReportObservation {
                    machine_id: t.machine_id,
                    observation: TaskObservation {
                        task_id: t.task_id,
                        attempt_id: t.attempt_id,
                        generation: t.generation,
                        container_id: Some("cid".to_owned()),
                        mesh_ip: Some("10.44.0.10".to_owned()),
                        state: TaskState::Running,
                        health: HealthState::Healthy,
                        exit_code: None,
                        oom_killed: false,
                        error: None,
                        last_logs: Vec::new(),
                    },
                },
            )
            .unwrap();
        for e in effs {
            if let Effect::PublishRouteGeneration { generation, .. } = e {
                last_gen = Some(generation);
            }
        }
    }
    sm.apply(
        2_500,
        Command::AckRouteGeneration {
            route_generation: last_gen.expect("routes published"),
        },
    )
    .unwrap();
    assert_eq!(sm.state().stacks["shop"].status, RolloutStatus::Steady);

    for id in ["km-a", "km-b", "km-d"] {
        let mut n = worker(id, &[], Vec::new());
        n.lease_expires_at_ms = 120_000;
        sm.apply(50_000, Command::UpsertNode(n)).unwrap();
    }
    let tick_effs = sm.apply(61_000, Command::Tick).unwrap();
    let rescheduled: Vec<&String> = tick_effs
        .iter()
        .filter_map(|e| match e {
            Effect::DispatchAssignment { machine_id, .. } => Some(machine_id),
            _ => None,
        })
        .collect();
    assert_eq!(
        rescheduled.len(),
        1,
        "lost stateless replica must reschedule"
    );
    assert_ne!(rescheduled[0], "km-c");
}

#[test]
fn start_first_rollout_waits_for_route_ack_before_draining_old_tasks() {
    let mut sm = InMemoryStateMachine::new(1);
    sm.apply(1_000, Command::UpsertNode(worker("km-a", &[], Vec::new())))
        .unwrap();
    sm.apply(1_000, Command::UpsertNode(worker("km-b", &[], Vec::new())))
        .unwrap();

    sm.apply(
        1_000,
        Command::DeployStack {
            idempotency_key: "v1".to_owned(),
            expected_revision: None,
            spec: stack_with("shop", "api", api_service("ghcr.io/shop/api:1.0", 1)),
        },
    )
    .unwrap();
    let v1_task = sm.state().tasks.values().next().unwrap().clone();
    let effs = sm
        .apply(
            2_000,
            Command::ReportObservation {
                machine_id: "km-a".to_owned(),
                observation: TaskObservation {
                    task_id: v1_task.task_id.clone(),
                    attempt_id: v1_task.attempt_id.clone(),
                    generation: v1_task.generation,
                    container_id: Some("c1".to_owned()),
                    mesh_ip: Some("10.44.0.11".to_owned()),
                    state: TaskState::Running,
                    health: HealthState::Healthy,
                    exit_code: None,
                    oom_killed: false,
                    error: None,
                    last_logs: Vec::new(),
                },
            },
        )
        .unwrap();
    let gen1 = effs
        .iter()
        .find_map(|e| match e {
            Effect::PublishRouteGeneration { generation, .. } => Some(*generation),
            _ => None,
        })
        .unwrap();
    sm.apply(
        2_100,
        Command::AckRouteGeneration {
            route_generation: gen1,
        },
    )
    .unwrap();

    let v2_effs = sm
        .apply(
            3_000,
            Command::DeployStack {
                idempotency_key: "v2".to_owned(),
                expected_revision: Some(1),
                spec: stack_with("shop", "api", api_service("ghcr.io/shop/api:2.0", 1)),
            },
        )
        .unwrap();
    assert!(!v2_effs.iter().any(|e| matches!(e, Effect::StopTask { .. })));

    let v2_task = sm
        .state()
        .tasks
        .values()
        .find(|t| t.revision == 2)
        .unwrap()
        .clone();
    let hc_effs = sm
        .apply(
            4_000,
            Command::ReportObservation {
                machine_id: v2_task.machine_id.clone(),
                observation: TaskObservation {
                    task_id: v2_task.task_id.clone(),
                    attempt_id: v2_task.attempt_id.clone(),
                    generation: v2_task.generation,
                    container_id: Some("c2".to_owned()),
                    mesh_ip: Some("10.44.0.12".to_owned()),
                    state: TaskState::Running,
                    health: HealthState::Healthy,
                    exit_code: None,
                    oom_killed: false,
                    error: None,
                    last_logs: Vec::new(),
                },
            },
        )
        .unwrap();
    assert!(!hc_effs.iter().any(|e| matches!(e, Effect::StopTask { .. })));
    let gen2 = hc_effs
        .iter()
        .find_map(|e| match e {
            Effect::PublishRouteGeneration { generation, routes } => {
                assert_eq!(routes[0].backends[0].address, "10.44.0.12");
                Some(*generation)
            }
            _ => None,
        })
        .unwrap();

    let ack_effs = sm
        .apply(
            4_500,
            Command::AckRouteGeneration {
                route_generation: gen2,
            },
        )
        .unwrap();
    assert!(ack_effs.iter().any(|e| matches!(
        e,
        Effect::StopTask { task_id, .. } if task_id == &v1_task.task_id
    )));
    assert_eq!(sm.state().stacks["shop"].active_revision, 2);
    assert_eq!(sm.state().stacks["shop"].status, RolloutStatus::Steady);
}

#[test]
fn unhealthy_replacement_triggers_auto_rollback_with_logs_and_exit_code() {
    let mut sm = InMemoryStateMachine::new(1);
    sm.apply(1_000, Command::UpsertNode(worker("km-a", &[], Vec::new())))
        .unwrap();
    sm.apply(1_000, Command::UpsertNode(worker("km-b", &[], Vec::new())))
        .unwrap();

    sm.apply(
        1_000,
        Command::DeployStack {
            idempotency_key: "v1".to_owned(),
            expected_revision: None,
            spec: stack_with("shop", "api", api_service("ghcr.io/shop/api:1.0", 1)),
        },
    )
    .unwrap();
    let v1_task = sm.state().tasks.values().next().unwrap().clone();
    sm.apply(
        2_000,
        Command::ReportObservation {
            machine_id: "km-a".to_owned(),
            observation: TaskObservation {
                task_id: v1_task.task_id.clone(),
                attempt_id: v1_task.attempt_id.clone(),
                generation: v1_task.generation,
                container_id: Some("c1".to_owned()),
                mesh_ip: Some("10.44.0.11".to_owned()),
                state: TaskState::Running,
                health: HealthState::Healthy,
                exit_code: None,
                oom_killed: false,
                error: None,
                last_logs: Vec::new(),
            },
        },
    )
    .unwrap();
    sm.apply(
        2_100,
        Command::AckRouteGeneration {
            route_generation: 1,
        },
    )
    .unwrap();

    sm.apply(
        3_000,
        Command::DeployStack {
            idempotency_key: "v2-bad".to_owned(),
            expected_revision: Some(1),
            spec: stack_with("shop", "api", api_service("ghcr.io/shop/api:2.0-bad", 1)),
        },
    )
    .unwrap();
    let v2_task = sm
        .state()
        .tasks
        .values()
        .find(|t| t.revision == 2)
        .unwrap()
        .clone();

    let rb_effs = sm
        .apply(
            4_000,
            Command::ReportObservation {
                machine_id: v2_task.machine_id.clone(),
                observation: TaskObservation {
                    task_id: v2_task.task_id,
                    attempt_id: v2_task.attempt_id,
                    generation: v2_task.generation,
                    container_id: Some("c2".to_owned()),
                    mesh_ip: None,
                    state: TaskState::Failed,
                    health: HealthState::Unhealthy,
                    exit_code: Some(137),
                    oom_killed: true,
                    error: Some("container OOMKilled".to_owned()),
                    last_logs: vec![
                        "fatal: out of memory".to_owned(),
                        "password=supersecret".to_owned(),
                    ],
                },
            },
        )
        .unwrap();

    assert_eq!(sm.state().stacks["shop"].active_revision, 1);
    assert_eq!(sm.state().stacks["shop"].status, RolloutStatus::RolledBack);
    let rb_event = rb_effs
        .iter()
        .find_map(|e| match e {
            Effect::EmitEvent(ev) if ev.kind == EventKind::AutoRollback => Some(ev),
            _ => None,
        })
        .expect("auto rollback event emitted");
    assert_eq!(rb_event.exit_code, Some(137));
    assert_eq!(
        rb_event.last_logs,
        vec![
            "fatal: out of memory".to_owned(),
            "password=[REDACTED]".to_owned(),
        ]
    );
    assert_eq!(sm.state().tasks[&v1_task.task_id].state, TaskState::Running);
}

#[test]
fn exclusive_hook_free_gpu_reservation_blocks_double_booking_and_all_alias() {
    let mut sm = InMemoryStateMachine::new(1);
    let gpu_node = worker(
        "km-gpu-1",
        &[("pool", "gpu")],
        vec![
            GpuDevice {
                physical_id: "0000:01:00.0".to_owned(),
                cdi_id: "nvidia.com/gpu=hooked".to_owned(),
                vendor: GpuVendor::Nvidia,
                model: "NVIDIA RTX 6000 Ada".to_owned(),
                vram_mib: Some(49_140),
                hooks_free: false,
                vfio_bound: false,
            },
            // Aggregate alias sorting before "gpu0" must be explicitly ignored.
            GpuDevice {
                physical_id: "0000:02:00.0".to_owned(),
                cdi_id: "nvidia.com/gpu=all".to_owned(),
                vendor: GpuVendor::Nvidia,
                model: "NVIDIA RTX 6000 Ada".to_owned(),
                vram_mib: Some(49_140),
                hooks_free: true,
                vfio_bound: false,
            },
            GpuDevice {
                physical_id: "0000:02:00.0".to_owned(),
                cdi_id: "nvidia.com/gpu=gpu0".to_owned(),
                vendor: GpuVendor::Nvidia,
                model: "NVIDIA RTX 6000 Ada".to_owned(),
                vram_mib: Some(49_140),
                hooks_free: true,
                vfio_bound: false,
            },
        ],
    );
    sm.apply(1_000, Command::UpsertNode(gpu_node)).unwrap();

    let mut inf = api_service("ghcr.io/shop/llm:1.0", 1);
    inf.domains.clear();
    inf.scale = None;
    inf.gpu = Some(GpuRequirement {
        vendor: GpuVendor::Nvidia,
        model: None,
        min_vram_mib: Some(24_576),
        count: 1,
    });

    let effs = sm
        .apply(
            1_000,
            Command::DeployStack {
                idempotency_key: "gpu-1".to_owned(),
                expected_revision: None,
                spec: stack_with("llm-a", "infer", inf.clone()),
            },
        )
        .unwrap();
    let assigned_devs = effs
        .iter()
        .find_map(|e| match e {
            Effect::DispatchAssignment { assignment, .. } => Some(assignment.devices.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(assigned_devs, vec!["nvidia.com/gpu=gpu0".to_owned()]);

    let err = sm
        .apply(
            1_500,
            Command::DeployStack {
                idempotency_key: "gpu-2".to_owned(),
                expected_revision: None,
                spec: stack_with("llm-b", "infer", inf),
            },
        )
        .unwrap_err();
    assert!(matches!(err, ApplyError::InsufficientCapacity { .. }));
}

#[test]
fn stateful_service_is_fenced_and_never_rescheduled_on_partition() {
    let mut sm = InMemoryStateMachine::new(1);
    sm.apply(1_000, Command::UpsertNode(worker("km-db", &[], Vec::new())))
        .unwrap();
    sm.apply(
        1_000,
        Command::UpsertNode(worker("km-other", &[], Vec::new())),
    )
    .unwrap();

    let mut db = api_service("postgres:17", 1);
    db.domains.clear();
    db.scale = None;
    db.placement.node = Some("km-db".to_owned());
    db.update.order = UpdateOrder::StopFirst;
    db.volumes.push(VolumeMount {
        volume: "pgdata".to_owned(),
        target: "/var/lib/postgresql/data".to_owned(),
        read_only: false,
    });
    let mut stack = stack_with("dbstack", "db", db);
    stack.volumes.insert("pgdata".to_owned());

    sm.apply(
        1_000,
        Command::DeployStack {
            idempotency_key: "db-1".to_owned(),
            expected_revision: None,
            spec: stack,
        },
    )
    .unwrap();

    let mut other = worker("km-other", &[], Vec::new());
    other.lease_expires_at_ms = 120_000;
    sm.apply(50_000, Command::UpsertNode(other)).unwrap();

    let tick_effs = sm.apply(61_000, Command::Tick).unwrap();
    assert!(
        !tick_effs
            .iter()
            .any(|e| matches!(e, Effect::DispatchAssignment { .. })),
        "stateful pinned volume task must NEVER be rescheduled onto another node"
    );
    assert!(tick_effs.iter().any(|e| matches!(
        e,
        Effect::EmitEvent(ev) if ev.kind == EventKind::NodeFenced
    )));
}

#[test]
fn enforces_scale_bounds_revision_conflict_and_snapshot_roundtrip() {
    let mut sm = InMemoryStateMachine::new(1);
    sm.apply(1_000, Command::UpsertNode(worker("km-a", &[], Vec::new())))
        .unwrap();
    sm.apply(
        1_000,
        Command::PutSecret {
            name: "db-pass".to_owned(),
            digest: digest_hex('a'),
        },
    )
    .unwrap();

    let mut svc = api_service("ghcr.io/shop/api:1.0", 1);
    svc.secrets.push("db-pass".to_owned());
    let mut spec = stack_with("shop", "api", svc);
    spec.secrets.insert("db-pass".to_owned());

    sm.apply(
        1_000,
        Command::DeployStack {
            idempotency_key: "d1".to_owned(),
            expected_revision: None,
            spec: spec.clone(),
        },
    )
    .unwrap();

    let conflict = sm
        .apply(
            1_100,
            Command::DeployStack {
                idempotency_key: "d2".to_owned(),
                expected_revision: Some(99),
                spec,
            },
        )
        .unwrap_err();
    assert!(matches!(conflict, ApplyError::RevisionConflict { .. }));

    let err = sm
        .apply(
            1_200,
            Command::ScaleService {
                idempotency_key: "s1".to_owned(),
                stack: "shop".to_owned(),
                service: "api".to_owned(),
                replicas: 10,
            },
        )
        .unwrap_err();
    assert!(matches!(err, ApplyError::ScaleOutOfBounds { .. }));

    let snap = sm.snapshot();
    let json = serde_json::to_string(&snap).unwrap();
    let mut restored_snap: ClusterSnapshot = serde_json::from_str(&json).unwrap();
    let restored = InMemoryStateMachine::try_from_snapshot(restored_snap.clone()).unwrap();
    assert_eq!(restored.state().epoch, 2);
    assert_eq!(restored.state().secrets["db-pass"].version, 1);

    // Incompatible protocol version must fail cleanly.
    restored_snap.protocol_version = 999;
    assert!(InMemoryStateMachine::try_from_snapshot(restored_snap).is_err());
}

#[test]
fn stop_first_waits_for_old_stop_and_idempotency_replays_cleanly() {
    let mut sm = InMemoryStateMachine::new(1);
    sm.apply(1_000, Command::UpsertNode(worker("km-db", &[], Vec::new())))
        .unwrap();

    let mut db_v1 = api_service("postgres:16", 1);
    db_v1.domains.clear();
    db_v1.scale = None;
    db_v1.placement.node = Some("km-db".to_owned());
    db_v1.update.order = UpdateOrder::StopFirst;
    db_v1.volumes.push(VolumeMount {
        volume: "pgdata".to_owned(),
        target: "/var/lib/postgresql/data".to_owned(),
        read_only: false,
    });
    let mut s1 = stack_with("dbstack", "db", db_v1.clone());
    s1.volumes.insert("pgdata".to_owned());

    let first = sm
        .apply(
            1_000,
            Command::DeployStack {
                idempotency_key: "same-key".to_owned(),
                expected_revision: None,
                spec: s1.clone(),
            },
        )
        .unwrap();
    assert!(!first.is_empty());

    let replay = sm
        .apply(
            1_100,
            Command::DeployStack {
                idempotency_key: "same-key".to_owned(),
                expected_revision: None,
                spec: s1,
            },
        )
        .unwrap();
    assert!(replay.is_empty());
    assert_eq!(sm.state().tasks.len(), 1);

    let t1 = sm.state().tasks.values().next().unwrap().clone();
    sm.apply(
        1_500,
        Command::ReportObservation {
            machine_id: "km-db".to_owned(),
            observation: TaskObservation {
                task_id: t1.task_id.clone(),
                attempt_id: t1.attempt_id.clone(),
                generation: t1.generation,
                container_id: Some("pg1".to_owned()),
                mesh_ip: Some("10.44.0.20".to_owned()),
                state: TaskState::Running,
                health: HealthState::Healthy,
                exit_code: None,
                oom_killed: false,
                error: None,
                last_logs: Vec::new(),
            },
        },
    )
    .unwrap();

    let mut db_v2 = db_v1;
    db_v2.image = "postgres:17".to_owned();
    let mut s2 = stack_with("dbstack", "db", db_v2);
    s2.volumes.insert("pgdata".to_owned());

    let plan = compute_plan(sm.state().stacks.get("dbstack"), &s2).unwrap();
    assert_eq!(plan.services["db"], ServicePlanAction::Update);

    let upd = sm
        .apply(
            2_000,
            Command::DeployStack {
                idempotency_key: "db-v2".to_owned(),
                expected_revision: Some(1),
                spec: s2,
            },
        )
        .unwrap();
    assert!(upd.iter().any(|e| matches!(e, Effect::StopTask { .. })));
    assert!(
        !upd.iter()
            .any(|e| matches!(e, Effect::DispatchAssignment { .. }))
    );

    let after_stop = sm
        .apply(
            2_500,
            Command::ReportObservation {
                machine_id: "km-db".to_owned(),
                observation: TaskObservation {
                    task_id: t1.task_id,
                    attempt_id: t1.attempt_id,
                    generation: t1.generation,
                    container_id: Some("pg1".to_owned()),
                    mesh_ip: None,
                    state: TaskState::Stopped,
                    health: HealthState::Unknown,
                    exit_code: Some(0),
                    oom_killed: false,
                    error: None,
                    last_logs: Vec::new(),
                },
            },
        )
        .unwrap();
    assert!(after_stop.iter().any(|e| matches!(
        e,
        Effect::DispatchAssignment { assignment, .. } if assignment.revision == 2
    )));
}

#[test]
fn scheduled_cron_job_fires_once_per_minute_and_honors_concurrency() {
    let mut sm = InMemoryStateMachine::new(1);
    let mut n = worker("km-a", &[], Vec::new());
    n.lease_expires_at_ms = 10_000_000;
    sm.apply(1_000, Command::UpsertNode(n)).unwrap();

    let mut job = api_service("ghcr.io/shop/backup:1.0", 0);
    job.domains.clear();
    job.scale = None;
    job.schedule = Some(ScheduleSpec {
        cron: "0 2 * * *".to_owned(),
        concurrency: ConcurrencyPolicy::Forbid,
    });
    sm.apply(
        1_000,
        Command::DeployStack {
            idempotency_key: "cron-1".to_owned(),
            expected_revision: None,
            spec: stack_with("ops", "backup", job),
        },
    )
    .unwrap();

    // 02:00 UTC = epoch minute 120 = 7_200_000 ms
    let t_due = 120 * 60_000;
    let e1 = sm.apply(t_due, Command::Tick).unwrap();
    assert_eq!(
        e1.iter()
            .filter(|e| matches!(e, Effect::DispatchAssignment { .. }))
            .count(),
        1
    );

    // Second Tick in the same UTC minute must NOT double-fire.
    let e2 = sm.apply(t_due + 15_000, Command::Tick).unwrap();
    assert!(
        !e2.iter()
            .any(|e| matches!(e, Effect::DispatchAssignment { .. }))
    );

    // Next day 02:00 UTC while first run is STILL active: Forbid skips overlap.
    let next_day = (120 + 24 * 60) * 60_000;
    let mut n2 = worker("km-a", &[], Vec::new());
    n2.lease_expires_at_ms = next_day + 120_000;
    sm.apply(next_day - 1_000, Command::UpsertNode(n2)).unwrap();
    let e3 = sm.apply(next_day, Command::Tick).unwrap();
    assert!(
        !e3.iter()
            .any(|e| matches!(e, Effect::DispatchAssignment { .. }))
    );

    // Clean exit of scheduled run does NOT respawn it immediately.
    let job_task = sm.state().tasks.values().next().unwrap().clone();
    let e4 = sm
        .apply(
            next_day + 5_000,
            Command::ReportObservation {
                machine_id: "km-a".to_owned(),
                observation: TaskObservation {
                    task_id: job_task.task_id,
                    attempt_id: job_task.attempt_id,
                    generation: job_task.generation,
                    container_id: Some("j1".to_owned()),
                    mesh_ip: None,
                    state: TaskState::Stopped,
                    health: HealthState::Unknown,
                    exit_code: Some(0),
                    oom_killed: false,
                    error: None,
                    last_logs: Vec::new(),
                },
            },
        )
        .unwrap();
    assert!(
        !e4.iter()
            .any(|e| matches!(e, Effect::DispatchAssignment { .. }))
    );
}

#[test]
fn delete_secret_blocks_while_in_use_and_succeeds_after_task_stops() {
    let mut sm = InMemoryStateMachine::new(1);
    sm.apply(1_000, Command::UpsertNode(worker("km-a", &[], Vec::new())))
        .unwrap();
    let digest = format!("sha256:{}", "a".repeat(64));
    sm.apply(
        1_000,
        Command::PutSecret {
            name: "db_pass".to_owned(),
            digest,
        },
    )
    .unwrap();

    let mut svc = api_service("ghcr.io/shop/api:1.0", 1);
    svc.domains.clear();
    svc.secrets = vec!["db_pass".to_owned()];
    let mut spec = stack_with("shop", "api", svc);
    spec.secrets.insert("db_pass".to_owned());

    sm.apply(
        1_100,
        Command::DeployStack {
            idempotency_key: "d1".to_owned(),
            expected_revision: None,
            spec,
        },
    )
    .unwrap();

    let err = sm
        .apply(
            1_200,
            Command::DeleteSecret {
                name: "db_pass".to_owned(),
            },
        )
        .unwrap_err();
    assert_eq!(
        err,
        ApplyError::SecretInUse {
            secret: "db_pass".to_owned(),
            stack: "shop".to_owned(),
        }
    );

    sm.apply(
        1_300,
        Command::RemoveStack {
            idempotency_key: "rm1".to_owned(),
            stack: "shop".to_owned(),
        },
    )
    .unwrap();

    // Active task still holds pinned secret until worker confirms Stopped.
    let err2 = sm
        .apply(
            1_350,
            Command::DeleteSecret {
                name: "db_pass".to_owned(),
            },
        )
        .unwrap_err();
    assert!(matches!(err2, ApplyError::SecretInUse { .. }));

    let t = sm.state().tasks.values().next().unwrap().clone();
    sm.apply(
        1_400,
        Command::ReportObservation {
            machine_id: "km-a".to_owned(),
            observation: TaskObservation {
                task_id: t.task_id,
                attempt_id: t.attempt_id,
                generation: t.generation,
                container_id: Some("c1".to_owned()),
                mesh_ip: None,
                state: TaskState::Stopped,
                health: HealthState::Unknown,
                exit_code: Some(0),
                oom_killed: false,
                error: None,
                last_logs: Vec::new(),
            },
        },
    )
    .unwrap();

    sm.apply(
        1_500,
        Command::DeleteSecret {
            name: "db_pass".to_owned(),
        },
    )
    .unwrap();
    assert!(!sm.state().secrets.contains_key("db_pass"));

    let missing = sm
        .apply(
            1_600,
            Command::DeleteSecret {
                name: "db_pass".to_owned(),
            },
        )
        .unwrap_err();
    assert_eq!(missing, ApplyError::SecretNotFound("db_pass".to_owned()));

    // Verify from_snapshot_same_epoch preserves epoch while try_from_snapshot increments it.
    let snap = sm.snapshot();
    let same = InMemoryStateMachine::from_snapshot_same_epoch(snap.clone()).unwrap();
    assert_eq!(same.state().epoch, snap.epoch);
    let bumped = InMemoryStateMachine::try_from_snapshot(snap.clone()).unwrap();
    assert_eq!(bumped.state().epoch, snap.epoch + 1);
}

#[test]
fn host_port_conflict_rejected_and_single_node_same_port_rollout_drains_first() {
    let mut sm = InMemoryStateMachine::new(1);
    sm.apply(1_000, Command::UpsertNode(worker("km-a", &[], Vec::new())))
        .unwrap();

    // Two replicas sharing host port 8080 cannot fit on 1 worker.
    let err = sm
        .apply(
            1_000,
            Command::DeployStack {
                idempotency_key: "two-on-one".to_owned(),
                expected_revision: None,
                spec: stack_with("shop", "api", api_service("ghcr.io/shop/api:1.0", 2)),
            },
        )
        .unwrap_err();
    assert!(
        matches!(err, ApplyError::InsufficientCapacity { .. }),
        "expected InsufficientCapacity when two port-bound replicas target one node"
    );

    // Single replica deploys onto km-a:8080 and reaches Steady.
    sm.apply(
        1_100,
        Command::DeployStack {
            idempotency_key: "v1".to_owned(),
            expected_revision: None,
            spec: stack_with("shop", "api", api_service("ghcr.io/shop/api:1.0", 1)),
        },
    )
    .unwrap();
    let v1 = sm.state().tasks.values().next().unwrap().clone();
    assert_eq!(v1.reserved_ports, vec![8080]);
    sm.apply(
        1_200,
        Command::ReportObservation {
            machine_id: "km-a".to_owned(),
            observation: TaskObservation {
                task_id: v1.task_id.clone(),
                attempt_id: v1.attempt_id.clone(),
                generation: v1.generation,
                container_id: Some("c1".to_owned()),
                mesh_ip: Some("10.44.0.11".to_owned()),
                state: TaskState::Running,
                health: HealthState::Healthy,
                exit_code: None,
                oom_killed: false,
                error: None,
                last_logs: Vec::new(),
            },
        },
    )
    .unwrap();
    let gen1 = sm.state().route_generation;
    sm.apply(
        1_300,
        Command::AckRouteGeneration {
            route_generation: gen1,
        },
    )
    .unwrap();
    assert_eq!(sm.state().stacks["shop"].status, RolloutStatus::Steady);

    // Another stack trying to claim port 8080 on the same single worker must be rejected upfront.
    let mut other_svc = api_service("ghcr.io/other/api:1.0", 1);
    other_svc.domains[0].host = "other.example.com".to_owned();
    let clash = sm
        .apply(
            1_400,
            Command::DeployStack {
                idempotency_key: "other-clash".to_owned(),
                expected_revision: None,
                spec: stack_with("other", "api", other_svc),
            },
        )
        .unwrap_err();
    assert!(
        matches!(clash, ApplyError::InsufficientCapacity { .. }),
        "expected InsufficientCapacity when another stack claims the same host port"
    );

    // Rolling update of `shop` on the EXACT SAME port 8080 (default StartFirst) on 1 worker:
    // must withdraw route first, wait for ack, stop v1, and only then dispatch v2.
    sm.apply(
        2_000,
        Command::DeployStack {
            idempotency_key: "v2-same-port".to_owned(),
            expected_revision: Some(1),
            spec: stack_with("shop", "api", api_service("ghcr.io/shop/api:2.0", 1)),
        },
    )
    .unwrap();
    assert!(
        !sm.state().tasks.values().any(|t| t.revision == 2),
        "must not schedule v2 onto km-a while v1 still holds port 8080"
    );
    let drain_gen = sm.state().route_generation;
    assert!(drain_gen > gen1);
    let stop_effs = sm
        .apply(
            2_100,
            Command::AckRouteGeneration {
                route_generation: drain_gen,
            },
        )
        .unwrap();
    assert!(stop_effs.iter().any(|e| matches!(
        e,
        Effect::StopTask { task_id, .. } if task_id == &v1.task_id
    )));
    // Once v1 reports Stopped, port 8080 is free and v2 dispatches immediately.
    let spawn_effs = sm
        .apply(
            2_200,
            Command::ReportObservation {
                machine_id: "km-a".to_owned(),
                observation: TaskObservation {
                    task_id: v1.task_id.clone(),
                    attempt_id: v1.attempt_id.clone(),
                    generation: v1.generation,
                    container_id: Some("c1".to_owned()),
                    mesh_ip: None,
                    state: TaskState::Stopped,
                    health: HealthState::Unknown,
                    exit_code: Some(0),
                    oom_killed: false,
                    error: None,
                    last_logs: Vec::new(),
                },
            },
        )
        .unwrap();
    assert!(spawn_effs.iter().any(|e| matches!(
        e,
        Effect::DispatchAssignment { assignment, .. } if assignment.revision == 2
    )));
    let v2 = sm
        .state()
        .tasks
        .values()
        .find(|t| t.revision == 2)
        .unwrap()
        .clone();
    sm.apply(
        2_300,
        Command::ReportObservation {
            machine_id: "km-a".to_owned(),
            observation: TaskObservation {
                task_id: v2.task_id.clone(),
                attempt_id: v2.attempt_id.clone(),
                generation: v2.generation,
                container_id: Some("c2".to_owned()),
                mesh_ip: Some("10.44.0.11".to_owned()),
                state: TaskState::Running,
                health: HealthState::Healthy,
                exit_code: None,
                oom_killed: false,
                error: None,
                last_logs: Vec::new(),
            },
        },
    )
    .unwrap();
    let gen_v2 = sm.state().route_generation;
    sm.apply(
        2_400,
        Command::AckRouteGeneration {
            route_generation: gen_v2,
        },
    )
    .unwrap();
    assert_eq!(sm.state().stacks["shop"].active_revision, 2);
    assert_eq!(sm.state().stacks["shop"].status, RolloutStatus::Steady);
}

#[test]
fn start_first_parallelism_and_partial_free_nodes_keep_capacity_and_converge() {
    let drive_step = |sm: &mut InMemoryStateMachine, ts: &mut u64, host: &str| -> usize {
        *ts += 1_000;
        let active: Vec<TaskRecord> = sm
            .state()
            .tasks
            .values()
            .filter(|t| t.is_active())
            .cloned()
            .collect();
        for t in active {
            if t.stop_requested {
                sm.apply(
                    *ts,
                    Command::ReportObservation {
                        machine_id: t.machine_id,
                        observation: TaskObservation {
                            task_id: t.task_id,
                            attempt_id: t.attempt_id,
                            generation: t.generation,
                            container_id: Some("c".to_owned()),
                            mesh_ip: None,
                            state: TaskState::Stopped,
                            health: HealthState::Unknown,
                            exit_code: Some(0),
                            oom_killed: false,
                            error: None,
                            last_logs: Vec::new(),
                        },
                    },
                )
                .unwrap();
            } else if t.state != TaskState::Running || t.health != HealthState::Healthy {
                sm.apply(
                    *ts,
                    Command::ReportObservation {
                        machine_id: t.machine_id,
                        observation: TaskObservation {
                            task_id: t.task_id,
                            attempt_id: t.attempt_id,
                            generation: t.generation,
                            container_id: Some("c".to_owned()),
                            mesh_ip: Some("10.44.0.15".to_owned()),
                            state: TaskState::Running,
                            health: HealthState::Healthy,
                            exit_code: None,
                            oom_killed: false,
                            error: None,
                            last_logs: Vec::new(),
                        },
                    },
                )
                .unwrap();
            }
        }
        let g = sm.state().route_generation;
        sm.apply(
            *ts + 10,
            Command::AckRouteGeneration {
                route_generation: g,
            },
        )
        .unwrap();
        sm.state()
            .published_routes
            .iter()
            .find(|r| r.domain.host == host)
            .map_or(0, |r| r.backends.len())
    };

    // Case 1 (Claude v2 #2): 2 nodes, 1 replica, StartFirst with parallelism=2 must NOT drain v1
    // while v2 is placed and unready on the spare node.
    {
        let mut sm = InMemoryStateMachine::new(1);
        for id in ["km-a", "km-b"] {
            let mut n = worker(id, &[], Vec::new());
            n.lease_expires_at_ms = 5_000_000;
            sm.apply(1_000, Command::UpsertNode(n)).unwrap();
        }
        let mut s1 = api_service("ghcr.io/shop/api:1.0", 1);
        s1.update.parallelism = 2;
        let mut s2 = api_service("ghcr.io/shop/api:2.0", 1);
        s2.update.parallelism = 2;
        let mut ts = 1_000u64;
        sm.apply(
            ts,
            Command::DeployStack {
                idempotency_key: "c1-v1".into(),
                expected_revision: None,
                spec: stack_with("shop", "api", s1),
            },
        )
        .unwrap();
        assert_eq!(drive_step(&mut sm, &mut ts, "api.example.com"), 1);
        assert_eq!(sm.state().stacks["shop"].status, RolloutStatus::Steady);

        sm.apply(
            ts + 100,
            Command::DeployStack {
                idempotency_key: "c1-v2".into(),
                expected_revision: Some(1),
                spec: stack_with("shop", "api", s2),
            },
        )
        .unwrap();
        // Immediately after deploy, v2 is Assigned on the spare node and v1 must remain routed!
        let backends_mid = sm
            .state()
            .published_routes
            .iter()
            .find(|r| r.domain.host == "api.example.com")
            .map_or(0, |r| r.backends.len());
        assert_eq!(
            backends_mid, 1,
            "v1 must stay routed while v2 is still Assigned on spare node"
        );
        for _ in 0..8 {
            assert!(drive_step(&mut sm, &mut ts, "api.example.com") >= 1);
            if sm.state().stacks["shop"].status == RolloutStatus::Steady {
                break;
            }
        }
        assert_eq!(sm.state().stacks["shop"].active_revision, 2);
        assert_eq!(sm.state().stacks["shop"].status, RolloutStatus::Steady);
    }

    // Case 2 (Claude v2 #3 / 2-Antigravity Probe B): 3 nodes, 2 replicas, StartFirst parallelism=2
    // with only 1 free node must accept the deploy, surge onto the 1 free node, and converge cleanly.
    {
        let mut sm = InMemoryStateMachine::new(1);
        for id in ["km-a", "km-b", "km-c"] {
            let mut n = worker(id, &[], Vec::new());
            n.lease_expires_at_ms = 5_000_000;
            sm.apply(1_000, Command::UpsertNode(n)).unwrap();
        }
        let mut s1 = api_service("ghcr.io/shop/api:1.0", 2);
        s1.update.parallelism = 2;
        let mut s2 = api_service("ghcr.io/shop/api:2.0", 2);
        s2.update.parallelism = 2;
        let mut ts = 1_000u64;
        sm.apply(
            ts,
            Command::DeployStack {
                idempotency_key: "c2-v1".into(),
                expected_revision: None,
                spec: stack_with("shop", "api", s1),
            },
        )
        .unwrap();
        assert_eq!(drive_step(&mut sm, &mut ts, "api.example.com"), 2);
        assert_eq!(sm.state().stacks["shop"].status, RolloutStatus::Steady);

        sm.apply(
            ts + 100,
            Command::DeployStack {
                idempotency_key: "c2-v2".into(),
                expected_revision: Some(1),
                spec: stack_with("shop", "api", s2),
            },
        )
        .unwrap();
        for _ in 0..10 {
            assert!(drive_step(&mut sm, &mut ts, "api.example.com") >= 2);
            if sm.state().stacks["shop"].status == RolloutStatus::Steady {
                break;
            }
        }
        assert_eq!(sm.state().stacks["shop"].active_revision, 2);
        assert_eq!(sm.state().stacks["shop"].status, RolloutStatus::Steady);
    }

    // Case 3 (2-Antigravity Probe A): 2 nodes, rev 1 has 1 replica on km-a:8080, rev 2 scales to
    // 2 replicas on :8080 (default StartFirst, parallelism=1) -> must accept, start v2 on km-b
    // without downtime, drain v1 once v2 is ready, then start second v2 on km-a.
    {
        let mut sm = InMemoryStateMachine::new(1);
        for id in ["km-a", "km-b"] {
            let mut n = worker(id, &[], Vec::new());
            n.lease_expires_at_ms = 5_000_000;
            sm.apply(1_000, Command::UpsertNode(n)).unwrap();
        }
        let s1 = api_service("ghcr.io/shop/api:1.0", 1);
        let s2 = api_service("ghcr.io/shop/api:2.0", 2);
        let mut ts = 1_000u64;
        sm.apply(
            ts,
            Command::DeployStack {
                idempotency_key: "c3-v1".into(),
                expected_revision: None,
                spec: stack_with("shop", "api", s1),
            },
        )
        .unwrap();
        assert_eq!(drive_step(&mut sm, &mut ts, "api.example.com"), 1);
        assert_eq!(sm.state().stacks["shop"].status, RolloutStatus::Steady);

        sm.apply(
            ts + 100,
            Command::DeployStack {
                idempotency_key: "c3-v2".into(),
                expected_revision: Some(1),
                spec: stack_with("shop", "api", s2),
            },
        )
        .unwrap();
        for _ in 0..12 {
            assert!(drive_step(&mut sm, &mut ts, "api.example.com") >= 1);
            if sm.state().stacks["shop"].status == RolloutStatus::Steady {
                break;
            }
        }
        assert_eq!(sm.state().stacks["shop"].active_revision, 2);
        assert_eq!(sm.state().stacks["shop"].status, RolloutStatus::Steady);
        assert_eq!(drive_step(&mut sm, &mut ts, "api.example.com"), 2);
    }

    // Case 4 (Codex v3): 4 nodes, 3 replicas, StartFirst parallelism=2 (1 spare node) must cap
    // draining to the ready surplus (1) so routed backends never drop from 3 to 2 mid-rollout.
    {
        let mut sm = InMemoryStateMachine::new(1);
        for id in ["km-a", "km-b", "km-c", "km-d"] {
            let mut n = worker(id, &[], Vec::new());
            n.lease_expires_at_ms = 5_000_000;
            sm.apply(1_000, Command::UpsertNode(n)).unwrap();
        }
        let mut s1 = api_service("ghcr.io/shop/api:1.0", 3);
        s1.update.parallelism = 2;
        let mut s2 = api_service("ghcr.io/shop/api:2.0", 3);
        s2.update.parallelism = 2;
        let mut ts = 1_000u64;
        sm.apply(
            ts,
            Command::DeployStack {
                idempotency_key: "c4-v1".into(),
                expected_revision: None,
                spec: stack_with("shop", "api", s1),
            },
        )
        .unwrap();
        assert_eq!(drive_step(&mut sm, &mut ts, "api.example.com"), 3);
        assert_eq!(sm.state().stacks["shop"].status, RolloutStatus::Steady);

        sm.apply(
            ts + 100,
            Command::DeployStack {
                idempotency_key: "c4-v2".into(),
                expected_revision: Some(1),
                spec: stack_with("shop", "api", s2),
            },
        )
        .unwrap();
        for _ in 0..15 {
            let count = drive_step(&mut sm, &mut ts, "api.example.com");
            assert!(
                count >= 3,
                "4-node 3-replica parallelism=2 dropped routed backends below 3 (got {count})"
            );
            if sm.state().stacks["shop"].status == RolloutStatus::Steady {
                break;
            }
        }
        assert_eq!(sm.state().stacks["shop"].active_revision, 2);
        assert_eq!(sm.state().stacks["shop"].status, RolloutStatus::Steady);
    }

    // Case 5 (2-Antigravity v3 #2): 2 nodes, rev 1 runs `z-legacy` (1 replica, port 8080); rev 2
    // scales `z-legacy` to 0 (image unchanged) and adds `a-new` (2 replicas, port 8080). Because
    // `a-new` sorts before `z-legacy`, StartFirst must wait for `z-legacy` to free port 8080.
    {
        let mut sm = InMemoryStateMachine::new(1);
        for id in ["km-a", "km-b"] {
            let mut n = worker(id, &[], Vec::new());
            n.lease_expires_at_ms = 5_000_000;
            sm.apply(1_000, Command::UpsertNode(n)).unwrap();
        }
        let mut legacy_1 = api_service("ghcr.io/shop/legacy:1.0", 1);
        legacy_1.domains[0].host = "legacy.example.com".to_owned();
        let mut legacy_0 = legacy_1.clone();
        legacy_0.replicas = 0;
        let mut new_2 = api_service("ghcr.io/shop/new:1.0", 2);
        new_2.domains[0].host = "new.example.com".to_owned();

        let mut ts = 1_000u64;
        sm.apply(
            ts,
            Command::DeployStack {
                idempotency_key: "c5-v1".into(),
                expected_revision: None,
                spec: stack_with("shop", "z-legacy", legacy_1),
            },
        )
        .unwrap();
        assert_eq!(drive_step(&mut sm, &mut ts, "legacy.example.com"), 1);
        assert_eq!(sm.state().stacks["shop"].status, RolloutStatus::Steady);

        let mut services = BTreeMap::new();
        services.insert("a-new".to_owned(), new_2);
        services.insert("z-legacy".to_owned(), legacy_0);
        sm.apply(
            ts + 100,
            Command::DeployStack {
                idempotency_key: "c5-v2".into(),
                expected_revision: Some(1),
                spec: StackSpec {
                    name: "shop".to_owned(),
                    services,
                    volumes: BTreeSet::new(),
                    secrets: BTreeSet::new(),
                },
            },
        )
        .unwrap();
        for _ in 0..12 {
            let _ = drive_step(&mut sm, &mut ts, "new.example.com");
            if sm.state().stacks["shop"].status == RolloutStatus::Steady {
                break;
            }
        }
        assert_eq!(sm.state().stacks["shop"].active_revision, 2);
        assert_eq!(sm.state().stacks["shop"].status, RolloutStatus::Steady);
        assert_eq!(drive_step(&mut sm, &mut ts, "new.example.com"), 2);
    }
}
