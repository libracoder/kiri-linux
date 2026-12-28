mod common;
use common::*;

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
