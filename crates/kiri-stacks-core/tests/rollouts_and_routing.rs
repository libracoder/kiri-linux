mod common;
use common::*;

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
    let mut sm = newsm(&["a", "b", "c"]);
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
    let mut c = node("c");
    c.lease_expires_at_ms = 900_000;
    sm.apply(60_000, Command::UpsertNode(c)).unwrap();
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
    let mut sm = newsm(&["a", "b"]);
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

    let mut c = node("c");
    c.lease_expires_at_ms = 900_000;
    sm.apply(60_000, Command::UpsertNode(c)).unwrap();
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
    let mut sm1 = newsm(&["a", "b", "c", "d"]);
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
    let mut sm = big_sm(&["a", "b"]);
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
    let mut sm = big_sm(&["a", "b"]);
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
    let mut sm = big_sm(&["a", "b", "c", "d"]);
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
    let mut sm = big_sm(&["a", "b", "c", "d", "e", "f"]);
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
    let mut sm = big_sm(&["a", "b", "c", "d", "e"]);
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
