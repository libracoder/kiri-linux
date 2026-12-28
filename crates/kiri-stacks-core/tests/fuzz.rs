mod common;
use common::*;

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
