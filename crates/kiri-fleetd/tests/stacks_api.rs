//! End-to-end integration tests for Kiri Stacks in `kiri-fleetd`:
//! - Full Compose deploy -> worker sync -> secret hydration -> route ack -> rollback -> scale -> remove
//! - AES-256-GCM at-rest encryption and zero plaintext leakage in API / SQLite DB / audit log
//! - Versioned secret preservation across rollback after secret rotation
//! - SQLite restart persistence + manager epoch increment on reopen
//! - A real `StacksWorker` and a listening `EdgeProxy` from `kiri-initd` through deploy, rolling
//!   update, rollback and revocation, with traffic running all the time
//! - Team RBAC matrix (Viewer 403 / Operator 200) and machine auth/approval/revocation enforcement

use std::collections::BTreeMap;
use std::io::{self, Cursor, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use kiri_fleetd::http::handle_connection;
use kiri_fleetd::stacks::{
    PublishedRouteTable, SecretMetadata, StackDeployResponse, StackDetailResponse,
    StackPlanResponse, StacksListResponse, WorkerDirective, WorkerHeartbeat, WorkerSyncRequest,
    WorkerSyncResponse,
};
use kiri_fleetd::state::{FleetStore, FleetStoreConfig};
use kiri_initd::edge_proxy::EdgeProxy;
use kiri_initd::stacks_worker::{
    HostCapacity, StacksWorker, StartedTask, TaskLaunch, TaskRuntime, TaskStatus, WorkerConfig,
};
use kiri_node_proto::fleet::{
    CreateTokenRequest, CreateUserRequest, MachineJoinRequest, MachineSyncRequest,
};
use kiri_node_proto::{BootState, HostTelemetry, NodeStatus, Slot};
use kiri_stacks_core::{RolloutStatus, ServicePlanAction};
use kiri_stacks_proto::{Assignment, HealthState, TaskObservation, TaskState};
use serde_json::{Value, json};

static SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_data_dir(label: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "kiri-fleetd-stacks-it-{label}-{}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct MockStream {
    read: Cursor<Vec<u8>>,
    written: Vec<u8>,
}

impl Read for MockStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read.read(buf)
    }
}

impl Write for MockStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.written.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn call_http(
    store: &FleetStore,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&Value>,
) -> (u16, String) {
    let body_bytes = body
        .map(|v| serde_json::to_vec(v).unwrap())
        .unwrap_or_default();
    let mut raw = format!("{method} {path} HTTP/1.1\r\nHost: fleet.local\r\n");
    for (k, v) in headers {
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body_bytes.is_empty() {
        raw.push_str("Content-Type: application/json\r\n");
    }
    raw.push_str(&format!("Content-Length: {}\r\n\r\n", body_bytes.len()));
    let mut req_bytes = raw.into_bytes();
    req_bytes.extend_from_slice(&body_bytes);

    let mut stream = MockStream {
        read: Cursor::new(req_bytes),
        written: Vec::new(),
    };
    handle_connection(&mut stream, store, Some("127.0.0.1".to_owned()));

    let resp_str = String::from_utf8_lossy(&stream.written).into_owned();
    let (head, body_part) = resp_str
        .split_once("\r\n\r\n")
        .expect("valid HTTP response");
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, body_part.to_owned())
}

fn enroll_machine(
    store: &FleetStore,
    join_token: &str,
    hostname: &str,
    approve: bool,
) -> (String, String) {
    let join = store
        .join_machine(
            MachineJoinRequest {
                machine_id: format!("km-{hostname}"),
                join_token: join_token.to_owned(),
                hostname: hostname.to_owned(),
                arch: "amd64".to_owned(),
                kernel_version: "6.12.0".to_owned(),
                os_image: "Kiri Linux 0.3.0".to_owned(),
                active_slot: Slot::A,
                cpu_cores: 4,
                mem_total_kib: 8 * 1024 * 1024,
                mem_available_kib: 7 * 1024 * 1024,
                wg_public_key: B64.encode([42u8; 32]),
                wg_listen_port: 51820,
                lan_ip: Some("10.0.0.10".to_owned()),
                reported_endpoint: None,
                labels: BTreeMap::from([("pool".to_owned(), "apps".to_owned())]),
            },
            Some("10.0.0.10".to_owned()),
        )
        .expect("join machine");
    if approve {
        store
            .approve_machine(&join.machine_id, "admin")
            .expect("approve machine");
    }
    (join.machine_id, join.machine_token)
}

#[test]
fn full_stacks_lifecycle_encrypted_secrets_versioned_rollback_and_restart_persistence() {
    let dir = temp_data_dir("lifecycle");
    let cfg = FleetStoreConfig {
        data_dir: dir.clone(),
        fleet_name: "prod-fleet".to_owned(),
        controller_url: "https://127.0.0.1:8443".to_owned(),
        extra_sans: vec!["127.0.0.1".to_owned()],
        admin_token_override: Some("kfa_test_admin_token_001".to_owned()),
        releases_dir: None,
        database_url: None,
        oidc: None,
    };
    let startup = FleetStore::open(cfg.clone()).expect("open FleetStore");
    let store = startup.store;
    let auth_admin = format!("Bearer {}", startup.admin_token);

    let tok = store
        .create_token(
            CreateTokenRequest {
                label: "workers".to_owned(),
                labels: BTreeMap::new(),
                ttl_secs: 3600,
                max_uses: 10,
                auto_approve: false,
            },
            "admin",
        )
        .expect("create join token");

    let (w1_id, w1_tok) = enroll_machine(&store, &tok.token, "worker-1", true);
    let (w2_id, w2_tok) = enroll_machine(&store, &tok.token, "worker-2", true);
    let (pending_id, pending_tok) = enroll_machine(&store, &tok.token, "worker-pending", false);

    // Unapproved machine MUST be rejected with 403 on worker sync.
    let (st, _) = call_http(
        &store,
        "POST",
        "/v1/stacks/worker/sync",
        &[
            ("Authorization", &format!("Bearer {pending_tok}")),
            ("X-Kiri-Machine-Id", &pending_id),
        ],
        Some(&json!({})),
    );
    assert_eq!(st, 403, "unapproved machine must be forbidden");

    // Spoofed heartbeat machine_id MUST be rejected with 403.
    let (st, _) = call_http(
        &store,
        "POST",
        "/v1/stacks/worker/sync",
        &[
            ("Authorization", &format!("Bearer {w1_tok}")),
            ("X-Kiri-Machine-Id", &w1_id),
        ],
        Some(
            &serde_json::to_value(WorkerSyncRequest {
                heartbeat: Some(WorkerHeartbeat {
                    machine_id: w2_id.clone(),
                    healthy: true,
                    arch: "amd64".to_owned(),
                    labels: BTreeMap::new(),
                    cpu_millicores_total: 4000,
                    memory_mib_total: 8192,
                    gpus: Vec::new(),
                    lease_ttl_ms: Some(60_000),
                    edge_proxy: false,
                }),
                ..Default::default()
            })
            .unwrap(),
        ),
    );
    assert_eq!(st, 403, "spoofed heartbeat machine_id must be forbidden");

    // Register both approved workers via worker sync heartbeats.
    for (mid, mtok) in [(&w1_id, &w1_tok), (&w2_id, &w2_tok)] {
        let (st, body) = call_http(
            &store,
            "POST",
            "/v1/stacks/worker/sync",
            &[
                ("Authorization", &format!("Bearer {mtok}")),
                ("X-Kiri-Machine-Id", mid),
            ],
            Some(
                &serde_json::to_value(WorkerSyncRequest {
                    heartbeat: Some(WorkerHeartbeat {
                        machine_id: mid.clone(),
                        healthy: true,
                        arch: "amd64".to_owned(),
                        labels: BTreeMap::from([("zone".to_owned(), "eu-central-1".to_owned())]),
                        cpu_millicores_total: 4000,
                        memory_mib_total: 8192,
                        gpus: Vec::new(),
                        lease_ttl_ms: Some(60_000),
                        edge_proxy: mid == &w1_id,
                    }),
                    ..Default::default()
                })
                .unwrap(),
            ),
        );
        assert_eq!(st, 200, "heartbeat failed: {body}");
    }

    // Create secret v1 via PUT /api/v1/secrets/db_password.
    let secret_v1 = "s3cr3t-v1-super-sensitive-payload";
    let (st, body) = call_http(
        &store,
        "PUT",
        "/api/v1/secrets/db_password",
        &[("Authorization", &auth_admin)],
        Some(&json!({ "value": secret_v1 })),
    );
    assert_eq!(st, 200, "put secret failed: {body}");
    let meta: SecretMetadata = serde_json::from_str(&body).unwrap();
    assert_eq!(meta.version, 1);
    assert_eq!(meta.byte_len, secret_v1.len());

    // GET /api/v1/secrets MUST return metadata only, never plaintext.
    let (st, list_body) = call_http(
        &store,
        "GET",
        "/api/v1/secrets",
        &[("Authorization", &auth_admin)],
        None,
    );
    assert_eq!(st, 200);
    assert!(
        !list_body.contains(secret_v1),
        "API leaked secret plaintext"
    );

    // Raw SQLite DB and audit.log on disk MUST NOT contain secret plaintext!
    let db_bytes = std::fs::read(dir.join("fleet-state.db")).unwrap();
    assert!(
        !db_bytes
            .windows(secret_v1.len())
            .any(|w| w == secret_v1.as_bytes()),
        "SQLite DB leaked unencrypted secret plaintext!"
    );
    let audit_bytes = std::fs::read(dir.join("audit.log")).unwrap();
    assert!(
        !audit_bytes
            .windows(secret_v1.len())
            .any(|w| w == secret_v1.as_bytes()),
        "audit.log leaked secret plaintext!"
    );

    // Plan and deploy a Compose stack using safe everyday Compose fields (tmpfs, extra_hosts,
    // limits, profiles) + secret + x-kiri domain.
    let compose_v1 = r#"
name: shop
secrets:
  db_password:
    external: true
services:
  api:
    image: ghcr.io/acme/shop:1.0.0
    secrets:
      - db_password
    tmpfs:
      - /tmp
    extra_hosts:
      - "legacy.internal:10.0.0.5"
    deploy:
      replicas: 1
      resources:
        reservations:
          cpus: "0.5"
          memory: 256M
        limits:
          cpus: "1.0"
          memory: 512M
    x-kiri:
      domains:
        - host: shop.example.com
          port: 8080
  debug-shell:
    image: alpine:3.20
    profiles:
      - debug
"#;

    let (st, plan_body) = call_http(
        &store,
        "POST",
        "/api/v1/stacks/plan",
        &[("Authorization", &auth_admin)],
        Some(&json!({ "compose_yaml": compose_v1 })),
    );
    assert_eq!(st, 200, "plan failed: {plan_body}");
    let plan_resp: StackPlanResponse = serde_json::from_str(&plan_body).unwrap();
    assert!(plan_resp.deployable);
    let plan = plan_resp.plan.unwrap();
    assert_eq!(plan.stack, "shop");
    assert_eq!(
        plan.services.len(),
        1,
        "debug-shell must be skipped by profile"
    );

    let (st, deploy_body) = call_http(
        &store,
        "POST",
        "/api/v1/stacks",
        &[
            ("Authorization", &auth_admin),
            ("Idempotency-Key", "deploy-shop-v1"),
        ],
        Some(&json!({ "compose_yaml": compose_v1 })),
    );
    assert_eq!(st, 200, "deploy failed: {deploy_body}");
    let deploy_resp: StackDeployResponse = serde_json::from_str(&deploy_body).unwrap();
    assert_eq!(deploy_resp.stack.latest_revision(), 1);
    assert_eq!(deploy_resp.tasks.len(), 1);
    let assigned_node = deploy_resp.tasks[0].machine_id.clone();
    let other_node = if assigned_node == w1_id {
        w2_id.clone()
    } else {
        w1_id.clone()
    };
    let assigned_tok = if assigned_node == w1_id {
        &w1_tok
    } else {
        &w2_tok
    };
    let other_tok = if other_node == w1_id {
        &w1_tok
    } else {
        &w2_tok
    };

    // The OTHER worker MUST NOT receive any directives or secrets!
    let (st, other_body) = call_http(
        &store,
        "POST",
        "/v1/stacks/worker/sync",
        &[
            ("Authorization", &format!("Bearer {other_tok}")),
            ("X-Kiri-Machine-Id", &other_node),
        ],
        Some(&json!({})),
    );
    assert_eq!(st, 200);
    assert!(
        !other_body.contains(secret_v1) && !other_body.contains(&B64.encode(secret_v1)),
        "unrelated worker received secret!"
    );
    let other_sync: WorkerSyncResponse = serde_json::from_str(&other_body).unwrap();
    assert!(other_sync.directives.is_empty());

    // The ASSIGNED worker receives DispatchTask with exact decrypted v1 secret bytes (base64).
    let (st, sync_body) = call_http(
        &store,
        "POST",
        "/v1/stacks/worker/sync",
        &[
            ("Authorization", &format!("Bearer {assigned_tok}")),
            ("X-Kiri-Machine-Id", &assigned_node),
        ],
        Some(&json!({})),
    );
    assert_eq!(st, 200);
    let sync_resp: WorkerSyncResponse = serde_json::from_str(&sync_body).unwrap();
    assert_eq!(sync_resp.directives.len(), 1);
    let (task_id, attempt_id, generation) = match &sync_resp.directives[0] {
        WorkerDirective::DispatchTask {
            assignment,
            secrets_b64,
        } => {
            let decoded = B64.decode(secrets_b64.get("db_password").unwrap()).unwrap();
            assert_eq!(decoded, secret_v1.as_bytes());
            assert_eq!(assignment.spec.tmpfs, vec!["/tmp"]);
            assert_eq!(
                assignment.spec.extra_hosts,
                vec!["legacy.internal:10.0.0.5"]
            );
            assert_eq!(assignment.spec.resources.cpu_limit_millicores, Some(1000));
            assert_eq!(assignment.spec.resources.memory_limit_mib, Some(512));
            (
                assignment.task_id.clone(),
                assignment.attempt_id.clone(),
                assignment.generation,
            )
        }
        other => panic!("expected DispatchTask, got {other:?}"),
    };

    // Report task Running + Healthy + mesh_ip -> receives PublishedRouteTable at generation 1.
    let (st, obs_body) = call_http(
        &store,
        "POST",
        "/v1/stacks/worker/sync",
        &[
            ("Authorization", &format!("Bearer {assigned_tok}")),
            ("X-Kiri-Machine-Id", &assigned_node),
        ],
        Some(
            &serde_json::to_value(WorkerSyncRequest {
                observations: vec![TaskObservation {
                    task_id: task_id.clone(),
                    attempt_id: attempt_id.clone(),
                    generation,
                    container_id: Some("ctr-v1".to_owned()),
                    mesh_ip: Some(store.get_machine(&assigned_node).unwrap().mesh_ip),
                    state: TaskState::Running,
                    health: HealthState::Healthy,
                    exit_code: None,
                    oom_killed: false,
                    error: None,
                    last_logs: Vec::new(),
                }],
                last_seen_route_generation: 0,
                ..Default::default()
            })
            .unwrap(),
        ),
    );
    assert_eq!(st, 200);
    let obs_sync: WorkerSyncResponse = serde_json::from_str(&obs_body).unwrap();
    let rt = obs_sync
        .route_table
        .expect("expected published route table");
    assert_eq!(rt.generation, 1);
    assert_eq!(rt.routes.len(), 1);
    assert_eq!(rt.routes[0].domain.host, "shop.example.com");

    // Acknowledge route generation 1 from the active edge proxy (w1) -> stack converges to Steady revision 1.
    let (st, _) = call_http(
        &store,
        "POST",
        "/v1/stacks/worker/sync",
        &[
            ("Authorization", &format!("Bearer {w1_tok}")),
            ("X-Kiri-Machine-Id", &w1_id),
        ],
        Some(
            &serde_json::to_value(WorkerSyncRequest {
                edge_ack_generation: Some(1),
                last_seen_route_generation: 1,
                ..Default::default()
            })
            .unwrap(),
        ),
    );
    assert_eq!(st, 200);

    let (st, detail_body) = call_http(
        &store,
        "GET",
        "/api/v1/stacks/shop",
        &[("Authorization", &auth_admin)],
        None,
    );
    assert_eq!(st, 200);
    let detail: StackDetailResponse = serde_json::from_str(&detail_body).unwrap();
    assert_eq!(detail.stack.status, RolloutStatus::Steady);
    assert_eq!(detail.stack.active_revision, 1);

    // Rotate secret to v2 and deploy revision 2, then rollback to revision 1:
    // rollback MUST deliver pinned secret v1, not v2!
    let secret_v2 = "s3cr3t-v2-rotated-value";
    let (st, _) = call_http(
        &store,
        "PUT",
        "/api/v1/secrets/db_password",
        &[("Authorization", &auth_admin)],
        Some(&json!({ "value": secret_v2 })),
    );
    assert_eq!(st, 200);

    let compose_v2 = compose_v1.replace("1.0.0", "2.0.0");
    let (st, _) = call_http(
        &store,
        "POST",
        "/api/v1/stacks",
        &[("Authorization", &auth_admin)],
        Some(&json!({ "compose_yaml": compose_v2, "expected_revision": 1 })),
    );
    assert_eq!(st, 200);

    // Deliver revision 2 to its assigned worker (must hydrate rotated secret v2), report it
    // Running+Healthy, and ack the new route generation so rev 2 becomes active and rev 1 stops.
    let mut rev2_task = None;
    for (mid, mtok) in [(&w1_id, &w1_tok), (&w2_id, &w2_tok)] {
        let (st, body) = call_http(
            &store,
            "POST",
            "/v1/stacks/worker/sync",
            &[
                ("Authorization", &format!("Bearer {mtok}")),
                ("X-Kiri-Machine-Id", mid),
            ],
            Some(&json!({})),
        );
        assert_eq!(st, 200);
        let resp: WorkerSyncResponse = serde_json::from_str(&body).unwrap();
        for d in resp.directives {
            if let WorkerDirective::DispatchTask {
                assignment,
                secrets_b64,
            } = d
                && assignment.revision == 2
            {
                let decoded = B64.decode(secrets_b64.get("db_password").unwrap()).unwrap();
                assert_eq!(
                    decoded,
                    secret_v2.as_bytes(),
                    "rev 2 must hydrate rotated secret v2"
                );
                rev2_task = Some((
                    mid.clone(),
                    mtok.clone(),
                    assignment.task_id,
                    assignment.attempt_id,
                    assignment.generation,
                ));
            }
        }
    }
    let (r2_node, r2_tok, r2_tid, r2_aid, r2_gen) = rev2_task.expect("expected rev 2 dispatch");
    let (st, obs2_body) = call_http(
        &store,
        "POST",
        "/v1/stacks/worker/sync",
        &[
            ("Authorization", &format!("Bearer {r2_tok}")),
            ("X-Kiri-Machine-Id", &r2_node),
        ],
        Some(
            &serde_json::to_value(WorkerSyncRequest {
                observations: vec![TaskObservation {
                    task_id: r2_tid,
                    attempt_id: r2_aid,
                    generation: r2_gen,
                    container_id: Some("ctr-v2".to_owned()),
                    mesh_ip: Some(store.get_machine(&r2_node).unwrap().mesh_ip),
                    state: TaskState::Running,
                    health: HealthState::Healthy,
                    exit_code: None,
                    oom_killed: false,
                    error: None,
                    last_logs: Vec::new(),
                }],
                last_seen_route_generation: 1,
                ..Default::default()
            })
            .unwrap(),
        ),
    );
    assert_eq!(st, 200);
    let obs2_sync: WorkerSyncResponse = serde_json::from_str(&obs2_body).unwrap();
    let rt2 = obs2_sync.route_table.expect("expected rev 2 route table");
    let (st, _) = call_http(
        &store,
        "POST",
        "/v1/stacks/worker/sync",
        &[
            ("Authorization", &format!("Bearer {w1_tok}")),
            ("X-Kiri-Machine-Id", &w1_id),
        ],
        Some(
            &serde_json::to_value(WorkerSyncRequest {
                edge_ack_generation: Some(rt2.generation),
                last_seen_route_generation: rt2.generation,
                ..Default::default()
            })
            .unwrap(),
        ),
    );
    assert_eq!(st, 200);
    // Confirm rev 1 task stopped so rev 3 rollback must spawn fresh with pinned secret v1.
    let (st, _) = call_http(
        &store,
        "POST",
        "/v1/stacks/worker/sync",
        &[
            ("Authorization", &format!("Bearer {assigned_tok}")),
            ("X-Kiri-Machine-Id", &assigned_node),
        ],
        Some(
            &serde_json::to_value(WorkerSyncRequest {
                observations: vec![TaskObservation {
                    task_id,
                    attempt_id,
                    generation,
                    container_id: Some("ctr-v1".to_owned()),
                    mesh_ip: None,
                    state: TaskState::Stopped,
                    health: HealthState::Unknown,
                    exit_code: Some(0),
                    oom_killed: false,
                    error: None,
                    last_logs: Vec::new(),
                }],
                ..Default::default()
            })
            .unwrap(),
        ),
    );
    assert_eq!(st, 200);

    // Roll back directly to revision 1 (which pinned secret v1).
    let (st, rb_body) = call_http(
        &store,
        "POST",
        "/api/v1/stacks/shop/rollback",
        &[("Authorization", &auth_admin)],
        Some(&json!({ "target_revision": 1 })),
    );
    assert_eq!(st, 200, "rollback failed: {rb_body}");

    // Collect dispatched tasks across both workers and confirm the rev 3 rollback task has secret v1.
    let mut saw_rollback_v1_secret = false;
    for (mid, mtok) in [(&w1_id, &w1_tok), (&w2_id, &w2_tok)] {
        let (st, body) = call_http(
            &store,
            "POST",
            "/v1/stacks/worker/sync",
            &[
                ("Authorization", &format!("Bearer {mtok}")),
                ("X-Kiri-Machine-Id", mid),
            ],
            Some(&json!({})),
        );
        assert_eq!(st, 200);
        let resp: WorkerSyncResponse = serde_json::from_str(&body).unwrap();
        for d in resp.directives {
            if let WorkerDirective::DispatchTask {
                assignment,
                secrets_b64,
            } = d
                && assignment.revision == 3
            {
                let decoded = B64.decode(secrets_b64.get("db_password").unwrap()).unwrap();
                assert_eq!(
                    decoded,
                    secret_v1.as_bytes(),
                    "rollback to rev 1 must hydrate pinned secret v1"
                );
                saw_rollback_v1_secret = true;
            }
        }
    }
    assert!(
        saw_rollback_v1_secret,
        "expected rollback revision 3 dispatch"
    );

    // Deleting secret while stack references it MUST return 409 Conflict.
    let (st, _) = call_http(
        &store,
        "DELETE",
        "/api/v1/secrets/db_password",
        &[("Authorization", &auth_admin)],
        None,
    );
    assert_eq!(st, 409);

    // Scale service api to 2 replicas.
    let (st, sc_body) = call_http(
        &store,
        "POST",
        "/api/v1/stacks/shop/scale",
        &[("Authorization", &auth_admin)],
        Some(&json!({ "service": "api", "replicas": 2 })),
    );
    assert_eq!(st, 200, "scale failed: {sc_body}");

    // Restart FleetStore on the exact same SQLite data directory -> state survives & epoch bumps!
    let prev_epoch = store.stacks_list().epoch;
    drop(store);
    let restarted = FleetStore::open(cfg).expect("reopen FleetStore").store;
    let listed: StacksListResponse = serde_json::from_str(
        &call_http(
            &restarted,
            "GET",
            "/api/v1/stacks",
            &[("Authorization", &auth_admin)],
            None,
        )
        .1,
    )
    .unwrap();
    assert_eq!(
        listed.epoch,
        prev_epoch + 1,
        "epoch must bump once on restart"
    );
    assert_eq!(listed.stacks.len(), 1);
    assert_eq!(listed.stacks[0].name, "shop");

    // Remove stack, ack route withdrawal, confirm all tasks Stopped, then delete secret cleanly.
    let (st, _) = call_http(
        &restarted,
        "DELETE",
        "/api/v1/stacks/shop",
        &[("Authorization", &auth_admin)],
        None,
    );
    assert_eq!(st, 200);

    let routes: PublishedRouteTable = restarted.stacks_routes();
    let (st, _) = call_http(
        &restarted,
        "POST",
        "/v1/stacks/worker/sync",
        &[
            ("Authorization", &format!("Bearer {w1_tok}")),
            ("X-Kiri-Machine-Id", &w1_id),
        ],
        Some(
            &serde_json::to_value(WorkerSyncRequest {
                edge_ack_generation: Some(routes.generation),
                last_seen_route_generation: routes.generation,
                ..Default::default()
            })
            .unwrap(),
        ),
    );
    assert_eq!(st, 200);

    // Report all tasks stopped using exact `generation` delivered in StopTask directives.
    for (mid, mtok) in [(&w1_id, &w1_tok), (&w2_id, &w2_tok)] {
        let (st, body) = call_http(
            &restarted,
            "POST",
            "/v1/stacks/worker/sync",
            &[
                ("Authorization", &format!("Bearer {mtok}")),
                ("X-Kiri-Machine-Id", mid),
            ],
            Some(&json!({})),
        );
        assert_eq!(st, 200);
        let resp: WorkerSyncResponse = serde_json::from_str(&body).unwrap();
        let obs: Vec<TaskObservation> = resp
            .directives
            .into_iter()
            .filter_map(|d| match d {
                WorkerDirective::StopTask {
                    task_id,
                    attempt_id,
                    generation,
                    ..
                } => Some(TaskObservation {
                    task_id,
                    attempt_id,
                    generation,
                    container_id: None,
                    mesh_ip: None,
                    state: TaskState::Stopped,
                    health: HealthState::Unknown,
                    exit_code: Some(0),
                    oom_killed: false,
                    error: None,
                    last_logs: Vec::new(),
                }),
                WorkerDirective::DispatchTask { .. } => None,
            })
            .collect();
        if !obs.is_empty() {
            let (st, ack_stop_body) = call_http(
                &restarted,
                "POST",
                "/v1/stacks/worker/sync",
                &[
                    ("Authorization", &format!("Bearer {mtok}")),
                    ("X-Kiri-Machine-Id", mid),
                ],
                Some(
                    &serde_json::to_value(WorkerSyncRequest {
                        observations: obs,
                        ..Default::default()
                    })
                    .unwrap(),
                ),
            );
            assert_eq!(st, 200, "stop report failed: {ack_stop_body}");
        }
    }

    // Secret deletion MUST now succeed cleanly via normal stop confirmation (no fencing needed!).
    let (st, del_body) = call_http(
        &restarted,
        "DELETE",
        "/api/v1/secrets/db_password",
        &[("Authorization", &auth_admin)],
        None,
    );
    assert_eq!(
        st, 200,
        "secret delete after normal stop confirmation failed: {del_body}"
    );
    assert!(restarted.stacks_list_secrets(true).is_empty());

    // Verify Fleet machine revocation immediately marks Stacks node unapproved without waiting for tick.
    restarted
        .revoke_machine(&w1_id, "admin")
        .expect("revoke w1");
    let nodes = restarted.stacks_nodes();
    let w1_node = nodes.iter().find(|n| n.machine_id == w1_id).unwrap();
    assert!(
        !w1_node.approved,
        "revoked Fleet machine must immediately be unapproved in Stacks"
    );
    assert!(
        !w1_node.healthy,
        "revoked Fleet machine must immediately be unhealthy in Stacks"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn v2_level_triggered_redelivery_edge_quorum_fencing_labels_and_plan_fidelity() {
    let dir = temp_data_dir("v2-hardening");
    let cfg = FleetStoreConfig {
        data_dir: dir.clone(),
        fleet_name: "v2-fleet".to_owned(),
        controller_url: "https://127.0.0.1:8443".to_owned(),
        extra_sans: vec!["127.0.0.1".to_owned()],
        admin_token_override: Some("kfa_v2_admin_001".to_owned()),
        releases_dir: None,
        database_url: None,
        oidc: None,
    };
    let startup = FleetStore::open(cfg.clone()).expect("open FleetStore");
    let store = startup.store;
    let auth_admin = format!("Bearer {}", startup.admin_token);

    let tok = store
        .create_token(
            CreateTokenRequest {
                label: "workers".to_owned(),
                labels: BTreeMap::new(),
                ttl_secs: 3600,
                max_uses: 10,
                auto_approve: false,
            },
            "admin",
        )
        .unwrap();

    let (w1_id, w1_tok) = enroll_machine(&store, &tok.token, "edge-1", true);
    let (w2_id, w2_tok) = enroll_machine(&store, &tok.token, "edge-2", true);

    // 1. Register both nodes as edge proxies; w1 tries to spoof `tier=pci` label in heartbeat.
    for (mid, mtok, spoof) in [(&w1_id, &w1_tok, true), (&w2_id, &w2_tok, false)] {
        let mut fake_labels = BTreeMap::new();
        if spoof {
            fake_labels.insert("tier".to_owned(), "pci".to_owned());
        }
        let (st, _) = call_http(
            &store,
            "POST",
            "/v1/stacks/worker/sync",
            &[
                ("Authorization", &format!("Bearer {mtok}")),
                ("X-Kiri-Machine-Id", mid),
            ],
            Some(
                &serde_json::to_value(WorkerSyncRequest {
                    heartbeat: Some(WorkerHeartbeat {
                        machine_id: mid.clone(),
                        healthy: true,
                        arch: "amd64".to_owned(),
                        labels: fake_labels,
                        cpu_millicores_total: 4000,
                        memory_mib_total: 8192,
                        gpus: Vec::new(),
                        lease_ttl_ms: Some(60_000),
                        edge_proxy: true,
                    }),
                    ..Default::default()
                })
                .unwrap(),
            ),
        );
        assert_eq!(st, 200);
    }

    // Worker-asserted `tier=pci` MUST NOT satisfy placement constraints!
    let pci_compose = r#"
name: pci-app
services:
  vault:
    image: ghcr.io/acme/vault:1.0
    deploy:
      placement:
        constraints:
          - node.labels.tier == pci
"#;
    let (st, plan_body) = call_http(
        &store,
        "POST",
        "/api/v1/stacks/plan",
        &[("Authorization", &auth_admin)],
        Some(&json!({ "compose_yaml": pci_compose })),
    );
    assert_eq!(st, 200);
    let plan: StackPlanResponse = serde_json::from_str(&plan_body).unwrap();
    assert!(
        !plan.deployable,
        "worker-spoofed label must NOT satisfy placement constraints"
    );

    // 2. Plan MUST reject missing external secret (`deployable: false`).
    let secret_compose = r#"
name: sec-app
secrets:
  api_key:
    external: true
services:
  web:
    image: ghcr.io/acme/web:1.0
    secrets:
      - api_key
    x-kiri:
      domains:
        - host: sec.example.com
          port: 8080
"#;
    let (st, plan_body) = call_http(
        &store,
        "POST",
        "/api/v1/stacks/plan",
        &[("Authorization", &auth_admin)],
        Some(&json!({ "compose_yaml": secret_compose })),
    );
    assert_eq!(st, 200);
    let plan: StackPlanResponse = serde_json::from_str(&plan_body).unwrap();
    assert!(!plan.deployable);
    assert!(plan.diagnostics.iter().any(|d| d.code == "missing_secret"));

    // Create secret, deploy sec-app, verify `running_tasks == 0` while still Assigned.
    let (st, _) = call_http(
        &store,
        "PUT",
        "/api/v1/secrets/api_key",
        &[("Authorization", &auth_admin)],
        Some(&json!({ "value": "key-v1" })),
    );
    assert_eq!(st, 200);
    let (st, deploy_body) = call_http(
        &store,
        "POST",
        "/api/v1/stacks",
        &[
            ("Authorization", &auth_admin),
            ("Idempotency-Key", "deploy-sec-1"),
        ],
        Some(&json!({ "compose_yaml": secret_compose })),
    );
    assert_eq!(st, 200, "{deploy_body}");
    let listed = store.stacks_list();
    assert_eq!(
        listed.stacks[0].running_tasks, 0,
        "Assigned task must not be counted as running"
    );

    // 3. Level-triggered redelivery: first sync response discarded -> second sync STILL delivers DispatchTask!
    let deploy_resp: StackDeployResponse = serde_json::from_str(&deploy_body).unwrap();
    let assigned_mid = deploy_resp.tasks[0].machine_id.clone();
    let assigned_tok = if assigned_mid == w1_id {
        &w1_tok
    } else {
        &w2_tok
    };
    let other_mid = if assigned_mid == w1_id {
        &w2_id
    } else {
        &w1_id
    };
    let other_tok = if assigned_mid == w1_id {
        &w2_tok
    } else {
        &w1_tok
    };

    let (st, body_a) = call_http(
        &store,
        "POST",
        "/v1/stacks/worker/sync",
        &[
            ("Authorization", &format!("Bearer {assigned_tok}")),
            ("X-Kiri-Machine-Id", &assigned_mid),
        ],
        Some(&json!({})),
    );
    assert_eq!(st, 200);
    let sync_a: WorkerSyncResponse = serde_json::from_str(&body_a).unwrap();
    assert_eq!(sync_a.directives.len(), 1);

    // Simulate dropped HTTP response (no observation sent) -> retry STILL delivers DispatchTask!
    let (st, body_b) = call_http(
        &store,
        "POST",
        "/v1/stacks/worker/sync",
        &[
            ("Authorization", &format!("Bearer {assigned_tok}")),
            ("X-Kiri-Machine-Id", &assigned_mid),
        ],
        Some(&json!({})),
    );
    assert_eq!(st, 200);
    let sync_b: WorkerSyncResponse = serde_json::from_str(&body_b).unwrap();
    assert_eq!(sync_b.directives.len(), 1);

    // 4. Restart before worker consumes assignment -> assignment.epoch matches new bumped epoch!
    drop(store);
    let store = FleetStore::open(cfg).expect("reopen FleetStore").store;
    let (st, body_c) = call_http(
        &store,
        "POST",
        "/v1/stacks/worker/sync",
        &[
            ("Authorization", &format!("Bearer {assigned_tok}")),
            ("X-Kiri-Machine-Id", &assigned_mid),
        ],
        Some(&json!({})),
    );
    assert_eq!(st, 200);
    let sync_c: WorkerSyncResponse = serde_json::from_str(&body_c).unwrap();
    let (tid, aid, gen_num) = match &sync_c.directives[0] {
        WorkerDirective::DispatchTask { assignment, .. } => {
            assert_eq!(
                assignment.epoch, sync_c.epoch,
                "post-restart assignment must carry current bumped epoch"
            );
            (
                assignment.task_id.clone(),
                assignment.attempt_id.clone(),
                assignment.generation,
            )
        }
        other => panic!("expected DispatchTask, got {other:?}"),
    };

    // Bring task Running+Healthy -> route generation 1 published.
    let (st, _) = call_http(
        &store,
        "POST",
        "/v1/stacks/worker/sync",
        &[
            ("Authorization", &format!("Bearer {assigned_tok}")),
            ("X-Kiri-Machine-Id", &assigned_mid),
        ],
        Some(
            &serde_json::to_value(WorkerSyncRequest {
                observations: vec![TaskObservation {
                    task_id: tid.clone(),
                    attempt_id: aid.clone(),
                    generation: gen_num,
                    container_id: Some("c1".to_owned()),
                    mesh_ip: Some(store.get_machine(&assigned_mid).unwrap().mesh_ip),
                    state: TaskState::Running,
                    health: HealthState::Healthy,
                    exit_code: None,
                    oom_killed: false,
                    error: None,
                    last_logs: Vec::new(),
                }],
                ..Default::default()
            })
            .unwrap(),
        ),
    );
    assert_eq!(st, 200);
    assert_eq!(store.stacks_list().stacks[0].running_tasks, 1);

    // 5. Per-edge route quorum: ONLY w1 acking gen 1 MUST NOT advance global acked_generation
    //    while edge w2 is still at 0!
    let (st, _) = call_http(
        &store,
        "POST",
        "/v1/stacks/worker/sync",
        &[
            ("Authorization", &format!("Bearer {assigned_tok}")),
            ("X-Kiri-Machine-Id", &assigned_mid),
        ],
        Some(
            &serde_json::to_value(WorkerSyncRequest {
                edge_ack_generation: Some(1),
                last_seen_route_generation: 1,
                ..Default::default()
            })
            .unwrap(),
        ),
    );
    assert_eq!(st, 200);
    assert_eq!(
        store.stacks_routes().acked_generation,
        0,
        "single edge ack must not advance global ack while second edge lags"
    );

    // Out-of-range ack (e.g. after DB restore) MUST NOT fail heartbeat (returns 200 + route_table).
    let (st, restore_body) = call_http(
        &store,
        "POST",
        "/v1/stacks/worker/sync",
        &[
            ("Authorization", &format!("Bearer {other_tok}")),
            ("X-Kiri-Machine-Id", other_mid),
        ],
        Some(
            &serde_json::to_value(WorkerSyncRequest {
                edge_ack_generation: Some(99),
                last_seen_route_generation: 99,
                ..Default::default()
            })
            .unwrap(),
        ),
    );
    assert_eq!(st, 200, "out-of-range ack must not fail sync");
    let restore_resp: WorkerSyncResponse = serde_json::from_str(&restore_body).unwrap();
    assert!(
        restore_resp.route_table.is_some(),
        "ahead worker must receive authoritative route_table"
    );

    // Once second edge acks gen 1, global ack advances to 1 and stack becomes Steady.
    let (st, _) = call_http(
        &store,
        "POST",
        "/v1/stacks/worker/sync",
        &[
            ("Authorization", &format!("Bearer {other_tok}")),
            ("X-Kiri-Machine-Id", other_mid),
        ],
        Some(
            &serde_json::to_value(WorkerSyncRequest {
                edge_ack_generation: Some(1),
                last_seen_route_generation: 1,
                ..Default::default()
            })
            .unwrap(),
        ),
    );
    assert_eq!(st, 200);
    assert_eq!(store.stacks_routes().acked_generation, 1);

    // 6. Secret rotation causes `plan` on unchanged YAML to predict `Update` (not `Noop`).
    let (st, _) = call_http(
        &store,
        "PUT",
        "/api/v1/secrets/api_key",
        &[("Authorization", &auth_admin)],
        Some(&json!({ "value": "key-v2" })),
    );
    assert_eq!(st, 200);
    let (st, rot_plan_body) = call_http(
        &store,
        "POST",
        "/api/v1/stacks/plan",
        &[("Authorization", &auth_admin)],
        Some(&json!({ "compose_yaml": secret_compose })),
    );
    assert_eq!(st, 200);
    let rot_plan: StackPlanResponse = serde_json::from_str(&rot_plan_body).unwrap();
    assert!(rot_plan.deployable);
    assert_eq!(
        rot_plan.plan.unwrap().services["web"],
        ServicePlanAction::Update,
        "rotated secret must show Update in plan"
    );

    // 7. DELETE with percent-encoded query key deduplicates with matching Idempotency-Key header!
    let (st, _) = call_http(
        &store,
        "DELETE",
        "/api/v1/stacks/sec-app?idempotency_key=rm%3Asec%2F1",
        &[("Authorization", &auth_admin)],
        None,
    );
    assert_eq!(st, 200);
    let (st, _) = call_http(
        &store,
        "DELETE",
        "/api/v1/stacks/sec-app",
        &[
            ("Authorization", &auth_admin),
            ("Idempotency-Key", "rm:sec/1"),
        ],
        None,
    );
    assert_eq!(
        st, 200,
        "header retry matching percent-encoded query key must be idempotent 200"
    );

    // 8. Replaying deploy idempotency key after stack removal returns 409 (never 500)!
    let (st, _) = call_http(
        &store,
        "POST",
        "/api/v1/stacks",
        &[
            ("Authorization", &auth_admin),
            ("Idempotency-Key", "deploy-sec-1"),
        ],
        Some(&json!({ "compose_yaml": secret_compose })),
    );
    assert_eq!(
        st, 409,
        "replaying deploy key after removal must return 409 Conflict"
    );

    // Plan for recreating retired stack predicts revision 2 (matching core monotonic revisions).
    let (st, recreate_plan_body) = call_http(
        &store,
        "POST",
        "/api/v1/stacks/plan",
        &[("Authorization", &auth_admin)],
        Some(&json!({ "compose_yaml": secret_compose })),
    );
    assert_eq!(st, 200);
    let recreate_plan: StackPlanResponse = serde_json::from_str(&recreate_plan_body).unwrap();
    assert_eq!(recreate_plan.plan.unwrap().next_revision, 2);

    // 9. MachineState::RolledBack approved node MUST still be allowed to sync (HTTP 200)!
    store
        .sync_machine(
            MachineSyncRequest {
                machine_id: w1_id.clone(),
                machine_token: w1_tok.clone(),
                status: NodeStatus {
                    hostname: "edge-1".to_owned(),
                    image: "Kiri Linux 0.3.0".to_owned(),
                    active_slot: Slot::A,
                    boot_state: BootState::Committed,
                    config_revision: 1,
                    ssh_enabled: false,
                    break_glass_available: false,
                    telemetry: HostTelemetry {
                        kernel_version: "6.12.0".to_owned(),
                        arch: "amd64".to_owned(),
                        cpu_cores: 4,
                        mem_total_kib: 8 * 1024 * 1024,
                        mem_available_kib: 7 * 1024 * 1024,
                        state_disk_mounted: true,
                        ..Default::default()
                    },
                    workloads: Vec::new(),
                },
                lan_ip: Some("10.0.0.10".to_owned()),
                wg_listen_port: 51820,
                reported_endpoint: None,
                applied_fleet_rev: 0,
                rolled_back_on_boot: true,
                kubeconfig_pem: None,
                wg_rx_bytes: 0,
                wg_tx_bytes: 0,
                wg_peers: 0,
                containers: Vec::new(),
                logs: BTreeMap::new(),
                etcd_snapshots: Vec::new(),
                completed_etcd_action_id: None,
                etcd_action_error: None,
                observe: None,
            },
            Some("10.0.0.10".to_owned()),
        )
        .expect("sync machine into RolledBack");
    let (st, _) = call_http(
        &store,
        "POST",
        "/v1/stacks/worker/sync",
        &[
            ("Authorization", &format!("Bearer {w1_tok}")),
            ("X-Kiri-Machine-Id", &w1_id),
        ],
        Some(&json!({})),
    );
    assert_eq!(
        st, 200,
        "approved machine in MachineState::RolledBack must not be locked out"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn stacks_rbac_viewer_is_read_only_and_operator_can_mutate() {
    let dir = temp_data_dir("rbac");
    let startup = FleetStore::open(FleetStoreConfig {
        data_dir: dir.clone(),
        fleet_name: "rbac-fleet".to_owned(),
        controller_url: "https://127.0.0.1:8443".to_owned(),
        extra_sans: vec!["127.0.0.1".to_owned()],
        admin_token_override: Some("kfa_rbac_admin_001".to_owned()),
        releases_dir: None,
        database_url: None,
        oidc: None,
    })
    .expect("open FleetStore");
    let store = startup.store;

    let viewer = store
        .create_user(
            CreateUserRequest {
                name: "v".to_owned(),
                email: "v@example.com".to_owned(),
                role: "viewer".to_owned(),
            },
            "admin",
        )
        .unwrap();
    let operator = store
        .create_user(
            CreateUserRequest {
                name: "op".to_owned(),
                email: "op@example.com".to_owned(),
                role: "operator".to_owned(),
            },
            "admin",
        )
        .unwrap();

    let v_auth = format!("Bearer {}", viewer.token);
    let o_auth = format!("Bearer {}", operator.token);

    // Viewer can read all Stacks GET endpoints.
    for path in [
        "/api/v1/stacks",
        "/api/v1/stack-nodes",
        "/api/v1/stack-routes",
        "/api/v1/secrets",
    ] {
        let (st, _) = call_http(&store, "GET", path, &[("Authorization", &v_auth)], None);
        assert_eq!(st, 200, "viewer GET {path} must succeed");
    }

    // Viewer MUST be forbidden (403) from mutating endpoints.
    for (method, path, body) in [
        (
            "POST",
            "/api/v1/stacks",
            Some(json!({ "compose_yaml": "" })),
        ),
        (
            "POST",
            "/api/v1/stacks/plan",
            Some(json!({ "compose_yaml": "" })),
        ),
        (
            "POST",
            "/api/v1/stacks/migrate",
            Some(json!({ "compose_yaml": "" })),
        ),
        ("PUT", "/api/v1/secrets/a", Some(json!({ "value": "x" }))),
        ("DELETE", "/api/v1/secrets/a", None),
        ("POST", "/api/v1/stack-nodes/km-1/fence", None),
    ] {
        let (st, _) = call_http(
            &store,
            method,
            path,
            &[("Authorization", &v_auth)],
            body.as_ref(),
        );
        assert_eq!(st, 403, "viewer {method} {path} must be 403");
    }

    // Operator can create secrets and run plans.
    let (st, _) = call_http(
        &store,
        "PUT",
        "/api/v1/secrets/op_secret",
        &[("Authorization", &o_auth)],
        Some(&json!({ "value": "hello" })),
    );
    assert_eq!(st, 200);

    // Viewer GET /api/v1/secrets omits secret digest; Operator receives digest.
    let (st, v_sec_body) = call_http(
        &store,
        "GET",
        "/api/v1/secrets",
        &[("Authorization", &v_auth)],
        None,
    );
    assert_eq!(st, 200);
    let v_secs: Vec<SecretMetadata> = serde_json::from_str(&v_sec_body).unwrap();
    assert_eq!(v_secs.len(), 1);
    assert!(
        v_secs[0].digest.is_none(),
        "viewer must not see secret digest"
    );

    let (st, o_sec_body) = call_http(
        &store,
        "GET",
        "/api/v1/secrets",
        &[("Authorization", &o_auth)],
        None,
    );
    assert_eq!(st, 200);
    let o_secs: Vec<SecretMetadata> = serde_json::from_str(&o_sec_body).unwrap();
    assert!(
        o_secs[0].digest.is_some(),
        "operator must see secret digest"
    );

    let (st, _) = call_http(
        &store,
        "POST",
        "/api/v1/stacks/plan",
        &[("Authorization", &o_auth)],
        Some(&json!({
            "compose_yaml": "name: demo\nservices:\n  web:\n    image: nginx:1.27\n"
        })),
    );
    assert_eq!(st, 200);

    // Migration analysis returns the normalized Compose file, or none when translation is blocked.
    for (yaml, deployable) in [
        (
            "name: demo\nservices:\n  web:\n    image: nginx:1.27\n",
            true,
        ),
        ("name: demo\nservices:\n  web:\n    build: .\n", false),
    ] {
        let (st, body) = call_http(
            &store,
            "POST",
            "/api/v1/stacks/migrate",
            &[("Authorization", &o_auth)],
            Some(&json!({ "compose_yaml": yaml })),
        );
        assert_eq!(st, 200, "migrate failed: {body}");
        let report: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(report["deployable"], deployable, "{body}");
        let rendered = report["rendered_yaml"].as_str();
        assert_eq!(
            rendered.is_some_and(|y| y.contains("nginx:1.27")),
            deployable
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn v3_edge_demotion_revoke_race_token_labels_viewer_redaction_audit_and_plan_rotation() {
    let dir = temp_data_dir("v3-hardening");
    let cfg = FleetStoreConfig {
        data_dir: dir.clone(),
        fleet_name: "v3-fleet".to_owned(),
        controller_url: "https://127.0.0.1:8443".to_owned(),
        extra_sans: vec!["127.0.0.1".to_owned()],
        admin_token_override: Some("kfa_v3_admin_001".to_owned()),
        releases_dir: None,
        database_url: None,
        oidc: None,
    };
    let startup = FleetStore::open(cfg.clone()).expect("open FleetStore");
    let store = startup.store;
    let auth_admin = format!("Bearer {}", startup.admin_token);

    let viewer = store
        .create_user(
            CreateUserRequest {
                name: "v3-viewer".to_owned(),
                email: "v3v@example.com".to_owned(),
                role: "viewer".to_owned(),
            },
            "admin",
        )
        .unwrap();
    let v_auth = format!("Bearer {}", viewer.token);

    // 1. Operator token label `pool=batch` must override machine self-reported `pool=apps`.
    let mut tok_labels = BTreeMap::new();
    tok_labels.insert("pool".to_owned(), "batch".to_owned());
    let tok = store
        .create_token(
            CreateTokenRequest {
                label: "v3-workers".to_owned(),
                labels: tok_labels,
                ttl_secs: 3600,
                max_uses: 10,
                auto_approve: true,
            },
            "admin",
        )
        .unwrap();

    // `enroll_machine` self-reports `pool=apps`; operator token label `pool=batch` must win.
    let (w1_id, w1_tok) = enroll_machine(&store, &tok.token, "v3-edge-1", false);
    let w1_machine = store
        .list_machines()
        .into_iter()
        .find(|m| m.id == w1_id)
        .unwrap();
    assert_eq!(
        w1_machine.labels.get("pool").map(String::as_str),
        Some("batch"),
        "operator token label must win over machine self-reported label"
    );

    let (w2_id, w2_tok) = enroll_machine(&store, &tok.token, "v3-edge-2", false);

    // Register both w1 and w2 as edge proxies, then demote w2 (`edge_proxy: false`).
    for (mid, mtok) in [(&w1_id, &w1_tok), (&w2_id, &w2_tok)] {
        let (st, _) = call_http(
            &store,
            "POST",
            "/v1/stacks/worker/sync",
            &[
                ("Authorization", &format!("Bearer {mtok}")),
                ("X-Kiri-Machine-Id", mid),
            ],
            Some(
                &serde_json::to_value(WorkerSyncRequest {
                    heartbeat: Some(WorkerHeartbeat {
                        machine_id: mid.to_string(),
                        healthy: true,
                        arch: "amd64".to_owned(),
                        labels: BTreeMap::new(),
                        cpu_millicores_total: 4000,
                        memory_mib_total: 8192,
                        gpus: Vec::new(),
                        lease_ttl_ms: Some(60_000),
                        edge_proxy: true,
                    }),
                    ..Default::default()
                })
                .unwrap(),
            ),
        );
        assert_eq!(st, 200);
    }

    // Demote w2 from edge_proxy -> false.
    let (st, _) = call_http(
        &store,
        "POST",
        "/v1/stacks/worker/sync",
        &[
            ("Authorization", &format!("Bearer {w2_tok}")),
            ("X-Kiri-Machine-Id", &w2_id),
        ],
        Some(
            &serde_json::to_value(WorkerSyncRequest {
                heartbeat: Some(WorkerHeartbeat {
                    machine_id: w2_id.clone(),
                    healthy: true,
                    arch: "amd64".to_owned(),
                    labels: BTreeMap::new(),
                    cpu_millicores_total: 4000,
                    memory_mib_total: 8192,
                    gpus: Vec::new(),
                    lease_ttl_ms: Some(60_000),
                    edge_proxy: false,
                }),
                ..Default::default()
            })
            .unwrap(),
        ),
    );
    assert_eq!(st, 200);

    // Put secret and deploy a domain-backed stack + verify COMPOSE_PROFILES works via env.
    let (st, _) = call_http(
        &store,
        "PUT",
        "/api/v1/secrets/app_token",
        &[("Authorization", &auth_admin)],
        Some(&json!({ "value": "secret-v1" })),
    );
    assert_eq!(st, 200);

    let compose_v1 = r#"
name: edge-demo
secrets:
  app_token:
    external: true
services:
  web:
    image: ghcr.io/acme/web:1.0
    profiles: ["prod"]
    environment:
      APP_API_KEY: viewer-must-not-see-this
    secrets:
      - app_token
    deploy:
      replicas: 1
    x-kiri:
      domains:
        - host: edge.example.com
          port: 8080
"#;
    let (st, deploy_body) = call_http(
        &store,
        "POST",
        "/api/v1/stacks",
        &[("Authorization", &auth_admin)],
        Some(&json!({
            "compose_yaml": compose_v1,
            "env": { "COMPOSE_PROFILES": "prod" }
        })),
    );
    assert_eq!(
        st, 200,
        "deploy with COMPOSE_PROFILES failed: {deploy_body}"
    );
    let deploy_resp: StackDeployResponse = serde_json::from_str(&deploy_body).unwrap();
    assert_eq!(deploy_resp.tasks.len(), 1);
    let task = &deploy_resp.tasks[0];
    let assigned_tok = if task.machine_id == w1_id {
        &w1_tok
    } else {
        &w2_tok
    };

    // Report task Running and have ONLY w1 (the sole remaining edge proxy) ack route generation.
    let (st, sync_body) = call_http(
        &store,
        "POST",
        "/v1/stacks/worker/sync",
        &[
            ("Authorization", &format!("Bearer {assigned_tok}")),
            ("X-Kiri-Machine-Id", &task.machine_id),
        ],
        Some(
            &serde_json::to_value(WorkerSyncRequest {
                observations: vec![TaskObservation {
                    task_id: task.task_id.clone(),
                    attempt_id: task.attempt_id.clone(),
                    generation: task.generation,
                    container_id: Some("c-v3".to_owned()),
                    mesh_ip: Some(store.get_machine(&task.machine_id).unwrap().mesh_ip),
                    state: TaskState::Running,
                    health: HealthState::Healthy,
                    exit_code: None,
                    oom_killed: false,
                    error: None,
                    last_logs: Vec::new(),
                }],
                ..Default::default()
            })
            .unwrap(),
        ),
    );
    assert_eq!(st, 200);
    let sync_resp: WorkerSyncResponse = serde_json::from_str(&sync_body).unwrap();
    let route_gen = sync_resp
        .route_table
        .as_ref()
        .map_or(1, |rt| rt.generation.max(1));
    let (st, _) = call_http(
        &store,
        "POST",
        "/v1/stacks/worker/sync",
        &[
            ("Authorization", &format!("Bearer {w1_tok}")),
            ("X-Kiri-Machine-Id", &w1_id),
        ],
        Some(
            &serde_json::to_value(WorkerSyncRequest {
                edge_ack_generation: Some(route_gen),
                last_seen_route_generation: route_gen,
                ..Default::default()
            })
            .unwrap(),
        ),
    );
    assert_eq!(st, 200);
    store.stacks_tick(sync_resp.server_time_ms + 1_000).unwrap();
    assert_eq!(
        store.stacks_routes().acked_generation,
        route_gen,
        "demoted edge proxy w2 must not block global route cutover"
    );

    // 2. Viewer GET /api/v1/stacks/edge-demo must redact secret digests AND env values; Admin receives them.
    let (st, v_detail_body) = call_http(
        &store,
        "GET",
        "/api/v1/stacks/edge-demo",
        &[("Authorization", &v_auth)],
        None,
    );
    assert_eq!(st, 200);
    assert!(
        !v_detail_body.contains("\"digest\":\"sha256:"),
        "viewer stack detail must redact secret digests: {v_detail_body}"
    );
    assert!(
        !v_detail_body.contains("viewer-must-not-see-this"),
        "viewer stack detail must redact service env values: {v_detail_body}"
    );
    assert!(
        v_detail_body.contains("[REDACTED]"),
        "viewer stack detail must replace service env values with [REDACTED]: {v_detail_body}"
    );
    let (st, a_detail_body) = call_http(
        &store,
        "GET",
        "/api/v1/stacks/edge-demo",
        &[("Authorization", &auth_admin)],
        None,
    );
    assert_eq!(st, 200);
    assert!(
        a_detail_body.contains("\"digest\":\"sha256:"),
        "admin stack detail must include secret digests"
    );
    assert!(
        a_detail_body.contains("viewer-must-not-see-this"),
        "admin stack detail must retain service env values"
    );

    // 3. Rotating secret + scaling replicas must plan as `Update`, not `Scale`.
    let (st, _) = call_http(
        &store,
        "PUT",
        "/api/v1/secrets/app_token",
        &[("Authorization", &auth_admin)],
        Some(&json!({ "value": "secret-v2" })),
    );
    assert_eq!(st, 200);
    let compose_v2 = compose_v1.replace("replicas: 1", "replicas: 2");
    let (st, plan_body) = call_http(
        &store,
        "POST",
        "/api/v1/stacks/plan",
        &[("Authorization", &auth_admin)],
        Some(&json!({
            "compose_yaml": compose_v2,
            "env": { "COMPOSE_PROFILES": "prod" }
        })),
    );
    assert_eq!(st, 200, "{plan_body}");
    let plan: StackPlanResponse = serde_json::from_str(&plan_body).unwrap();
    let plan_spec = plan.plan.expect("expected plan");
    assert_eq!(
        plan_spec.services.get("web"),
        Some(&ServicePlanAction::Update),
        "secret rotation + scale must plan as Update"
    );

    // 4. Revoking w2 prevents direct stacks_worker_sync from re-approving it.
    store.revoke_machine(&w2_id, "admin").unwrap();
    let sync_after_revoke = store.stacks_worker_sync(
        &w2_id,
        WorkerSyncRequest {
            heartbeat: Some(WorkerHeartbeat {
                machine_id: w2_id.clone(),
                healthy: true,
                arch: "amd64".to_owned(),
                labels: BTreeMap::new(),
                cpu_millicores_total: 4000,
                memory_mib_total: 8192,
                gpus: Vec::new(),
                lease_ttl_ms: Some(60_000),
                edge_proxy: false,
            }),
            ..Default::default()
        },
    );
    assert!(
        sync_after_revoke.is_err(),
        "revoked machine must be rejected inside stacks_worker_sync"
    );
    let w2_after = store
        .stacks_nodes()
        .into_iter()
        .find(|n| n.machine_id == w2_id)
        .unwrap();
    assert!(
        !w2_after.approved,
        "revoked machine must never be re-approved by sync"
    );

    // 5. Stacks audit events must survive controller restart.
    drop(store);
    let restarted = FleetStore::open(cfg).expect("reopen FleetStore").store;
    let audit = restarted.list_audit();
    assert!(
        audit.iter().any(|ev| ev.action == "stack.deploy"),
        "stack.deploy audit event must persist across restarts"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn v4_operator_labels_stale_edge_ack_revocation_tombstone_and_atomic_audit() {
    let dir = std::env::temp_dir().join(format!("kiri-stacks-v4-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = FleetStoreConfig {
        data_dir: dir.clone(),
        fleet_name: "v4-fleet".to_owned(),
        controller_url: "https://127.0.0.1:8443".to_owned(),
        extra_sans: vec!["127.0.0.1".to_owned()],
        admin_token_override: Some("kfa_v4_admin_token".to_owned()),
        releases_dir: None,
        database_url: None,
        oidc: None,
    };
    let startup = FleetStore::open(cfg.clone()).expect("open FleetStore");
    let store = startup.store;
    let auth_admin = format!("Bearer {}", startup.admin_token);

    // 1. Operator join-token labels are strictly isolated from self-reported join labels AND
    //    telemetry `environment` writes: a worker enrolled with `environment=dev` that reports
    //    `pool=apps` on join and posts telemetry `environment=prod` must NEVER match
    //    `node.labels.environment == prod` or `node.labels.pool == apps`.
    let tok_dev = store
        .create_token(
            CreateTokenRequest {
                label: "dev-nodes".to_owned(),
                labels: BTreeMap::from([("environment".to_owned(), "dev".to_owned())]),
                ttl_secs: 3600,
                max_uses: 10,
                auto_approve: true,
            },
            "admin",
        )
        .unwrap();
    let (w1_id, w1_tok) = enroll_machine(&store, &tok_dev.token, "dev-node-1", false);
    let (w2_id, _w2_tok) = enroll_machine(&store, &tok_dev.token, "dev-node-2", false);

    // Worker posts telemetry claiming `environment: "prod"`.
    let (st, tel_body) = call_http(
        &store,
        "POST",
        &format!("/api/v1/machines/{w1_id}/telemetry"),
        &[
            ("Authorization", &format!("Bearer {w1_tok}")),
            ("X-Kiri-Machine-Id", &w1_id),
        ],
        Some(&json!({
            "environment": "prod",
            "cpu_pct": 12.0,
            "mem_used_kib": 1024,
            "mem_total_kib": 4096
        })),
    );
    assert!(
        st == 200 || st == 204,
        "telemetry failed ({st}): {tel_body}"
    );

    // Sync w1 and w2 as healthy edge proxies; verify w1's Stacks node labels stay strictly
    // `environment=dev` with NO `pool=apps` (self-reported in enroll_machine) and NO `prod`.
    for mid in [&w1_id, &w2_id] {
        store
            .stacks_worker_sync(
                mid,
                WorkerSyncRequest {
                    heartbeat: Some(WorkerHeartbeat {
                        machine_id: mid.clone(),
                        healthy: true,
                        arch: "amd64".to_owned(),
                        labels: BTreeMap::from([("environment".to_owned(), "prod".to_owned())]),
                        cpu_millicores_total: 4000,
                        memory_mib_total: 8192,
                        gpus: Vec::new(),
                        lease_ttl_ms: Some(60_000),
                        edge_proxy: true,
                    }),
                    ..Default::default()
                },
            )
            .unwrap();
    }
    let w1_node = store
        .stacks_nodes()
        .into_iter()
        .find(|n| n.machine_id == w1_id)
        .unwrap();
    assert_eq!(
        w1_node.labels,
        BTreeMap::from([("environment".to_owned(), "dev".to_owned())]),
        "Stacks node labels must strictly reflect operator_labels only"
    );

    // Put a prod secret and deploy a prod-constrained stack; w1 must NEVER receive it.
    store
        .stacks_put_secret("admin", "prod_key", b"super-prod-secret")
        .unwrap();
    let prod_compose = r#"
name: prod-only
secrets:
  prod_key:
    external: true
services:
  vault:
    image: ghcr.io/acme/vault:1.0
    secrets:
      - prod_key
    deploy:
      placement:
        constraints:
          - node.labels.environment == prod
"#;
    let (st, dep_body) = call_http(
        &store,
        "POST",
        "/api/v1/stacks",
        &[("Authorization", &auth_admin)],
        Some(&json!({ "compose_yaml": prod_compose })),
    );
    assert_eq!(
        st, 409,
        "dev worker spoofing prod telemetry must not satisfy environment==prod: {dep_body}"
    );
    assert!(
        dep_body.contains("insufficient capacity"),
        "expected placement rejection, got: {dep_body}"
    );
    // Self-reported `pool=apps` from `enroll_machine` must also NOT satisfy placement.
    let self_label_compose = prod_compose
        .replace("name: prod-only", "name: pool-only")
        .replace(
            "node.labels.environment == prod",
            "node.labels.pool == apps",
        );
    let (st, pool_body) = call_http(
        &store,
        "POST",
        "/api/v1/stacks",
        &[("Authorization", &auth_admin)],
        Some(&json!({ "compose_yaml": self_label_compose })),
    );
    assert_eq!(
        st, 409,
        "self-reported join label pool=apps must not satisfy placement: {pool_body}"
    );
    let w1_sync = store
        .stacks_worker_sync(&w1_id, WorkerSyncRequest::default())
        .unwrap();
    assert!(
        w1_sync.directives.is_empty(),
        "dev worker spoofing prod telemetry must never receive prod secret directives"
    );

    // 2. Demoted edge (`edge_proxy: false`) sending a stale `edge_ack_generation: Some(0)`
    //    must still be dropped from quorum so w1 can complete route cutover.
    let routed_compose = r#"
name: edge-demo
services:
  web:
    image: nginx:1.27
    x-kiri:
      domains:
        - host: edge-demo.example.com
          port: 80
"#;
    let (st, dep_body) = call_http(
        &store,
        "POST",
        "/api/v1/stacks",
        &[("Authorization", &auth_admin)],
        Some(&json!({ "compose_yaml": routed_compose })),
    );
    assert_eq!(st, 200, "{dep_body}");
    let dep: StackDeployResponse = serde_json::from_str(&dep_body).unwrap();
    let t = &dep.tasks[0];
    let assigned_node = t.machine_id.clone();
    store
        .stacks_worker_sync(
            &assigned_node,
            WorkerSyncRequest {
                observations: vec![TaskObservation {
                    task_id: t.task_id.clone(),
                    attempt_id: t.attempt_id.clone(),
                    generation: t.generation,
                    container_id: Some("c-v4-1".to_owned()),
                    mesh_ip: Some(store.get_machine(&assigned_node).unwrap().mesh_ip),
                    state: TaskState::Running,
                    health: HealthState::Healthy,
                    exit_code: None,
                    oom_killed: false,
                    error: None,
                    last_logs: Vec::new(),
                }],
                ..Default::default()
            },
        )
        .unwrap();
    let route_gen = store.stacks_routes().generation;
    assert!(route_gen >= 1);

    // w1 acks the new route generation; w2 demotes itself WHILE sending a stale ack (Some(0)).
    store
        .stacks_worker_sync(
            &w1_id,
            WorkerSyncRequest {
                edge_ack_generation: Some(route_gen),
                ..Default::default()
            },
        )
        .unwrap();
    store
        .stacks_worker_sync(
            &w2_id,
            WorkerSyncRequest {
                heartbeat: Some(WorkerHeartbeat {
                    machine_id: w2_id.clone(),
                    healthy: true,
                    arch: "amd64".to_owned(),
                    labels: BTreeMap::new(),
                    cpu_millicores_total: 4000,
                    memory_mib_total: 8192,
                    gpus: Vec::new(),
                    lease_ttl_ms: Some(60_000),
                    edge_proxy: false,
                }),
                edge_ack_generation: Some(0),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        store.stacks_routes().acked_generation,
        route_gen,
        "demoted edge sending stale ack must not block remaining edge cutover"
    );

    // Delayed ack-only sync (heartbeat: None) from demoted w2 must NOT re-enter the edge quorum
    // or stall w1's next route cutover.
    store
        .stacks_worker_sync(
            &w2_id,
            WorkerSyncRequest {
                edge_ack_generation: Some(route_gen),
                ..Default::default()
            },
        )
        .unwrap();
    let routed_v2_mid = routed_compose.replace("nginx:1.27", "nginx:1.27.4");
    let (st, dep_mid_body) = call_http(
        &store,
        "POST",
        "/api/v1/stacks",
        &[("Authorization", &auth_admin)],
        Some(&json!({ "compose_yaml": routed_v2_mid })),
    );
    assert_eq!(st, 200, "{dep_mid_body}");
    let dep_mid: StackDeployResponse = serde_json::from_str(&dep_mid_body).unwrap();
    let t_mid = dep_mid
        .tasks
        .iter()
        .find(|t| t.revision == 2)
        .expect("rev 2 task");
    store
        .stacks_worker_sync(
            &t_mid.machine_id,
            WorkerSyncRequest {
                observations: vec![TaskObservation {
                    task_id: t_mid.task_id.clone(),
                    attempt_id: t_mid.attempt_id.clone(),
                    generation: t_mid.generation,
                    container_id: Some("c-v4-mid".to_owned()),
                    mesh_ip: Some(store.get_machine(&t_mid.machine_id).unwrap().mesh_ip),
                    state: TaskState::Running,
                    health: HealthState::Healthy,
                    exit_code: None,
                    oom_killed: false,
                    error: None,
                    last_logs: Vec::new(),
                }],
                ..Default::default()
            },
        )
        .unwrap();
    let mid_gen = store.stacks_routes().generation;
    assert!(mid_gen > route_gen);
    // Only active edge w1 acks `mid_gen`; demoted w2's earlier delayed ack must not hold back cutover.
    store
        .stacks_worker_sync(
            &w1_id,
            WorkerSyncRequest {
                edge_ack_generation: Some(mid_gen),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        store.stacks_routes().acked_generation,
        mid_gen,
        "delayed ack-only sync from demoted w2 must never re-enter quorum and block w1"
    );
    // Worker finishes stopping rev 1 task so its host port is free for rev 3.
    store
        .stacks_worker_sync(
            &assigned_node,
            WorkerSyncRequest {
                observations: vec![TaskObservation {
                    task_id: t.task_id.clone(),
                    attempt_id: t.attempt_id.clone(),
                    generation: t.generation,
                    container_id: Some("c-v4-1".to_owned()),
                    mesh_ip: None,
                    state: TaskState::Stopped,
                    health: HealthState::Unknown,
                    exit_code: Some(0),
                    oom_killed: false,
                    error: None,
                    last_logs: Vec::new(),
                }],
                ..Default::default()
            },
        )
        .unwrap();

    // Demoting the ONLY remaining edge (w1) must keep subsequent route cutovers waiting safely,
    // and a subsequent ack-only sync (heartbeat: None) from demoted w1 must NOT advance cutover.
    store
        .stacks_worker_sync(
            &w1_id,
            WorkerSyncRequest {
                heartbeat: Some(WorkerHeartbeat {
                    machine_id: w1_id.clone(),
                    healthy: true,
                    arch: "amd64".to_owned(),
                    labels: BTreeMap::new(),
                    cpu_millicores_total: 4000,
                    memory_mib_total: 8192,
                    gpus: Vec::new(),
                    lease_ttl_ms: Some(60_000),
                    edge_proxy: false,
                }),
                ..Default::default()
            },
        )
        .unwrap();
    let routed_v3 = routed_compose.replace("nginx:1.27", "nginx:1.28");
    let (st, dep2_body) = call_http(
        &store,
        "POST",
        "/api/v1/stacks",
        &[("Authorization", &auth_admin)],
        Some(&json!({ "compose_yaml": routed_v3 })),
    );
    assert_eq!(st, 200, "{dep2_body}");
    let dep2: StackDeployResponse = serde_json::from_str(&dep2_body).unwrap();
    let t2 = dep2
        .tasks
        .iter()
        .find(|t| t.revision == 3)
        .expect("rev 3 task");
    let n2 = t2.machine_id.clone();
    store
        .stacks_worker_sync(
            &n2,
            WorkerSyncRequest {
                observations: vec![TaskObservation {
                    task_id: t2.task_id.clone(),
                    attempt_id: t2.attempt_id.clone(),
                    generation: t2.generation,
                    container_id: Some("c-v4-2".to_owned()),
                    mesh_ip: Some(store.get_machine(&n2).unwrap().mesh_ip),
                    state: TaskState::Running,
                    health: HealthState::Healthy,
                    exit_code: None,
                    oom_killed: false,
                    error: None,
                    last_logs: Vec::new(),
                }],
                ..Default::default()
            },
        )
        .unwrap();
    let routes_zero_edges = store.stacks_routes();
    assert!(routes_zero_edges.generation > mid_gen);
    assert_eq!(
        routes_zero_edges.acked_generation, mid_gen,
        "with zero active edge proxies, route cutover must wait safely"
    );
    // An ack-only sync from demoted w1 must be ignored when no active edges exist.
    store
        .stacks_worker_sync(
            &w1_id,
            WorkerSyncRequest {
                edge_ack_generation: Some(routes_zero_edges.generation),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        store.stacks_routes().acked_generation,
        mid_gen,
        "ack-only sync from a demoted edge must not advance cutover with zero active edges"
    );

    // 3. Revocation before first Stacks sync records a tombstone, and re-enrolling clears it.
    let (w3_id, _) = enroll_machine(&store, &tok_dev.token, "revoked-before-sync", false);
    store.revoke_machine(&w3_id, "admin").unwrap();
    let err = store
        .stacks_worker_sync(
            &w3_id,
            WorkerSyncRequest {
                heartbeat: Some(WorkerHeartbeat {
                    machine_id: w3_id.clone(),
                    healthy: true,
                    arch: "amd64".to_owned(),
                    labels: BTreeMap::new(),
                    cpu_millicores_total: 4000,
                    memory_mib_total: 8192,
                    gpus: Vec::new(),
                    lease_ttl_ms: Some(60_000),
                    edge_proxy: false,
                }),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert_eq!(err.0, 403);
    assert!(store.stacks_nodes().iter().all(|n| n.machine_id != w3_id));
    // Re-enrolling with a valid auto-approved token clears the tombstone cleanly.
    let _ = enroll_machine(&store, &tok_dev.token, "revoked-before-sync", false);
    assert!(
        store
            .stacks_worker_sync(
                &w3_id,
                WorkerSyncRequest {
                    heartbeat: Some(WorkerHeartbeat {
                        machine_id: w3_id.clone(),
                        healthy: true,
                        arch: "amd64".to_owned(),
                        labels: BTreeMap::new(),
                        cpu_millicores_total: 4000,
                        memory_mib_total: 8192,
                        gpus: Vec::new(),
                        lease_ttl_ms: Some(60_000),
                        edge_proxy: false,
                    }),
                    ..Default::default()
                },
            )
            .is_ok()
    );

    // 4. Forced SQLite audit persistence failure must roll back the Stacks mutation atomically
    //    and return HTTP 500 (never HTTP 200 with a silently dropped audit row).
    let db_path = dir.join("fleet-state.db");
    let raw_conn = rusqlite::Connection::open(&db_path).expect("open sqlite db");
    raw_conn
        .execute_batch(
            "CREATE TRIGGER fail_audit_insert BEFORE INSERT ON audit_events
             BEGIN SELECT RAISE(ABORT, 'forced audit write failure'); END;",
        )
        .unwrap();
    let put_err = store
        .stacks_put_secret("admin", "must_not_commit", b"secret-val")
        .unwrap_err();
    assert_eq!(put_err.0, 500, "audit failure must fail the API call");
    assert!(
        store
            .stacks_list_secrets(true)
            .iter()
            .all(|s| s.name != "must_not_commit"),
        "failed audit transaction must roll back the secret write"
    );
    raw_conn
        .execute_batch("DROP TRIGGER fail_audit_insert;")
        .unwrap();
    drop(raw_conn);
    drop(store);
    let reopened = FleetStore::open(cfg).expect("reopen").store;
    assert!(
        reopened
            .stacks_list_secrets(true)
            .iter()
            .all(|s| s.name != "must_not_commit"),
        "rolled-back secret must not exist after reopen"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Runs each task as an HTTP server on its routed port that answers `<image tag> <secret>`.
#[derive(Debug, Default)]
struct HttpTaskRuntime {
    /// Per container: the flag that ends its server, and the server thread.
    servers: Mutex<BTreeMap<String, HttpTask>>,
}

#[derive(Debug)]
struct HttpTask {
    stop: Arc<AtomicBool>,
    thread: std::thread::JoinHandle<()>,
}

impl TaskRuntime for HttpTaskRuntime {
    fn capacity(&self) -> HostCapacity {
        HostCapacity {
            healthy: true,
            arch: "amd64".to_owned(),
            cpu_millicores: 4000,
            memory_mib: 8192,
            gpus: Vec::new(),
        }
    }

    fn prepare(&self, _assignment: &Assignment) -> Result<(), String> {
        Ok(())
    }

    fn start(&self, launch: &TaskLaunch<'_>) -> Result<StartedTask, String> {
        let spec = &launch.assignment.spec;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, spec.domains[0].port))
            .map_err(|e| e.to_string())?;
        listener.set_nonblocking(true).unwrap();
        let secret = launch.secrets_dir.unwrap().join("db_password");
        let body = format!(
            "{} {}",
            spec.image.rsplit(':').next().unwrap(),
            std::fs::read_to_string(secret).unwrap()
        );
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            while !stopped.load(Ordering::SeqCst) {
                let Ok((mut stream, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(1));
                    continue;
                };
                stream.set_nonblocking(false).unwrap();
                let mut raw = Vec::new();
                let mut buf = [0u8; 1024];
                while !raw.ends_with(b"\r\n\r\n") {
                    match stream.read(&mut buf) {
                        Ok(n) if n > 0 => raw.extend_from_slice(&buf[..n]),
                        _ => break,
                    }
                }
                let _ = stream.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
            }
        });
        let container_id = format!("http-{}", launch.assignment.attempt_id);
        self.servers
            .lock()
            .unwrap()
            .insert(container_id.clone(), HttpTask { stop, thread });
        Ok(StartedTask {
            container_id,
            mesh_ip: None,
        })
    }

    fn status(&self, id: &str) -> TaskStatus {
        match self.servers.lock().unwrap().get(id) {
            Some(task) if !task.thread.is_finished() => TaskStatus::Running,
            _ => TaskStatus::Exited {
                code: 0,
                oom_killed: false,
            },
        }
    }

    fn terminate(&self, id: &str) {
        self.servers.lock().unwrap()[id]
            .stop
            .store(true, Ordering::SeqCst);
    }

    fn kill(&self, id: &str) {
        self.terminate(id);
    }

    fn logs(&self, _id: &str, _max: usize) -> Vec<String> {
        Vec::new()
    }

    fn remove(&self, id: &str) {
        self.servers.lock().unwrap().remove(id);
    }
}

fn free_port_pair() -> (u16, u16) {
    // Keep both listeners bound simultaneously so the OS can never hand out the same port twice.
    let l1 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let l2 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    (
        l1.local_addr().unwrap().port(),
        l2.local_addr().unwrap().port(),
    )
}

/// One request through the proxy: status code and body.
fn edge_get(edge: SocketAddr, host: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(edge).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(stream, "GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let (head, body) = raw.split_once("\r\n\r\n").expect("complete response");
    (head[9..12].parse().unwrap(), body.to_owned())
}

#[test]
fn worker_and_edge_serve_deploy_rolling_update_rollback_and_revocation_end_to_end() {
    const HOST: &str = "shop.example.com";
    let dir = temp_data_dir("worker-edge");
    let startup = FleetStore::open(FleetStoreConfig {
        data_dir: dir.clone(),
        fleet_name: "prod-fleet".to_owned(),
        controller_url: "https://127.0.0.1:8443".to_owned(),
        extra_sans: vec!["127.0.0.1".to_owned()],
        admin_token_override: Some("kfa_test_admin_token_001".to_owned()),
        releases_dir: None,
        database_url: None,
        oidc: None,
    })
    .expect("open FleetStore");
    let store = startup.store;
    let auth_admin = format!("Bearer {}", startup.admin_token);
    let tok = store
        .create_token(
            CreateTokenRequest {
                label: "workers".to_owned(),
                labels: BTreeMap::new(),
                ttl_secs: 3600,
                max_uses: 1,
                auto_approve: false,
            },
            "admin",
        )
        .expect("create join token");
    let (machine_id, machine_token) = enroll_machine(&store, &tok.token, "node-1", true);
    let fleet_mesh_ip = store.get_machine(&machine_id).unwrap().mesh_ip;

    let secrets_root = dir.join("run-secrets");
    let worker = StacksWorker::new(
        WorkerConfig {
            machine_id: machine_id.clone(),
            secrets_root: secrets_root.clone(),
            require_tmpfs: false,
            journal: Some(dir.join("active.json")),
            lease_ttl: Duration::from_secs(60),
            poll_interval: Duration::from_millis(5),
        },
        Arc::new(HttpTaskRuntime::default()),
    );
    let edge = Arc::new(
        EdgeProxy::start_with_limits(
            (Ipv4Addr::LOCALHOST, 0).into(),
            kiri_initd::edge_proxy::EdgeLimits {
                allow_loopback_backends: true,
                ..Default::default()
            },
        )
        .unwrap(),
    );
    worker.set_mesh_ip(Some(fleet_mesh_ip.parse().unwrap()));
    worker.set_edge(Some(Arc::clone(&edge)));

    let sync = || {
        worker.sync_once(|req| {
            let (st, body) = call_http(
                &store,
                "POST",
                "/v1/stacks/worker/sync",
                &[
                    ("Authorization", &format!("Bearer {machine_token}")),
                    ("X-Kiri-Machine-Id", &machine_id),
                ],
                Some(&serde_json::to_value(req).unwrap()),
            );
            if st != 200 {
                return Err(format!("HTTP {st}: {body}"));
            }
            let mut resp: kiri_initd::stacks_worker::WorkerSyncResponse =
                serde_json::from_str(&body).unwrap();
            // Verify kiri-fleetd publishes only the machine's authoritative Fleet mesh IP,
            // then remap to loopback solely for the local macOS in-process EdgeProxy socket.
            if let Some(table) = resp.route_table.as_mut() {
                for r in &mut table.routes {
                    for b in &mut r.backends {
                        assert_eq!(b.address, fleet_mesh_ip);
                        b.address = Ipv4Addr::LOCALHOST.to_string();
                    }
                }
            }
            Ok(resp)
        })
    };
    let admin = |method: &str, path: &str, body: Value| {
        let (st, resp) = call_http(
            &store,
            method,
            path,
            &[("Authorization", &auth_admin)],
            Some(&body),
        );
        assert_eq!(st, 200, "{method} {path}: {resp}");
    };
    // Syncs like the fleet loop does until `revision` is steady and only its task is left.
    let converge = |revision: u64| {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            sync().unwrap();
            let (_, body) = call_http(
                &store,
                "GET",
                "/api/v1/stacks/shop",
                &[("Authorization", &auth_admin)],
                None,
            );
            let detail: StackDetailResponse = serde_json::from_str(&body).unwrap();
            let secret_dirs = std::fs::read_dir(&secrets_root).map_or(0, |d| d.count());
            if detail.stack.status == RolloutStatus::Steady
                && detail.stack.active_revision == revision
                && secret_dirs == 1
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "revision {revision} did not converge: {body}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let routes = store.stacks_routes();
        assert_eq!(routes.generation, routes.acked_generation);
        assert_eq!(edge.acked_generation(), Some(routes.generation));
        routes.generation
    };
    // Revisions use different ports because both run on one host during the update.
    let compose = |tag: &str, port: u16| {
        json!({ "compose_yaml": format!(
            r#"
name: shop
secrets:
  db_password:
    external: true
services:
  web:
    image: ghcr.io/acme/shop:{tag}
    secrets:
      - db_password
    x-kiri:
      domains:
        - host: {HOST}
          port: {port}
"#
        ) })
    };
    let (port_v1, port_v2) = free_port_pair();

    // Deploy: dispatch, running, routes, acknowledgement, steady.
    admin(
        "PUT",
        "/api/v1/secrets/db_password",
        json!({ "value": "first-password" }),
    );
    sync().unwrap();
    assert_eq!(edge_get(edge.local_addr(), HOST).0, 404, "not deployed yet");
    admin("POST", "/api/v1/stacks", compose("v1", port_v1));
    let gen_v1 = converge(1);
    let v1 = (200, "v1 first-password".to_owned());
    assert_eq!(edge_get(edge.local_addr(), HOST), v1);
    assert_eq!(edge_get(edge.local_addr(), "other.example.com").0, 404);

    // Traffic that runs through both cutovers and must never see an error.
    let done = Arc::new(AtomicBool::new(false));
    let traffic = {
        let (done, addr) = (Arc::clone(&done), edge.local_addr());
        std::thread::spawn(move || {
            let mut seen: Vec<String> = Vec::new();
            while !done.load(Ordering::SeqCst) {
                let (code, body) = edge_get(addr, HOST);
                assert_eq!(code, 200, "request failed during a cutover: {body}");
                if seen.last() != Some(&body) {
                    seen.push(body);
                }
            }
            seen
        })
    };

    // Rolling update to revision 2 with a rotated secret.
    admin(
        "PUT",
        "/api/v1/secrets/db_password",
        json!({ "value": "second-password" }),
    );
    admin("POST", "/api/v1/stacks", compose("v2", port_v2));
    let gen_v2 = converge(2);
    assert!(gen_v2 > gen_v1);
    let v2 = (200, "v2 second-password".to_owned());
    assert_eq!(edge_get(edge.local_addr(), HOST), v2);
    assert!(TcpStream::connect((Ipv4Addr::LOCALHOST, port_v1)).is_err());

    // Rollback brings back the image, the port and the secret version of revision 1.
    admin(
        "POST",
        "/api/v1/stacks/shop/rollback",
        json!({ "target_revision": 1 }),
    );
    assert!(converge(3) > gen_v2);
    assert_eq!(edge_get(edge.local_addr(), HOST), v1);
    done.store(true, Ordering::SeqCst);
    assert_eq!(
        traffic.join().unwrap(),
        [v1.1.as_str(), v2.1.as_str(), v1.1.as_str()],
        "each cutover happens once and in one direction"
    );

    // Single-node rolling update on the EXACT SAME port (default start-first) must drain the
    // old task first so it never collides with "Address already in use".
    admin("POST", "/api/v1/stacks", compose("v3-same-port", port_v1));
    let gen_v4 = converge(4);
    assert!(gen_v4 > gen_v2);
    assert_eq!(
        edge_get(edge.local_addr(), HOST),
        (200, "v3-same-port second-password".to_owned())
    );

    // Spoofed/malformed observation mesh_ip values from a compromised worker must never enter
    // PublishedRouteTable.
    let detail_v4: StackDetailResponse = {
        let (_, body) = call_http(
            &store,
            "GET",
            "/api/v1/stacks/shop",
            &[("Authorization", &auth_admin)],
            None,
        );
        serde_json::from_str(&body).unwrap()
    };
    let active_task = detail_v4
        .tasks
        .iter()
        .find(|t| t.revision == 4 && t.state == TaskState::Running)
        .expect("active v4 task");
    for bad_ip in [
        "169.254.169.254",
        "127.0.0.1",
        "::ffff:127.0.0.1",
        "0.0.0.0",
        "evil.invalid",
        "100.88.0.250",
    ] {
        let (st, _) = call_http(
            &store,
            "POST",
            "/v1/stacks/worker/sync",
            &[
                ("Authorization", &format!("Bearer {machine_token}")),
                ("X-Kiri-Machine-Id", &machine_id),
            ],
            Some(
                &serde_json::to_value(WorkerSyncRequest {
                    observations: vec![TaskObservation {
                        task_id: active_task.task_id.clone(),
                        attempt_id: active_task.attempt_id.clone(),
                        generation: active_task.generation,
                        container_id: Some("ctr-spoof".to_owned()),
                        mesh_ip: Some(bad_ip.to_owned()),
                        state: TaskState::Running,
                        health: HealthState::Healthy,
                        exit_code: None,
                        oom_killed: false,
                        error: None,
                        last_logs: Vec::new(),
                    }],
                    ..Default::default()
                })
                .unwrap(),
            ),
        );
        assert_eq!(st, 200);
        let routes = store.stacks_routes();
        for r in &routes.routes {
            for b in &r.backends {
                assert_eq!(
                    b.address, fleet_mesh_ip,
                    "spoofed mesh_ip {bad_ip:?} leaked into route table: {routes:?}"
                );
            }
        }
    }

    // A revoked machine gets no answer any more, and drops everything it had.
    store.revoke_machine(&machine_id, "admin").unwrap();
    let refused = sync().unwrap_err();
    assert!(refused.contains("HTTP 40"), "{refused}");
    worker.revoke(Duration::from_secs(5));
    assert_eq!(edge_get(edge.local_addr(), HOST).0, 404);
    assert!(TcpStream::connect((Ipv4Addr::LOCALHOST, port_v1)).is_err());
    assert_eq!(std::fs::read_dir(&secrets_root).unwrap().count(), 0);
    let _ = std::fs::remove_dir_all(&dir);
}
