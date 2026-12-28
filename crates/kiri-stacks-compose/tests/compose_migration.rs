use std::collections::BTreeMap;

use kiri_stacks_compose::{
    ComposeError, DiagnosticSeverity, TranslateOptions, analyze_migration, parse_dotenv,
    render_compose_yaml, translate_compose,
};
use kiri_stacks_proto::{
    ConcurrencyPolicy, DomainSpec, FailureAction, GpuVendor, HealthProbe, SpreadStrategy, TlsMode,
    UpdateOrder,
};

#[test]
fn translates_full_compose_and_swarm_stack_with_x_kiri_and_roundtrips() {
    let dotenv = r#"
# App environment
export APP_TAG=2.4.1
API_HOST=api.example.com
DB_NODE="worker-db-1"
LITERAL_PRICE='$99'
"#;
    let env = parse_dotenv(dotenv).unwrap();

    let yaml = r#"
name: billing
version: "3.9"

x-common: &common
  logging:
    driver: json-file
  restart: unless-stopped

services:
  api:
    <<: *common
    image: ghcr.io/acme/billing-api:${APP_TAG:?tag required}
    platform: linux/amd64
    entrypoint: ["/usr/local/bin/api"]
    command: "serve --port 8080 --banner 'hello world'"
    environment:
      LOG_LEVEL: info
      PRICE: ${LITERAL_PRICE}
      ESCAPED_DOLLAR: "$$KEEP_ME"
      DEFAULTED: "${UNSET_VAR:-fallback-val}"
    expose:
      - "8080"
    secrets:
      - stripe_key
    labels:
      com.acme.team: billing
    stop_grace_period: 25s
    deploy:
      replicas: 3
      resources:
        reservations:
          cpus: "0.75"
          memory: 512Mi
      placement:
        constraints:
          - node.labels.tier == web
        preferences:
          - spread: node.labels.zone
      update_config:
        order: start-first
        parallelism: 1
        monitor: 45s
        failure_action: rollback
    x-kiri:
      domains:
        - host: ${API_HOST}
          port: 8080
          tls: auto
          proxy_protocol: true
      scale:
        min: 2
        max: 10
      healthcheck:
        http:
          path: /healthz
          port: 8080
        interval: 5s
        timeout: 2s
        retries: 3
        start_period: 10s

  db:
    image: postgres:16-alpine
    volumes:
      - pgdata:/var/lib/postgresql/data
    secrets:
      - db_password
    healthcheck:
      test: ["CMD", "pg_isready", "-U", "postgres"]
      interval: 10s
      timeout: 3s
      retries: 5
    deploy:
      replicas: 1
      placement:
        constraints:
          - node.hostname == ${DB_NODE}

  worker-gpu:
    image: ghcr.io/acme/embedder:1.0
    deploy:
      replicas: 1
      resources:
        reservations:
          cpus: "2"
          memory: 4G
          devices:
            - driver: nvidia
              count: 1
              capabilities: [gpu]
    x-kiri:
      gpu:
        vendor: nvidia
        model: RTX 4090
        min_vram_mib: 24576
        count: 1

  nightly-backup:
    image: ghcr.io/acme/backup:1.0
    x-kiri:
      schedule:
        cron: "0 3 * * *"
        concurrency: replace

volumes:
  pgdata: {}

secrets:
  stripe_key:
    external: true
  db_password:
    external: true
"#;

    let res = translate_compose(
        yaml,
        &TranslateOptions {
            stack_name: None,
            env,
        },
    )
    .expect("valid compose should translate cleanly");

    assert_eq!(res.spec.name, "billing");
    assert_eq!(res.spec.services.len(), 4);

    let api = &res.spec.services["api"];
    assert_eq!(api.image, "ghcr.io/acme/billing-api:2.4.1");
    assert_eq!(api.arch.as_deref(), Some("amd64"));
    assert_eq!(api.entrypoint, vec!["/usr/local/bin/api"]);
    assert_eq!(
        api.command,
        vec!["serve", "--port", "8080", "--banner", "hello world"]
    );
    assert_eq!(api.env["PRICE"], "$99");
    assert_eq!(api.env["ESCAPED_DOLLAR"], "$KEEP_ME");
    assert_eq!(api.env["DEFAULTED"], "fallback-val");
    assert_eq!(api.replicas, 3);
    assert_eq!(api.resources.cpu_millicores, Some(750));
    assert_eq!(api.resources.memory_mib, Some(512));
    assert_eq!(api.update.monitor_secs, 45);
    assert_eq!(api.update.drain_timeout_secs, 25);
    assert_eq!(
        api.placement.spread,
        Some(SpreadStrategy::Label {
            key: "zone".to_owned()
        })
    );
    assert_eq!(
        api.domains,
        vec![DomainSpec {
            host: "api.example.com".to_owned(),
            port: 8080,
            tls: TlsMode::Auto,
            proxy_protocol: true,
        }]
    );
    assert_eq!(
        api.healthcheck.as_ref().unwrap().probe,
        HealthProbe::Http {
            path: "/healthz".to_owned(),
            port: 8080,
        }
    );

    let db = &res.spec.services["db"];
    assert_eq!(db.placement.node.as_deref(), Some("worker-db-1"));
    assert_eq!(db.update.order, UpdateOrder::StopFirst);
    assert_eq!(
        db.healthcheck.as_ref().unwrap().probe,
        HealthProbe::Exec {
            command: vec![
                "pg_isready".to_owned(),
                "-U".to_owned(),
                "postgres".to_owned()
            ]
        }
    );

    let gpu = res.spec.services["worker-gpu"].gpu.as_ref().unwrap();
    assert_eq!(gpu.vendor, GpuVendor::Nvidia);
    assert_eq!(gpu.model.as_deref(), Some("RTX 4090"));
    assert_eq!(gpu.min_vram_mib, Some(24_576));
    assert_eq!(gpu.count, 1);

    let backup = res.spec.services["nightly-backup"]
        .schedule
        .as_ref()
        .unwrap();
    assert_eq!(backup.cron, "0 3 * * *");
    assert_eq!(backup.concurrency, ConcurrencyPolicy::Replace);

    // Lossless round-trip: render_compose_yaml -> translate_compose == original StackSpec.
    let rendered = render_compose_yaml(&res.spec);
    let roundtripped = translate_compose(
        &rendered,
        &TranslateOptions {
            stack_name: None,
            env: BTreeMap::from([("KEEP_ME".to_owned(), "SHOULD_NOT_EXPAND".to_owned())]),
        },
    )
    .expect("rendered compose YAML must round-trip cleanly");
    assert_eq!(roundtripped.spec, res.spec);
}

#[test]
fn migration_analyzer_collects_all_unsupported_features_and_secret_candidates() {
    let yaml = r#"
name: legacy_app
services:
  web:
    build: .
    image: nginx:1.27
    privileged: true
    network_mode: host
    ports:
      - "8080:80"
    volumes:
      - ./html:/usr/share/nginx/html:ro
    environment:
      - POSTGRES_PASSWORD=super-secret-value
      - DATABASE_URL=postgres://admin:p4ssw0rd@db:5432/app
      - LOG_LEVEL=debug
    devices:
      - /dev/nvidia0:/dev/nvidia0
  db:
    image: postgres:16
    deploy:
      mode: global
      update_config:
        failure_action: continue
"#;

    let report = analyze_migration(yaml, &TranslateOptions::default());
    assert!(!report.is_deployable());
    assert!(report.spec.is_none());

    let codes: Vec<&str> = report.diagnostics.iter().map(|d| d.code.as_str()).collect();
    for expected in [
        "unsupported_build",
        "unsupported_privileged",
        "unsupported_host_namespace",
        "bind_mount_unsupported",
        "unsupported_raw_devices",
        "unsupported_global_mode",
        "unsupported_failure_action",
        "host_port_converted_to_expose",
        "plaintext_secret_env",
        "stack_name_normalized",
    ] {
        assert!(
            codes.contains(&expected),
            "expected diagnostic code {expected:?} in {codes:?}"
        );
    }

    assert_eq!(report.secret_candidates.len(), 2);
    assert_eq!(report.secret_candidates[0].env_key, "POSTGRES_PASSWORD");
    assert_eq!(
        report.secret_candidates[0].suggested_secret,
        "postgres_password"
    );
    assert_eq!(report.secret_candidates[1].env_key, "DATABASE_URL");

    // Strict `translate_compose` must reject with Unsupported containing all blocking diagnostics.
    let err = translate_compose(yaml, &TranslateOptions::default()).unwrap_err();
    match err {
        ComposeError::Unsupported { diagnostics } => {
            assert!(diagnostics.len() >= 7);
            assert!(
                diagnostics
                    .iter()
                    .all(|d| d.severity == DiagnosticSeverity::Error)
            );
        }
        other => panic!("expected Unsupported, got {other:?}"),
    }
}

#[test]
fn rejects_yaml_alias_bomb_depth_bomb_duplicate_keys_and_env_injection() {
    // 1. Billion-laughs alias bomb must abort fast with LimitExceeded.
    let mut bomb = String::from("x-a: &a [1, 2, 3, 4]\n");
    let mut prev = "a".to_owned();
    for i in 0..16 {
        let cur = format!("b{i}");
        bomb.push_str(&format!(
            "x-{cur}: &{cur} [*{prev}, *{prev}, *{prev}, *{prev}]\n"
        ));
        prev = cur;
    }
    bomb.push_str("name: bomb\nservices:\n  web:\n    image: nginx:1.27\n");
    let err = translate_compose(&bomb, &TranslateOptions::default()).unwrap_err();
    assert!(
        matches!(err, ComposeError::LimitExceeded(_)),
        "expected LimitExceeded on alias bomb, got {err:?}"
    );

    // 2. Alias-chained depth bomb must abort with LimitExceeded.
    let mut depth_bomb = String::from("x-d0: &d0 [1]\n");
    for i in 1..=36 {
        depth_bomb.push_str(&format!("x-d{i}: &d{i} [*d{}]\n", i - 1));
    }
    depth_bomb.push_str("name: dbomb\nservices:\n  web:\n    image: nginx:1.27\n");
    let err = translate_compose(&depth_bomb, &TranslateOptions::default()).unwrap_err();
    assert!(
        matches!(err, ComposeError::LimitExceeded(_)),
        "expected LimitExceeded on depth bomb, got {err:?}"
    );

    // 3. Duplicate mapping keys must be rejected (prevents YAML smuggling).
    let dup = r#"
name: dup
services:
  web:
    image: nginx:1.27
    image: evil/backdoor:latest
"#;
    let err = translate_compose(dup, &TranslateOptions::default()).unwrap_err();
    assert!(matches!(err, ComposeError::Yaml(_)));

    // 4. Single-pass interpolation never double-expands values fetched from env.
    let env = BTreeMap::from([
        ("USER_INPUT".to_owned(), "${TOP_SECRET}".to_owned()),
        ("TOP_SECRET".to_owned(), "LEAKED_CREDENTIAL".to_owned()),
    ]);
    let yaml = r#"
name: safe
services:
  web:
    image: nginx:1.27
    environment:
      GREETING: "${USER_INPUT}"
"#;
    let res = translate_compose(
        yaml,
        &TranslateOptions {
            stack_name: None,
            env,
        },
    )
    .unwrap();
    assert_eq!(res.spec.services["web"].env["GREETING"], "${TOP_SECRET}");
}

#[test]
fn rejects_gpu_count_all_device_ids_and_unpinned_writable_volume_with_hints() {
    let gpu_all = r#"
name: ai
services:
  vllm:
    image: vllm/vllm-openai:v0.6.0
    deploy:
      resources:
        reservations:
          devices:
            - driver: nvidia
              count: all
              capabilities: [gpu]
"#;
    let err = translate_compose(gpu_all, &TranslateOptions::default()).unwrap_err();
    match err {
        ComposeError::Unsupported { diagnostics } => {
            assert!(
                diagnostics
                    .iter()
                    .any(|d| d.code == "gpu_count_all_unsupported")
            );
        }
        other => panic!("expected Unsupported, got {other:?}"),
    }

    let unpinned_db = r#"
name: app
services:
  db:
    image: postgres:16
    volumes:
      - pg:/var/lib/postgresql/data
volumes:
  pg: {}
"#;
    let report = analyze_migration(unpinned_db, &TranslateOptions::default());
    assert!(!report.is_deployable());
    let val_err = report
        .diagnostics
        .iter()
        .find(|d| d.code == "phase1_invariant_violation")
        .expect("should report Phase 1 node pin requirement");
    assert!(val_err.hint.as_deref().unwrap().contains("node.hostname"));
}

#[test]
fn parses_dotenv_edge_cases_and_interpolation_operators() {
    let raw = r#"
# Comment
EMPTY=
PLAIN=hello world # trailing comment
HASH_IN_VAL=foo#bar
SINGLE='keeps $VAR and \n literally'
DOUBLE="line1\nline2\t\"quoted\" \$raw"
export EXPORTED=yes
"#;
    let env = parse_dotenv(raw).unwrap();
    assert_eq!(env["EMPTY"], "");
    assert_eq!(env["PLAIN"], "hello world");
    assert_eq!(env["HASH_IN_VAL"], "foo#bar");
    assert_eq!(env["SINGLE"], "keeps $VAR and \\n literally");
    assert_eq!(env["DOUBLE"], "line1\nline2\t\"quoted\" $raw");
    assert_eq!(env["EXPORTED"], "yes");

    let yaml = r#"
name: interp
services:
  web:
    image: nginx:1.27
    environment:
      A: "${EMPTY:-def1}"
      B: "${EMPTY-def2}"
      C: "${EXPORTED:+alt1}"
      D: "${EMPTY:+alt2}"
      E: "${EMPTY+alt3}"
      F: "${MISSING:-${EXPORTED}}"
"#;
    let res = translate_compose(
        yaml,
        &TranslateOptions {
            stack_name: None,
            env,
        },
    )
    .unwrap();
    let e = &res.spec.services["web"].env;
    assert_eq!(e["A"], "def1");
    assert_eq!(e["B"], "");
    assert_eq!(e["C"], "alt1");
    assert_eq!(e["D"], "");
    assert_eq!(e["E"], "alt3");
    assert_eq!(e["F"], "yes");

    // Required `:?` fails cleanly when empty.
    let missing_yaml = r#"
name: interp
services:
  web:
    image: nginx:${EMPTY:?must set tag}
"#;
    let err = translate_compose(
        missing_yaml,
        &TranslateOptions {
            stack_name: None,
            env: BTreeMap::from([("EMPTY".to_owned(), String::new())]),
        },
    )
    .unwrap_err();
    assert!(matches!(err, ComposeError::MissingVariable { .. }));
}

#[test]
fn parses_update_pause_and_short_domains_and_secret_file_warning() {
    let yaml = r#"
name: web
services:
  app:
    image: ghcr.io/acme/web:1.0
    secrets:
      - jwt_key
    deploy:
      update_config:
        order: stop-first
        parallelism: 2
        monitor: 0s
        failure_action: pause
    x-kiri:
      domains:
        - "app.example.com:3000"
      spread: node
secrets:
  jwt_key:
    file: ./secrets/jwt.pem
"#;
    let res = translate_compose(yaml, &TranslateOptions::default()).unwrap();
    let app = &res.spec.services["app"];
    assert_eq!(app.update.order, UpdateOrder::StopFirst);
    assert_eq!(app.update.parallelism, 2);
    assert_eq!(app.update.monitor_secs, 0);
    assert_eq!(app.update.failure_action, FailureAction::Pause);
    assert_eq!(app.placement.spread, Some(SpreadStrategy::Node));
    assert_eq!(app.domains[0].host, "app.example.com");
    assert_eq!(app.domains[0].port, 3000);
    assert!(
        res.diagnostics
            .iter()
            .any(|d| d.code == "secret_file_upload_required")
    );

    let rendered = render_compose_yaml(&res.spec);
    let rt = translate_compose(&rendered, &TranslateOptions::default()).unwrap();
    assert_eq!(rt.spec, res.spec);
}
