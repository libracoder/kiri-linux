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
            ..TranslateOptions::default()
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
            ..TranslateOptions::default()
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
            ..TranslateOptions::default()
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
            ..TranslateOptions::default()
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
            ..TranslateOptions::default()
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

#[test]
fn v2_dos_defenses_block_sequence_overflow_and_large_scalar_alias_bomb() {
    // 1. Deeply nested block sequences must return Err(LimitExceeded) without overflowing even a
    //    small 512 KiB thread stack.
    let handle = std::thread::Builder::new()
        .stack_size(512 * 1024)
        .spawn(|| {
            let seq_bomb = "- ".repeat(100_000);
            let err = translate_compose(&seq_bomb, &TranslateOptions::default()).unwrap_err();
            assert!(
                matches!(err, ComposeError::LimitExceeded(_)),
                "expected LimitExceeded on 100k `- `, got {err:?}"
            );

            let anchor_seq_bomb = "- &a ".repeat(10_000);
            let err =
                translate_compose(&anchor_seq_bomb, &TranslateOptions::default()).unwrap_err();
            assert!(
                matches!(err, ComposeError::LimitExceeded(_)),
                "expected LimitExceeded on anchor-interleaved `- &a `, got {err:?}"
            );

            let key_bomb = "? ".repeat(10_000);
            let err = translate_compose(&key_bomb, &TranslateOptions::default()).unwrap_err();
            assert!(
                matches!(err, ComposeError::LimitExceeded(_)),
                "expected LimitExceeded on 10k `? `, got {err:?}"
            );

            // Apostrophe in plain scalar must not blind the nesting pre-check.
            let apostrophe_bypass = format!("x-a: don't\nx-b:\n{}", "- ".repeat(10_000));
            let err =
                translate_compose(&apostrophe_bypass, &TranslateOptions::default()).unwrap_err();
            assert!(
                matches!(err, ComposeError::LimitExceeded(_)),
                "expected LimitExceeded after apostrophe plain scalar, got {err:?}"
            );
        })
        .expect("spawn bounded stack thread");
    handle
        .join()
        .expect("nested block sequences must never overflow the stack");

    // 2. Alias-to-large-scalar bomb (small YAML expanding to > 4 MiB) must be rejected fast.
    let big = "A".repeat(32 * 1024);
    let mut scalar_bomb = format!(
        "name: bomb\nx-big: &b \"{big}\"\nservices:\n  web:\n    image: nginx:1.27\n    environment:\n"
    );
    for i in 0..200 {
        scalar_bomb.push_str(&format!("      K{i}: *b\n"));
    }
    let err = translate_compose(&scalar_bomb, &TranslateOptions::default()).unwrap_err();
    assert!(
        matches!(err, ComposeError::LimitExceeded(_)),
        "expected LimitExceeded on alias-to-large-scalar bomb, got {err:?}"
    );

    // 3. Cumulative interpolation output bomb (> 4 MiB across many env keys) must be rejected.
    let mut interp_bomb =
        String::from("name: ibomb\nservices:\n  web:\n    image: nginx:1.27\n    environment:\n");
    for i in 0..100 {
        interp_bomb.push_str(&format!("      K{i}: \"${{BIG}}\"\n"));
    }
    let env = BTreeMap::from([("BIG".to_owned(), "X".repeat(60 * 1024))]);
    let err = translate_compose(
        &interp_bomb,
        &TranslateOptions {
            stack_name: None,
            env,
            ..TranslateOptions::default()
        },
    )
    .unwrap_err();
    assert!(
        matches!(err, ComposeError::LimitExceeded(_)),
        "expected LimitExceeded on cumulative interpolation bomb, got {err:?}"
    );

    // 4. `.env` self-expansion bomb must also hit the 4 MiB cumulative budget.
    let mut dotenv_bomb = format!("BIG={}\n", "Z".repeat(60 * 1024));
    for i in 0..80 {
        dotenv_bomb.push_str(&format!("V{i}=${{BIG}}\n"));
    }
    let err = parse_dotenv(&dotenv_bomb).unwrap_err();
    assert!(
        matches!(err, ComposeError::LimitExceeded(_)),
        "expected LimitExceeded on .env expansion bomb, got {err:?}"
    );

    // 5. Valid Compose file with a block scalar containing apostrophes and 40 `[` characters
    //    must NOT trip the nesting pre-check.
    let block_scalar_yaml = format!(
        "name: ok\nservices:\n  web:\n    image: nginx:1.27\n    environment:\n      SCRIPT: |\n        echo \"don't worry\"\n        echo '{}'\n",
        "[".repeat(40)
    );
    let res = translate_compose(&block_scalar_yaml, &TranslateOptions::default())
        .expect("block scalar content must not trigger nesting false positive");
    assert!(res.spec.services["web"].env["SCRIPT"].contains("don't worry"));
}

#[test]
fn v2_yaml_fidelity_quoted_merge_key_leading_zeros_and_bom() {
    // 1. UTF-8 BOM in .env + multiline single/double-quoted values + self-expansion.
    let dotenv = "\u{feff}BASE=hello\nEXPANDED=\"$BASE world\"\nMULTI_SINGLE='line1\nit\\'s line2'\nMULTI_DOUBLE=\"a\\nb\n$BASE\"\n";
    let env = parse_dotenv(dotenv).expect("dotenv with BOM and multiline quotes should parse");
    assert_eq!(env["EXPANDED"], "hello world");
    assert_eq!(env["MULTI_SINGLE"], "line1\nit's line2");
    assert_eq!(env["MULTI_DOUBLE"], "a\nb\nhello");

    // 2. UTF-8 BOM in YAML, quoted "<<" literal key, and leading-zero integer preservation.
    let yaml = "\u{feff}name: fidelity\nservices:\n  web:\n    image: nginx:1.27\n    environment:\n      \"<<\": literal-merge-val\n      UMASK: 0755\n      ZIP: 01234\n      AGENT: 007\n    labels:\n      \"<<\": label-val\n      CODE: 0042\n";
    let res = translate_compose(yaml, &TranslateOptions::default())
        .expect("BOM, quoted <<, and leading-zero ints should translate cleanly");
    let web = &res.spec.services["web"];
    assert_eq!(web.env["<<"], "literal-merge-val");
    assert_eq!(web.env["UMASK"], "0755");
    assert_eq!(web.env["ZIP"], "01234");
    assert_eq!(web.env["AGENT"], "007");
    assert_eq!(web.labels["<<"], "label-val");
    assert_eq!(web.labels["CODE"], "0042");

    // Round-trip preserves quoted "<<" and leading zeros.
    let rendered = render_compose_yaml(&res.spec);
    let rt = translate_compose(&rendered, &TranslateOptions::default()).unwrap();
    assert_eq!(rt.spec, res.spec);

    // 3. Duplicate unquoted merge keys in one mapping must be rejected.
    let dup_merge = r#"
name: dup-merge
x-a: &a { restart: always }
x-b: &b { restart: unless-stopped }
services:
  web:
    <<: *a
    <<: *b
    image: nginx:1.27
"#;
    let err = translate_compose(dup_merge, &TranslateOptions::default()).unwrap_err();
    assert!(matches!(err, ComposeError::Yaml(_)));
}

#[test]
fn v2_interpolation_braces_warnings_typed_fields_and_compose_defaults() {
    let env = BTreeMap::from([
        ("SET".to_owned(), "val".to_owned()),
        ("REPLICAS".to_owned(), "3".to_owned()),
        ("RO".to_owned(), "true".to_owned()),
        ("RETRIES".to_owned(), "4".to_owned()),
        ("PAR".to_owned(), "2".to_owned()),
        ("PROXY".to_owned(), "true".to_owned()),
        ("VRAM".to_owned(), "16384".to_owned()),
        ("MIN_S".to_owned(), "1".to_owned()),
        ("MAX_S".to_owned(), "5".to_owned()),
    ]);

    let yaml = r#"
name: interp-v2
services:
  api:
    image: nginx:1.27
    environment:
      ESC_UNSET: "${A:-$${B}}"
      ESC_SET: "${SET:-$${LITERAL}-suffix}"
      ESC_UNSET_SUFFIX: "${UNSET2:-$${LITERAL}-suffix}"
      WARN_ME: "${MISSING_NO_DEFAULT}"
    volumes:
      - type: volume
        source: assets
        target: /assets
        read_only: "${RO}"
    healthcheck:
      test: ["CMD", "true"]
      retries: "${RETRIES}"
      start_period: 0ms
    stop_grace_period: 1.5s
    deploy:
      replicas: "${REPLICAS}"
      resources:
        reservations:
          cpus: ".5"
          memory: 1.5G
      update_config:
        parallelism: "${PAR}"
        monitor: 0m
    x-kiri:
      domains:
        - host: api.example.com
          port: 8080
          proxy_protocol: "${PROXY}"
      scale:
        min: "${MIN_S}"
        max: "${MAX_S}"
      gpu:
        vendor: nvidia
        min_vram_mib: "${VRAM}"
volumes:
  assets: {}
"#;
    let res = translate_compose(
        yaml,
        &TranslateOptions {
            stack_name: None,
            env,
            ..TranslateOptions::default()
        },
    )
    .expect("typed interpolation and escaped braced defaults should translate cleanly");

    let api = &res.spec.services["api"];
    assert_eq!(api.env["ESC_UNSET"], "${B}");
    assert_eq!(api.env["ESC_SET"], "val");
    assert_eq!(api.env["ESC_UNSET_SUFFIX"], "${LITERAL}-suffix");
    assert_eq!(api.env["WARN_ME"], "");
    assert!(api.volumes[0].read_only);
    assert_eq!(api.replicas, 3);
    assert_eq!(api.resources.cpu_millicores, Some(500));
    assert_eq!(api.resources.memory_mib, Some(1536));
    assert_eq!(api.update.parallelism, 2);
    assert_eq!(api.update.monitor_secs, 0);
    assert_eq!(api.update.drain_timeout_secs, 2); // ceil(1.5s) = 2s
    assert!(api.domains[0].proxy_protocol);
    assert_eq!(api.gpu.as_ref().unwrap().min_vram_mib, Some(16_384));
    assert_eq!(api.scale.unwrap().min, 1);
    assert_eq!(api.scale.unwrap().max, 5);

    // Docker Compose healthcheck defaults: 30s interval, 30s timeout.
    let hc = api.healthcheck.as_ref().unwrap();
    assert_eq!(hc.interval_secs, 30);
    assert_eq!(hc.timeout_secs, 30);
    assert_eq!(hc.retries, 4);
    assert_eq!(hc.start_period_secs, 0);

    // Exactly one `unset_variable` warning (for MISSING_NO_DEFAULT, not for A or UNSET2).
    let unset_warns: Vec<_> = res
        .diagnostics
        .iter()
        .filter(|d| d.code == "unset_variable")
        .collect();
    assert_eq!(unset_warns.len(), 1);
    assert!(unset_warns[0].message.contains("MISSING_NO_DEFAULT"));
}

#[test]
fn v2_zero_silent_drops_rejects_non_scalars_and_unsupported_subfields() {
    let yaml = r#"
name: strict
x-kiri:
  domains: ["bad.example.com:80"]
services:
  web:
    image: nginx:1.27
    platform: []
    stop_grace_period: {}
    entrypoint: []
    command: ""
    privileged: "not-a-bool"
    environment:
      - ""
    ports:
      - "8000-8005:80"
      - "garbage:81"
      - "[::1]:82"
      - target: 83
        published: "9000-9005"
      - target: 53
        protocol: sctp
    volumes:
      - type: []
        source: data
        target: /data
      - type: volume
        source: data
        target: /logs
        volume:
          subpath: logs
          nocopy: true
    healthcheck:
      test: ["CMD", "true"]
      interval: [1s]
    deploy:
      mode: [global]
      resources:
        reservations:
          cpus: [4]
          memory: {}
          devices:
            - driver: [amd]
              count: [4]
              capabilities: [gpu, compute]
              options:
                foo: bar
      placement:
        preferences:
          - spread: [x]
      update_config:
        order: [stop-first]
        monitor: [1]
        failure_action: [pause]
    x-kiri:
      gpu:
        vendor: nvidia
        model: [bad]
      schedule:
        cron: "0 3 * * *"
        concurrency: [replace]
volumes:
  data: {}
  badvol: "not-a-map"
secrets:
  badsec: 123
  localonly:
    external: false
"#;

    let report = analyze_migration(yaml, &TranslateOptions::default());
    assert!(!report.is_deployable());
    let err_codes: Vec<&str> = report.errors().iter().map(|d| d.code.as_str()).collect();
    for code in [
        "misplaced_top_level_x_kiri",
        "unsupported_platform",
        "invalid_duration",
        "empty_override_unsupported",
        "unsupported_privileged",
        "invalid_env",
        "invalid_port",
        "invalid_volume_mount",
        "unsupported_volume_subpath",
        "unsupported_volume_option",
        "invalid_deploy_mode",
        "invalid_cpu",
        "invalid_memory",
        "invalid_gpu",
        "unsupported_device_capability",
        "unsupported_device_options",
        "invalid_spread",
        "invalid_update_config",
        "invalid_schedule",
        "invalid_volumes",
        "invalid_secrets",
    ] {
        assert!(
            err_codes.contains(&code),
            "expected error code {code:?} in {err_codes:?}"
        );
    }

    // `privileged: false` and long-form UDP port are accepted cleanly (with udp_port_note warning),
    // and map-form unset env emits `unset_env_passthrough` warning.
    let ok_yaml = r#"
name: ok-priv
services:
  dns:
    image: coredns/coredns:1.11.1
    privileged: false
    environment:
      UNSET_KEY:
    ports:
      - target: 53
        protocol: udp
"#;
    let res = translate_compose(ok_yaml, &TranslateOptions::default())
        .expect("privileged: false and udp port should succeed");
    assert!(res.diagnostics.iter().any(|d| d.code == "udp_port_note"));
    assert!(
        res.diagnostics
            .iter()
            .any(|d| d.code == "unset_env_passthrough")
    );
}

#[test]
fn v2_gpu_quantity_inheritance_and_conflict_rejection() {
    // 1. Omitting `count` in Compose `reservations.devices` must fail with `gpu_count_required`.
    let omit_count = r#"
name: gpu-omit
services:
  ai:
    image: vllm/vllm-openai:v0.6.0
    deploy:
      resources:
        reservations:
          devices:
            - driver: nvidia
              capabilities: [gpu]
"#;
    let err = translate_compose(omit_count, &TranslateOptions::default()).unwrap_err();
    match err {
        ComposeError::Unsupported { diagnostics } => {
            assert!(diagnostics.iter().any(|d| d.code == "gpu_count_required"));
        }
        other => panic!("expected Unsupported, got {other:?}"),
    }

    // 2. `deploy` count=4 + `x-kiri.gpu` omitting `count` (and `vendor`) inherits both cleanly.
    let inherit_yaml = r#"
name: gpu-inherit
services:
  ai:
    image: vllm/vllm-openai:v0.6.0
    deploy:
      resources:
        reservations:
          devices:
            - driver: nvidia
              count: 4
              capabilities: [gpu]
    x-kiri:
      gpu:
        model: H100
        min_vram_mib: 81920
"#;
    let res = translate_compose(inherit_yaml, &TranslateOptions::default()).unwrap();
    let gpu = res.spec.services["ai"].gpu.as_ref().unwrap();
    assert_eq!(gpu.vendor, GpuVendor::Nvidia);
    assert_eq!(gpu.count, 4);
    assert_eq!(gpu.model.as_deref(), Some("H100"));
    assert_eq!(gpu.min_vram_mib, Some(81_920));

    // 3. Conflicting GPU count/vendor, placement node/label/spread, arch, and scale vs replicas.
    let conflicts = r#"
name: conflicts
services:
  svc:
    image: nginx:1.27
    platform: linux/amd64
    scale: 2
    deploy:
      replicas: 3
      resources:
        reservations:
          devices:
            - driver: nvidia
              count: 2
              capabilities: [gpu]
      placement:
        constraints:
          - node.hostname == worker-1
          - node.hostname == worker-2
          - node.labels.tier == web
          - node.labels.tier == db
          - node.platform.arch == arm64
        preferences:
          - spread: node
          - spread: node.labels.zone
    x-kiri:
      node: worker-3
      labels:
        tier: cache
      spread:
        by: label
        key: rack
      gpu:
        vendor: amd
        count: 1
"#;
    let report = analyze_migration(conflicts, &TranslateOptions::default());
    let codes: Vec<&str> = report.errors().iter().map(|d| d.code.as_str()).collect();
    for expected in [
        "conflicting_replicas",
        "conflicting_placement_node",
        "conflicting_placement_label",
        "conflicting_arch",
        "conflicting_spread",
        "conflicting_gpu_vendor",
    ] {
        assert!(
            codes.contains(&expected),
            "expected conflict code {expected:?} in {codes:?}"
        );
    }

    // Separate check for conflicting_gpu_count when vendors match.
    let gpu_count_conflict = r#"
name: gpu-cnt
services:
  ai:
    image: vllm/vllm-openai:v0.6.0
    deploy:
      resources:
        reservations:
          devices:
            - driver: nvidia
              count: 4
              capabilities: [gpu]
    x-kiri:
      gpu:
        vendor: nvidia
        count: 2
"#;
    let report = analyze_migration(gpu_count_conflict, &TranslateOptions::default());
    assert!(
        report
            .errors()
            .iter()
            .any(|d| d.code == "conflicting_gpu_count")
    );
}

#[test]
fn v2_secret_detection_shell_quoting_complete_report_and_render_validity() {
    // 1. Secret detection precision + safe shell quoting + complete MigrationReport.
    let yaml = r#"
name: audit-all
services:
  web:
    build: .
    environment:
      DB_PASS: secret1
      MYSQL_PWD: secret2
      API_CREDENTIAL: secret3
      DB_HOST: postgres://admin:p#1@db:5432/app
      MAX_TOKENS: "4096"
      ALLOW_EMPTY_PASSWORD: "yes"
      PWD: "/app"
      AUTH_ENABLED: "true"
    volumes:
      - shared:/data
  worker:
    image: alpine:3.20
    volumes:
      - shared:/data
volumes:
  shared: {}
secrets:
  tls_key:
    file: "./my 'sec';rm -rf /.pem"
"#;
    let report = analyze_migration(yaml, &TranslateOptions::default());
    assert!(!report.is_deployable());

    let flagged: Vec<&str> = report
        .secret_candidates
        .iter()
        .map(|s| s.env_key.as_str())
        .collect();
    assert_eq!(
        flagged,
        vec!["DB_PASS", "MYSQL_PWD", "API_CREDENTIAL", "DB_HOST"]
    );

    // Shell hint must single-quote the untrusted path safely.
    let file_diag = report
        .diagnostics
        .iter()
        .find(|d| d.code == "secret_file_upload_required")
        .expect("expected secret_file_upload_required");
    assert!(
        file_diag
            .hint
            .as_deref()
            .unwrap()
            .contains("'./my '\\''sec'\\'';rm -rf /.pem'"),
        "expected safely single-quoted hint, got {:?}",
        file_diag.hint
    );

    // Complete MigrationReport must surface BOTH build/missing_image AND Phase 1 invariant errors
    // (unpinned writable volume + shared writable volume) in one pass.
    let err_codes: Vec<&str> = report.errors().iter().map(|d| d.code.as_str()).collect();
    assert!(err_codes.contains(&"unsupported_build"));
    assert!(err_codes.contains(&"missing_image"));
    assert!(
        report
            .errors()
            .iter()
            .any(|d| d.code == "phase1_invariant_violation" && d.message.contains("placement.node"))
    );
    assert!(
        report
            .errors()
            .iter()
            .any(|d| d.code == "phase1_invariant_violation" && d.message.contains("single-writer"))
    );

    // 2. Rendered YAML uses Docker Compose-valid cpus ("0.75") & memory ("512M") and round-trips
    //    special characters (`!=`, `==`) in placement node/labels.
    let special_yaml = r#"
name: render-check
services:
  app:
    image: nginx:1.27
    deploy:
      resources:
        reservations:
          cpus: "0.75"
          memory: 512M
    x-kiri:
      node: "worker!=1"
      labels:
        "a==b": "c!=d"
"#;
    let res = translate_compose(special_yaml, &TranslateOptions::default()).unwrap();
    let rendered = render_compose_yaml(&res.spec);
    assert!(
        rendered.contains("cpus: \"0.75\""),
        "expected decimal cpus in rendered YAML"
    );
    assert!(
        rendered.contains("memory: \"512M\""),
        "expected M-suffixed memory in rendered YAML"
    );
    assert!(!rendered.contains("750m"));
    assert!(!rendered.contains("512Mi"));

    let rt = translate_compose(&rendered, &TranslateOptions::default())
        .expect("rendered YAML with special placement tokens must round-trip cleanly");
    assert_eq!(rt.spec, res.spec);
}

#[test]
fn v3_memory_and_key_bounds_prevent_passthrough_and_diag_amplification() {
    // 1. Environment passthrough (both map-form null and list-form key) enforces 64 KiB cap.
    let big_env = BTreeMap::from([("FOO".to_owned(), "x".repeat(65_537))]);
    for yaml in [
        "name: p1\nservices:\n  web:\n    image: nginx:1.27\n    environment:\n      FOO:\n",
        "name: p2\nservices:\n  web:\n    image: nginx:1.27\n    environment:\n      - FOO\n",
    ] {
        let err = translate_compose(
            yaml,
            &TranslateOptions {
                stack_name: None,
                env: big_env.clone(),
                ..TranslateOptions::default()
            },
        )
        .unwrap_err();
        assert!(
            matches!(err, ComposeError::LimitExceeded(_)),
            "expected LimitExceeded for >64 KiB passthrough env, got {err:?}"
        );
    }

    // 2. Passthrough across many services charges the 4 MiB cumulative budget.
    let med_env = BTreeMap::from([("BIG".to_owned(), "x".repeat(60 * 1024))]);
    let mut many_svcs = String::from("name: p3\nservices:\n");
    for i in 0..80 {
        many_svcs.push_str(&format!(
            "  s{i}:\n    image: nginx:1.27\n    environment:\n      BIG:\n"
        ));
    }
    let err = translate_compose(
        &many_svcs,
        &TranslateOptions {
            stack_name: None,
            env: med_env,
            ..TranslateOptions::default()
        },
    )
    .unwrap_err();
    assert!(
        matches!(err, ComposeError::LimitExceeded(_)),
        "expected LimitExceeded on cumulative passthrough budget, got {err:?}"
    );

    // 3. Non-expanded / single-quoted .env value > 64 KiB rejected.
    let big_dotenv = format!("BIG='{}'\n", "A".repeat(65_537));
    assert!(matches!(
        parse_dotenv(&big_dotenv).unwrap_err(),
        ComposeError::LimitExceeded(_)
    ));

    // 4. Overlong YAML mapping key (> 1024 bytes) in explicit YAML key or list-form env is
    //    rejected cleanly with LimitExceeded; a 900-char quoted key with quotes round-trips cleanly.
    let long_key = "k".repeat(1100);
    let long_explicit_key_yaml = format!(
        "name: lk\nservices:\n  web:\n    image: nginx:1.27\n    environment:\n      ? {long_key}\n      : ok\n"
    );
    assert!(matches!(
        translate_compose(&long_explicit_key_yaml, &TranslateOptions::default()).unwrap_err(),
        ComposeError::LimitExceeded(_)
    ));
    let long_list_env_yaml = format!(
        "name: lk2\nservices:\n  web:\n    image: nginx:1.27\n    environment:\n      - \"{long_key}=ok\"\n"
    );
    assert!(matches!(
        translate_compose(&long_list_env_yaml, &TranslateOptions::default()).unwrap_err(),
        ComposeError::LimitExceeded(_)
    ));
    let quoted_600 = "\"".repeat(600);
    let mut quoted_key_spec = translate_compose(
        "name: qk\nservices:\n  web:\n    image: nginx:1.27\n",
        &TranslateOptions::default(),
    )
    .unwrap()
    .spec;
    quoted_key_spec
        .services
        .get_mut("web")
        .unwrap()
        .env
        .insert(quoted_600, "v".to_owned());
    let rendered_qk = render_compose_yaml(&quoted_key_spec);
    let rt_qk = translate_compose(&rendered_qk, &TranslateOptions::default())
        .expect("escaped key >1000 raw bytes must round-trip via explicit `?` YAML key");
    assert_eq!(rt_qk.spec, quoted_key_spec);

    // 5. Repeated unset variable in one scalar emits only a single `unset_variable` warning,
    //    and many unknown keys cap diagnostics with `diagnostics_truncated`.
    let repeated_unset = format!(
        "name: rep\nservices:\n  web:\n    image: nginx:1.27\n    environment:\n      X: \"{}\"\n",
        "$A".repeat(5_000)
    );
    let res = translate_compose(&repeated_unset, &TranslateOptions::default()).unwrap();
    let unset_count = res
        .diagnostics
        .iter()
        .filter(|d| d.code == "unset_variable")
        .count();
    assert_eq!(unset_count, 1);

    let mut many_unknown = String::from("name: cap\nservices:\n  web:\n    image: nginx:1.27\n");
    for i in 0..400 {
        many_unknown.push_str(&format!("    bad_key_{i}: 1\n"));
    }
    let report = analyze_migration(&many_unknown, &TranslateOptions::default());
    assert!(!report.is_deployable());
    assert!(report.diagnostics.len() <= 300);
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.code == "diagnostics_truncated")
    );

    // 6. Deep flow nesting returns LimitExceeded without overflowing a 512 KiB stack,
    //    while valid files with escaped single quotes or `[` in plain scalars succeed.
    let handle = std::thread::Builder::new()
        .stack_size(512 * 1024)
        .spawn(|| {
            let flow_bomb = format!("a: x \"\nb: {}", "[".repeat(200_000));
            let err = translate_compose(&flow_bomb, &TranslateOptions::default()).unwrap_err();
            assert!(
                matches!(err, ComposeError::LimitExceeded(_)),
                "expected LimitExceeded on deep flow sequence, got {err:?}"
            );
        })
        .unwrap();
    handle.join().unwrap();

    let mut plain_brackets = String::from(
        "name: ok\nservices:\n  web:\n    image: nginx:1.27\n    environment:\n      QUOTED: 'it''s [[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[['\n",
    );
    for i in 0..40 {
        plain_brackets.push_str(&format!("      P{i}: prefix [unclosed\n"));
    }
    let res = translate_compose(&plain_brackets, &TranslateOptions::default())
        .expect("valid single-quote escapes and plain `[` scalars must succeed");
    assert!(res.spec.services["web"].env["QUOTED"].starts_with("it's [[["));
    assert_eq!(res.spec.services["web"].env["P39"], "prefix [unclosed");
}

#[test]
fn v3_strict_conflicts_tags_ports_healthcheck_project_name_and_unicode() {
    // 1. Unsafe `secrets.<name>.environment` rejected; valid env var produces braced hint.
    let bad_secret_env = r#"
name: sec-env
services:
  web:
    image: nginx:1.27
    secrets: [s1, s2]
secrets:
  s1:
    environment: 'A"; touch /tmp/pwned; echo "'
  s2:
    environment: VALID_SECRET_VAR
"#;
    let report = analyze_migration(bad_secret_env, &TranslateOptions::default());
    assert!(
        report
            .errors()
            .iter()
            .any(|d| d.code == "invalid_secrets" && d.path == "secrets.s1.environment")
    );
    assert!(
        !report.diagnostics.iter().any(|d| d
            .hint
            .as_deref()
            .unwrap_or("")
            .contains("touch /tmp/pwned"))
    );
    assert!(report.diagnostics.iter().any(|d| {
        d.code == "secret_env_upload_required"
            && d.hint
                .as_deref()
                .unwrap_or("")
                .contains("\"${VALID_SECRET_VAR}\"")
    }));

    // 2. `x-kiri.update` conflicts with `deploy.update_config`/`stop_grace_period`,
    //    duplicate spellings, `spread: { by: node, key: ... }`, and simultaneous GPU conflicts.
    let conflicts = r#"
name: c3
services:
  web:
    image: nginx:1.27
    stop_grace_period: 60s
    deploy:
      resources:
        reservations:
          devices:
            - driver: nvidia
              count: 2
              capabilities: [gpu]
      update_config:
        order: stop-first
        parallelism: 4
        monitor: 30s
        failure_action: pause
    x-kiri:
      gpu:
        vendor: amd
        count: 1
      spread:
        by: node
        key: zone
      healthcheck:
        tcp: 8080
        timeout: 1s
        timeout_secs: 5
      update:
        order: start-first
        parallelism: 1
        monitor: 10s
        monitor_secs: 20
        drain_timeout: 5s
        failure_action: rollback
"#;
    let report = analyze_migration(conflicts, &TranslateOptions::default());
    let codes: Vec<&str> = report.errors().iter().map(|d| d.code.as_str()).collect();
    for expected in [
        "conflicting_gpu_vendor",
        "conflicting_gpu_count",
        "invalid_spread",
        "conflicting_duplicate_key",
        "conflicting_update_config",
    ] {
        assert!(
            codes.contains(&expected),
            "expected {expected:?} in {codes:?}"
        );
    }

    // 3. YAML collection tags (`!reset`) and `!!binary` rejected.
    let tagged_seq =
        "name: t\nservices:\n  web:\n    image: nginx:1.27\n    command: !reset [\"a\"]\n";
    assert!(matches!(
        translate_compose(tagged_seq, &TranslateOptions::default()).unwrap_err(),
        ComposeError::Yaml(_)
    ));
    let binary_tag = "name: b\nservices:\n  web:\n    image: nginx:1.27\n    environment:\n      X: !!binary R0lGODlh\n";
    assert!(matches!(
        translate_compose(binary_tag, &TranslateOptions::default()).unwrap_err(),
        ComposeError::Yaml(_)
    ));

    // 4. Disabled healthcheck emits warning; `["NONE", "extra"]` rejected; short `"8080"` and
    //    long-form port options emit warnings; empty IPv6 `"[]:8080:80"` rejected.
    let port_hc_yaml = r#"
name: phc
services:
  a:
    image: nginx:1.27
    healthcheck:
      disable: true
    ports:
      - "8080"
      - target: 8081
        name: http
        app_protocol: http
        mode: host
  b:
    image: nginx:1.27
    healthcheck:
      test: ["NONE"]
"#;
    let res = translate_compose(port_hc_yaml, &TranslateOptions::default()).unwrap();
    assert_eq!(
        res.diagnostics
            .iter()
            .filter(|d| d.code == "healthcheck_disabled_note")
            .count(),
        2
    );
    assert_eq!(
        res.diagnostics
            .iter()
            .filter(|d| d.code == "host_port_converted_to_expose")
            .count(),
        2
    );
    assert_eq!(
        res.diagnostics
            .iter()
            .filter(|d| d.code == "port_option_ignored")
            .count(),
        3
    );

    let bad_port_hc = r#"
name: bph
services:
  a:
    image: nginx:1.27
    healthcheck:
      test: ["NONE", "extra"]
    ports:
      - "[]:8080:80"
"#;
    let report = analyze_migration(bad_port_hc, &TranslateOptions::default());
    assert!(
        report
            .errors()
            .iter()
            .any(|d| d.code == "invalid_healthcheck")
    );
    assert!(report.errors().iter().any(|d| d.code == "invalid_port"));

    // 5. `COMPOSE_PROJECT_NAME` resolves to `name:` even when `name:` appears after `services:`.
    let project_name_yaml = r#"
services:
  web:
    image: nginx:1.27
    environment:
      PROJ: "${COMPOSE_PROJECT_NAME:?required}"
name: demo
"#;
    let res = translate_compose(project_name_yaml, &TranslateOptions::default()).unwrap();
    assert_eq!(res.spec.services["web"].env["PROJ"], "demo");

    // 6. Unicode NEL (`U+0085`) escaped in rendered YAML and NBSP spread key round-trips cleanly.
    let unicode_yaml = "name: uni\nservices:\n  web:\n    image: nginx:1.27\n    environment:\n      NEL: \"a\\u0085b\"\n    x-kiri:\n      spread:\n        by: label\n        key: \"zone\\u00a0\"\n";
    let res = translate_compose(unicode_yaml, &TranslateOptions::default()).unwrap();
    assert_eq!(res.spec.services["web"].env["NEL"], "a\u{0085}b");
    let rendered = render_compose_yaml(&res.spec);
    assert!(rendered.contains("\\u0085"));
    let rt = translate_compose(&rendered, &TranslateOptions::default()).unwrap();
    assert_eq!(rt.spec, res.spec);

    // 7. Complete per-service Phase 1 invariant report surfaces scale + all stateful-volume errors.
    let multi_inv = r#"
name: inv
services:
  db:
    image: postgres:16
    volumes:
      - pg:/var/lib/postgresql/data
    deploy:
      replicas: 3
      update_config:
        order: start-first
    x-kiri:
      scale:
        min: 5
        max: 2
volumes:
  pg: {}
"#;
    let report = analyze_migration(multi_inv, &TranslateOptions::default());
    let msgs: Vec<&str> = report.errors().iter().map(|d| d.message.as_str()).collect();
    assert!(msgs.iter().any(|m| m.contains("scale")));
    assert!(msgs.iter().any(|m| m.contains("placement.node")));
    assert!(msgs.iter().any(|m| m.contains("more than 1 replica")));
    assert!(msgs.iter().any(|m| m.contains("stop-first")));
}

#[test]
fn v4_bare_key_bounds_strict_yaml_tags_project_name_precedence_and_hc_order() {
    // 1. Bare list-form env passthrough (`- KEY`) and `.env` keys enforce the 1024-byte key cap.
    let long_key = "K".repeat(1025);
    let bare_passthrough_yaml = format!(
        "name: bk\nservices:\n  web:\n    image: nginx:1.27\n    environment:\n      - {long_key}\n"
    );
    let err = translate_compose(
        &bare_passthrough_yaml,
        &TranslateOptions {
            stack_name: None,
            env: BTreeMap::from([(long_key.clone(), "val".to_owned())]),
            ..TranslateOptions::default()
        },
    )
    .unwrap_err();
    assert!(
        matches!(err, ComposeError::LimitExceeded(_)),
        "expected LimitExceeded for 1025-byte bare passthrough key, got {err:?}"
    );
    assert!(matches!(
        parse_dotenv(&format!("{long_key}=val\n")).unwrap_err(),
        ComposeError::LimitExceeded(_)
    ));

    // 2. Explicit typed YAML scalar tags (`!!null`, `!!int`, `!!bool`) and local custom tags
    //    (`!str`, `!seq`, `!map`) are rejected, while standard `!!str`, `!!seq`, `!!map` work.
    for bad_tag_yaml in [
        "name: t\nservices:\n  web:\n    image: nginx:1.27\n    environment:\n      A: !!null \"null\"\n",
        "name: t\nservices:\n  web:\n    image: nginx:1.27\n    environment:\n      A: !!int \"010\"\n",
        "name: t\nservices:\n  web:\n    image: nginx:1.27\n    environment:\n      A: !!bool banana\n",
        "name: t\nservices:\n  web:\n    image: !str nginx:1.27\n",
        "name: t\nservices:\n  web:\n    image: nginx:1.27\n    command: !seq [\"a\"]\n",
        "name: t\nservices:\n  web: !map\n    image: nginx:1.27\n",
    ] {
        assert!(
            matches!(
                translate_compose(bad_tag_yaml, &TranslateOptions::default()).unwrap_err(),
                ComposeError::Yaml(_)
            ),
            "expected ComposeError::Yaml for tagged input: {bad_tag_yaml}"
        );
    }
    let std_tags_yaml = "name: t\nservices:\n  web: !!map\n    image: !!str nginx:1.27\n    command: !!seq [\"serve\"]\n";
    let res = translate_compose(std_tags_yaml, &TranslateOptions::default())
        .expect("standard !!str, !!seq, !!map tags must be accepted");
    assert_eq!(res.spec.services["web"].command, vec!["serve"]);

    // 3. `COMPOSE_PROJECT_NAME` matches Docker Compose precedence across all four combinations.
    let with_file_name = r#"
name: bar
services:
  api:
    image: reg.io/${COMPOSE_PROJECT_NAME}/api:1
"#;
    // Row 1: `--name qa` overrides env `foo` and file `bar`.
    let r1 = translate_compose(
        with_file_name,
        &TranslateOptions {
            stack_name: Some("qa".to_owned()),
            env: BTreeMap::from([("COMPOSE_PROJECT_NAME".to_owned(), "foo".to_owned())]),
            ..TranslateOptions::default()
        },
    )
    .unwrap();
    assert_eq!(r1.spec.name, "qa");
    assert_eq!(r1.spec.services["api"].image, "reg.io/qa/api:1");

    // Row 2: no `--name`, non-empty env `foo` overrides file `bar`.
    let r2 = translate_compose(
        with_file_name,
        &TranslateOptions {
            stack_name: None,
            env: BTreeMap::from([("COMPOSE_PROJECT_NAME".to_owned(), "foo".to_owned())]),
            ..TranslateOptions::default()
        },
    )
    .unwrap();
    assert_eq!(r2.spec.name, "foo");
    assert_eq!(r2.spec.services["api"].image, "reg.io/foo/api:1");

    // Row 3: no `--name`, empty env `""` falls back to file `bar` and overwrites env var.
    let r3 = translate_compose(
        with_file_name,
        &TranslateOptions {
            stack_name: None,
            env: BTreeMap::from([("COMPOSE_PROJECT_NAME".to_owned(), String::new())]),
            ..TranslateOptions::default()
        },
    )
    .unwrap();
    assert_eq!(r3.spec.name, "bar");
    assert_eq!(r3.spec.services["api"].image, "reg.io/bar/api:1");

    // Row 4: no file `name:`, non-empty env `foo` sets both stack name and variable.
    let no_file_name = r#"
services:
  api:
    image: reg.io/${COMPOSE_PROJECT_NAME}/api:1
"#;
    let r4 = translate_compose(
        no_file_name,
        &TranslateOptions {
            stack_name: None,
            env: BTreeMap::from([("COMPOSE_PROJECT_NAME".to_owned(), "foo".to_owned())]),
            ..TranslateOptions::default()
        },
    )
    .unwrap();
    assert_eq!(r4.spec.name, "foo");
    assert_eq!(r4.spec.services["api"].image, "reg.io/foo/api:1");

    // Normalized stack names (`MyApp`, `qa_team`) bind `COMPOSE_PROJECT_NAME` to the same
    // normalized DNS-safe `spec.name` so image refs and stack names stay consistent.
    for (raw, expected) in [("MyApp", "myapp"), ("qa_team", "qa-team")] {
        let yaml = format!(
            "name: {raw}\nservices:\n  api:\n    image: reg.io/${{COMPOSE_PROJECT_NAME}}/api:1\n    environment:\n      PROJ: \"${{COMPOSE_PROJECT_NAME}}\"\n"
        );
        let res = translate_compose(&yaml, &TranslateOptions::default()).unwrap();
        assert_eq!(res.spec.name, expected);
        assert_eq!(res.spec.services["api"].env["PROJ"], expected);
        assert_eq!(
            res.spec.services["api"].image,
            format!("reg.io/{expected}/api:1")
        );
    }

    // 4. `healthcheck` with `test: [NONE]` and `disable: false` behaves identically in both key orders.
    for hc_yaml in [
        "name: hc1\nservices:\n  web:\n    image: nginx:1.27\n    healthcheck:\n      test: [\"NONE\"]\n      disable: false\n",
        "name: hc2\nservices:\n  web:\n    image: nginx:1.27\n    healthcheck:\n      disable: false\n      test: [\"NONE\"]\n",
    ] {
        let res = translate_compose(hc_yaml, &TranslateOptions::default())
            .expect("test: [NONE] + disable: false must be key-order independent");
        assert!(res.spec.services["web"].healthcheck.is_none());
        assert!(
            res.diagnostics
                .iter()
                .any(|d| d.code == "healthcheck_disabled_note")
        );
    }
}

#[test]
fn supports_profiles_links_tmpfs_extra_hosts_and_resource_limits() {
    let yaml = r#"
name: everyday
services:
  api:
    image: ghcr.io/acme/api:1.0
    links:
      - db
      - db:legacy-db
    tmpfs:
      - /run/cache
    volumes:
      - type: tmpfs
        target: /tmp/scratch
    extra_hosts:
      - "internal.corp:10.0.0.5"
      - "ipv6.corp=[fd00::1]"
    deploy:
      resources:
        reservations:
          cpus: "0.5"
          memory: 256M
        limits:
          cpus: "1.5"
          memory: 1G
  db:
    image: postgres:16-alpine
  debugger:
    image: alpine:3.20
    profiles: ["debug"]
"#;
    // Without `--profile debug`, `debugger` is skipped cleanly with info note.
    let res = translate_compose(yaml, &TranslateOptions::default()).unwrap();
    assert_eq!(res.spec.services.len(), 2);
    assert!(!res.spec.services.contains_key("debugger"));
    assert!(
        res.diagnostics
            .iter()
            .any(|d| d.code == "service_skipped_by_profile")
    );
    assert!(
        res.diagnostics
            .iter()
            .any(|d| d.code == "links_mesh_dns_automatic")
    );
    assert!(
        res.diagnostics
            .iter()
            .any(|d| d.code == "links_custom_alias_ignored")
    );

    let api = &res.spec.services["api"];
    assert_eq!(api.tmpfs, vec!["/run/cache", "/tmp/scratch"]);
    assert_eq!(
        api.extra_hosts,
        vec!["internal.corp:10.0.0.5", "ipv6.corp:fd00::1"]
    );
    assert_eq!(api.resources.cpu_millicores, Some(500));
    assert_eq!(api.resources.memory_mib, Some(256));
    assert_eq!(api.resources.cpu_limit_millicores, Some(1500));
    assert_eq!(api.resources.memory_limit_mib, Some(1024));

    // Round-trip preserves tmpfs, extra_hosts, and resource limits cleanly.
    let rendered = render_compose_yaml(&res.spec);
    let rt = translate_compose(&rendered, &TranslateOptions::default()).unwrap();
    assert_eq!(rt.spec, res.spec);

    // With `--profile debug`, `debugger` is included.
    let mut opts = TranslateOptions::default();
    opts.profiles.insert("debug".to_owned());
    let with_debug = translate_compose(yaml, &opts).unwrap();
    assert!(with_debug.spec.services.contains_key("debugger"));

    // Reject limits smaller than reservations.
    let bad_limits = r#"
name: bad-lim
services:
  api:
    image: nginx:1.27
    deploy:
      resources:
        reservations:
          cpus: "2"
          memory: 1G
        limits:
          cpus: "1"
          memory: 512M
"#;
    let err = translate_compose(bad_limits, &TranslateOptions::default()).unwrap_err();
    assert!(matches!(err, ComposeError::Unsupported { .. }));

    // Wildcard `--profile '*'` and `COMPOSE_PROFILES` env var include profiled services.
    let mut star_opts = TranslateOptions::default();
    star_opts.profiles.insert("*".to_owned());
    let with_star = translate_compose(yaml, &star_opts).unwrap();
    assert!(with_star.spec.services.contains_key("debugger"));

    let mut env_prof_opts = TranslateOptions::default();
    env_prof_opts
        .env
        .insert("COMPOSE_PROFILES".to_owned(), "other, debug".to_owned());
    let with_env_prof = translate_compose(yaml, &env_prof_opts).unwrap();
    assert!(with_env_prof.spec.services.contains_key("debugger"));

    // Long-form tmpfs `read_only: true` and `:` in target are rejected explicitly (no silent drop).
    let bad_tmpfs = r#"
name: bad-tmpfs
services:
  api:
    image: nginx:1.27
    volumes:
      - type: tmpfs
        target: /run/ro
        read_only: true
      - type: tmpfs
        target: /tmp/a:b
"#;
    let rep = analyze_migration(bad_tmpfs, &TranslateOptions::default());
    assert!(!rep.is_deployable());
    let codes: Vec<&str> = rep.errors().iter().map(|d| d.code.as_str()).collect();
    assert!(codes.contains(&"unsupported_tmpfs_option"), "{codes:?}");
    assert!(codes.contains(&"invalid_tmpfs"), "{codes:?}");

    // `depends_on` / `links` pointing at a service skipped by profile emits warning.
    let dep_on_skipped = r#"
name: dep-skip
services:
  api:
    image: nginx:1.27
    depends_on:
      - metrics
    links:
      - metrics
  metrics:
    image: prom/prometheus:latest
    profiles:
      - ops
"#;
    let dep_res = translate_compose(dep_on_skipped, &TranslateOptions::default()).unwrap();
    let skipped_warns: Vec<_> = dep_res
        .diagnostics
        .iter()
        .filter(|d| d.code == "skipped_profile_dependency")
        .collect();
    assert_eq!(skipped_warns.len(), 2, "{:?}", dep_res.diagnostics);
}
