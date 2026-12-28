use std::collections::{BTreeMap, BTreeSet};

use super::*;

fn minimal_service() -> ServiceSpec {
    ServiceSpec {
        image: "ghcr.io/example/api:1.0.0".to_owned(),
        entrypoint: Vec::new(),
        command: Vec::new(),
        env: BTreeMap::new(),
        expose: vec![8080],
        secrets: Vec::new(),
        volumes: Vec::new(),
        tmpfs: Vec::new(),
        extra_hosts: Vec::new(),
        labels: BTreeMap::new(),
        replicas: 2,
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
            start_period_secs: 10,
        }),
        gpu: None,
        placement: PlacementSpec::default(),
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

#[test]
fn validates_clean_stack_and_roundtrips_json() {
    let mut services = BTreeMap::new();
    services.insert("api".to_owned(), minimal_service());
    let stack = StackSpec {
        name: "shop".to_owned(),
        services,
        volumes: BTreeSet::new(),
        secrets: BTreeSet::new(),
    };
    stack.validate().expect("valid stack");

    let json = serde_json::to_string(&stack).expect("serialize");
    let parsed: StackSpec = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(parsed, stack);
}

#[test]
fn rejects_writable_volume_without_node_pin_or_stop_first_or_shared_writer() {
    let mut db = minimal_service();
    db.domains.clear();
    db.scale = None;
    db.replicas = 1;
    db.volumes.push(VolumeMount {
        volume: "pgdata".to_owned(),
        target: "/var/lib/postgresql/data".to_owned(),
        read_only: false,
    });

    let mut services = BTreeMap::new();
    services.insert("db".to_owned(), db.clone());
    let mut volumes = BTreeSet::new();
    volumes.insert("pgdata".to_owned());

    let unpinned = StackSpec {
        name: "shop".to_owned(),
        services,
        volumes: volumes.clone(),
        secrets: BTreeSet::new(),
    };
    let err = unpinned.validate().unwrap_err().to_string();
    assert!(err.contains("placement.node"), "unexpected error: {err}");

    // Pin node, still StartFirst -> must fail.
    db.placement.node = Some("km-db-1".to_owned());
    let mut services = BTreeMap::new();
    services.insert("db".to_owned(), db.clone());
    let start_first = StackSpec {
        name: "shop".to_owned(),
        services,
        volumes: volumes.clone(),
        secrets: BTreeSet::new(),
    };
    let err = start_first.validate().unwrap_err().to_string();
    assert!(err.contains("stop-first"), "unexpected error: {err}");

    // Switch to StopFirst -> valid.
    db.update.order = UpdateOrder::StopFirst;
    let mut services = BTreeMap::new();
    services.insert("db".to_owned(), db.clone());
    let valid = StackSpec {
        name: "shop".to_owned(),
        services,
        volumes: volumes.clone(),
        secrets: BTreeSet::new(),
    };
    valid
        .validate()
        .expect("pinned stop-first volume must validate");

    // Two services mounting the same writable volume -> must fail.
    let mut services = BTreeMap::new();
    services.insert("db".to_owned(), db.clone());
    services.insert("db2".to_owned(), db);
    let shared = StackSpec {
        name: "shop".to_owned(),
        services,
        volumes,
        secrets: BTreeSet::new(),
    };
    assert!(
        shared
            .validate()
            .unwrap_err()
            .to_string()
            .contains("single-writer")
    );
}

#[test]
fn rejects_invalid_specs_cron_paths_and_unknown_fields() {
    let base = || minimal_service();

    // Malformed image
    let mut s = base();
    s.image = ":::@@".to_owned();
    assert!(
        s.validate("api", &BTreeSet::new(), &BTreeSet::new())
            .is_err()
    );

    // CRLF in HTTP healthcheck path
    let mut s = base();
    s.healthcheck.as_mut().unwrap().probe = HealthProbe::Http {
        path: "/x HTTP/1.1\r\nHost: evil".to_owned(),
        port: 80,
    };
    assert!(
        s.validate("api", &BTreeSet::new(), &BTreeSet::new())
            .is_err()
    );

    // Path traversal & /run/secrets volume targets
    let vols: BTreeSet<String> = ["pg".to_owned()].into();
    for bad_target in [
        "/",
        "/../etc",
        "/var/../etc",
        "/run/secrets",
        "/run/secrets/db",
    ] {
        let mut s = base();
        s.volumes.push(VolumeMount {
            volume: "pg".to_owned(),
            target: bad_target.to_owned(),
            read_only: true,
        });
        assert!(
            s.validate("api", &vols, &BTreeSet::new()).is_err(),
            "must reject target {bad_target}"
        );
    }

    // Reserved io.kiri.* label
    let mut s = base();
    s.labels
        .insert("io.kiri.task.id".to_owned(), "spoof".to_owned());
    assert!(
        s.validate("api", &BTreeSet::new(), &BTreeSet::new())
            .is_err()
    );

    // Port 0 in expose
    let mut s = base();
    s.expose = vec![0];
    assert!(
        s.validate("api", &BTreeSet::new(), &BTreeSet::new())
            .is_err()
    );

    // Excess replicas
    let mut s = base();
    s.replicas = u32::MAX;
    assert!(
        s.validate("api", &BTreeSet::new(), &BTreeSet::new())
            .is_err()
    );

    // NUL in env value
    let mut s = base();
    s.env.insert("A".to_owned(), "x\0y".to_owned());
    assert!(
        s.validate("api", &BTreeSet::new(), &BTreeSet::new())
            .is_err()
    );

    // IP literal domain
    assert!(validate_host("10.0.0.1").is_err());
    assert!(validate_host("api.example.com").is_ok());

    // Bad cron expressions
    for bad in [
        "+5 * * * *",
        "0 0 31 2 *",
        "0 0 31 4 *",
        "0\t2 * * *",
        "0 2\n* * *",
    ] {
        assert!(
            validate_cron_5field(bad).is_err(),
            "must reject cron {bad:?}"
        );
    }
    assert!(validate_cron_5field("0 2 * * *").is_ok());
    assert!(validate_cron_5field("*/15 0-6 * 2 0,7").is_ok());

    // Cron matching check: 1970-01-01 02:00 UTC = epoch minute 120 (Thursday, dow=4)
    assert!(cron_matches_utc_minute("0 2 * * *", 120).unwrap());
    assert!(!cron_matches_utc_minute("0 2 * * *", 121).unwrap());
    assert!(cron_matches_utc_minute("0 2 1 1 4", 120).unwrap());

    // Unknown fields rejected by serde
    assert!(
        serde_json::from_str::<ServiceSpec>(r#"{"image":"nginx","replica":5,"privileged":true}"#)
            .is_err()
    );

    // Secret digest validation & underscore secret names
    assert!(validate_secret_name("database_url").is_ok());
    assert!(validate_secret_digest("hunter2").is_err());
    assert!(validate_secret_digest(&format!("sha256:{}", "a".repeat(64))).is_ok());

    // Aggregate GPU CDI alias rejected
    assert!(!is_specific_gpu_cdi_id("nvidia.com/gpu=all"));
    assert!(is_specific_gpu_cdi_id("nvidia.com/gpu=0"));
}
