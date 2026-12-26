use std::fs;
use std::path::PathBuf;
use std::process::Command;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn pki_init_respects_dir_ignores_single_cluster_and_guards_existing_ca() {
    let tmp = TempDirGuard::new("kiri-node-pki-init-isolated");
    let fake_home = tmp.0.join("home");
    let cluster_dir = fake_home.join(".kiri/clusters/c1");
    let cluster_pki = cluster_dir.join("pki");
    fs::create_dir_all(&cluster_pki).unwrap();

    // Seed a single local cluster so `sole_local_cluster()` returns `Some("c1")`.
    let cluster_json = serde_json::json!({
        "name": "c1",
        "engine_cli": "docker",
        "engine_name": "docker",
        "arch": "aarch64",
        "image": "ghcr.io/libracoder/kiri-linux:v0.2.0-beta.5",
        "runtime": "auto",
        "network": "kiri-cluster-c1",
        "api_port": 16443,
        "mtls_port": 17443,
        "token": "test-token",
        "ha": false,
        "controlplanes": ["c1-cp-1"],
        "workers": []
    });
    fs::write(
        cluster_dir.join("cluster.json"),
        serde_json::to_string_pretty(&cluster_json).unwrap(),
    )
    .unwrap();
    fs::write(
        cluster_dir.join("kiri-config.toml"),
        format!("addr = \"127.0.0.1:17443\"\npki_dir = \"{}\"\nrole = \"admin\"\n", cluster_pki.display()),
    )
    .unwrap();
    let sentinel_ca_key = "SENTINEL-CLUSTER-C1-CA-KEY-DO-NOT-OVERWRITE\n";
    fs::write(cluster_pki.join("ca.key"), sentinel_ca_key).unwrap();
    fs::write(cluster_pki.join("ca.crt"), "SENTINEL-CLUSTER-C1-CA-CERT\n").unwrap();

    let scratch = tmp.0.join("scratch-pki");
    let bin = env!("CARGO_BIN_EXE_kiri-node");

    // 1. `pki init --dir <scratch>` writes ONLY to `<scratch>` and never touches c1's CA.
    let out1 = Command::new(bin)
        .args(["pki", "init", "--dir"])
        .arg(&scratch)
        .env("HOME", &fake_home)
        .env_remove("KIRI_CONFIG")
        .output()
        .expect("run kiri-node pki init");
    assert!(
        out1.status.success(),
        "initial pki init failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    assert!(scratch.join("ca.key").is_file());
    assert!(scratch.join("ca.crt").is_file());
    assert_eq!(
        fs::read_to_string(cluster_pki.join("ca.key")).unwrap(),
        sentinel_ca_key,
        "cluster c1 ca.key was modified!"
    );

    let first_scratch_key = fs::read_to_string(scratch.join("ca.key")).unwrap();

    // 2. Re-running `pki init --dir <scratch>` without `--force` fails and preserves `ca.key`.
    let out2 = Command::new(bin)
        .args(["pki", "init", "--dir"])
        .arg(&scratch)
        .env("HOME", &fake_home)
        .env_remove("KIRI_CONFIG")
        .output()
        .expect("run kiri-node pki init second time");
    assert!(!out2.status.success(), "expected overwrite refusal without --force");
    let stderr2 = String::from_utf8_lossy(&out2.stderr);
    assert!(
        stderr2.contains("--force"),
        "expected error mentioning --force, got: {stderr2}"
    );
    assert_eq!(
        fs::read_to_string(scratch.join("ca.key")).unwrap(),
        first_scratch_key,
        "scratch ca.key was overwritten despite missing --force"
    );
    assert_eq!(
        fs::read_to_string(cluster_pki.join("ca.key")).unwrap(),
        sentinel_ca_key
    );

    // 3. Re-running with `--force` succeeds and replaces scratch `ca.key`, still untouched on c1.
    let out3 = Command::new(bin)
        .args(["pki", "init", "--dir"])
        .arg(&scratch)
        .arg("--force")
        .env("HOME", &fake_home)
        .env_remove("KIRI_CONFIG")
        .output()
        .expect("run kiri-node pki init --force");
    assert!(
        out3.status.success(),
        "forced pki init failed: {}",
        String::from_utf8_lossy(&out3.stderr)
    );
    let second_scratch_key = fs::read_to_string(scratch.join("ca.key")).unwrap();
    assert_ne!(second_scratch_key, first_scratch_key);
    assert_eq!(
        fs::read_to_string(cluster_pki.join("ca.key")).unwrap(),
        sentinel_ca_key
    );

    // 4. `pki init` without `--dir` ignores single-cluster auto-context and writes to `<cwd>/.kiri-pki`.
    let work_dir = tmp.0.join("workdir");
    fs::create_dir_all(&work_dir).unwrap();
    let out4 = Command::new(bin)
        .args(["pki", "init"])
        .current_dir(&work_dir)
        .env("HOME", &fake_home)
        .env_remove("KIRI_CONFIG")
        .output()
        .expect("run kiri-node pki init with default dir");
    assert!(
        out4.status.success(),
        "default-dir pki init failed: {}",
        String::from_utf8_lossy(&out4.stderr)
    );
    assert!(work_dir.join(".kiri-pki/ca.key").is_file());
    assert_eq!(
        fs::read_to_string(cluster_pki.join("ca.key")).unwrap(),
        sentinel_ca_key
    );
}
