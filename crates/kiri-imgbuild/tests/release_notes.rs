//! Verifies `scripts/ci/render-release-notes.py` renders the Component Versions table accurately
//! from per-architecture release manifests and fails closed when manifests or kernel versions are
//! missing.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

#[test]
fn render_release_notes_includes_component_versions_and_fails_closed() {
    let root = repo_root();
    let script = root.join("scripts/ci/render-release-notes.py");
    let tmp = std::env::temp_dir().join(format!("kiri-release-notes-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let artifacts = tmp.join("artifacts");
    let meta = tmp.join("meta");
    fs::create_dir_all(&artifacts).unwrap();
    fs::create_dir_all(&meta).unwrap();

    // 1. Fail closed when no manifests exist.
    let empty_out = Command::new("python3")
        .args([
            script.to_str().unwrap(),
            "--artifacts",
            artifacts.to_str().unwrap(),
            "--repo-root",
            root.to_str().unwrap(),
        ])
        .output()
        .expect("run render-release-notes.py");
    assert!(!empty_out.status.success(), "must fail when no manifests exist");

    // 2. Matching x86_64 and aarch64 manifests collapse cleanly into one kernel version row.
    let x86_manifest = serde_json::json!({
        "image": "Kiri Linux 0.4.0-alpha.2",
        "arch": "x86_64",
        "bundle_path": "/v1/releases/0.4.0-alpha.2/x86_64/bundle.tar.gz",
        "sha256": "a".repeat(64),
        "size_bytes": 1234,
        "components": {
            "debian_base": "12 (bookworm)",
            "linux_kernel": "6.1.133-1",
            "linux_kernel_package": "linux-image-6.1.0-33-amd64",
            "shim": "15.8-1~deb12u1",
            "grub": "1+2.06+13+deb12u1",
            "grub_bios": "2.12-1ubuntu7",
            "alpine_base": "3.21",
            "busybox": "1.37.0-r12",
            "musl": "1.2.5-r9",
            "qemu": "9.1.2-r0",
            "uefi_firmware": "202411-r0"
        }
    });
    let arm_manifest = serde_json::json!({
        "image": "Kiri Linux 0.4.0-alpha.2",
        "arch": "aarch64",
        "bundle_path": "/v1/releases/0.4.0-alpha.2/aarch64/bundle.tar.gz",
        "sha256": "b".repeat(64),
        "size_bytes": 1234,
        "components": {
            "debian_base": "12 (bookworm)",
            "linux_kernel": "6.1.133-1",
            "linux_kernel_package": "linux-image-6.1.0-33-arm64",
            "shim": "15.8-1~deb12u1",
            "grub": "1+2.06+13+deb12u1",
            "alpine_base": "3.21",
            "busybox": "1.37.0-r12",
            "musl": "1.2.5-r9",
            "qemu": "9.1.2-r0",
            "uefi_firmware": "202411-r0"
        }
    });
    fs::write(
        artifacts.join("kiri-linux-v0.4.0-alpha.2-x86_64-manifest.json"),
        serde_json::to_string_pretty(&x86_manifest).unwrap(),
    )
    .unwrap();
    fs::write(
        artifacts.join("kiri-linux-v0.4.0-alpha.2-aarch64-manifest.json"),
        serde_json::to_string_pretty(&arm_manifest).unwrap(),
    )
    .unwrap();
    fs::write(
        meta.join("rustc-version-linux-amd64.txt"),
        "rustc 1.86.0 (05f9846f8 2025-03-31)\n",
    )
    .unwrap();

    let ok_out = Command::new("python3")
        .args([
            script.to_str().unwrap(),
            "--artifacts",
            artifacts.to_str().unwrap(),
            "--meta-dir",
            meta.to_str().unwrap(),
            "--repo-root",
            root.to_str().unwrap(),
        ])
        .output()
        .expect("run render-release-notes.py");
    assert!(
        ok_out.status.success(),
        "render failed: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let md = String::from_utf8_lossy(&ok_out.stdout);
    assert!(md.contains("## Component Versions"), "{md}");
    assert!(md.contains("`6.1.133-1` (`linux-image-6.1.0-33-*`)"), "{md}");
    assert!(md.contains("Legacy BIOS (SeaBIOS)"), "{md}");
    assert!(md.contains("x86_64: `2.12-1ubuntu7`"), "{md}");
    assert!(md.contains("BusyBox `1.37.0-r12`"), "{md}");
    assert!(md.contains("QEMU `9.1.2-r0`"), "{md}");
    assert!(md.contains("Kubernetes (`k3s` default)"), "{md}");
    assert!(md.contains("CNI Plugins (default)"), "{md}");
    assert!(md.contains("Kiri Container Runtime (`kiri`)"), "{md}");
    assert!(md.contains("`1.86.0`"), "{md}");
    assert!(!md.contains('\u{2014}'), "must not contain em dashes: {md}");

    // 3. Differing kernel & alpine versions across architectures list both cleanly without broken
    //    backticks, and pipe characters are escaped inside table cells.
    let diff_arm_manifest = serde_json::json!({
        "image": "Kiri Linux 0.4.0-alpha.2",
        "arch": "aarch64",
        "bundle_path": "/v1/releases/0.4.0-alpha.2/aarch64/bundle.tar.gz",
        "sha256": "b".repeat(64),
        "size_bytes": 1234,
        "components": {
            "debian_base": "12 (bookworm)",
            "linux_kernel": "6.1.135-1|custom",
            "linux_kernel_package": "linux-image-6.1.0-34-arm64",
            "alpine_base": "3.22`rc1",
            "busybox": "1.37.0-r12"
        }
    });
    fs::write(
        artifacts.join("kiri-linux-v0.4.0-alpha.2-aarch64-manifest.json"),
        serde_json::to_string_pretty(&diff_arm_manifest).unwrap(),
    )
    .unwrap();
    let diff_out = Command::new("python3")
        .args([
            script.to_str().unwrap(),
            "--artifacts",
            artifacts.to_str().unwrap(),
            "--require-arch",
            "x86_64",
            "--require-arch",
            "aarch64",
            "--repo-root",
            root.to_str().unwrap(),
        ])
        .output()
        .expect("run render-release-notes.py");
    assert!(diff_out.status.success());
    let diff_md = String::from_utf8_lossy(&diff_out.stdout);
    assert!(diff_md.contains("x86_64: `6.1.133-1`"), "{diff_md}");
    assert!(diff_md.contains("aarch64: `6.1.135-1\\|custom`"), "{diff_md}");
    assert!(
        diff_md.contains("Alpine Linux aarch64: 3.22\\`rc1, x86_64: 3.21"),
        "{diff_md}"
    );

    // 4. Fail closed when a required architecture is missing.
    let missing_req = Command::new("python3")
        .args([
            script.to_str().unwrap(),
            "--artifacts",
            artifacts.to_str().unwrap(),
            "--require-arch",
            "riscv64",
            "--repo-root",
            root.to_str().unwrap(),
        ])
        .output()
        .expect("run render-release-notes.py");
    assert!(!missing_req.status.success(), "must fail when required arch is missing");

    // 5. Fail closed on duplicate architecture manifests.
    fs::write(
        artifacts.join("dup-x86_64-manifest.json"),
        serde_json::to_string_pretty(&x86_manifest).unwrap(),
    )
    .unwrap();
    let dup_out = Command::new("python3")
        .args([
            script.to_str().unwrap(),
            "--artifacts",
            artifacts.to_str().unwrap(),
            "--repo-root",
            root.to_str().unwrap(),
        ])
        .output()
        .expect("run render-release-notes.py");
    assert!(!dup_out.status.success(), "must fail on duplicate arch manifests");
    let _ = fs::remove_file(artifacts.join("dup-x86_64-manifest.json"));

    // 6. Fail closed when linux_kernel is missing or a non-string JSON value (null, false, []).
    for bad_val in [
        serde_json::Value::Null,
        serde_json::Value::Bool(false),
        serde_json::json!([]),
    ] {
        let bad_manifest = serde_json::json!({
            "image": "Kiri Linux 0.4.0-alpha.2",
            "arch": "x86_64",
            "components": { "linux_kernel": bad_val }
        });
        fs::write(
            artifacts.join("kiri-linux-v0.4.0-alpha.2-x86_64-manifest.json"),
            serde_json::to_string_pretty(&bad_manifest).unwrap(),
        )
        .unwrap();
        let bad_out = Command::new("python3")
            .args([
                script.to_str().unwrap(),
                "--artifacts",
                artifacts.to_str().unwrap(),
                "--repo-root",
                root.to_str().unwrap(),
            ])
            .output()
            .expect("run render-release-notes.py");
        assert!(
            !bad_out.status.success(),
            "must reject non-string linux_kernel: {bad_val}"
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}
