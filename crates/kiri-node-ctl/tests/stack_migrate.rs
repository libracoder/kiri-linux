use std::fs;
use std::process::Command;

use serde_json::Value;

#[test]
fn stack_migrate_json_write_failure_reports_null_written_to() {
    let dir = std::env::temp_dir().join(format!(
        "kiri-stack-cli-migrate-writefail-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let compose_path = dir.join("compose.yml");
    fs::write(
        &compose_path,
        "name: demo\nservices:\n  web:\n    image: nginx:1.27\n",
    )
    .unwrap();
    let bad_dest = dir.join("no-such-subdir").join("out.yml");
    let output = Command::new(env!("CARGO_BIN_EXE_kirictl"))
        .args([
            "stack",
            "migrate",
            "-f",
            &compose_path.display().to_string(),
            "--json",
            "--write",
            &bad_dest.display().to_string(),
        ])
        .output()
        .expect("spawn kirictl");
    assert!(
        !output.status.success(),
        "migrate --write to missing directory must exit non-zero"
    );
    let parsed: Value = serde_json::from_slice(&output.stdout).expect("valid JSON stdout");
    assert_eq!(
        parsed.get("written_to"),
        Some(&Value::Null),
        "failed --write must report written_to: null, not the uncreated path"
    );
    assert!(!bad_dest.exists());

    let _ = fs::remove_dir_all(&dir);
}
