//! Verifies `scripts/install.sh` `join` helpers under POSIX `/bin/sh` and checks that the
//! generated `node.toml` parses cleanly through `kiri_node_config::NodeConfig::parse_toml`.

#[cfg(unix)]
#[test]
fn install_sh_join_validation_and_toml_rendering_work_under_posix_sh() {
    use std::path::PathBuf;
    use std::process::Command;

    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let script_path = repo_root.join("scripts/install.sh");
    let script = std::fs::read_to_string(&script_path).expect("read scripts/install.sh");

    // Extract the helper functions (`fail`, `toml_escape_basic`, `validate_toml_string`,
    // `validate_systemd_arg`) directly from scripts/install.sh so this test exercises the
    // exact POSIX sh implementation.
    let start = script
        .find("toml_escape_basic()")
        .expect("toml_escape_basic in install.sh");
    let end = script
        .find("run_join_host()")
        .expect("run_join_host in install.sh");
    let helpers = &script[start..end];

    let probe = format!(
        r#"set -eu
fail() {{ printf '%s\n' "$*" >&2; exit 1; }}
{helpers}
# 1. Valid values must pass under POSIX sh (catches command-substitution newline bug).
validate_systemd_arg "https://fleet.example.com:8443" "--fleet"
validate_toml_string "kjt_abc123" "--join"
validate_systemd_arg "/var/lib/kiri" "--state-dir"
validate_systemd_arg "0.0.0.0:7443" "--node-listen"
validate_port "51821" "--mesh-port"
validate_toml_string "tier=web*,region=eu-west" "--labels"

# 2. Newlines, control characters, `$` expansion, invalid ports, and systemd metacharacters must be rejected.
bad_nl="$(printf 'https://a.example\nbad')"
if ( validate_systemd_arg "$bad_nl" "--fleet" ) 2>/dev/null; then
  echo "newline unexpectedly accepted" >&2; exit 1
fi
bad_trail_nl="$(printf '/usr/local/bin\nx')"
bad_trail_nl="${{bad_trail_nl%x}}"
if ( validate_systemd_arg "$bad_trail_nl" "--bin-dir" ) 2>/dev/null; then
  echo "trailing newline unexpectedly accepted" >&2; exit 1
fi
if ( validate_systemd_arg "/var/lib/kiri %i" "--state-dir" ) 2>/dev/null; then
  echo "space/percent unexpectedly accepted" >&2; exit 1
fi
if ( validate_systemd_arg '/var/lib/$HOME' "--state-dir" ) 2>/dev/null; then
  echo "dollar sign unexpectedly accepted" >&2; exit 1
fi
if ( validate_port "0" "--mesh-port" ) 2>/dev/null \
  || ( validate_port "0001" "--mesh-port" ) 2>/dev/null \
  || ( validate_port "070" "--mesh-port" ) 2>/dev/null \
  || ( validate_port "70000" "--mesh-port" ) 2>/dev/null \
  || ( validate_port "99999999999999999999999" "--mesh-port" ) 2>/dev/null; then
  echo "invalid port unexpectedly accepted" >&2; exit 1
fi

# 3. Label splitting must not perform pathname globbing and must reject duplicate keys.
out_toml="$1"
FLEET_URL="https://fleet.example.com:8443"
CA_FP="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
JOIN_TOKEN='kjt_tok"1\2'
NODE_LABELS="tier=web*,region=eu-west"
{{
  printf 'schema = "kiri.node/v1"\n\n'
  printf '[node]\nhostname = "vps-01"\nimage = "host-linux"\nrollback_timeout_secs = 90\n\n'
  printf '[fleet]\ncontroller = "%s"\nca_fingerprint = "%s"\njoin_token = "%s"\nmesh_port = 51821\n' \
    "$(toml_escape_basic "$FLEET_URL")" "$CA_FP" "$(toml_escape_basic "$JOIN_TOKEN")"
  printf '\n[fleet.labels]\n'
  seen_keys=","
  rest="${{NODE_LABELS}},"
  while [ -n "$rest" ]; do
    pair="${{rest%%,*}}"
    rest="${{rest#*,}}"
    [ -n "$pair" ] || continue
    lk="${{pair%%=*}}"
    lv="${{pair#*=}}"
    case "$seen_keys" in *,"${{lk}}",*) fail "duplicate" ;; esac
    seen_keys="${{seen_keys}}${{lk}},"
    printf '"%s" = "%s"\n' "$lk" "$(toml_escape_basic "$lv")"
  done
}} >"$out_toml"

# 4. read_existing_fleet_field must round-trip escaped controller/token values cleanly.
got_ctrl="$(read_existing_fleet_field "$out_toml" controller)"
got_tok="$(read_existing_fleet_field "$out_toml" join_token)"
[ "$got_ctrl" = "\"$(toml_escape_basic "$FLEET_URL")\"" ] || {{ echo "ctrl mismatch: $got_ctrl" >&2; exit 1; }}
[ "$got_tok" = "\"$(toml_escape_basic "$JOIN_TOKEN")\"" ] || {{ echo "tok mismatch: $got_tok" >&2; exit 1; }}
"#
    );

    let tmp = std::env::temp_dir().join(format!("kiri-install-sh-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    // Create a file matching `tier=web*` to prove no glob expansion occurs.
    std::fs::write(tmp.join("tier=web-glob-trap"), b"").unwrap();
    let out_toml = tmp.join("node.toml");

    let status = Command::new("/bin/sh")
        .arg("-c")
        .arg(&probe)
        .arg("install-sh-test")
        .arg(&out_toml)
        .current_dir(&tmp)
        .output()
        .expect("run /bin/sh");
    assert!(
        status.status.success(),
        "POSIX sh probe failed: stdout={} stderr={}",
        String::from_utf8_lossy(&status.stdout),
        String::from_utf8_lossy(&status.stderr)
    );

    let raw = std::fs::read_to_string(&out_toml).expect("read generated node.toml");
    let parsed = kiri_node_config::NodeConfig::parse_toml(&raw).expect("parse generated node.toml");
    assert_eq!(parsed.node.hostname, "vps-01");
    assert_eq!(parsed.fleet.controller.as_deref(), Some("https://fleet.example.com:8443"));
    assert_eq!(parsed.fleet.join_token.as_deref(), Some(r#"kjt_tok"1\2"#));
    assert_eq!(parsed.fleet.mesh_port, 51821);
    assert_eq!(parsed.fleet.labels.get("tier").map(String::as_str), Some("web*"));
    assert_eq!(parsed.fleet.labels.get("region").map(String::as_str), Some("eu-west"));

    let _ = std::fs::remove_dir_all(&tmp);
}
