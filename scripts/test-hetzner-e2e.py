#!/usr/bin/env python3
"""Live Hetzner Cloud End-to-End Test Runner for Kiri Linux x86_64, Kiri Fleet, and Kiri CRI.

Provisions real Hetzner Cloud servers (zero QEMU), flashes Kiri Linux 0.2.0 directly onto `/dev/sda`
via Hetzner Rescue Mode with dual BIOS + UEFI GRUB2, verifies zero-PKI CA-pinned Fleet enrollment,
Team RBAC, 3-node HA embedded-etcd Kubernetes on Kiri CRI (`kiri://0.0.0`) over encrypted kernel
WireGuard `wg0`, live canary A/B OS upgrade (`Kiri Linux 0.2.0` -> `Kiri Linux 0.2.1`) with real
Hetzner reboots into Slot B, standalone Kiri CRI + full 109-spec CNCF `critest v1.37.0` + Docker
Engine API check, and official Kubernetes conformance via `hydrophone`.

STRICT SAFETY GUARANTEES:
  1. Never prints, logs, echoes, or hardcodes any Hetzner API token or Fleet bearer token.
     Reads `HCLOUD_TOKEN` from the environment (or optionally from macOS Keychain when
     `HCLOUD_KEYCHAIN_SERVICE` is set) and passes it only via `env={"HCLOUD_TOKEN": ...}`.
  2. Never touches, modifies, reboots, or deletes any existing server in the Hetzner project.
     Every server created here uses prefix `kiri-linux-test-` AND `--label kiri-linux-test=true`.
     Cleanup queries only `hcloud server list -l kiri-linux-test=true -o noheader -o columns=name`
     and double-checks `name.startswith("kiri-linux-test-")` before deleting.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
MUSL_TARGET = "x86_64-unknown-linux-musl"
TEST_SERVER_PREFIX = "kiri-linux-test-"
TEST_SERVER_LABEL = "kiri-linux-test=true"

CONTROLLER_NAME = "kiri-linux-test-fleet"
HA_NODE_NAMES = (
    "kiri-linux-test-cp-1",
    "kiri-linux-test-cp-2",
    "kiri-linux-test-cp-3",
)
CRI_NODE_NAME = "kiri-linux-test-cri-1"
CLUSTER_NAME = "hetzner-ha"
K3S_VERSION = "v1.31.4+k3s1"
CRITEST_VERSION = "v1.37.0"
HYDROPHONE_VERSION = "v0.8.0"

# Kiri intentionally enforces its host-boundary seccomp filter (`Seccomp: 2`) on all containers
# and restricts localhost seccomp profiles to `/var/lib/kubelet/seccomp` (see kiri/tests/cri/critest.sh).
CRITEST_EXPECTED_SKIPS = (
    "should support seccomp unconfined on the container|"
    "should support nil profile, which is unconfined|"
    "should support seccomp localhost profile on the container|"
    "runtime should support an seccomp profile that blocks setting hostname with SYS_ADMIN"
)

QUICK_CONFORMANCE_FOCUS = (
    r"("
    r"Simple pod should contain last line of the log|"
    r"Pods should be submitted and removed|"
    r"DNS should provide DNS for the cluster|"
    r"ConfigMap should be consumable from pods in volume|"
    r"Secrets should be consumable from pods in volume|"
    r"Services should serve a basic endpoint from pods"
    r").*\[Conformance\]"
)

PAIRING_ALPHABET = set("23456789ABCDEFGHJKLMNPQRSTUVWXYZ")
HEX_CHARS = set("0123456789abcdef")


class E2EError(Exception):
    """Test stage or safety check failure."""


@dataclass
class StageRecord:
    name: str
    passed: bool
    duration_secs: float
    detail: str


@dataclass
class RunMetrics:
    stages: list[StageRecord] = field(default_factory=list)
    initial_os_version: str = ""
    upgraded_os_version: str = ""
    runtime_version: str = ""
    critest_summary: str = "not run"
    docker_api_summary: str = "not run"
    hydrophone_summary: str = "skipped"
    cleanup_summary: str = "pending"


def log(msg: str) -> None:
    print(msg, flush=True)


def redact_secrets(text: str, secrets: list[str]) -> str:
    out = text
    for sec in secrets:
        if sec and len(sec) >= 6:
            out = out.replace(sec, "<redacted>")
    return out


# ---------------------------------------------------------------- Safety & Keychain


def assert_safe_test_server_name(name: str) -> None:
    stripped = name.strip()
    if not stripped.startswith(TEST_SERVER_PREFIX) or len(stripped) <= len(TEST_SERVER_PREFIX):
        raise E2EError(
            f"SAFETY ABORT: refusing to operate on server {stripped!r} "
            f"(must start with {TEST_SERVER_PREFIX!r})"
        )


def load_hetzner_token() -> str:
    env_tok = os.environ.get("HCLOUD_TOKEN", "").strip()
    if env_tok:
        return env_tok
    kc_service = os.environ.get("HCLOUD_KEYCHAIN_SERVICE", "").strip()
    if kc_service:
        kc_account = os.environ.get("HCLOUD_KEYCHAIN_ACCOUNT", "api-token").strip()
        res = subprocess.run(
            ["security", "find-generic-password", "-s", kc_service, "-a", kc_account, "-w"],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()
    raise E2EError("set HCLOUD_TOKEN (or HCLOUD_KEYCHAIN_SERVICE on macOS) to run Hetzner Cloud E2E tests")


load_hetzner_token_from_keychain = load_hetzner_token


def hcloud(
    token: str,
    args: list[str],
    *,
    check: bool = True,
    timeout: int = 120,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["HCLOUD_TOKEN"] = token
    res = subprocess.run(
        ["hcloud", *args],
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if check and res.returncode != 0:
        combined = redact_secrets(((res.stderr or "") + "\n" + (res.stdout or "")).strip(), [token])
        safe_args = redact_secrets(" ".join(args), [token])
        raise E2EError(f"hcloud {safe_args} failed (rc={res.returncode}): {combined}")
    return res


def list_labeled_test_servers(token: str) -> list[str]:
    res = hcloud(
        token,
        [
            "server",
            "list",
            "-l",
            TEST_SERVER_LABEL,
            "-o",
            "noheader",
            "-o",
            "columns=name",
        ],
        check=True,
        timeout=30,
    )
    names: list[str] = []
    for line in res.stdout.splitlines():
        candidate = line.strip()
        if not candidate:
            continue
        if not candidate.startswith(TEST_SERVER_PREFIX):
            raise E2EError(
                f"SAFETY ABORT: server {candidate!r} carries label {TEST_SERVER_LABEL} "
                f"but does not start with {TEST_SERVER_PREFIX!r}; refusing automatic deletion"
            )
        assert_safe_test_server_name(candidate)
        names.append(candidate)
    return names


def cleanup_test_servers(token: str) -> str:
    names = list_labeled_test_servers(token)
    if not names:
        return "0 test servers present (verified clean)"

    log(f"cleaning up {len(names)} test server(s): {', '.join(names)}")
    for name in names:
        assert_safe_test_server_name(name)
        if not name.startswith(TEST_SERVER_PREFIX):
            raise E2EError(f"SAFETY ABORT: {name!r} missing required prefix")
        hcloud(token, ["server", "delete", name], check=False, timeout=90)

    deadline = time.time() + 60.0
    remaining: list[str] = []
    while time.time() < deadline:
        remaining = list_labeled_test_servers(token)
        if not remaining:
            return f"destroyed {len(names)} test server(s) ({', '.join(names)}); verified 0 remain"
        time.sleep(2.0)
    raise E2EError(f"test servers still present after cleanup: {remaining}")


# ---------------------------------------------------------------- Subprocess & SSH Helpers


def run_local(
    cmd: list[str],
    *,
    cwd: Path = REPO_ROOT,
    check: bool = True,
    timeout: int = 300,
    secrets: list[str] | None = None,
    env_extra: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    res = subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if check and res.returncode != 0:
        combined = ((res.stderr or "") + "\n" + (res.stdout or "")).strip()
        tail = "\n".join(combined.splitlines()[-20:])
        redacted_tail = redact_secrets(tail, secrets or [])
        redacted_cmd = redact_secrets(" ".join(cmd[:4]), secrets or [])
        raise E2EError(f"command '{redacted_cmd}' failed (rc={res.returncode}):\n{redacted_tail}")
    return res


def ssh_base_opts(ssh_identity: Path, connect_timeout: int = 8) -> list[str]:
    return [
        "-i",
        str(ssh_identity),
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "LogLevel=ERROR",
        "-o",
        "ServerAliveInterval=30",
        "-o",
        "ServerAliveCountMax=4",
        "-o",
        f"ConnectTimeout={connect_timeout}",
    ]


def ssh_run(
    ip: str,
    ssh_identity: Path,
    remote_cmd: str,
    *,
    input_text: str | None = None,
    check: bool = True,
    timeout: int = 180,
    secrets: list[str] | None = None,
) -> subprocess.CompletedProcess[str]:
    cmd = ["ssh", *ssh_base_opts(ssh_identity), f"root@{ip}", remote_cmd]
    res = subprocess.run(
        cmd,
        input=input_text,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if check and res.returncode != 0:
        combined = ((res.stderr or "") + "\n" + (res.stdout or "")).strip()
        tail = "\n".join(combined.splitlines()[-20:])
        safe_tail = redact_secrets(tail, secrets or [])
        raise E2EError(f"SSH root@{ip} failed (rc={res.returncode}):\n{safe_tail}")
    return res


def scp_upload(
    ip: str,
    ssh_identity: Path,
    local_paths: list[Path],
    remote_dest: str,
    *,
    recursive: bool = False,
    timeout: int = 300,
) -> None:
    cmd = ["scp", *ssh_base_opts(ssh_identity)]
    if recursive:
        cmd.append("-r")
    cmd.extend(str(p) for p in local_paths)
    cmd.append(f"root@{ip}:{remote_dest}")
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    if res.returncode != 0:
        detail = (res.stderr or res.stdout).strip()
        raise E2EError(f"SCP upload to {ip}:{remote_dest} failed: {detail}")


def wait_for_ssh(
    ip: str,
    ssh_identity: Path,
    *,
    expect_rescue: bool = False,
    timeout: float = 180.0,
) -> str:
    deadline = time.time() + timeout
    probe = (
        "if [ -d /root/.oldroot ] || grep -qi rescue /etc/motd /etc/hostname 2>/dev/null; "
        "then echo RESCUE_OK; else echo NORMAL_OK; fi"
    )
    last_err = ""
    while time.time() < deadline:
        try:
            res = ssh_run(ip, ssh_identity, probe, check=False, timeout=12)
            if res.returncode == 0:
                marker = res.stdout.strip()
                if expect_rescue and "RESCUE_OK" in marker:
                    return marker
                if not expect_rescue and ("NORMAL_OK" in marker or "RESCUE_OK" in marker):
                    return marker
                last_err = f"SSH answered with {marker!r} (waiting for rescue={expect_rescue})"
            else:
                last_err = (res.stderr or res.stdout).strip()
        except subprocess.TimeoutExpired:
            last_err = "SSH connect timed out"
        time.sleep(2.5)
    mode = "Hetzner Rescue SSH" if expect_rescue else "SSH"
    raise E2EError(f"timed out waiting for {mode} on {ip}: {last_err}")


def create_test_server(
    token: str,
    *,
    name: str,
    server_type: str,
    location: str,
    ssh_key_name: str,
    image: str = "ubuntu-24.04",
) -> str:
    assert_safe_test_server_name(name)
    res = hcloud(
        token,
        [
            "server",
            "create",
            "--name",
            name,
            "--type",
            server_type,
            "--image",
            image,
            "--location",
            location,
            "--ssh-key",
            ssh_key_name,
            "--label",
            TEST_SERVER_LABEL,
            "-o",
            "json",
        ],
        check=True,
        timeout=180,
    )
    payload = json.loads(res.stdout)
    srv = payload.get("server", payload)
    ip = (
        srv.get("public_net", {})
        .get("ipv4", {})
        .get("ip", "")
        .strip()
    )
    if not ip:
        raise E2EError(f"created server {name} has no public IPv4 address in hcloud response")
    return ip


def is_valid_pairing_code(code: str) -> bool:
    if len(code) != 7 or code[3] != "-":
        return False
    return all(ch in PAIRING_ALPHABET for idx, ch in enumerate(code) if idx != 3)


def unwrap_list(payload: object, *keys: str) -> list[dict]:
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in keys:
            val = payload.get(key)
            if isinstance(val, list):
                return val
    raise E2EError(f"expected JSON list or dict{keys!r}, got: {type(payload).__name__}")


def rewrite_kubeconfig_server(raw_yaml: str, server_url: str) -> str:
    lines: list[str] = []
    for line in raw_yaml.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("server:"):
            indent = line[: len(line) - len(stripped)]
            lines.append(f"{indent}server: {server_url}")
        else:
            lines.append(line)
    return "\n".join(lines) + "\n"


def render_rescue_flash_script(
    *,
    hostname: str,
    ctrl_ip: str,
    ca_fp: str,
    join_token: str,
    labels: str,
    bundle_sha256: str,
) -> str:
    """Shell script piped via stdin (never command-line ps) to flash Kiri Linux 0.2.0 in Rescue Mode."""
    base_cmdline = (
        f"rdinit=/init "
        f"kiri.fleet=https://{ctrl_ip}:9443 "
        f"kiri.join={join_token} "
        f"kiri.ca_fp={ca_fp} "
        f"kiri.token={join_token} "
        f"kiri.labels={labels} "
        f"kiri.hostname={hostname} "
        f"console=ttyS0,115200 console=tty0 net.ifnames=0"
    )
    grub_cfg = (
        "# Generated by test-hetzner-e2e.py in Hetzner Rescue Mode.\n"
        "set timeout=2\n"
        'set default="0"\n'
        'set fallback="1"\n'
        "serial --unit=0 --speed=115200\n"
        "terminal_input serial console\n"
        "terminal_output serial console\n\n"
        'menuentry "Kiri Linux slot A (active)" --id kiri-slot-a {\n'
        f"    linux /kiri/slot-a/vmlinuz {base_cmdline} kiri.slot=a\n"
        "    initrd /kiri/slot-a/initramfs.cpio.gz\n"
        "}\n\n"
        'menuentry "Kiri Linux slot B (fallback)" --id kiri-slot-b {\n'
        f"    linux /kiri/slot-b/vmlinuz {base_cmdline} kiri.slot=b\n"
        "    initrd /kiri/slot-b/initramfs.cpio.gz\n"
        "}\n"
    )
    boot_json = json.dumps(
        {
            "active_slot": "A",
            "committed_slot": "A",
            "trial_active": False,
            "boot_attempts": 0,
            "max_attempts": 1,
            "slot_a_image": "Kiri Linux 0.2.0",
            "slot_b_image": "Kiri Linux 0.2.0",
            "slot_a_sha256": bundle_sha256,
            "slot_b_sha256": bundle_sha256,
        },
        indent=2,
    )
    return f"""set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

need_pkgs=()
command -v sgdisk >/dev/null 2>&1 || need_pkgs+=(gdisk)
command -v mkfs.vfat >/dev/null 2>&1 || need_pkgs+=(dosfstools)
command -v mkfs.ext4 >/dev/null 2>&1 || need_pkgs+=(e2fsprogs)
command -v grub-install >/dev/null 2>&1 || need_pkgs+=(grub2-common grub-pc-bin grub-efi-amd64-bin)
[ -d /usr/lib/grub/i386-pc ] || need_pkgs+=(grub-pc-bin)
[ -d /usr/lib/grub/x86_64-efi ] || need_pkgs+=(grub-efi-amd64-bin)

if [ "${{#need_pkgs[@]}}" -gt 0 ]; then
  apt-get update -qq
  apt-get install -y -qq "${{need_pkgs[@]}}" >/dev/null
fi

DISK="/dev/sda"
if [ ! -b "$DISK" ]; then
  echo "error: $DISK block device not found" >&2
  exit 1
fi

umount -R /mnt/boot 2>/dev/null || true
umount -R /mnt/state 2>/dev/null || true
swapoff -a 2>/dev/null || true

wipefs -a "$DISK" >/dev/null
sgdisk --zap-all "$DISK" >/dev/null
sgdisk -n 1:2048:+1M -t 1:ef02 -c 1:BIOS_BOOT "$DISK" >/dev/null
sgdisk -n 2:0:+1024M -t 2:ef00 -c 2:KIRI_BOOT "$DISK" >/dev/null
sgdisk -n 3:0:0 -t 3:8300 -c 3:KIRI_STATE "$DISK" >/dev/null
partprobe "$DISK" 2>/dev/null || blockdev --rereadpt "$DISK" || true
udevadm settle || sleep 1

for _ in $(seq 1 20); do
  [ -b "${{DISK}}2" ] && [ -b "${{DISK}}3" ] && break
  sleep 0.5
done

mkfs.vfat -F 32 -n KIRI_BOOT "${{DISK}}2" >/dev/null
mkfs.ext4 -F -q -L KIRI_STATE "${{DISK}}3"

mkdir -p /mnt/boot /tmp/kiri-bundle
mount -t vfat "${{DISK}}2" /mnt/boot

tar -xzf /tmp/kiri-0.2.0-bundle.tar.gz -C /tmp/kiri-bundle
mkdir -p /mnt/boot/kiri/slot-a /mnt/boot/kiri/slot-b /mnt/boot/EFI/BOOT /mnt/boot/boot/grub /mnt/boot/grub

cp /tmp/kiri-bundle/vmlinuz /mnt/boot/kiri/slot-a/vmlinuz
cp /tmp/kiri-bundle/initramfs.cpio.gz /mnt/boot/kiri/slot-a/initramfs.cpio.gz
cp /tmp/kiri-bundle/os-version /mnt/boot/kiri/slot-a/os-version

cp /tmp/kiri-bundle/vmlinuz /mnt/boot/kiri/slot-b/vmlinuz
cp /tmp/kiri-bundle/initramfs.cpio.gz /mnt/boot/kiri/slot-b/initramfs.cpio.gz
cp /tmp/kiri-bundle/os-version /mnt/boot/kiri/slot-b/os-version

grub-install --target=i386-pc --boot-directory=/mnt/boot/boot --recheck "$DISK" >/dev/null 2>&1
grub-install --target=x86_64-efi --efi-directory=/mnt/boot --boot-directory=/mnt/boot/boot --removable --no-nvram >/dev/null 2>&1

cat > /mnt/boot/boot/grub/grub.cfg <<'EOF_GRUB'
{grub_cfg}EOF_GRUB
cp /mnt/boot/boot/grub/grub.cfg /mnt/boot/EFI/BOOT/grub.cfg

cat > /mnt/boot/grub/grub.cfg <<'EOF_FWD'
search --no-floppy --set=root --label KIRI_BOOT
configfile ($root)/boot/grub/grub.cfg
EOF_FWD

cat > /mnt/boot/boot.json <<'EOF_META'
{boot_json}
EOF_META

[ -s /mnt/boot/EFI/BOOT/BOOTX64.EFI ] || {{ echo "missing BOOTX64.EFI" >&2; exit 1; }}
[ -s /mnt/boot/kiri/slot-a/vmlinuz ] || {{ echo "missing slot-a vmlinuz" >&2; exit 1; }}
[ -s /mnt/boot/kiri/slot-a/initramfs.cpio.gz ] || {{ echo "missing slot-a initramfs" >&2; exit 1; }}

rm -rf /tmp/kiri-0.2.0-bundle.tar.gz /tmp/kiri-bundle /tmp/fleet-ca.crt
sync
umount /mnt/boot
sync
echo "FLASH_OK {hostname}"
nohup sh -c 'sleep 1; reboot -f' >/dev/null 2>&1 &
"""


# ---------------------------------------------------------------- CLI


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Automated live Hetzner Cloud E2E test suite for Kiri Linux, Kiri Fleet, and Kiri CRI."
    )
    parser.add_argument(
        "--location",
        default="fsn1",
        help="Hetzner Cloud location (default: fsn1)",
    )
    parser.add_argument(
        "--controller-type",
        default="cx23",
        help="Hetzner server type for kiri-fleetd controller VM (default: cx23)",
    )
    parser.add_argument(
        "--node-type",
        default="cx33",
        help="Hetzner server type for the 3 HA Kubernetes Kiri Linux nodes (default: cx33)",
    )
    parser.add_argument(
        "--cri-type",
        default="cx23",
        help="Hetzner server type for the standalone Kiri CRI node (default: cx23)",
    )
    parser.add_argument(
        "--ssh-key-name",
        default=os.environ.get("HCLOUD_SSH_KEY_NAME", "kiri-linux-e2e"),
        help="Hetzner Cloud SSH key name (default: $HCLOUD_SSH_KEY_NAME or kiri-linux-e2e)",
    )
    parser.add_argument(
        "--ssh-identity",
        type=Path,
        default=Path(os.environ.get("HCLOUD_SSH_IDENTITY", str(Path.home() / ".ssh" / "id_ed25519"))),
        help="local SSH private key path (default: $HCLOUD_SSH_IDENTITY or ~/.ssh/id_ed25519)",
    )
    parser.add_argument(
        "--artifacts-dir",
        type=Path,
        default=REPO_ROOT / "dist" / "hetzner",
        help="directory holding built Hetzner OS release bundles (default: dist/hetzner)",
    )
    parser.add_argument(
        "--skip-build",
        action="store_true",
        help="skip cargo compilation and kiri-imgbuild hetzner if artifacts already exist",
    )
    parser.add_argument(
        "--skip-hydrophone",
        action="store_true",
        help="skip Stage 7 Kubernetes conformance run via hydrophone",
    )
    parser.add_argument(
        "--quick-conformance",
        action="store_true",
        help="run a focused subset of [Conformance] specs in Stage 7 for fast verification",
    )
    parser.add_argument(
        "--hydrophone-focus",
        default="",
        help="custom regex passed to hydrophone --focus (default: full --conformance suite)",
    )
    parser.add_argument(
        "--hydrophone-parallel",
        type=int,
        default=8,
        help="parallelism when running focused non-serial hydrophone tests (default: 8)",
    )
    parser.add_argument(
        "--keep-on-fail",
        action="store_true",
        help="keep kiri-linux-test=true servers alive if a stage fails (default: always destroy)",
    )
    parser.add_argument(
        "--cleanup-only",
        action="store_true",
        help="only delete stray servers matching label kiri-linux-test=true and prefix kiri-linux-test-",
    )
    return parser.parse_args(argv)


# ---------------------------------------------------------------- Main Test Runner


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))

    hcloud_token = ""
    try:
        hcloud_token = load_hetzner_token_from_keychain()
    except E2EError as err:
        print(f"error: {err}", file=sys.stderr)
        return 1

    if args.cleanup_only:
        try:
            summary = cleanup_test_servers(hcloud_token)
            log(f"Cleanup complete: {summary}")
            return 0
        except E2EError as err:
            print(f"cleanup error: {redact_secrets(str(err), [hcloud_token])}", file=sys.stderr)
            return 1

    metrics = RunMetrics()
    work_dir = Path(tempfile.mkdtemp(prefix="kiri-hetzner-e2e-"))
    artifacts_dir = args.artifacts_dir.resolve()
    ssh_identity = args.ssh_identity.expanduser().resolve()

    linux_fleetd = REPO_ROOT / "target" / MUSL_TARGET / "release" / "kiri-fleetd"
    linux_kirictl = REPO_ROOT / "target" / MUSL_TARGET / "release" / "kirictl"
    linux_initd = REPO_ROOT / "target" / MUSL_TARGET / "release" / "kiri-initd"
    host_kirictl_rel = REPO_ROOT / "target" / "release" / "kirictl"
    host_kirictl_dbg = REPO_ROOT / "target" / "debug" / "kirictl"
    host_kirictl = host_kirictl_rel

    ctrl_ip = ""
    fleet_url = ""
    ca_fp = ""
    ca_cert_pem = ""
    admin_token = ""
    ha_join_token = ""
    cri_join_token = ""
    bundle_020_sha256 = ""
    bundle_021_sha256 = ""

    node_ips: dict[str, str] = {}
    machine_ids: dict[str, str] = {}
    cluster_kubeconfig = work_dir / "hetzner-ha.kubeconfig"
    all_secrets: list[str] = [hcloud_token]
    suite_failed = False
    suite_t0 = time.time()

    def run_stage(title: str, fn) -> None:
        nonlocal suite_failed
        t0 = time.time()
        log(f"\n==> [{title}]")
        try:
            detail = fn() or "ok"
            dt = time.time() - t0
            safe_detail = redact_secrets(detail, all_secrets)
            metrics.stages.append(StageRecord(title, True, dt, safe_detail))
            log(f"    PASS ({dt:.1f}s): {safe_detail}")
        except Exception as exc:
            dt = time.time() - t0
            suite_failed = True
            safe_err = redact_secrets(str(exc), all_secrets)
            metrics.stages.append(StageRecord(title, False, dt, safe_err))
            log(f"    FAIL ({dt:.1f}s): {safe_err}")
            raise

    def fleet_ctl(
        *subargs: str,
        token_override: str | None = None,
        json_out: bool = True,
        check: bool = True,
        timeout: int = 45,
    ) -> subprocess.CompletedProcess[str]:
        tok = token_override if token_override is not None else admin_token
        isolated_home = work_dir / "kirictl-home"
        isolated_home.mkdir(parents=True, exist_ok=True)
        env_extra = {
            "HOME": str(isolated_home),
            "KIRI_CONFIG": str(work_dir / "kirictl-empty.toml"),
            "KIRI_FLEET": fleet_url,
            "KIRI_CA_FP": ca_fp,
            "KIRI_ADMIN_TOKEN": tok,
        }
        mapped: list[str]
        if subargs == ("overview",):
            mapped = ["status", "--fleet"]
        elif subargs == ("releases",):
            mapped = ["release", "ls"]
        elif subargs == ("machines",):
            mapped = ["node", "ls"]
        elif len(subargs) >= 2 and subargs[0] == "approve":
            mapped = ["node", "approve", *subargs[1:]]
        elif len(subargs) >= 2 and subargs[0] == "token":
            mapped = ["token", *subargs[1:]]
        elif len(subargs) >= 2 and subargs[0] == "users":
            mapped = ["user", *subargs[1:]]
        elif len(subargs) >= 2 and subargs[0] == "cluster" and subargs[1] == "list":
            mapped = ["cluster", "ls", *subargs[2:]]
        elif len(subargs) >= 2 and subargs[0] == "cluster" and subargs[1] == "kubeconfig":
            mapped = ["kubeconfig", *subargs[2:]]
        elif len(subargs) == 4 and subargs[0] == "cluster" and subargs[1] == "upgrade":
            mapped = ["upgrade", subargs[3], "-c", subargs[2]]
        elif len(subargs) >= 2 and subargs[0] == "cluster" and subargs[1] == "create":
            mapped = ["cluster", "create", *subargs[2:]]
        elif len(subargs) == 4 and subargs[0] == "config" and subargs[1] == "apply":
            mapped = ["apply", subargs[3], "-n", subargs[2]]
        elif len(subargs) >= 3 and subargs[0] == "config" and subargs[1] == "export":
            mapped = ["node", "export", *subargs[2:]]
        else:
            mapped = list(subargs)

        cmd = [str(host_kirictl), *mapped]
        if json_out:
            cmd.append("--json")
        return run_local(cmd, env_extra=env_extra, check=check, timeout=timeout, secrets=all_secrets)

    def fetch_ready_kubeconfig(target_cp_ip: str | None = None) -> Path:
        res = fleet_ctl(
            "cluster",
            "kubeconfig",
            CLUSTER_NAME,
            "--out",
            str(cluster_kubeconfig),
            json_out=False,
            check=True,
            timeout=25,
        )
        _ = res
        raw = cluster_kubeconfig.read_text()
        ip = target_cp_ip or node_ips[HA_NODE_NAMES[0]]
        cluster_kubeconfig.write_text(rewrite_kubeconfig_server(raw, f"https://{ip}:6443"))
        cluster_kubeconfig.chmod(0o600)
        return cluster_kubeconfig

    def kubectl_ha(kargs: list[str], *, check: bool = True, timeout: int = 45) -> subprocess.CompletedProcess[str]:
        """Run kubectl against any reachable HA control-plane endpoint (resilient across rolling reboots)."""
        raw_res = fleet_ctl(
            "cluster",
            "kubeconfig",
            CLUSTER_NAME,
            json_out=False,
            check=False,
            timeout=20,
        )
        base_yaml = (
            raw_res.stdout
            if (raw_res.returncode == 0 and "apiVersion: v1" in raw_res.stdout)
            else (cluster_kubeconfig.read_text() if cluster_kubeconfig.is_file() else "")
        )
        if not base_yaml:
            raise E2EError("cluster kubeconfig is not available yet")

        attempts = 3 if check else 1
        last_res: subprocess.CompletedProcess[str] | None = None
        last_errors: list[str] = []
        for attempt in range(attempts):
            last_errors = []
            for cp_name in HA_NODE_NAMES:
                ip = node_ips.get(cp_name)
                if not ip:
                    continue
                kc_tmp = work_dir / f"kc-{cp_name}.yaml"
                kc_tmp.write_text(rewrite_kubeconfig_server(base_yaml, f"https://{ip}:6443"))
                kc_tmp.chmod(0o600)
                res = run_local(
                    ["kubectl", "--kubeconfig", str(kc_tmp), "--request-timeout=25s", *kargs],
                    check=False,
                    timeout=timeout,
                    secrets=all_secrets,
                )
                last_res = res
                if res.returncode == 0:
                    cluster_kubeconfig.write_text(kc_tmp.read_text())
                    cluster_kubeconfig.chmod(0o600)
                    return res
                err_msg = (res.stderr or res.stdout).strip().splitlines()
                last_errors.append(f"{cp_name}({ip}): {' | '.join(err_msg[-3:])}")
            if attempt + 1 < attempts:
                time.sleep(5.0)
        if check and last_res is not None:
            raise E2EError(f"kubectl {' '.join(kargs[:4])} failed across all 3 HA nodes: {'; '.join(last_errors)}")
        if last_res is None:
            raise E2EError("no HA control-plane IPs recorded")
        return last_res

    try:
        # ------------------------------------------------------------------
        # Stage 0: Preflight & Safety
        # ------------------------------------------------------------------
        def stage_0_preflight() -> str:
            nonlocal host_kirictl, bundle_020_sha256, bundle_021_sha256

            for tool in ("hcloud", "ssh", "scp", "kubectl", "openssl"):
                if shutil.which(tool) is None:
                    raise E2EError(f"required host CLI '{tool}' not found in PATH")
            if not ssh_identity.is_file():
                raise E2EError(f"SSH private key missing at {ssh_identity}")

            # Verify hcloud API connectivity & SSH key registration without touching existing servers.
            srv_list = hcloud(
                hcloud_token,
                ["server", "list", "-o", "noheader", "-o", "columns=name"],
                check=True,
                timeout=30,
            )
            existing_count = len([ln for ln in srv_list.stdout.splitlines() if ln.strip()])
            hcloud(
                hcloud_token,
                ["ssh-key", "describe", args.ssh_key_name],
                check=True,
                timeout=20,
            )

            # Remove any stale kiri-linux-test-* servers left over from an interrupted run.
            stale = list_labeled_test_servers(hcloud_token)
            if stale:
                cleanup_test_servers(hcloud_token)

            if not args.skip_build:
                log("compiling x86_64 musl binaries (kiri-initd, kiri-fleetd, kirictl, kiri-imgbuild) and host kirictl/kiri-imgbuild")
                run_local(
                    [
                        "cargo",
                        "zigbuild",
                        "--locked",
                        "--target",
                        MUSL_TARGET,
                        "--bin",
                        "kiri-initd",
                        "--bin",
                        "kiri-fleetd",
                        "--bin",
                        "kirictl",
                        "--bin",
                        "kiri-imgbuild",
                        "--release",
                    ],
                    timeout=600,
                )
                run_local(
                    ["cargo", "build", "--locked", "--bin", "kirictl", "--bin", "kiri-imgbuild", "--release"],
                    timeout=300,
                )
                run_local(
                    [
                        str(REPO_ROOT / "target" / "release" / "kiri-imgbuild"),
                        "hetzner",
                        "--out",
                        str(artifacts_dir),
                    ],
                    timeout=600,
                )

            if host_kirictl_rel.is_file():
                host_kirictl = host_kirictl_rel
            elif host_kirictl_dbg.is_file():
                host_kirictl = host_kirictl_dbg
            else:
                raise E2EError(
                    f"missing host kirictl binary at {host_kirictl_rel} (run without --skip-build)"
                )

            for req_bin in (linux_fleetd, linux_kirictl, linux_initd, host_kirictl):
                if not req_bin.is_file():
                    raise E2EError(
                        f"required compiled binary missing: {req_bin} (run without --skip-build)"
                    )

            m020 = artifacts_dir / "releases" / "0.2.0" / "x86_64" / "manifest.json"
            b020 = artifacts_dir / "releases" / "0.2.0" / "x86_64" / "bundle.tar.gz"
            m021 = artifacts_dir / "releases" / "0.2.1" / "x86_64" / "manifest.json"
            b021 = artifacts_dir / "releases" / "0.2.1" / "x86_64" / "bundle.tar.gz"
            for req_art in (m020, b020, m021, b021):
                if not req_art.is_file() or req_art.stat().st_size == 0:
                    raise E2EError(f"missing Hetzner release artifact: {req_art}")

            bundle_020_sha256 = json.loads(m020.read_text())["sha256"]
            bundle_021_sha256 = json.loads(m021.read_text())["sha256"]
            if bundle_020_sha256 == bundle_021_sha256:
                raise E2EError("0.2.0 and 0.2.1 bundles have identical SHA-256 digests")

            return (
                f"Hetzner API ok ({existing_count} untouched project servers), SSH key '{args.ssh_key_name}' ok, "
                f"releases 0.2.0 ({b020.stat().st_size // (1024 * 1024)} MiB) & "
                f"0.2.1 ({b021.stat().st_size // (1024 * 1024)} MiB) verified"
            )

        run_stage("Preflight & Safety Checks", stage_0_preflight)

        # ------------------------------------------------------------------
        # Stage 1: Provision Fleet Controller & Verify CA-Pinned TLS + Team RBAC
        # ------------------------------------------------------------------
        def stage_1_fleet_controller() -> str:
            nonlocal ctrl_ip, fleet_url, ca_fp, ca_cert_pem, admin_token, ha_join_token, cri_join_token
            nonlocal bundle_020_sha256, bundle_021_sha256

            ctrl_ip = create_test_server(
                hcloud_token,
                name=CONTROLLER_NAME,
                server_type=args.controller_type,
                location=args.location,
                ssh_key_name=args.ssh_key_name,
            )
            fleet_url = f"https://{ctrl_ip}:9443"
            log(f"    provisioned {CONTROLLER_NAME} ({args.controller_type}) at {ctrl_ip}; waiting for SSH...")
            wait_for_ssh(ctrl_ip, ssh_identity, expect_rescue=False, timeout=180.0)

            ssh_run(
                ctrl_ip,
                ssh_identity,
                "mkdir -p /opt/kiri/bin /opt/kiri/cache /opt/kiri/releases/0.2.0/x86_64 /opt/kiri/releases/0.2.1/x86_64 /var/lib/kiri-fleet",
            )
            # Upload a single compressed archive of static musl binaries (~13 MiB) and assemble
            # the 0.2.0 & 0.2.1 bundles directly inside Hetzner fsn1 at datacenter speed instead
            # of pushing 220 MiB over residential uplink.
            initd_bin = REPO_ROOT / "target" / "x86_64-unknown-linux-musl" / "release" / "kiri-initd"
            kiri_repo = REPO_ROOT.parent / "kiri"
            kiri_bin = next(
                (p for p in (kiri_repo / "target/x86_64-unknown-linux-musl/fast/kiri", kiri_repo / "target/x86_64-unknown-linux-musl/release/kiri") if p.is_file()),
                None,
            )
            kiri_init_bin = next(
                (p for p in (kiri_repo / "target/x86_64-unknown-linux-musl/fast/kiri-init", kiri_repo / "target/x86_64-unknown-linux-musl/release/kiri-init") if p.is_file()),
                None,
            )
            linux_imgbuild = REPO_ROOT / "target" / "x86_64-unknown-linux-musl" / "release" / "kiri-imgbuild"
            if initd_bin.is_file() and linux_imgbuild.is_file() and kiri_bin is not None and kiri_init_bin is not None:
                import tarfile as _tf
                payload_tgz = work_dir / "kiri-bins.tar.gz"
                with _tf.open(payload_tgz, "w:gz") as tf:
                    tf.add(linux_fleetd, arcname="kiri-fleetd")
                    tf.add(linux_kirictl, arcname="kirictl")
                    tf.add(linux_imgbuild, arcname="kiri-imgbuild")
                    tf.add(initd_bin, arcname="kiri-initd")
                    tf.add(kiri_bin, arcname="kiri")
                    tf.add(kiri_init_bin, arcname="kiri-init")
                sz_mib = payload_tgz.stat().st_size / (1024 * 1024)
                log(f"    uploading compressed musl binary kit ({sz_mib:.1f} MiB) & building 0.2.0/0.2.1 bundles in Hetzner fsn1...")
                scp_upload(ctrl_ip, ssh_identity, [payload_tgz], "/tmp/kiri-bins.tar.gz", timeout=300)
                ssh_run(
                    ctrl_ip,
                    ssh_identity,
                    "set -euo pipefail\n"
                    "tar -xzf /tmp/kiri-bins.tar.gz -C /opt/kiri/bin\n"
                    "mv /opt/kiri/bin/kiri-fleetd /usr/local/bin/kiri-fleetd\n"
                    "mv /opt/kiri/bin/kirictl /usr/local/bin/kirictl\n"
                    "mv /opt/kiri/bin/kiri-imgbuild /usr/local/bin/kiri-imgbuild\n"
                    "chmod 0755 /usr/local/bin/kiri-fleetd /usr/local/bin/kirictl /usr/local/bin/kiri-imgbuild /opt/kiri/bin/*\n"
                    "command -v zstd >/dev/null 2>&1 || (apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq zstd >/dev/null)\n"
                    "/usr/local/bin/kiri-imgbuild hetzner --skip-raw-image --bin-dir /opt/kiri/bin --cache-dir /opt/kiri/cache --out /opt/kiri\n"
                    "rm -f /tmp/kiri-bins.tar.gz\n",
                    timeout=300,
                )
                m020_raw = ssh_run(ctrl_ip, ssh_identity, "cat /opt/kiri/releases/0.2.0/x86_64/manifest.json").stdout
                m021_raw = ssh_run(ctrl_ip, ssh_identity, "cat /opt/kiri/releases/0.2.1/x86_64/manifest.json").stdout
                bundle_020_sha256 = json.loads(m020_raw)["sha256"]
                bundle_021_sha256 = json.loads(m021_raw)["sha256"]
            else:
                log("    uploading kiri-fleetd, kirictl, and OS release bundles (0.2.0 & 0.2.1)...")
                scp_upload(
                    ctrl_ip,
                    ssh_identity,
                    [linux_fleetd, linux_kirictl],
                    "/usr/local/bin/",
                    timeout=180,
                )
                for ver in ("0.2.0", "0.2.1"):
                    rel_src = artifacts_dir / "releases" / ver / "x86_64"
                    scp_upload(
                        ctrl_ip,
                        ssh_identity,
                        [rel_src / "bundle.tar.gz", rel_src / "manifest.json"],
                        f"/opt/kiri/releases/{ver}/x86_64/",
                        timeout=360,
                    )

            service_setup = f"""set -euo pipefail
chmod 0755 /usr/local/bin/kiri-fleetd /usr/local/bin/kirictl
cat > /etc/systemd/system/kiri-fleetd.service <<'EOF'
[Unit]
Description=Kiri Fleet Control Plane
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/kiri-fleetd --listen 0.0.0.0:9443 --public-url https://{ctrl_ip}:9443 --san {ctrl_ip} --releases-dir /opt/kiri/releases --data-dir /var/lib/kiri-fleet
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now kiri-fleetd.service

for _ in $(seq 1 40); do
  if [ -s /var/lib/kiri-fleet/admin.token ] && [ -s /var/lib/kiri-fleet/pki/ca.crt ]; then
    break
  fi
  sleep 0.5
done
[ -s /var/lib/kiri-fleet/admin.token ] || {{ journalctl -u kiri-fleetd -n 40 --no-pager >&2; exit 1; }}
"""
            ssh_run(ctrl_ip, ssh_identity, service_setup, timeout=90)

            admin_token = ssh_run(
                ctrl_ip,
                ssh_identity,
                "cat /var/lib/kiri-fleet/admin.token",
                timeout=20,
            ).stdout.strip()
            if not admin_token:
                raise E2EError("kiri-fleetd admin.token on controller VM was empty")
            all_secrets.append(admin_token)

            ca_cert_pem = ssh_run(
                ctrl_ip,
                ssh_identity,
                "cat /var/lib/kiri-fleet/pki/ca.crt",
                timeout=20,
            ).stdout
            fp_raw = ssh_run(
                ctrl_ip,
                ssh_identity,
                "openssl x509 -in /var/lib/kiri-fleet/pki/ca.crt -noout -fingerprint -sha256",
                timeout=20,
            ).stdout.strip()
            ca_fp = fp_raw.split("=", 1)[-1].replace(":", "").strip().lower()
            if len(ca_fp) != 64 or any(c not in HEX_CHARS for c in ca_fp):
                raise E2EError(f"invalid CA SHA-256 fingerprint parsed from controller: {ca_fp!r}")

            # Verify CA-pinned TLS from this Mac to the live Hetzner public IP.
            ov = json.loads(fleet_ctl("overview").stdout)
            if ov.get("ca_fingerprint") != ca_fp:
                raise E2EError(f"overview ca_fingerprint mismatch: {ov}")

            rels = unwrap_list(json.loads(fleet_ctl("releases").stdout), "releases")
            rel_images = {r.get("image") for r in rels}
            for expected_img in ("Kiri Linux 0.2.0", "Kiri Linux 0.2.1"):
                if expected_img not in rel_images:
                    raise E2EError(f"kiri-fleetd did not index {expected_img}: {rels}")

            # Mint scoped join tokens: hetzner-ha (manual approve, max_uses=3) & hetzner-cri (auto-approve, max_uses=1).
            ha_tok_obj = json.loads(
                fleet_ctl(
                    "token",
                    "create",
                    "--label",
                    "hetzner-ha",
                    "--labels",
                    "env=hetzner,pool=ha",
                    "--max-uses",
                    "3",
                    "--ttl",
                    "3600",
                ).stdout
            )
            ha_join_token = ha_tok_obj["token"]
            all_secrets.append(ha_join_token)
            if ha_tok_obj.get("summary", {}).get("auto_approve") is not False:
                raise E2EError("hetzner-ha token unexpectedly enabled auto_approve")

            cri_tok_obj = json.loads(
                fleet_ctl(
                    "token",
                    "create",
                    "--label",
                    "hetzner-cri",
                    "--labels",
                    "env=hetzner,pool=standalone-cri",
                    "--max-uses",
                    "1",
                    "--ttl",
                    "3600",
                    "--auto-approve",
                ).stdout
            )
            cri_join_token = cri_tok_obj["token"]
            all_secrets.append(cri_join_token)
            if cri_tok_obj.get("summary", {}).get("auto_approve") is not True:
                raise E2EError("hetzner-cri token did not enable auto_approve")

            # Verify Team RBAC: viewer user can read overview/machines, but mutating call returns HTTP 403.
            viewer_obj = json.loads(
                fleet_ctl(
                    "users",
                    "create",
                    "--name",
                    "hetzner-e2e-viewer",
                    "--email",
                    "viewer@kiri.test",
                    "--role",
                    "viewer",
                ).stdout
            )
            viewer_token = viewer_obj["token"]
            all_secrets.append(viewer_token)

            v_ov = fleet_ctl("overview", token_override=viewer_token, check=True)
            if v_ov.returncode != 0:
                raise E2EError("viewer role failed read-only overview query")
            v_mut = fleet_ctl(
                "token",
                "create",
                "--label",
                "viewer-denied",
                token_override=viewer_token,
                check=False,
            )
            v_mut_out = (v_mut.stderr or "") + (v_mut.stdout or "")
            if v_mut.returncode == 0 or ("403" not in v_mut_out and "forbidden" not in v_mut_out.lower()):
                raise E2EError(
                    f"expected HTTP 403 forbidden for viewer mutation, got rc={v_mut.returncode}"
                )

            return (
                f"{CONTROLLER_NAME} live at {fleet_url} (ca_fp={ca_fp[:12]}...), "
                f"releases 0.2.0 & 0.2.1 indexed, 2 join tokens minted, Team RBAC viewer=200/mutate=403 verified"
            )

        run_stage("Stage 1: Provision Fleet Controller, TLS Pinning & Team RBAC", stage_1_fleet_controller)

        # ------------------------------------------------------------------
        # Stage 2: Provision & Flash 4 Real Hetzner Servers via Rescue Mode
        # ------------------------------------------------------------------
        def stage_2_provision_and_flash() -> str:
            specs = [
                (HA_NODE_NAMES[0], args.node_type, ha_join_token, "env=hetzner,pool=ha"),
                (HA_NODE_NAMES[1], args.node_type, ha_join_token, "env=hetzner,pool=ha"),
                (HA_NODE_NAMES[2], args.node_type, ha_join_token, "env=hetzner,pool=ha"),
                (CRI_NODE_NAME, args.cri_type, cri_join_token, "env=hetzner,pool=standalone-cri"),
            ]

            def provision_and_flash_one(spec: tuple[str, str, str, str]) -> tuple[str, str]:
                name, stype, jtok, labels = spec
                assert_safe_test_server_name(name)
                ip = create_test_server(
                    hcloud_token,
                    name=name,
                    server_type=stype,
                    location=args.location,
                    ssh_key_name=args.ssh_key_name,
                )
                log(f"    [{name}] created ({stype}, ip={ip}); enabling Rescue Mode + reset...")
                hcloud(
                    hcloud_token,
                    [
                        "server",
                        "enable-rescue",
                        name,
                        "--type",
                        "linux64",
                        "--ssh-key",
                        args.ssh_key_name,
                    ],
                    check=True,
                    timeout=60,
                )
                hcloud(hcloud_token, ["server", "reset", name], check=True, timeout=60)
                time.sleep(4.0)
                wait_for_ssh(ip, ssh_identity, expect_rescue=True, timeout=210.0)
                log(f"    [{name}] Rescue SSH connected; downloading 0.2.0 bundle from fleet & flashing /dev/sda...")

                # Pull 0.2.0 bundle over Hetzner's internal 10 Gbps link from kiri-fleetd with CA verification.
                dl_script = (
                    "set -euo pipefail\n"
                    "umask 077\n"
                    "cat > /tmp/fleet-ca.crt <<'EOF_CA'\n"
                    f"{ca_cert_pem.strip()}\n"
                    "EOF_CA\n"
                    f"curl -fsSL --cacert /tmp/fleet-ca.crt "
                    f"-H {shlex.quote('Authorization: Bearer ' + admin_token)} "
                    f"{shlex.quote(fleet_url + '/v1/releases/0.2.0/x86_64/bundle.tar.gz')} "
                    "-o /tmp/kiri-0.2.0-bundle.tar.gz\n"
                    f"echo '{bundle_020_sha256}  /tmp/kiri-0.2.0-bundle.tar.gz' | sha256sum -c -\n"
                )
                ssh_run(
                    ip,
                    ssh_identity,
                    "bash -s",
                    input_text=dl_script,
                    timeout=180,
                    secrets=all_secrets,
                )

                flash_script = render_rescue_flash_script(
                    hostname=name,
                    ctrl_ip=ctrl_ip,
                    ca_fp=ca_fp,
                    join_token=jtok,
                    labels=labels,
                    bundle_sha256=bundle_020_sha256,
                )
                res = ssh_run(
                    ip,
                    ssh_identity,
                    "bash -s",
                    input_text=flash_script,
                    timeout=300,
                    secrets=all_secrets,
                )
                if f"FLASH_OK {name}" not in res.stdout:
                    raise E2EError(f"Rescue flash on {name} did not report FLASH_OK")
                log(f"    [{name}] flashed GPT (BIOS_BOOT + KIRI_BOOT + KIRI_STATE) + dual GRUB; rebooting natively!")
                return name, ip

            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                futures = [pool.submit(provision_and_flash_one, sp) for sp in specs]
                for fut in concurrent.futures.as_completed(futures):
                    name, ip = fut.result()
                    node_ips[name] = ip

            summary_pairs = ", ".join(f"{n}={node_ips[n]}" for n in (*HA_NODE_NAMES, CRI_NODE_NAME))
            return f"4 Hetzner servers flashed in parallel via Rescue Mode & booted natively ({summary_pairs})"

        run_stage("Stage 2: Provision & Flash 4 Real Hetzner Servers via Rescue Mode", stage_2_provision_and_flash)

        # ------------------------------------------------------------------
        # Stage 3: Native Hetzner Boot, Zero-PKI Enrollment & Pairing Approval
        # ------------------------------------------------------------------
        def stage_3_enrollment_and_approval() -> str:
            expected_hosts = set(HA_NODE_NAMES) | {CRI_NODE_NAME}
            deadline = time.time() + 240.0
            by_host: dict[str, dict] = {}
            while time.time() < deadline:
                res = fleet_ctl("machines", check=False, timeout=20)
                if res.returncode == 0 and res.stdout.strip():
                    machines = unwrap_list(json.loads(res.stdout), "machines")
                    by_host = {m.get("hostname", ""): m for m in machines}
                    if expected_hosts.issubset(by_host.keys()):
                        break
                time.sleep(3.0)

            missing = sorted(expected_hosts - set(by_host.keys()))
            if missing:
                raise E2EError(f"timed out waiting for Hetzner servers to enroll: missing {missing}")

            seen_mesh_ips: set[str] = set()
            codes: list[str] = []
            for cp_name in HA_NODE_NAMES:
                rec = by_host[cp_name]
                if rec.get("state") != "pending":
                    raise E2EError(f"expected {cp_name} state='pending', got {rec.get('state')!r}")
                if rec.get("os_image") != "Kiri Linux 0.2.0":
                    raise E2EError(f"expected {cp_name} os_image='Kiri Linux 0.2.0', got {rec.get('os_image')!r}")
                if rec.get("active_slot") != "A":
                    raise E2EError(f"expected {cp_name} active_slot='A', got {rec.get('active_slot')!r}")
                pcode = rec.get("pairing_code", "")
                if not is_valid_pairing_code(pcode):
                    raise E2EError(f"invalid pairing code on {cp_name}: {pcode!r}")
                codes.append(f"{cp_name}:{pcode}")
                mip = rec.get("mesh_ip", "")
                if not mip.startswith("100.88.") or mip in seen_mesh_ips:
                    raise E2EError(f"invalid or duplicate mesh_ip on {cp_name}: {mip!r}")
                seen_mesh_ips.add(mip)
                machine_ids[cp_name] = rec["id"]

            cri_rec = by_host[CRI_NODE_NAME]
            if cri_rec.get("state") != "free":
                raise E2EError(
                    f"expected auto-approved {CRI_NODE_NAME} state='free', got {cri_rec.get('state')!r}"
                )
            if cri_rec.get("os_image") != "Kiri Linux 0.2.0":
                raise E2EError(f"unexpected {CRI_NODE_NAME} os_image={cri_rec.get('os_image')!r}")
            machine_ids[CRI_NODE_NAME] = cri_rec["id"]
            metrics.initial_os_version = "Kiri Linux 0.2.0"

            for cp_name in HA_NODE_NAMES:
                ap = json.loads(fleet_ctl("approve", machine_ids[cp_name]).stdout)
                ap_state = ap.get("state") or ap.get("machine", {}).get("state")
                if ap_state != "free":
                    raise E2EError(f"approve {cp_name} returned state={ap_state!r}")

            return (
                f"4/4 native x86_64 Kiri Linux 0.2.0 servers enrolled (slot=A); "
                f"approved 3 pending HA nodes ({', '.join(codes)}), {CRI_NODE_NAME} auto-approved=free"
            )

        run_stage("Stage 3: Native Hetzner Boot, Zero-PKI Enrollment & Approval", stage_3_enrollment_and_approval)

        # ------------------------------------------------------------------
        # Stage 4: 3-Node HA Kubernetes (Embedded etcd) on Kiri CRI + WireGuard Mesh
        # ------------------------------------------------------------------
        def stage_4_ha_k8s_on_kiri_cri() -> str:
            cp_csv = ",".join(machine_ids[n] for n in HA_NODE_NAMES)
            cl_obj = json.loads(
                fleet_ctl(
                    "cluster",
                    "create",
                    CLUSTER_NAME,
                    "--control-plane",
                    cp_csv,
                    "--k3s-version",
                    K3S_VERSION,
                    "--runtime",
                    "kiri",
                ).stdout
            )
            if (cl_obj.get("name") or cl_obj.get("cluster", {}).get("name")) != CLUSTER_NAME:
                raise E2EError(f"unexpected cluster create payload: {cl_obj}")

            # Wait for kubeconfig export & all 3 HA control-plane nodes Ready on Kiri CRI.
            kc_deadline = time.time() + 240.0
            while time.time() < kc_deadline:
                r = fleet_ctl("cluster", "kubeconfig", CLUSTER_NAME, json_out=False, check=False, timeout=20)
                if r.returncode == 0 and "apiVersion: v1" in r.stdout:
                    fetch_ready_kubeconfig()
                    break
                time.sleep(3.0)
            else:
                raise E2EError("timed out waiting for HA cluster kubeconfig from kiri-fleetd")

            ready_deadline = time.time() + 300.0
            runtimes: set[str] = set()
            while time.time() < ready_deadline:
                kres = kubectl_ha(["get", "nodes", "-o", "json"], check=False, timeout=15)
                if kres.returncode == 0 and kres.stdout.strip().startswith("{"):
                    items = json.loads(kres.stdout).get("items", [])
                    ready_map: dict[str, bool] = {}
                    roles_ok = True
                    runtimes.clear()
                    for item in items:
                        nname = item.get("metadata", {}).get("name", "")
                        labels = item.get("metadata", {}).get("labels", {})
                        conds = item.get("status", {}).get("conditions", [])
                        is_ready = any(
                            c.get("type") == "Ready" and c.get("status") == "True" for c in conds
                        )
                        ready_map[nname] = is_ready
                        for req_role in ("control-plane", "etcd", "master"):
                            if f"node-role.kubernetes.io/{req_role}" not in labels:
                                roles_ok = False
                        rt = item.get("status", {}).get("nodeInfo", {}).get("containerRuntimeVersion", "")
                        runtimes.add(rt)
                    if (
                        all(ready_map.get(n) is True for n in HA_NODE_NAMES)
                        and roles_ok
                        and runtimes
                        and all(rt.startswith("kiri://") for rt in runtimes)
                    ):
                        break
                time.sleep(4.0)
            else:
                snap_res = kubectl_ha(["get", "nodes", "-o", "wide"], check=False)
                snap = (snap_res.stdout or "") + ("\n" + snap_res.stderr if snap_res.stderr else "")
                mach_raw = fleet_ctl("machines", check=False).stdout
                mach_lines: list[str] = []
                try:
                    for mm in unwrap_list(json.loads(mach_raw), "machines"):
                        wk = [(w.get("name"), w.get("state"), w.get("detail")) for w in (mm.get("workloads") or [])]
                        mach_lines.append(
                            f"  {mm.get('hostname')} state={mm.get('state')} slot={mm.get('active_slot')} "
                            f"lan={mm.get('lan_ip')} mesh={mm.get('mesh_ip')} wg_peers={mm.get('wg_peers')} "
                            f"wg_rx={mm.get('wg_rx_bytes')} wg_tx={mm.get('wg_tx_bytes')} rev={mm.get('applied_fleet_rev')}/{mm.get('desired_fleet_rev')} workloads={wk}"
                        )
                except Exception:
                    mach_lines.append(mach_raw.strip()[:1200])
                raise E2EError(
                    f"timed out waiting for 3/3 Ready HA etcd nodes on kiri:// runtime:\n"
                    f"{snap.strip()}\nmachines:\n" + "\n".join(mach_lines)
                )

            metrics.runtime_version = sorted(runtimes)[0]

            # Verify encrypted kernel WireGuard wg0 mesh counters on all 3 HA nodes.
            m_list = unwrap_list(json.loads(fleet_ctl("machines").stdout), "machines")
            by_host = {m["hostname"]: m for m in m_list}
            wg_notes: list[str] = []
            for cp_name in HA_NODE_NAMES:
                m = by_host[cp_name]
                rx, tx, peers = m.get("wg_rx_bytes", 0), m.get("wg_tx_bytes", 0), m.get("wg_peers", 0)
                if peers < 2 or rx == 0 or tx == 0:
                    raise E2EError(
                        f"expected active wg0 mesh on {cp_name} (peers>=2, rx>0, tx>0), "
                        f"got peers={peers}, rx={rx}, tx={tx}"
                    )
                wg_notes.append(f"{cp_name}:rx={rx // 1024}KiB/tx={tx // 1024}KiB")

            # Wait for coredns and metrics-server Running in kube-system.
            sys_deadline = time.time() + 180.0
            while time.time() < sys_deadline:
                pres = kubectl_ha(["-n", "kube-system", "get", "pods", "-o", "json"], check=False)
                if pres.returncode == 0 and pres.stdout.strip().startswith("{"):
                    pods = json.loads(pres.stdout).get("items", [])
                    coredns_ok = any(
                        "coredns" in p.get("metadata", {}).get("name", "")
                        and p.get("status", {}).get("phase") == "Running"
                        for p in pods
                    )
                    metrics_ok = any(
                        "metrics-server" in p.get("metadata", {}).get("name", "")
                        and p.get("status", {}).get("phase") == "Running"
                        for p in pods
                    )
                    if coredns_ok and metrics_ok:
                        break
                time.sleep(3.0)
            else:
                psnap = kubectl_ha(["-n", "kube-system", "get", "pods", "-o", "wide"], check=False).stdout
                raise E2EError(f"coredns / metrics-server did not reach Running:\n{psnap}")

            # Verify cross-node pod-to-pod traffic across cp-1 and cp-2 over Flannel + WireGuard wg0.
            ns_manifest = (
                "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: kiri-mesh-smoke\n---\n"
                "apiVersion: v1\nkind: Pod\nmetadata:\n  name: echo-srv\n  namespace: kiri-mesh-smoke\n"
                "spec:\n"
                f"  nodeName: {HA_NODE_NAMES[0]}\n"
                "  tolerations:\n  - operator: Exists\n"
                "  containers:\n  - name: srv\n    image: busybox:1.36\n"
                "    command: [\"/bin/sh\", \"-c\", \"mkdir -p /www && echo kiri-wg-flannel-ok > /www/index.html && exec httpd -f -p 8080 -h /www\"]\n"
            )
            manifest_file = work_dir / "mesh-smoke.yaml"
            manifest_file.write_text(ns_manifest)
            kubectl_ha(["apply", "--validate=false", "-f", str(manifest_file)])

            pod_ip = ""
            p_deadline = time.time() + 120.0
            while time.time() < p_deadline:
                pr = kubectl_ha(
                    ["-n", "kiri-mesh-smoke", "get", "pod", "echo-srv", "-o", "json"],
                    check=False,
                )
                if pr.returncode == 0 and pr.stdout.strip().startswith("{"):
                    pobj = json.loads(pr.stdout)
                    if pobj.get("status", {}).get("phase") == "Running":
                        pod_ip = pobj.get("status", {}).get("podIP", "")
                        if pod_ip:
                            break
                time.sleep(2.0)
            if not pod_ip:
                raise E2EError("echo-srv pod on cp-1 did not reach Running with a podIP")

            client_manifest = (
                "apiVersion: v1\nkind: Pod\nmetadata:\n  name: echo-cli\n  namespace: kiri-mesh-smoke\n"
                "spec:\n"
                f"  nodeName: {HA_NODE_NAMES[1]}\n"
                "  restartPolicy: Never\n"
                "  tolerations:\n  - operator: Exists\n"
                "  containers:\n  - name: cli\n    image: busybox:1.36\n"
                f"    command: [\"/bin/sh\", \"-c\", \"wget -qO- -T 10 http://{pod_ip}:8080/\"]\n"
            )
            cli_file = work_dir / "mesh-cli.yaml"
            cli_file.write_text(client_manifest)
            kubectl_ha(["apply", "--validate=false", "-f", str(cli_file)])

            cli_ok = False
            c_deadline = time.time() + 90.0
            while time.time() < c_deadline:
                cr = kubectl_ha(
                    ["-n", "kiri-mesh-smoke", "get", "pod", "echo-cli", "-o", "json"],
                    check=False,
                )
                if cr.returncode == 0 and cr.stdout.strip().startswith("{"):
                    phase = json.loads(cr.stdout).get("status", {}).get("phase", "")
                    if phase == "Succeeded":
                        logs = kubectl_ha(["-n", "kiri-mesh-smoke", "logs", "echo-cli"]).stdout.strip()
                        if "kiri-wg-flannel-ok" in logs:
                            cli_ok = True
                            break
                    elif phase == "Failed":
                        logs = kubectl_ha(["-n", "kiri-mesh-smoke", "logs", "echo-cli"], check=False).stdout
                        raise E2EError(f"cross-node echo-cli pod failed: {logs}")
                time.sleep(2.0)
            kubectl_ha(["delete", "namespace", "kiri-mesh-smoke", "--wait=false"], check=False)
            if not cli_ok:
                raise E2EError("cross-node pod-to-pod HTTP check over Flannel + WireGuard timed out")

            return (
                f"3/3 HA control-plane,etcd,master Ready on {metrics.runtime_version}; "
                f"coredns & metrics-server Running; cross-node pod HTTP ({pod_ip}) ok; wg0 ({', '.join(wg_notes)})"
            )

        run_stage(
            "Stage 4: 3-Node HA Kubernetes (Embedded etcd) on Kiri CRI & WireGuard",
            stage_4_ha_k8s_on_kiri_cri,
        )

        # ------------------------------------------------------------------
        # Stage 5: Real Canary A/B OS Upgrade (0.2.0 -> 0.2.1) Across 3-Node HA Cluster
        # ------------------------------------------------------------------
        def stage_5_real_ab_upgrade() -> str:
            fleet_ctl("cluster", "upgrade", CLUSTER_NAME, "Kiri Linux 0.2.1")
            log("    triggered canary rolling upgrade: Kiri Linux 0.2.0 -> Kiri Linux 0.2.1 (max_unavailable=1)")

            deadline = time.time() + 720.0
            last_progress = ""
            max_concurrent_active = 0

            while time.time() < deadline:
                cres = fleet_ctl("cluster", "list", check=False, timeout=20)
                if cres.returncode == 0 and cres.stdout.strip():
                    clusters = unwrap_list(json.loads(cres.stdout), "clusters")
                    cl = next((c for c in clusters if c.get("name") == CLUSTER_NAME), None)
                    if cl is None:
                        raise E2EError(f"cluster {CLUSTER_NAME} disappeared during rollout")
                    ro = cl.get("rollout")
                    if not ro:
                        raise E2EError("cluster rollout object missing after upgrade command")
                    status = ro.get("status", "")
                    nodes = ro.get("nodes", [])
                    in_flight = [
                        n for n in nodes if n.get("status") in ("staging", "verifying")
                    ]
                    max_concurrent_active = max(max_concurrent_active, len(in_flight))
                    if len(in_flight) > 1:
                        raise E2EError(
                            f"canary max_unavailable=1 violated: {len(in_flight)} nodes upgrading simultaneously ({in_flight})"
                        )
                    prog = ", ".join(f"{n.get('hostname')}:{n.get('status')}" for n in nodes)
                    if prog != last_progress:
                        log(f"    rollout [{status}]: {prog}")
                        last_progress = prog
                    if status in ("paused", "aborted"):
                        reason = ro.get("pause_reason") or "unknown"
                        raise E2EError(f"rollout {status} unexpectedly: {reason} ({nodes})")
                    if status == "completed":
                        break
                time.sleep(4.0)
            else:
                raise E2EError(f"timed out waiting for 3-node HA A/B rollout to complete (last={last_progress})")

            # Confirm all 3 HA servers natively rebooted into Slot B running Kiri Linux 0.2.1.
            m_list = unwrap_list(json.loads(fleet_ctl("machines").stdout), "machines")
            by_host = {m["hostname"]: m for m in m_list}
            for cp_name in HA_NODE_NAMES:
                m = by_host[cp_name]
                if m.get("os_image") != "Kiri Linux 0.2.1":
                    raise E2EError(f"{cp_name} reports os_image={m.get('os_image')!r}, expected 'Kiri Linux 0.2.1'")
                if m.get("active_slot") != "B":
                    raise E2EError(f"{cp_name} reports active_slot={m.get('active_slot')!r}, expected 'B'")

            # Confirm Kubernetes sees 3/3 Ready with OS-IMAGE == Kiri Linux 0.2.1.
            k_deadline = time.time() + 120.0
            while time.time() < k_deadline:
                kr = kubectl_ha(["get", "nodes", "-o", "json"], check=False)
                if kr.returncode == 0 and kr.stdout.strip().startswith("{"):
                    items = json.loads(kr.stdout).get("items", [])
                    all_021_ready = len(items) == 3 and all(
                        any(
                            c.get("type") == "Ready" and c.get("status") == "True"
                            for c in it.get("status", {}).get("conditions", [])
                        )
                        and not it.get("spec", {}).get("unschedulable", False)
                        and it.get("status", {}).get("nodeInfo", {}).get("osImage") == "Kiri Linux 0.2.1"
                        for it in items
                    )
                    if all_021_ready:
                        break
                time.sleep(3.0)
            else:
                snap = kubectl_ha(["get", "nodes", "-o", "wide"], check=False).stdout
                raise E2EError(f"kubectl nodes did not all report Ready + Kiri Linux 0.2.1:\n{snap}")

            metrics.upgraded_os_version = "Kiri Linux 0.2.1"
            return (
                f"rollout=completed (max_concurrent_upgrading={max_concurrent_active}); "
                f"3/3 HA Hetzner servers natively rebooted into Slot B running Kiri Linux 0.2.1 & 3/3 Ready"
            )

        run_stage(
            "Stage 5: Real A/B OS Upgrade (0.2.0 -> 0.2.1) Across 3-Node HA Cluster",
            stage_5_real_ab_upgrade,
        )

        # ------------------------------------------------------------------
        # Stage 6: Standalone Kiri CRI + Full 109-Spec CNCF critest v1.37.0 + Docker API
        # ------------------------------------------------------------------
        def stage_6_standalone_cri_and_critest() -> str:
            cri_id = machine_ids[CRI_NODE_NAME]
            cri_ip = node_ips[CRI_NODE_NAME]
            cri_toml = work_dir / "standalone-cri.toml"
            cri_toml.write_text(
                'schema = "kiri.node/v1"\n\n'
                "[node]\n"
                f'hostname = "{CRI_NODE_NAME}"\n'
                'image = "Kiri Linux 0.2.0"\n'
                "rollback_timeout_secs = 90\n\n"
                "[network.interfaces.auto]\n"
                "dhcp = true\n\n"
                "[workloads.runtime]\n"
                'engine = "kiri"\n'
                "docker_api = true\n\n"
                "[workloads.kubernetes]\n"
                "enabled = false\n\n"
                "[debug]\n"
                "break_glass_enabled = true\n"
                "max_ttl_secs = 900\n"
            )
            pushed = json.loads(fleet_ctl("config", "apply", cri_id, str(cri_toml)).stdout)
            desired_rev = pushed.get("desired_fleet_rev", 1)

            # Wait for kiri-linux-test-cri-1 to apply standalone config and start kiri-cri workload.
            w_deadline = time.time() + 90.0
            while time.time() < w_deadline:
                m_list = unwrap_list(json.loads(fleet_ctl("machines").stdout), "machines")
                rec = next((m for m in m_list if m["id"] == cri_id), None)
                if rec and rec.get("applied_fleet_rev", 0) >= desired_rev:
                    wls = {w.get("name"): w for w in rec.get("workloads", [])}
                    if "kubernetes" in wls:
                        raise E2EError(f"kubernetes workload unexpectedly present on standalone CRI node: {wls}")
                    cri_wl = wls.get("kiri-cri") or wls.get("runtime")
                    if cri_wl and cri_wl.get("state") == "running":
                        break
                    # Even if status omits workload entry before next tick, verify socket directly below.
                    if rec.get("applied_fleet_rev", 0) >= desired_rev:
                        break
                time.sleep(2.5)
            else:
                raise E2EError(f"timed out waiting for {CRI_NODE_NAME} to apply standalone runtime config")

            direct_dir = work_dir / "direct-cri-1"
            fleet_ctl("config", "export", cri_id, "--out", str(direct_dir), json_out=False)
            direct_addr = f"{cri_ip}:7443"

            # Verify direct mTLS status and open an audited break-glass session.
            st_res = run_local(
                [str(host_kirictl), "status", "--addr", direct_addr, "--pki-dir", str(direct_dir)],
                timeout=20,
                secrets=all_secrets,
            )
            st_obj = json.loads(st_res.stdout)
            if st_obj.get("hostname") != CRI_NODE_NAME:
                raise E2EError(f"unexpected direct status hostname: {st_obj}")

            bg_res = run_local(
                [
                    str(host_kirictl),
                    "exec",
                    "--reason",
                    "hetzner-e2e-critest-v1.37.0",
                    "--ttl",
                    "900",
                    "--addr",
                    direct_addr,
                    "--pki-dir",
                    str(direct_dir),
                    "--",
                    "/bin/sh",
                    "-c",
                    "echo DIRECT_EXEC_OK",
                ],
                timeout=20,
                secrets=all_secrets,
            )
            if "DIRECT_EXEC_OK" not in bg_res.stdout:
                raise E2EError(f"unexpected direct audited exec output: {bg_res.stdout!r}")

            # Run critest in PID 1's REAL host mount namespace via nsenter (never break-glass's
            # private unshared mount namespace, which breaks mount propagation & readonly mount
            # tests). Launch detached from the controller VM inside Hetzner and poll /tmp/critest.done
            # so long-running specs never trip residential NAT idle-TCP timeouts.
            cri_id = machine_ids[CRI_NODE_NAME]
            cri_ip = node_ips[CRI_NODE_NAME]
            host_runner = f"""#!/bin/sh
set -eu
for _ in $(seq 1 30); do
  [ -S /run/kiri/cri.sock ] && break
  sleep 0.5
done
[ -S /run/kiri/cri.sock ] || {{ echo "missing /run/kiri/cri.sock" >&2; exit 1; }}
if ps | grep -E '[k]ubelet|[k]3s server|[k]3s agent' >/dev/null 2>&1; then
  echo "unexpected kubelet/k3s running on standalone CRI node" >&2
  exit 1
fi
echo "ZERO_KUBELET_OK=1"

if [ -S /run/kiri/docker.sock ]; then
  ping_out=$(curl -fsS --unix-socket /run/kiri/docker.sock http://localhost/_ping)
  ver_out=$(curl -fsS --unix-socket /run/kiri/docker.sock http://localhost/version)
  echo "DOCKER_PING=$ping_out"
  echo "DOCKER_VERSION=$ver_out"
fi

if [ ! -x /usr/local/bin/critest ]; then
  mkdir -p /tmp/ct
  curl -fsSL "https://github.com/kubernetes-sigs/cri-tools/releases/download/{CRITEST_VERSION}/critest-{CRITEST_VERSION}-linux-amd64.tar.gz" -o /tmp/ct/critest.tgz
  tar -xzf /tmp/ct/critest.tgz -C /tmp/ct
  cp /tmp/ct/critest /usr/local/bin/critest
  chmod 0755 /usr/local/bin/critest
  rm -rf /tmp/ct
fi

/usr/local/bin/critest --version
cd /tmp
rc=0
/usr/local/bin/critest --runtime-endpoint=unix:///run/kiri/cri.sock --image-endpoint=unix:///run/kiri/cri.sock --ginkgo.no-color --ginkgo.skip={shlex.quote(CRITEST_EXPECTED_SKIPS)} || rc=$?
echo "CRITEST_RC=$rc"
echo "$rc" > /tmp/critest.done
"""
            launch_cmd = (
                "set -eu\n"
                "cat > /proc/1/root/tmp/run-critest.sh <<'EOF_RUN'\n"
                f"{host_runner}"
                "EOF_RUN\n"
                "chmod 0755 /proc/1/root/tmp/run-critest.sh\n"
                "rm -f /proc/1/root/tmp/critest.done /proc/1/root/tmp/critest.log\n"
                "/proc/1/root/bin/busybox chroot /proc/1/root /usr/bin/nsenter --mount=/proc/1/ns/mnt -- /bin/sh -c "
                "'nohup /tmp/run-critest.sh >/tmp/critest.log 2>&1 </dev/null &'\n"
                "echo CRITEST_LAUNCHED=1\n"
            )
            log(f"    launching official critest {CRITEST_VERSION} + Docker API check on {CRI_NODE_NAME} (host mount ns)...")
            ctrl_launch_script = f"""set -euo pipefail
TOK=$(cat /var/lib/kiri-fleet/admin.token)
CA=$(find /var/lib/kiri-fleet -name ca.crt | head -n 1)
FP=$(openssl x509 -in "$CA" -outform der | sha256sum | awk '{{print $1}}')
rm -rf /tmp/cri-pki && mkdir -p /tmp/cri-pki
KIRI_FLEET=https://127.0.0.1:9443 KIRI_CA_FP="$FP" KIRI_ADMIN_TOKEN="$TOK" kirictl node export {shlex.quote(cri_id)} --out /tmp/cri-pki >/dev/null
kirictl exec --addr {shlex.quote(direct_addr)} --pki-dir /tmp/cri-pki --reason "hetzner-e2e-critest-v1.37.0" --ttl 900 -- /bin/sh -c {shlex.quote(launch_cmd)}
"""
            launch_res = ssh_run(ctrl_ip, ssh_identity, ctrl_launch_script, timeout=60)
            if "CRITEST_LAUNCHED=1" not in launch_res.stdout:
                raise E2EError(f"failed to launch detached critest on {CRI_NODE_NAME}:\n{launch_res.stdout}\n{launch_res.stderr}")

            poll_deadline = time.time() + 900.0
            combined = ""
            critest_rc = -1
            while time.time() < poll_deadline:
                time.sleep(15.0)
                poll_cmd = (
                    f"set -euo pipefail\n"
                    f"kirictl exec --addr {shlex.quote(direct_addr)} --pki-dir /tmp/cri-pki --reason 'hetzner-e2e-critest-poll' --ttl 120 -- "
                    f"/bin/sh -c 'if [ -f /proc/1/root/tmp/critest.done ]; then "
                    f"echo DONE_RC=$(cat /proc/1/root/tmp/critest.done); "
                    f"grep -E \"ZERO_KUBELET_OK=|DOCKER_PING=|DOCKER_VERSION=|critest version\" /proc/1/root/tmp/critest.log || true; "
                    f"echo ===TAIL===; tail -n 60 /proc/1/root/tmp/critest.log; "
                    f"else echo STILL_RUNNING=1; tail -n 1 /proc/1/root/tmp/critest.log 2>/dev/null || true; fi'\n"
                )
                pres = ssh_run(ctrl_ip, ssh_identity, poll_cmd, check=False, timeout=45)
                if "DONE_RC=" in pres.stdout:
                    combined = pres.stdout
                    for line in pres.stdout.splitlines():
                        if line.startswith("DONE_RC="):
                            try:
                                critest_rc = int(line.split("=", 1)[1].strip())
                            except ValueError:
                                critest_rc = 1
                    break
            else:
                raise E2EError(f"timed out waiting 900s for critest {CRITEST_VERSION} on {CRI_NODE_NAME}")

            if "ZERO_KUBELET_OK=1" not in combined:
                tail = "\n".join(combined.strip().splitlines()[-30:])
                raise E2EError(f"standalone CRI precheck failed on {CRI_NODE_NAME}:\n{tail}")

            docker_ping = ""
            docker_api_ver = ""
            for line in combined.splitlines():
                if line.startswith("DOCKER_PING="):
                    docker_ping = line.split("=", 1)[1].strip()
                elif line.startswith("DOCKER_VERSION="):
                    try:
                        vobj = json.loads(line.split("=", 1)[1].strip())
                        docker_api_ver = vobj.get("ApiVersion") or vobj.get("Version") or "ok"
                    except json.JSONDecodeError:
                        docker_api_ver = "non-json"

            if docker_ping:
                if docker_ping != "OK":
                    raise E2EError(f"Docker Engine /_ping returned {docker_ping!r}, expected 'OK'")
                metrics.docker_api_summary = f"/_ping=OK, api={docker_api_ver}"
            else:
                metrics.docker_api_summary = "socket not enabled"

            # Parse Ginkgo summary: e.g. "Ran 107 of 142 Specs in ... -- 107 Passed | 0 Failed | 0 Pending | 35 Skipped"
            ran_match = re.findall(r"Ran\s+(\d+)\s+of\s+(\d+)\s+Specs", combined)
            counts_match = re.findall(
                r"(\d+)\s+Passed\s*\|\s*(\d+)\s+Failed\s*\|\s*(\d+)\s+Pending\s*\|\s*(\d+)\s+Skipped",
                combined,
            )
            if not counts_match:
                tail = "\n".join(combined.strip().splitlines()[-35:])
                raise E2EError(f"could not parse critest Ginkgo summary (rc={critest_rc}):\n{tail}")

            passed_n, failed_n, pending_n, skipped_n = (int(x) for x in counts_match[-1])
            total_specs = int(ran_match[-1][1]) if ran_match else (passed_n + failed_n + pending_n + skipped_n)
            metrics.critest_summary = (
                f"{passed_n}/{passed_n + failed_n} Passed ({total_specs} total, {failed_n} Failed, {skipped_n} Skipped, critest {CRITEST_VERSION})"
            )
            if critest_rc != 0 or failed_n != 0:
                tail = "\n".join(combined.strip().splitlines()[-35:])
                raise E2EError(f"critest {CRITEST_VERSION} had failures ({metrics.critest_summary}):\n{tail}")

            return (
                f"zero kubelet verified; {metrics.critest_summary}; "
                f"Docker Engine API ({metrics.docker_api_summary})"
            )

        run_stage(
            f"Stage 6: Standalone Kiri CRI, CNCF critest {CRITEST_VERSION} & Docker API",
            stage_6_standalone_cri_and_critest,
        )

        # ------------------------------------------------------------------
        # Stage 7: Official Kubernetes Conformance (hydrophone) on 3-Node HA Cluster
        # ------------------------------------------------------------------
        if not args.skip_hydrophone:
            def stage_7_hydrophone_conformance() -> str:
                kc_path = fetch_ready_kubeconfig()
                scp_upload(
                    ctrl_ip,
                    ssh_identity,
                    [kc_path],
                    "/opt/kiri/hetzner-ha.kubeconfig",
                    timeout=60,
                )

                focus = args.hydrophone_focus.strip()
                if not focus and args.quick_conformance:
                    focus = QUICK_CONFORMANCE_FOCUS

                mode_desc = f"focused ({focus})" if focus else "full [Conformance]"
                log(f"    running hydrophone {HYDROPHONE_VERSION} ({mode_desc}) from {CONTROLLER_NAME}...")

                if focus:
                    hydro_cmd = (
                        f"/usr/local/bin/hydrophone "
                        f"--kubeconfig /opt/kiri/hetzner-ha.kubeconfig "
                        f"--output-dir /opt/kiri/hydrophone-out "
                        f"--conformance-image registry.k8s.io/conformance:v1.31.4 "
                        f"--focus {shlex.quote(focus)} "
                        f"--skip '\\[Serial\\]'"
                    )
                    if args.hydrophone_parallel > 1:
                        hydro_cmd += f" --parallel {args.hydrophone_parallel}"
                else:
                    hydro_cmd = (
                        "/usr/local/bin/hydrophone "
                        "--kubeconfig /opt/kiri/hetzner-ha.kubeconfig "
                        "--output-dir /opt/kiri/hydrophone-out "
                        "--conformance-image registry.k8s.io/conformance:v1.31.4 "
                        "--conformance"
                    )

                remote_hydro = f"""#!/usr/bin/env bash
set -uo pipefail
chmod 0600 /opt/kiri/hetzner-ha.kubeconfig
if [ ! -x /usr/local/bin/hydrophone ]; then
  mkdir -p /tmp/hydro
  curl -fsSL "https://github.com/kubernetes-sigs/hydrophone/releases/download/{HYDROPHONE_VERSION}/hydrophone_Linux_x86_64.tar.gz" -o /tmp/hydro/hydrophone.tgz || {{ echo 1 > /opt/kiri/hydrophone.done; exit 1; }}
  tar -xzf /tmp/hydro/hydrophone.tgz -C /tmp/hydro || {{ echo 1 > /opt/kiri/hydrophone.done; exit 1; }}
  install -m 0755 /tmp/hydro/hydrophone /usr/local/bin/hydrophone || {{ echo 1 > /opt/kiri/hydrophone.done; exit 1; }}
  rm -rf /tmp/hydro
fi
rm -rf /opt/kiri/hydrophone-out
mkdir -p /opt/kiri/hydrophone-out
{hydro_cmd}
rc=$?
echo "$rc" > /opt/kiri/hydrophone.done
exit "$rc"
"""
                launch_cmd = (
                    "rm -f /opt/kiri/hydrophone.done /opt/kiri/hydrophone.log /opt/kiri/run-hydrophone.sh\n"
                    "cat > /opt/kiri/run-hydrophone.sh\n"
                    "chmod 0755 /opt/kiri/run-hydrophone.sh\n"
                    "nohup /opt/kiri/run-hydrophone.sh >/opt/kiri/hydrophone.log 2>&1 </dev/null &\n"
                    "echo HYDRO_LAUNCHED=$!\n"
                )
                l_res = ssh_run(
                    ctrl_ip,
                    ssh_identity,
                    launch_cmd,
                    input_text=remote_hydro,
                    check=True,
                    timeout=45,
                    secrets=all_secrets,
                )
                if "HYDRO_LAUNCHED=" not in l_res.stdout:
                    raise E2EError(f"failed to launch detached hydrophone:\n{l_res.stdout}\n{l_res.stderr}")

                timeout_secs = 1500 if focus else 7200
                poll_deadline = time.time() + timeout_secs
                hydro_rc = -1
                combined = ""
                last_note = ""
                while time.time() < poll_deadline:
                    time.sleep(15.0)
                    poll_cmd = (
                        "if [ -f /opt/kiri/hydrophone.done ]; then\n"
                        "  echo DONE_RC=$(cat /opt/kiri/hydrophone.done)\n"
                        "  echo '===HYDRO_LOG==='\n"
                        "  tail -n 60 /opt/kiri/hydrophone.log 2>/dev/null || true\n"
                        "  if [ -f /opt/kiri/hydrophone-out/e2e.log ]; then\n"
                        "    echo '===E2E_SUMMARY==='\n"
                        "    grep -E 'Ran [0-9]+ of [0-9]+ Specs|Passed \\| [0-9]+ Failed|SUCCESS!|FAIL!' /opt/kiri/hydrophone-out/e2e.log | tail -n 12 || true\n"
                        "  fi\n"
                        "else\n"
                        "  echo STILL_RUNNING=1\n"
                        "  (tail -n 1 /opt/kiri/hydrophone-out/e2e.log 2>/dev/null || tail -n 1 /opt/kiri/hydrophone.log 2>/dev/null || true)\n"
                        "fi\n"
                    )
                    pres = ssh_run(ctrl_ip, ssh_identity, poll_cmd, check=False, timeout=30)
                    if pres.returncode != 0:
                        continue
                    if "DONE_RC=" in pres.stdout:
                        combined = pres.stdout
                        for line in pres.stdout.splitlines():
                            if line.startswith("DONE_RC="):
                                try:
                                    hydro_rc = int(line.split("=", 1)[1].strip())
                                except ValueError:
                                    hydro_rc = 1
                        break
                    lines = [ln.strip() for ln in pres.stdout.splitlines() if ln.strip() and not ln.startswith("STILL_RUNNING=")]
                    if lines and lines[-1] != last_note:
                        last_note = lines[-1]
                        log(f"    hydrophone: {last_note[:140]}")
                else:
                    diag = ssh_run(
                        ctrl_ip,
                        ssh_identity,
                        "tail -n 25 /opt/kiri/hydrophone.log 2>/dev/null || true; echo ---; tail -n 25 /opt/kiri/hydrophone-out/e2e.log 2>/dev/null || true",
                        check=False,
                        timeout=30,
                    ).stdout
                    raise E2EError(f"hydrophone timed out after {timeout_secs}s:\n{diag}")

                counts = re.findall(
                    r"(\d+)\s+Passed\s*\|\s*(\d+)\s+Failed\s*\|\s*(\d+)\s+Pending\s*\|\s*(\d+)\s+Skipped",
                    combined,
                )
                if counts:
                    p_n, f_n, _pend_n, s_n = (int(x) for x in counts[-1])
                    metrics.hydrophone_summary = (
                        f"{p_n} Passed, {f_n} Failed, {s_n} Skipped ({mode_desc})"
                    )
                    if hydro_rc != 0 or f_n != 0:
                        tail = "\n".join(combined.strip().splitlines()[-30:])
                        raise E2EError(f"hydrophone conformance failed ({metrics.hydrophone_summary}):\n{tail}")
                else:
                    if hydro_rc != 0:
                        tail = "\n".join(combined.strip().splitlines()[-30:])
                        raise E2EError(f"hydrophone exited with rc={hydro_rc}:\n{tail}")
                    metrics.hydrophone_summary = f"PASS ({mode_desc})"

                return f"hydrophone {HYDROPHONE_VERSION}: {metrics.hydrophone_summary}"

            run_stage(
                "Stage 7: Official Kubernetes Conformance (hydrophone) on 3-Node HA Cluster",
                stage_7_hydrophone_conformance,
            )
        else:
            metrics.hydrophone_summary = "skipped (--skip-hydrophone)"

    except Exception:
        suite_failed = True
    finally:
        # ------------------------------------------------------------------
        # Stage 8: Mandatory Teardown & Scorecard
        # ------------------------------------------------------------------
        if suite_failed and args.keep_on_fail:
            metrics.cleanup_summary = (
                "KEPT (--keep-on-fail set after failure; run with --cleanup-only when finished)"
            )
            log(f"\n[Teardown skipped due to --keep-on-fail]: {metrics.cleanup_summary}")
        else:
            t_clean = time.time()
            try:
                metrics.cleanup_summary = cleanup_test_servers(hcloud_token)
                dt_clean = time.time() - t_clean
                metrics.stages.append(
                    StageRecord("Stage 8: Teardown & Zero-Stray Verification", True, dt_clean, metrics.cleanup_summary)
                )
                log(f"\n==> [Stage 8: Teardown & Zero-Stray Verification]\n    PASS ({dt_clean:.1f}s): {metrics.cleanup_summary}")
            except Exception as clean_exc:
                suite_failed = True
                dt_clean = time.time() - t_clean
                safe_clean_err = redact_secrets(str(clean_exc), all_secrets)
                metrics.cleanup_summary = f"FAIL: {safe_clean_err}"
                metrics.stages.append(
                    StageRecord("Stage 8: Teardown & Zero-Stray Verification", False, dt_clean, safe_clean_err)
                )
                log(f"\n==> [Stage 8: Teardown & Zero-Stray Verification]\n    FAIL ({dt_clean:.1f}s): {safe_clean_err}")

        shutil.rmtree(work_dir, ignore_errors=True)

    total_dt = time.time() - suite_t0
    overall = "FAIL" if suite_failed else "PASS"
    log("\n" + "=" * 88)
    log(f"KIRI LINUX LIVE HETZNER CLOUD E2E SCORECARD: {overall} (total {total_dt:.1f}s)")
    log("=" * 88)
    for rec in metrics.stages:
        badge = "PASS" if rec.passed else "FAIL"
        log(f"  [{badge}] {rec.name:<58} ({rec.duration_secs:>6.1f}s)")
        log(f"         {rec.detail}")
    log("-" * 88)
    log(f"  Initial OS Image  : {metrics.initial_os_version or 'n/a'}")
    log(f"  Upgraded OS Image : {metrics.upgraded_os_version or 'n/a'} (Slot B)")
    log(f"  Container Runtime : {metrics.runtime_version or 'n/a'}")
    log(f"  CNCF critest      : {metrics.critest_summary}")
    log(f"  Docker Engine API : {metrics.docker_api_summary}")
    log(f"  K8s Conformance   : {metrics.hydrophone_summary}")
    log(f"  Hetzner Cleanup   : {metrics.cleanup_summary}")
    log("=" * 88)

    return 1 if suite_failed else 0


if __name__ == "__main__":
    sys.exit(main())
