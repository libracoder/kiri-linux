#!/usr/bin/env python3
"""Kiri Fleet Live 2-VM End-to-End Parity Conformance Suite.

Exercises the complete Kiri Fleet control plane, zero-PKI machine bootstrap,
WireGuard kernel mesh, multi-node k3s Kubernetes, canary rolling A/B upgrades,
sudden-power-cut rollback auto-pause, and instant revocation across two live
ARM64 HVF virtual machines booted from a single generic zero-PKI image:

  1. Build binaries (kiri-fleetd, kirictl, aarch64 musl kiri-initd) & generic zero-PKI image
  2. Start kiri-fleetd + Fleet Web Console + zero-trust TLS/auth rejections
  3. Mint scoped manual-approval and auto-approve join tokens via kirictl
  4. Boot 2 simultaneous ARM64 HVF VMs from 1 generic image over L2 socket LAN
  5. Pairing code verification, manual approval & exported direct mTLS config
  6. Deploy multi-node cluster & prove encrypted kernel WireGuard wg0 packet flow
  7. Verify live 2-node k3s Kubernetes cluster over WireGuard mesh (2/2 Ready)
  8. Push direct Kiri Config update & verify monotonic fleet revision tracking
  9. Canary rolling A/B upgrade (max_unavailable=1) + sudden-power-cut auto-pause
 10. Instant machine revocation, kernel wg0 peer strip & full audit trail check
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
KERNEL_ARM64 = Path(
    os.environ.get("KIRI_KERNEL", str(REPO.parent / "kiri" / "guest" / "out" / "Image"))
)

FLEET_LISTEN_ADDR = "127.0.0.1:28443"
FLEET_HOST_URL = f"https://{FLEET_LISTEN_ADDR}"
FLEET_GUEST_URL = "https://10.0.2.2:28443"
FLEET_BROKEN_GUEST_URL = "https://10.0.2.2:1"
ADMIN_TOKEN = "kfa_parity_test_secret"

VM_A_MTLS_PORT = 27471
VM_A_K8S_PORT = 26471
VM_B_MTLS_PORT = 27472
LAN_SOCKET_PORT = 29471

VM_A_LAN_CIDR = "192.168.77.10/24"
VM_A_ENDPOINT = "192.168.77.10:51820"
VM_B_LAN_CIDR = "192.168.77.11/24"
VM_B_ENDPOINT = "192.168.77.11:51820"

PAIRING_ALPHABET = set("23456789ABCDEFGHJKLMNPQRSTUVWXYZ")
HEX_CHARS = set("0123456789abcdef")

RESULTS: list[tuple[str, bool, float, str]] = []


def run_step(name: str, fn) -> bool:
    t0 = time.time()
    print(f"\n==> [{name}]", flush=True)
    try:
        detail = fn() or "ok"
        dt = time.time() - t0
        RESULTS.append((name, True, dt, detail))
        print(f"    PASS ({dt:.1f}s): {detail}", flush=True)
        return True
    except Exception as exc:
        dt = time.time() - t0
        RESULTS.append((name, False, dt, str(exc)))
        print(f"    FAIL ({dt:.1f}s): {exc}", flush=True)
        return False


def sh(
    cmd: list[str],
    *,
    cwd: Path = REPO,
    check: bool = True,
    timeout: int = 180,
) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    if check and res.returncode != 0:
        combined = ((res.stderr or "") + "\n" + (res.stdout or "")).strip()
        tail = "\n".join(combined.splitlines()[-18:])
        raise RuntimeError(f"command {' '.join(cmd[:3])} failed (rc={res.returncode}):\n{tail}")
    return res


def unwrap_list(payload: object, *keys: str) -> list[dict]:
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in keys:
            val = payload.get(key)
            if isinstance(val, list):
                return val
    raise RuntimeError(f"expected list or dict{keys!r}, got: {payload!r}")


def is_valid_pairing_code(code: str) -> bool:
    if len(code) != 7 or code[3] != "-":
        return False
    return all(ch in PAIRING_ALPHABET for idx, ch in enumerate(code) if idx != 3)


def build_generic_zero_pki_initramfs(init_bin: Path, node_toml: Path, out_cpio: Path) -> int:
    """Build ONE generic initramfs with ONLY /init + /etc/kiri/node.toml and ZERO PKI files."""
    with tempfile.TemporaryDirectory(prefix="kiri-fleet-initrd-") as td:
        stage = Path(td)
        for d in ["proc", "sys", "dev", "run", "tmp", "etc/kiri"]:
            (stage / d).mkdir(parents=True, exist_ok=True)
        shutil.copy2(init_bin, stage / "init")
        (stage / "init").chmod(0o755)
        shutil.copy2(node_toml, stage / "etc/kiri/node.toml")
        (stage / "etc/kiri/node.toml").chmod(0o644)

        # Explicitly verify zero PKI files exist anywhere in staging tree
        pki_path = stage / "etc/kiri/pki"
        assert not pki_path.exists(), "generic image must not contain /etc/kiri/pki"
        leaked = [
            str(p.relative_to(stage))
            for p in stage.rglob("*")
            if p.suffix in {".crt", ".key", ".pem"}
        ]
        assert not leaked, f"unexpected certificate/key files in generic initramfs: {leaked}"

        cmd = (
            f"cd '{stage}' && find . -print0 "
            f"| cpio --null -ov --format=newc 2>/dev/null > '{out_cpio}'"
        )
        res = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"cpio build failed: {res.stderr}")

    # Inspect the produced cpio archive directly to confirm zero /etc/kiri/pki entries
    listing = subprocess.run(
        ["sh", "-c", f"cpio -it < '{out_cpio}' 2>/dev/null"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.splitlines()
    normalized = [entry.lstrip("./") for entry in listing if entry.strip()]
    assert "init" in normalized, f"/init missing from cpio archive: {normalized}"
    assert "etc/kiri/node.toml" in normalized, f"node.toml missing from cpio archive: {normalized}"
    forbidden = [
        e for e in normalized if "pki" in e or e.endswith((".crt", ".key", ".pem"))
    ]
    assert not forbidden, f"zero-PKI cpio archive contained forbidden PKI entries: {forbidden}"
    return len(normalized)


def compute_ca_fp_openssl(ca_crt: Path) -> str:
    res = sh(
        ["openssl", "x509", "-in", str(ca_crt), "-noout", "-fingerprint", "-sha256"],
        timeout=10,
    )
    # Example output: sha256 Fingerprint=AA:BB:CC:...
    raw = res.stdout.strip()
    if "=" not in raw:
        raise RuntimeError(f"unexpected openssl fingerprint output: {raw}")
    fp = raw.split("=", 1)[1].replace(":", "").strip().lower()
    if len(fp) != 64 or any(c not in HEX_CHARS for c in fp):
        raise RuntimeError(f"invalid SHA-256 fingerprint parsed from openssl: {fp}")
    return fp


def parse_ca_fp_from_log(log_path: Path) -> str | None:
    if not log_path.is_file():
        return None
    for line in log_path.read_text(errors="replace").splitlines():
        if "kiri.ca_fp" in line and ":" in line:
            candidate = line.split(":", 1)[1].strip().lower()
            if len(candidate) == 64 and all(c in HEX_CHARS for c in candidate):
                return candidate
    return None


def start_vm_a(
    initrd: Path,
    disk: Path,
    log_path: Path,
    *,
    fleet_url: str,
    ca_fp: str,
    join_token: str | None,
    ram: str = "2048M",
) -> subprocess.Popen:
    cmdline_parts = [
        "console=hvc0",
        "rdinit=/init",
        "quiet",
        f"kiri.fleet={fleet_url}",
        f"kiri.ca_fp={ca_fp}",
    ]
    if join_token:
        cmdline_parts.append(f"kiri.join={join_token}")
    cmdline_parts.extend(
        [
            "kiri.hostname=kiri-cp-1",
            "kiri.lan_iface=eth1",
            f"kiri.lan_ip={VM_A_LAN_CIDR}",
            f"kiri.endpoint={VM_A_ENDPOINT}",
        ]
    )
    cmd = [
        "qemu-system-aarch64",
        "-M", "virt", "-accel", "hvf", "-cpu", "host",
        "-m", ram, "-smp", "2",
        "-rtc", "base=utc",
        "-kernel", str(KERNEL_ARM64),
        "-initrd", str(initrd),
        "-append", " ".join(cmdline_parts),
        "-display", "none", "-serial", "none",
        "-chardev", f"file,id=con,path={log_path},append=on",
        "-device", "virtio-serial-pci", "-device", "virtconsole,chardev=con",
        "-drive", f"file={disk},format=raw,if=virtio",
        "-netdev", (
            f"user,id=net0,"
            f"hostfwd=tcp:127.0.0.1:{VM_A_MTLS_PORT}-:7443,"
            f"hostfwd=tcp:127.0.0.1:{VM_A_K8S_PORT}-:6443"
        ),
        "-device", "virtio-net-pci,netdev=net0",
        "-netdev", f"socket,id=lan0,listen=127.0.0.1:{LAN_SOCKET_PORT}",
        "-device", "virtio-net-pci,netdev=lan0,mac=52:54:00:aa:00:01",
    ]
    return subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def start_vm_b(
    initrd: Path,
    disk: Path,
    log_path: Path,
    *,
    fleet_url: str,
    ca_fp: str,
    join_token: str,
    ram: str = "2048M",
) -> subprocess.Popen:
    cmdline = " ".join(
        [
            "console=hvc0",
            "rdinit=/init",
            "quiet",
            f"kiri.fleet={fleet_url}",
            f"kiri.ca_fp={ca_fp}",
            f"kiri.join={join_token}",
            "kiri.hostname=kiri-wk-1",
            "kiri.lan_iface=eth1",
            f"kiri.lan_ip={VM_B_LAN_CIDR}",
            f"kiri.endpoint={VM_B_ENDPOINT}",
        ]
    )
    cmd = [
        "qemu-system-aarch64",
        "-M", "virt", "-accel", "hvf", "-cpu", "host",
        "-m", ram, "-smp", "2",
        "-rtc", "base=utc",
        "-kernel", str(KERNEL_ARM64),
        "-initrd", str(initrd),
        "-append", cmdline,
        "-display", "none", "-serial", "none",
        "-chardev", f"file,id=con,path={log_path},append=on",
        "-device", "virtio-serial-pci", "-device", "virtconsole,chardev=con",
        "-drive", f"file={disk},format=raw,if=virtio",
        "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{VM_B_MTLS_PORT}-:7443",
        "-device", "virtio-net-pci,netdev=net0",
        "-netdev", f"socket,id=lan0,connect=127.0.0.1:{LAN_SOCKET_PORT}",
        "-device", "virtio-net-pci,netdev=lan0,mac=52:54:00:aa:00:02",
    ]
    return subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def stop_proc(proc: subprocess.Popen | None, *, hard: bool = False) -> None:
    if proc is None or proc.poll() is not None:
        return
    if hard:
        proc.send_signal(signal.SIGKILL)
    else:
        proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def query_direct_json(kirictl: Path, subargs: list[str], timeout: int = 8) -> subprocess.CompletedProcess[str]:
    res = sh([str(kirictl), *subargs], check=False, timeout=timeout)
    if res.returncode == 0 and not res.stdout.lstrip().startswith("{"):
        alt = sh([str(kirictl), *subargs, "--json"], check=False, timeout=timeout)
        if alt.returncode == 0 and alt.stdout.lstrip().startswith("{"):
            return alt
    return res


def wait_direct_status(
    kirictl: Path,
    addr: str,
    pki_dir: Path,
    *,
    timeout: float = 45.0,
) -> dict:
    deadline = time.time() + timeout
    last_err = ""
    while time.time() < deadline:
        try:
            res = query_direct_json(
                kirictl,
                ["status", "--addr", addr, "--pki-dir", str(pki_dir)],
                timeout=6,
            )
            if res.returncode == 0 and res.stdout.lstrip().startswith("{"):
                return json.loads(res.stdout)
            last_err = (res.stderr or res.stdout).strip()
        except subprocess.TimeoutExpired:
            last_err = "mTLS connect/handshake timed out while VM is booting"
        time.sleep(0.75)
    raise RuntimeError(f"timed out waiting for direct mTLS status at {addr}: {last_err}")


def rewrite_kubeconfig_server(raw_yaml: str, server_url: str) -> str:
    out_lines: list[str] = []
    for line in raw_yaml.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("server:"):
            indent = line[: len(line) - len(stripped)]
            out_lines.append(f"{indent}server: {server_url}")
        else:
            out_lines.append(line)
    return "\n".join(out_lines) + "\n"


def print_usage() -> None:
    print(
        "Usage: python3 scripts/test-fleet-parity.py [--skip-build]\n\n"
        "Options:\n"
        "  --skip-build   Skip cargo/zigbuild compilation and use existing target binaries\n"
        "  -h, --help     Show this help message"
    )


def main() -> int:
    skip_build = False
    for arg in sys.argv[1:]:
        if arg in {"-h", "--help"}:
            print_usage()
            return 0
        if arg == "--skip-build":
            skip_build = True
        else:
            print(f"error: unknown option '{arg}'", file=sys.stderr)
            print_usage()
            return 2

    # Ensure SIGTERM triggers SystemExit so our finally block cleans up child VMs/daemons.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))

    work = Path(tempfile.mkdtemp(prefix="kiri-fleet-parity-"))
    print(f"Kiri Fleet 2-VM Live Parity Conformance Suite (workdir={work})", flush=True)

    fleetd_bin = REPO / "target/debug/kiri-fleetd"
    kirictl = REPO / "target/debug/kirictl"
    arm64_init = REPO / "target/aarch64-unknown-linux-musl/release/kiri-initd"

    generic_initrd = work / "generic-zero-pki.cpio"
    disk_a = work / "disk-a.img"
    disk_b = work / "disk-b.img"
    fleet_data = work / "fleet-data"
    fleetd_log = work / "fleetd.log"
    vm_a_log = work / "vm-a.log"
    vm_b_log = work / "vm-b.log"
    direct_a = work / "direct-a"
    direct_b = work / "direct-b"
    prod_kc = work / "prod.kubeconfig"

    fleetd_proc: subprocess.Popen | None = None
    fleetd_log_fh = None
    vm_a: subprocess.Popen | None = None
    vm_b: subprocess.Popen | None = None

    ca_fp: str = ""
    tok_a: str = ""
    tok_b: str = ""
    id_a: str = ""
    id_b: str = ""
    mesh_ip_a: str = ""
    mesh_ip_b: str = ""

    def fleet_ctl(
        *subargs: str,
        json_out: bool = True,
        check: bool = True,
        fp_override: str | None = None,
        timeout: int = 30,
    ) -> subprocess.CompletedProcess[str]:
        pin = fp_override if fp_override is not None else ca_fp
        if not pin:
            raise RuntimeError("CA fingerprint unavailable (Stage 2 did not complete)")
        cmd = [
            str(kirictl),
            "fleet",
            *subargs,
            "--fleet",
            FLEET_HOST_URL,
            "--ca-fp",
            pin,
            "--admin-token",
            ADMIN_TOKEN,
        ]
        if json_out:
            cmd.append("--json")
        return sh(cmd, check=check, timeout=timeout)

    try:
        # ------------------------------------------------------------------
        # Stage 1: Build Binaries & Generic Zero-PKI Image
        # ------------------------------------------------------------------
        def stage_1_build_and_generic_image() -> str:
            if not KERNEL_ARM64.is_file():
                raise RuntimeError(f"missing ARM64 guest kernel at {KERNEL_ARM64}")
            for host_tool in ["qemu-system-aarch64", "kubectl", "openssl", "cpio"]:
                if shutil.which(host_tool) is None:
                    raise RuntimeError(f"required host tool '{host_tool}' not found in PATH")

            if not skip_build:
                sh(
                    ["cargo", "build", "--bin", "kiri-fleetd", "--bin", "kirictl", "--quiet"],
                    timeout=300,
                )
                sh(
                    [
                        "cargo",
                        "zigbuild",
                        "--target",
                        "aarch64-unknown-linux-musl",
                        "--bin",
                        "kiri-initd",
                        "--release",
                    ],
                    timeout=300,
                )

            for path in [fleetd_bin, kirictl, arm64_init]:
                if not path.is_file():
                    raise RuntimeError(f"expected compiled binary missing: {path}")

            generic_toml = work / "generic-node.toml"
            generic_toml.write_text(
                'schema = "kiri.node/v1"\n\n'
                "[node]\n"
                'hostname = "kiri-generic"\n'
                'image = "Kiri Linux 0.2.0"\n'
                "rollback_timeout_secs = 90\n\n"
                "[network.interfaces.eth0]\n"
                "dhcp = true\n\n"
                "[workloads.kubernetes]\n"
                "enabled = false\n\n"
                "[debug]\n"
                "break_glass_enabled = true\n"
                "max_ttl_secs = 900\n"
            )
            entry_count = build_generic_zero_pki_initramfs(arm64_init, generic_toml, generic_initrd)

            imgbuild_bin = REPO / "target" / "release" / "kiri-imgbuild"
            if not skip_build or not imgbuild_bin.is_file():
                sh(
                    ["cargo", "build", "--release", "--locked", "-p", "kiri-imgbuild", "--quiet"],
                    timeout=300,
                )

            for dpath in [disk_a, disk_b]:
                sh(
                    [
                        str(imgbuild_bin),
                        "ab-disk",
                        "--output",
                        str(dpath),
                        "--size-mib",
                        "1024",
                        "--arch",
                        "arm64",
                        "--init-bin",
                        str(arm64_init),
                        "--verify",
                    ],
                    timeout=120,
                )

            build_mode = "reused (--skip-build)" if skip_build else "built fresh"
            return (
                f"binaries {build_mode}; 1 generic zero-PKI initramfs ({entry_count} entries, 0 PKI files) "
                f"+ 2x 1024 MiB GPT A/B disks verified"
            )

        run_step("1. Build Binaries & Generic Zero-PKI Image", stage_1_build_and_generic_image)

        # ------------------------------------------------------------------
        # Stage 2: Start kiri-fleetd + Fleet Web Console + Zero-Trust Rejections
        # ------------------------------------------------------------------
        def stage_2_fleetd_and_zero_trust() -> str:
            nonlocal fleetd_proc, fleetd_log_fh, ca_fp
            if not fleetd_bin.is_file() or not kirictl.is_file():
                raise RuntimeError("prerequisite binaries from Stage 1 are missing")

            fleetd_log_fh = open(fleetd_log, "wb")
            fleetd_proc = subprocess.Popen(
                [
                    str(fleetd_bin),
                    "--listen",
                    FLEET_LISTEN_ADDR,
                    "--public-url",
                    FLEET_GUEST_URL,
                    "--san",
                    "10.0.2.2",
                    "--san",
                    "127.0.0.1",
                    "--data-dir",
                    str(fleet_data),
                    "--admin-token",
                    ADMIN_TOKEN,
                ],
                cwd=REPO,
                stdout=fleetd_log_fh,
                stderr=subprocess.STDOUT,
            )

            ca_crt = fleet_data / "pki/ca.crt"
            deadline = time.time() + 20.0
            while time.time() < deadline:
                if fleetd_proc.poll() is not None:
                    log_tail = fleetd_log.read_text(errors="replace") if fleetd_log.is_file() else ""
                    raise RuntimeError(f"kiri-fleetd exited early (rc={fleetd_proc.returncode}):\n{log_tail}")
                if ca_crt.is_file():
                    try:
                        with socket.create_connection(("127.0.0.1", 28443), timeout=1.0):
                            break
                    except OSError:
                        pass
                time.sleep(0.25)
            else:
                raise RuntimeError("timed out waiting for kiri-fleetd TLS listener on 127.0.0.1:28443")

            openssl_fp = compute_ca_fp_openssl(ca_crt)
            logged_fp = parse_ca_fp_from_log(fleetd_log)
            if logged_fp is not None:
                assert logged_fp == openssl_fp, (
                    f"startup kiri.ca_fp ({logged_fp}) != ca.crt SHA-256 ({openssl_fp})"
                )
                ca_fp = logged_fp
            else:
                ca_fp = openssl_fp

            tls_ctx = ssl.create_default_context(cafile=str(ca_crt))

            # 1) GET / returns HTTP 200 Fleet Web Console HTML containing "Kiri Linux"
            with urllib.request.urlopen(f"{FLEET_HOST_URL}/", context=tls_ctx, timeout=5) as resp:
                html = resp.read().decode("utf-8", errors="replace")
                assert resp.status == 200, f"expected HTTP 200 on GET /, got {resp.status}"
                assert "Kiri Linux" in html, "Fleet Console HTML missing 'Kiri Linux'"

            # 2) Unauthenticated GET /api/v1/overview returns HTTP 401
            unauth_code = 0
            try:
                urllib.request.urlopen(f"{FLEET_HOST_URL}/api/v1/overview", context=tls_ctx, timeout=5)
            except urllib.request.HTTPError as err:
                unauth_code = err.code
            assert unauth_code == 401, f"expected HTTP 401 for unauthenticated overview, got {unauth_code}"

            # 3) Wrong CA pin via kirictl must fail at TLS handshake
            wrong_fp = "0" * 64
            bad_pin = fleet_ctl("overview", json_out=False, check=False, fp_override=wrong_fp, timeout=10)
            assert bad_pin.returncode != 0, "kirictl accepted wrong 64-zero CA fingerprint!"

            # 4) Real CA pin + admin token succeeds and reports 100.88.0.0/16 mesh CIDR
            ov_res = fleet_ctl("overview", json_out=True, check=True, timeout=10)
            ov = json.loads(ov_res.stdout)
            assert ov.get("mesh_cidr") == "100.88.0.0/16", f"unexpected mesh_cidr in overview: {ov}"
            assert ov.get("ca_fingerprint") == ca_fp, f"overview ca_fingerprint mismatch: {ov}"

            # 5) Bogus join token POST /v1/machines/join returns HTTP 401
            bogus_payload = json.dumps(
                {
                    "machine_id": "km-rogue0000001",
                    "join_token": "kjt_bogus_forged_token_00000000",
                    "hostname": "rogue-machine",
                    "arch": "aarch64",
                    "kernel_version": "6.18.0",
                    "os_image": "Kiri Linux 0.2.0",
                    "active_slot": "A",
                    "cpu_cores": 2,
                    "mem_total_kib": 2097152,
                    "mem_available_kib": 1048576,
                    "wg_public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "wg_listen_port": 51820,
                    "lan_ip": None,
                    "reported_endpoint": None,
                    "labels": {},
                }
            ).encode("utf-8")
            join_req = urllib.request.Request(
                f"{FLEET_HOST_URL}/v1/machines/join",
                data=bogus_payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            bogus_code = 0
            try:
                urllib.request.urlopen(join_req, context=tls_ctx, timeout=5)
            except urllib.request.HTTPError as err:
                bogus_code = err.code
            assert bogus_code == 401, f"expected HTTP 401 for bogus join token, got {bogus_code}"

            return (
                f"CA fp={ca_fp[:12]}..., Console HTTP 200, unauth=401, bad CA pin rejected, "
                f"bogus join=401, mesh_cidr={ov['mesh_cidr']}"
            )

        run_step(
            "2. Start kiri-fleetd, Web Console & Zero-Trust Rejections",
            stage_2_fleetd_and_zero_trust,
        )

        # ------------------------------------------------------------------
        # Stage 3: Mint Scoped Join Tokens via kirictl
        # ------------------------------------------------------------------
        def stage_3_mint_tokens() -> str:
            nonlocal tok_a, tok_b
            cp_res = fleet_ctl(
                "token",
                "create",
                "--label",
                "cp-manual",
                "--labels",
                "role=cp,site=ams",
                "--ttl",
                "600",
                "--max-uses",
                "1",
            )
            cp_obj = json.loads(cp_res.stdout)
            tok_a = cp_obj["token"]
            cp_sum = cp_obj.get("summary", cp_obj)
            assert tok_a.startswith("kjt_"), f"unexpected cp token format: {tok_a}"
            assert cp_sum.get("auto_approve") is False, f"cp-manual must not auto-approve: {cp_obj}"
            assert cp_sum.get("max_uses") == 1, f"expected max_uses=1: {cp_obj}"
            assert cp_sum.get("labels", {}).get("role") == "cp", f"missing role=cp label: {cp_obj}"

            wk_res = fleet_ctl(
                "token",
                "create",
                "--label",
                "wk-auto",
                "--labels",
                "role=worker,site=ams",
                "--ttl",
                "600",
                "--max-uses",
                "2",
                "--auto-approve",
            )
            wk_obj = json.loads(wk_res.stdout)
            tok_b = wk_obj["token"]
            wk_sum = wk_obj.get("summary", wk_obj)
            assert tok_b.startswith("kjt_") and tok_b != tok_a, "worker token invalid or duplicate"
            assert wk_sum.get("auto_approve") is True, f"wk-auto must have auto_approve=true: {wk_obj}"
            assert wk_sum.get("max_uses") == 2, f"expected max_uses=2: {wk_obj}"
            assert wk_sum.get("labels", {}).get("role") == "worker", f"missing role=worker label: {wk_obj}"

            # Confirm plaintext join secrets are never persisted to fleet-state.json
            state_raw = (fleet_data / "fleet-state.json").read_text()
            assert tok_a not in state_raw and tok_b not in state_raw, (
                "plaintext join token leaked into fleet-state.json"
            )
            return f"minted cp-manual ({cp_sum['id']}, manual) & wk-auto ({wk_sum['id']}, auto-approve); SHA-256 hashed on disk"

        run_step("3. Mint Scoped Manual & Auto-Approve Join Tokens", stage_3_mint_tokens)

        # ------------------------------------------------------------------
        # Stage 4: Boot 2 Simultaneous ARM64 HVF VMs From ONE Generic Image
        # ------------------------------------------------------------------
        def stage_4_boot_two_vms() -> str:
            nonlocal vm_a, vm_b, id_a, id_b, mesh_ip_a, mesh_ip_b
            if not tok_a or not tok_b:
                raise RuntimeError("join tokens from Stage 3 are missing")

            vm_a = start_vm_a(
                generic_initrd,
                disk_a,
                vm_a_log,
                fleet_url=FLEET_GUEST_URL,
                ca_fp=ca_fp,
                join_token=tok_a,
                ram="2048M",
            )
            # Wait 1s so vm-a's QEMU L2 socket listener (127.0.0.1:29471) is ready for vm-b
            time.sleep(1.2)
            if vm_a.poll() is not None:
                raise RuntimeError(f"vm-a exited immediately on boot (rc={vm_a.returncode})")

            vm_b = start_vm_b(
                generic_initrd,
                disk_b,
                vm_b_log,
                fleet_url=FLEET_GUEST_URL,
                ca_fp=ca_fp,
                join_token=tok_b,
                ram="2048M",
            )

            deadline = time.time() + 75.0
            rec_a: dict | None = None
            rec_b: dict | None = None
            while time.time() < deadline:
                if vm_a.poll() is not None:
                    raise RuntimeError(f"vm-a crashed during enrollment (rc={vm_a.returncode})")
                if vm_b.poll() is not None:
                    raise RuntimeError(f"vm-b crashed during enrollment (rc={vm_b.returncode})")
                m_res = fleet_ctl("machines", check=False, timeout=10)
                if m_res.returncode == 0 and m_res.stdout.strip():
                    machines = unwrap_list(json.loads(m_res.stdout), "machines")
                    by_host = {m.get("hostname"): m for m in machines}
                    if "kiri-cp-1" in by_host and "kiri-wk-1" in by_host:
                        rec_a = by_host["kiri-cp-1"]
                        rec_b = by_host["kiri-wk-1"]
                        break
                time.sleep(1.0)

            if rec_a is None or rec_b is None:
                log_a_tail = vm_a_log.read_text(errors="replace")[-1200:] if vm_a_log.is_file() else ""
                log_b_tail = vm_b_log.read_text(errors="replace")[-1200:] if vm_b_log.is_file() else ""
                raise RuntimeError(
                    f"timed out waiting for kiri-cp-1 and kiri-wk-1 to enroll.\n"
                    f"vm-a.log:\n{log_a_tail}\nvm-b.log:\n{log_b_tail}"
                )

            id_a = rec_a["id"]
            id_b = rec_b["id"]
            assert id_a != id_b, f"both VMs collided on machine_id {id_a}"

            # Verify kiri-cp-1 is pending manual approval with deterministic pairing code matching vm-a.log
            assert rec_a["state"] == "pending", f"expected kiri-cp-1 state='pending', got {rec_a['state']}"
            pcode_a = rec_a.get("pairing_code", "")
            assert is_valid_pairing_code(pcode_a), f"invalid pairing_code format on kiri-cp-1: {pcode_a!r}"

            code_deadline = time.time() + 10.0
            code_in_log = False
            while time.time() < code_deadline:
                if vm_a_log.is_file() and pcode_a in vm_a_log.read_text(errors="replace"):
                    code_in_log = True
                    break
                time.sleep(0.5)
            assert code_in_log, f"pairing_code {pcode_a} not found in vm-a.log"

            mesh_ip_a = rec_a.get("mesh_ip", "")
            mesh_ip_b = rec_b.get("mesh_ip", "")
            assert mesh_ip_a.startswith("100.88."), f"unexpected kiri-cp-1 mesh_ip: {mesh_ip_a}"
            assert mesh_ip_b.startswith("100.88."), f"unexpected kiri-wk-1 mesh_ip: {mesh_ip_b}"
            assert mesh_ip_a != mesh_ip_b, f"duplicate mesh_ip assigned: {mesh_ip_a}"

            # Verify kiri-wk-1 auto-approved directly to "free"
            assert rec_b["state"] == "free", f"expected kiri-wk-1 state='free' (auto-approved), got {rec_b['state']}"

            return (
                f"kiri-cp-1 ({id_a}, state=pending, code={pcode_a}, mesh={mesh_ip_a}); "
                f"kiri-wk-1 ({id_b}, state=free, mesh={mesh_ip_b})"
            )

        run_step(
            "4. Boot 2 ARM64 HVF VMs From One Generic Zero-PKI Image",
            stage_4_boot_two_vms,
        )

        # ------------------------------------------------------------------
        # Stage 5: Pairing Code Approval + Direct kirictl Exported Kiri Config
        # ------------------------------------------------------------------
        def stage_5_approve_and_export_direct_mtls() -> str:
            if not id_a or not id_b:
                raise RuntimeError("enrolled machine IDs from Stage 4 are missing")

            ap_res = fleet_ctl("approve", id_a)
            ap_obj = json.loads(ap_res.stdout)
            ap_state = ap_obj.get("state") or ap_obj.get("machine", {}).get("state")
            assert ap_state == "free", f"expected approved kiri-cp-1 state='free', got {ap_obj}"

            fleet_ctl("config", "export", id_a, "--out", str(direct_a), json_out=False)
            fleet_ctl("config", "export", id_b, "--out", str(direct_b), json_out=False)

            for export_dir in [direct_a, direct_b]:
                for fname in ["ca.crt", "client.crt", "client.key"]:
                    fpath = export_dir / fname
                    assert fpath.is_file() and fpath.stat().st_size > 0, f"missing exported {fpath}"

            st_a = wait_direct_status(kirictl, f"127.0.0.1:{VM_A_MTLS_PORT}", direct_a, timeout=30.0)
            assert st_a.get("hostname") == "kiri-cp-1", f"unexpected vm-a direct status hostname: {st_a}"

            st_b = wait_direct_status(kirictl, f"127.0.0.1:{VM_B_MTLS_PORT}", direct_b, timeout=30.0)
            assert st_b.get("hostname") == "kiri-wk-1", f"unexpected vm-b direct status hostname: {st_b}"

            return (
                f"approved {id_a} -> free; exported Fleet-minted admin mTLS bundles verified directly "
                f"against kiri-cp-1 (:{VM_A_MTLS_PORT}) & kiri-wk-1 (:{VM_B_MTLS_PORT})"
            )

        run_step(
            "5. Pairing Code Approval & Direct Exported mTLS Config",
            stage_5_approve_and_export_direct_mtls,
        )

        # ------------------------------------------------------------------
        # Stage 6: Deploy Multi-Node Cluster + Live Kernel WireGuard wg0 Proof
        # ------------------------------------------------------------------
        def stage_6_cluster_and_wireguard_proof() -> str:
            if not id_a or not id_b:
                raise RuntimeError("machine IDs from Stage 4 are missing")

            cl_res = fleet_ctl(
                "cluster",
                "create",
                "prod",
                "--control-plane",
                id_a,
                "--workers",
                id_b,
                "--k3s-version",
                "v1.31.4+k3s1",
            )
            cl_obj = json.loads(cl_res.stdout)
            cl_name = cl_obj.get("name") or cl_obj.get("cluster", {}).get("name")
            assert cl_name == "prod", f"unexpected cluster create response: {cl_obj}"

            # Both VMs sync cluster-scoped wg0 peers immediately, then pre-download & verify k3s-arm64
            # before logging "applied Kiri Config". Allow up to 240s for dual k3s downloads.
            deadline = time.time() + 240.0
            a_ready = False
            b_ready = False
            while time.time() < deadline:
                log_a = vm_a_log.read_text(errors="replace") if vm_a_log.is_file() else ""
                log_b = vm_b_log.read_text(errors="replace") if vm_b_log.is_file() else ""
                a_wg = any("wg0 synced" in ln and "(1 peer(s))" in ln for ln in log_a.splitlines())
                b_wg = any("wg0 synced" in ln and "(1 peer(s))" in ln for ln in log_b.splitlines())
                a_ready = a_wg and ("applied Kiri Config" in log_a)
                b_ready = b_wg and ("applied Kiri Config" in log_b)
                if a_ready and b_ready:
                    break
                time.sleep(2.0)

            assert a_ready and b_ready, (
                f"timed out waiting for wg0 sync + Kiri Config apply (vm-a={a_ready}, vm-b={b_ready})"
            )

            # Open an audited break-glass session on vm-a and send real packets across wg0 to mesh_ip_b,
            # then read kernel /sys/class/net/wg0/statistics/{rx_bytes,tx_bytes}.
            addr_a = f"127.0.0.1:{VM_A_MTLS_PORT}"
            bg_res = query_direct_json(
                kirictl,
                [
                    "break-glass",
                    "--reason",
                    "fleet-wg0-mesh-conformance",
                    "--ttl",
                    "180",
                    "--addr",
                    addr_a,
                    "--pki-dir",
                    str(direct_a),
                ],
                timeout=15,
            )
            if bg_res.returncode != 0:
                raise RuntimeError(f"break-glass open failed on vm-a: {bg_res.stderr or bg_res.stdout}")
            sess_id = json.loads(bg_res.stdout)["session_id"]

            probe_script = (
                "mkdir -p /sys && mount -t sysfs sysfs /sys 2>/dev/null || true; "
                f"ping -c 3 -W 2 {mesh_ip_b} >/dev/null 2>&1 || true; "
                f"nc -w 2 {mesh_ip_b} 7443 </dev/null >/dev/null 2>&1 || true; "
                "rx=$(cat /sys/class/net/wg0/statistics/rx_bytes 2>/dev/null "
                "|| awk '/wg0:/{print $2}' /proc/net/dev); "
                "tx=$(cat /sys/class/net/wg0/statistics/tx_bytes 2>/dev/null "
                "|| awk '/wg0:/{print $10}' /proc/net/dev); "
                'echo "WG0_BYTES rx=$rx tx=$tx"'
            )

            rx_bytes = 0
            tx_bytes = 0
            for _ in range(6):
                ex_res = sh(
                    [
                        str(kirictl),
                        "exec",
                        "--session",
                        sess_id,
                        "--addr",
                        addr_a,
                        "--pki-dir",
                        str(direct_a),
                        "--",
                        "/bin/sh",
                        "-c",
                        probe_script,
                    ],
                    check=True,
                    timeout=120,
                )
                for line in ex_res.stdout.splitlines():
                    if line.startswith("WG0_BYTES "):
                        parts = dict(tok.split("=", 1) for tok in line.split()[1:] if "=" in tok)
                        rx_bytes = int(parts.get("rx", "0") or "0")
                        tx_bytes = int(parts.get("tx", "0") or "0")
                if rx_bytes > 0 and tx_bytes > 0:
                    break
                time.sleep(1.5)

            assert rx_bytes > 0 and tx_bytes > 0, (
                f"expected bidirectional encrypted wg0 traffic (rx>0 and tx>0), got rx={rx_bytes}, tx={tx_bytes}"
            )
            return (
                f"cluster 'prod' deployed ({mesh_ip_a} <-> {mesh_ip_b}); "
                f"kernel wg0 verified live (rx_bytes={rx_bytes}, tx_bytes={tx_bytes})"
            )

        run_step(
            "6. Multi-Node Cluster Deploy & Live WireGuard wg0 Mesh Proof",
            stage_6_cluster_and_wireguard_proof,
        )

        # ------------------------------------------------------------------
        # Stage 7: Live 2-Node k3s Kubernetes Cluster Over WireGuard Mesh
        # ------------------------------------------------------------------
        def stage_7_multinode_k3s_ready() -> str:
            if not id_a or not id_b:
                raise RuntimeError("cluster VMs are not running")

            kc_deadline = time.time() + 180.0
            raw_kc = ""
            while time.time() < kc_deadline:
                r = fleet_ctl(
                    "cluster",
                    "kubeconfig",
                    "prod",
                    "--out",
                    str(prod_kc),
                    json_out=False,
                    check=False,
                    timeout=15,
                )
                if r.returncode == 0:
                    if prod_kc.is_file() and "apiVersion: v1" in prod_kc.read_text(errors="replace"):
                        raw_kc = prod_kc.read_text()
                        break
                    if "apiVersion: v1" in r.stdout:
                        raw_kc = r.stdout
                        break
                time.sleep(3.0)

            assert "apiVersion: v1" in raw_kc, "timed out waiting for cluster 'prod' kubeconfig from vm-a"

            rewritten = rewrite_kubeconfig_server(raw_kc, f"https://127.0.0.1:{VM_A_K8S_PORT}")
            prod_kc.write_text(rewritten)
            prod_kc.chmod(0o600)

            nodes_deadline = time.time() + 180.0
            ready_status: dict[str, bool] = {}
            node_ips: dict[str, str] = {}
            while time.time() < nodes_deadline:
                kr = sh(
                    [
                        "kubectl",
                        "--kubeconfig",
                        str(prod_kc),
                        "get",
                        "nodes",
                        "-o",
                        "json",
                        "--request-timeout=5s",
                    ],
                    check=False,
                    timeout=12,
                )
                if kr.returncode == 0 and kr.stdout.lstrip().startswith("{"):
                    payload = json.loads(kr.stdout)
                    ready_status.clear()
                    node_ips.clear()
                    for item in payload.get("items", []):
                        name = item.get("metadata", {}).get("name", "")
                        conds = item.get("status", {}).get("conditions", [])
                        is_ready = any(
                            c.get("type") == "Ready" and c.get("status") == "True" for c in conds
                        )
                        addrs = item.get("status", {}).get("addresses", [])
                        internal_ip = next(
                            (a.get("address", "") for a in addrs if a.get("type") == "InternalIP"),
                            "",
                        )
                        if name:
                            ready_status[name] = is_ready
                            node_ips[name] = internal_ip
                    if ready_status.get("kiri-cp-1") is True and ready_status.get("kiri-wk-1") is True:
                        break
                time.sleep(3.0)

            if not (ready_status.get("kiri-cp-1") is True and ready_status.get("kiri-wk-1") is True):
                wk_logs = sh(
                    [str(kirictl), "logs", "kubernetes", "--tail", "60", "--addr", f"127.0.0.1:{VM_B_MTLS_PORT}", "--pki-dir", str(direct_b)],
                    check=False,
                    timeout=10,
                )
                cp_logs = sh(
                    [str(kirictl), "logs", "kubernetes", "--tail", "30", "--addr", f"127.0.0.1:{VM_A_MTLS_PORT}", "--pki-dir", str(direct_a)],
                    check=False,
                    timeout=10,
                )
                vma_tail = (work / "vm-a.log").read_text(errors="replace")[-1000:] if (work / "vm-a.log").is_file() else ""
                raise AssertionError(
                    f"expected both kiri-cp-1 and kiri-wk-1 Ready=True, got: {ready_status}\n"
                    f"--- vm-a.log ---\n{vma_tail}\n"
                    f"--- kiri-wk-1 kubernetes.log ---\n{wk_logs.stdout[-2500:]}\n"
                    f"--- kiri-cp-1 kubernetes.log ---\n{cp_logs.stdout[-1500:]}"
                )
            return (
                f"2/2 nodes Ready over wg0 mesh: "
                f"kiri-cp-1 ({node_ips.get('kiri-cp-1', mesh_ip_a)})=Ready, "
                f"kiri-wk-1 ({node_ips.get('kiri-wk-1', mesh_ip_b)})=Ready"
            )

        run_step(
            "7. Live 2-Node k3s Cluster Over WireGuard Mesh (2/2 Ready)",
            stage_7_multinode_k3s_ready,
        )

        # ------------------------------------------------------------------
        # Stage 8: Direct Kiri Config Push & Monotonic Revision Check
        # ------------------------------------------------------------------
        def stage_8_direct_config_push() -> str:
            if not id_b:
                raise RuntimeError("worker machine ID from Stage 4 is missing")

            before_machines = unwrap_list(json.loads(fleet_ctl("machines").stdout), "machines")
            before_b = next(m for m in before_machines if m["id"] == id_b)
            prev_applied = int(before_b.get("applied_fleet_rev", 0))
            prev_node_rev = int(before_b.get("config_revision", 0))

            # Preserve vm-b's active k3s agent config from fleet-state.json so k3s stays running,
            # while adding a fleet label and tightening break-glass max_ttl_secs.
            fleet_state = json.loads((fleet_data / "fleet-state.json").read_text())
            k3s_tok = (
                fleet_state.get("clusters", {})
                .get("prod", {})
                .get("k3s_token", "")
            )

            k8s_block = "[workloads.kubernetes]\nenabled = false\n"
            if k3s_tok:
                k8s_block = (
                    "[workloads.kubernetes]\n"
                    "enabled = true\n"
                    'role = "agent"\n'
                    'version = "v1.31.4+k3s1"\n'
                    f'server_url = "https://{mesh_ip_a}:6443"\n'
                    f'token = "{k3s_tok}"\n'
                    f'node_ip = "{mesh_ip_b}"\n'
                    'flannel_iface = "wg0"\n'
                )

            pushed_cfg = work / "wk-config-rev2.toml"
            pushed_cfg.write_text(
                'schema = "kiri.node/v1"\n\n'
                "[node]\n"
                'hostname = "kiri-wk-1"\n'
                'image = "Kiri Linux 0.2.0"\n'
                "rollback_timeout_secs = 90\n\n"
                "[fleet]\n"
                f'controller = "{FLEET_GUEST_URL}"\n'
                f'ca_fingerprint = "{ca_fp}"\n'
                "mesh_port = 51820\n\n"
                "[fleet.labels]\n"
                'role = "worker"\n'
                'site = "ams"\n'
                'pushed_tier = "rev2-verified"\n\n'
                "[network.interfaces.eth0]\n"
                "dhcp = true\n\n"
                f"{k8s_block}\n"
                "[debug]\n"
                "break_glass_enabled = true\n"
                "max_ttl_secs = 600\n"
            )

            fleet_ctl("config", "apply", id_b, str(pushed_cfg), json_out=False)

            deadline = time.time() + 45.0
            new_applied = prev_applied
            new_desired = prev_applied
            new_node_rev = prev_node_rev
            while time.time() < deadline:
                cur_machines = unwrap_list(json.loads(fleet_ctl("machines").stdout), "machines")
                cur_b = next(m for m in cur_machines if m["id"] == id_b)
                new_applied = int(cur_b.get("applied_fleet_rev", 0))
                new_desired = int(cur_b.get("desired_fleet_rev", 0))
                new_node_rev = int(cur_b.get("config_revision", 0))
                if new_desired > prev_applied and new_applied == new_desired and new_node_rev > prev_node_rev:
                    break
                time.sleep(1.5)

            assert new_applied > prev_applied and new_applied == new_desired, (
                f"expected vm-b applied_fleet_rev > {prev_applied} and == desired ({new_desired}), got {new_applied}"
            )
            assert new_node_rev > prev_node_rev, (
                f"expected vm-b node config_revision > {prev_node_rev}, got {new_node_rev}"
            )
            return (
                f"kiri-wk-1 applied_fleet_rev {prev_applied} -> {new_applied} "
                f"(node config_revision {prev_node_rev} -> {new_node_rev})"
            )

        run_step(
            "8. Direct Kiri Config Push & Monotonic Revision Check",
            stage_8_direct_config_push,
        )

        # ------------------------------------------------------------------
        # Stage 9: Canary Rolling A/B Upgrade + Sudden-Power-Cut Auto-Pause
        # ------------------------------------------------------------------
        def stage_9_canary_upgrade_and_powercut_pause() -> str:
            nonlocal vm_a
            if not id_a or not id_b or vm_a is None:
                raise RuntimeError("cluster VMs from Stage 4 are not active")

            addr_a = f"127.0.0.1:{VM_A_MTLS_PORT}"
            addr_b = f"127.0.0.1:{VM_B_MTLS_PORT}"

            up_res = fleet_ctl("cluster", "upgrade", "prod", "Kiri Linux 0.2.1")
            up_cluster = json.loads(up_res.stdout)
            ro_init = up_cluster.get("rollout") or up_cluster.get("cluster", {}).get("rollout")
            assert ro_init and ro_init.get("status") == "running", f"expected running rollout, got {up_cluster}"

            # 1) Wait until vm-a stages Copy B (boot_state.state == "trial"), while vm-b stays "waiting"
            stage_deadline = time.time() + 45.0
            staged_ok = False
            while time.time() < stage_deadline:
                st_a = wait_direct_status(kirictl, addr_a, direct_a, timeout=10.0)
                log_a = vm_a_log.read_text(errors="replace") if vm_a_log.is_file() else ""
                if (
                    st_a.get("boot_state", {}).get("state") == "trial"
                    and st_a.get("active_slot") == "B"
                    and "staged canary upgrade" in log_a
                ):
                    staged_ok = True
                    break
                time.sleep(1.0)
            assert staged_ok, "timed out waiting for vm-a to stage canary Copy B"

            clusters_now = unwrap_list(json.loads(fleet_ctl("cluster", "list").stdout), "clusters")
            prod_now = next(c for c in clusters_now if c["name"] == "prod")
            ro_nodes = {n["machine_id"]: n for n in prod_now["rollout"]["nodes"]}
            assert ro_nodes[id_b]["status"] == "waiting", (
                f"max_unavailable=1 violated: vm-b should be 'waiting', got {ro_nodes[id_b]}"
            )
            st_b_before = wait_direct_status(kirictl, addr_b, direct_b, timeout=10.0)
            assert st_b_before.get("active_slot") == "A", f"vm-b slot modified prematurely: {st_b_before}"

            # 2) Stop vm-a cleanly, then boot vm-a into trial Copy B (Boot 2).
            # Simulate a faulty canary image that cannot reach the Fleet controller before sudden power cut
            # so kiri-fleetd never confirms the broken trial slot.
            stop_proc(vm_a, hard=False)
            time.sleep(0.4)
            vm_a = start_vm_a(
                generic_initrd,
                disk_a,
                vm_a_log,
                fleet_url=FLEET_BROKEN_GUEST_URL,
                ca_fp=ca_fp,
                join_token=None,
                ram="2048M",
            )
            st_boot2 = wait_direct_status(kirictl, addr_a, direct_a, timeout=45.0)
            assert st_boot2.get("active_slot") == "B", f"expected active_slot='B' on Boot 2, got {st_boot2}"
            assert st_boot2.get("boot_state", {}).get("state") == "trial", (
                f"expected boot_state='trial' on Boot 2, got {st_boot2.get('boot_state')}"
            )

            # Sudden power cut (SIGKILL) during unconfirmed trial Boot 2!
            stop_proc(vm_a, hard=True)
            time.sleep(0.4)

            # 3) Boot 3: vm-a automatically rolls back to committed Copy A, reconnects to kiri-fleetd,
            # reports rolled_back_on_boot=true, and kiri-fleetd auto-pauses the rollout before vm-b!
            vm_a = start_vm_a(
                generic_initrd,
                disk_a,
                vm_a_log,
                fleet_url=FLEET_GUEST_URL,
                ca_fp=ca_fp,
                join_token=None,
                ram="2048M",
            )
            st_boot3 = wait_direct_status(kirictl, addr_a, direct_a, timeout=45.0)
            assert st_boot3.get("active_slot") == "A", (
                f"expected automatic rollback to active_slot='A' on Boot 3, got {st_boot3}"
            )
            assert st_boot3.get("boot_state", {}).get("state") == "committed", (
                f"expected committed boot_state on Boot 3, got {st_boot3.get('boot_state')}"
            )
            assert st_boot3.get("image") == "Kiri Linux 0.2.0", (
                f"expected rollback image 'Kiri Linux 0.2.0', got {st_boot3.get('image')}"
            )

            pause_deadline = time.time() + 45.0
            rollout_paused = False
            wk_node_status = ""
            while time.time() < pause_deadline:
                cls = unwrap_list(json.loads(fleet_ctl("cluster", "list").stdout), "clusters")
                prod_cl = next(c for c in cls if c["name"] == "prod")
                ro = prod_cl.get("rollout") or {}
                nodes_by_id = {n["machine_id"]: n for n in ro.get("nodes", [])}
                wk_node_status = nodes_by_id.get(id_b, {}).get("status", "")
                if ro.get("status") == "paused" and nodes_by_id.get(id_a, {}).get("status") == "rolled-back":
                    rollout_paused = True
                    break
                time.sleep(1.5)

            assert rollout_paused, "timed out waiting for kiri-fleetd to auto-pause rollout after vm-a rollback"
            assert wk_node_status == "waiting", f"vm-b must remain 'waiting' after pause, got {wk_node_status!r}"

            st_b_after = wait_direct_status(kirictl, addr_b, direct_b, timeout=10.0)
            assert st_b_after.get("active_slot") == "A" and st_b_after.get("image") == "Kiri Linux 0.2.0", (
                f"vm-b was touched despite paused canary rollout: {st_b_after}"
            )
            return (
                "Boot1(stage B, wk=waiting) -> Boot2(trial B + SIGKILL) -> "
                "Boot3(auto-rollback to Copy A, prod.rollout.status=paused, kiri-wk-1 untouched)"
            )

        run_step(
            "9. Canary Rolling A/B Upgrade & Sudden-Power-Cut Auto-Pause",
            stage_9_canary_upgrade_and_powercut_pause,
        )

        # ------------------------------------------------------------------
        # Stage 10: Instant Machine Revocation + Audit Trail
        # ------------------------------------------------------------------
        def stage_10_revocation_and_audit() -> str:
            if not id_a or not id_b:
                raise RuntimeError("machine IDs from Stage 4 are missing")

            log_offset_before_revoke = vm_a_log.stat().st_size if vm_a_log.is_file() else 0

            rev_res = fleet_ctl("revoke", id_b)
            rev_obj = json.loads(rev_res.stdout)
            rev_state = rev_obj.get("state") or rev_obj.get("machine", {}).get("state")
            assert rev_state == "revoked", f"expected revoked response state, got {rev_obj}"

            machines = unwrap_list(json.loads(fleet_ctl("machines").stdout), "machines")
            rec_b = next(m for m in machines if m["id"] == id_b)
            assert rec_b["state"] == "revoked", f"expected vm-b state='revoked' in inventory, got {rec_b}"

            # Poll vm-a.log (bytes written AFTER revoke) for live wg0 peer removal -> "(0 peer(s))"
            strip_deadline = time.time() + 30.0
            peer_stripped = False
            while time.time() < strip_deadline:
                if vm_a_log.is_file():
                    with vm_a_log.open("rb") as f:
                        f.seek(log_offset_before_revoke)
                        new_log = f.read().decode("utf-8", errors="replace")
                    if any("wg0 synced" in ln and "(0 peer(s))" in ln for ln in new_log.splitlines()):
                        peer_stripped = True
                        break
                time.sleep(1.0)

            assert peer_stripped, "timed out waiting for vm-a.log to confirm 'wg0 synced ... (0 peer(s))'"

            aud_res = fleet_ctl("audit", "--tail", "50")
            audit_events = unwrap_list(json.loads(aud_res.stdout), "audit", "events", "items")
            actions = {ev.get("action", "") for ev in audit_events}

            required_exact = ["JOIN", "APPROVE", "CLUSTER_CREATE", "UPGRADE_START", "REVOKE"]
            missing = [act for act in required_exact if act not in actions]
            has_rollout_paused = "ROLLOUT_PAUSED" in actions or any(
                ev.get("action") == "ROLLBACK" and "rollout paused" in ev.get("detail", "").lower()
                for ev in audit_events
            )
            if not has_rollout_paused:
                missing.append("ROLLOUT_PAUSED")
            assert not missing, f"audit log missing expected events {missing} (saw actions={sorted(actions)})"

            return (
                f"revoked {id_b} -> wg0 stripped to 0 peers on kiri-cp-1; "
                f"audit trail verified ({len(audit_events)} events)"
            )

        run_step(
            "10. Instant Machine Revocation & Audit Trail Verification",
            stage_10_revocation_and_audit,
        )

        # Print live conformance scorecard identical in style to scripts/test-conformance.py
        print("\n================ KIRI FLEET 2-VM PARITY SCORECARD ================")
        passed_cnt = sum(1 for _, ok, _, _ in RESULTS if ok)
        for name, ok, dt, detail in RESULTS:
            badge = "PASS" if ok else "FAIL"
            print(f"  [{badge}] {name:<64} ({dt:5.1f}s)  {detail}")
        print("==================================================================")
        print(f"Total: {passed_cnt}/{len(RESULTS)} suites passed")
        return 0 if passed_cnt == len(RESULTS) and len(RESULTS) == 10 else 1
    finally:
        stop_proc(vm_b, hard=False)
        stop_proc(vm_a, hard=False)
        stop_proc(fleetd_proc, hard=False)
        if fleetd_log_fh is not None:
            try:
                fleetd_log_fh.close()
            except Exception:
                pass
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
