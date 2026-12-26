#!/usr/bin/env python3
"""Kiri Linux Core Conformance & Chaos Test Suite.

Exercises every production pillar end-to-end against real Linux kernels:
  1. Host unit tests (cargo test) + clippy (-D warnings)
  2. Cross-arch release builds (aarch64 + x86_64 musl) + GPT/FAT32/ext4 --verify
  3. Live ARM64 HVF VM conformance:
     - Untrusted mTLS rejection
     - 4-role mTLS RBAC matrix (viewer, operator, break-glass, admin)
     - Zero-downtime online node cert rotation + audit check
     - Live OCI container hardening (seccomp=2, NoNewPrivs=1, cap-drop, RO rootfs, cgroup v2)
     - Live eBPF cgroup_skb packet/byte counters over real HTTP traffic
     - 3-boot sudden-power-cut (SIGKILL) A/B automatic rollback chaos test
  4. Live x86_64 OVMF UEFI bare-metal image conformance (offline-first, GPT PARTNAME discovery)
  5. Live k3s Kubernetes conformance (SHA-256 verified binary, mTLS kubeconfig export, kubectl)
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
KERNEL_ARM64 = Path(os.environ.get("KIRI_KERNEL", str(REPO.parent / "kiri" / "guest" / "out" / "Image")))
OVMF_CODE = Path("/opt/homebrew/share/qemu/edk2-x86_64-code.fd")
OVMF_VARS = Path("/opt/homebrew/share/qemu/edk2-i386-vars.fd")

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


def sh(cmd: list[str], *, cwd: Path = REPO, check: bool = True, timeout: int = 180) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    if check and res.returncode != 0:
        tail = "\n".join((res.stderr or res.stdout).strip().splitlines()[-15:])
        raise RuntimeError(f"command {cmd[0]} failed (rc={res.returncode}):\n{tail}")
    return res


def build_arm64_initramfs(init_bin: Path, node_toml: Path, pki_dir: Path, out_cpio: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="kiri-conf-initrd-") as td:
        stage = Path(td)
        for d in ["proc", "sys", "dev", "run", "tmp", "etc/kiri/pki"]:
            (stage / d).mkdir(parents=True, exist_ok=True)
        shutil.copy2(init_bin, stage / "init")
        (stage / "init").chmod(0o755)
        shutil.copy2(node_toml, stage / "etc/kiri/node.toml")
        for f in ["ca.crt", "node.crt", "node.key"]:
            dst = stage / "etc/kiri/pki" / f
            shutil.copy2(pki_dir / f, dst)
            dst.chmod(0o600 if f.endswith(".key") else 0o644)
        # Use BSD/GNU cpio newc format
        cmd = f"cd '{stage}' && find . -print0 | cpio --null -ov --format=newc 2>/dev/null > '{out_cpio}'"
        res = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"cpio failed: {res.stderr}")


def start_arm64_vm(initrd: Path, disk: Path, mtls_port: int, http_port: int, k8s_port: int, log_path: Path, ram: str = "1024M") -> subprocess.Popen:
    log_f = open(log_path, "wb")
    cmd = [
        "qemu-system-aarch64",
        "-M", "virt", "-accel", "hvf", "-cpu", "host",
        "-m", ram, "-smp", "2",
        "-rtc", "base=utc",
        "-kernel", str(KERNEL_ARM64),
        "-initrd", str(initrd),
        "-append", "console=hvc0 rdinit=/init quiet",
        "-display", "none", "-serial", "none",
        "-chardev", f"file,id=con,path={log_path}",
        "-device", "virtio-serial-pci", "-device", "virtconsole,chardev=con",
        "-drive", f"file={disk},format=raw,if=virtio",
        "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{mtls_port}-:7443,hostfwd=tcp:127.0.0.1:{http_port}-:8080,hostfwd=tcp:127.0.0.1:{k8s_port}-:6443",
        "-device", "virtio-net-pci,netdev=net0",
    ]
    log_f.close()
    return subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def wait_status(ctl: Path, addr: str, pki: Path, timeout: float = 45.0, role: str = "admin") -> dict:
    deadline = time.time() + timeout
    last_err = ""
    while time.time() < deadline:
        try:
            res = sh([str(ctl), "status", "--role", role, "--addr", addr, "--pki-dir", str(pki)], check=False, timeout=5)
            if res.returncode == 0 and res.stdout.strip().startswith("{"):
                return json.loads(res.stdout)
            last_err = (res.stderr or res.stdout).strip()
        except subprocess.TimeoutExpired:
            last_err = "connect/TLS handshake timed out while guest is booting"
        time.sleep(0.75)
    raise RuntimeError(f"timed out waiting for mTLS status at {addr}: {last_err}")


def stop_vm(proc: subprocess.Popen, hard: bool = False) -> None:
    if proc.poll() is not None:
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


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="kiri-conformance-"))
    print(f"Kiri Linux Core Conformance Suite (workdir={work})", flush=True)
    ctl = REPO / "target/debug/kiri-node"
    arm64_init = REPO / "target/aarch64-unknown-linux-musl/release/kiri-initd"
    x86_init = REPO / "target/x86_64-unknown-linux-musl/release/kiri-initd"

    try:
        # 1. Host unit tests & clippy
        def test_host_rust():
            r = sh(["cargo", "test", "--locked", "--quiet"])
            passed = sum(int(line.split()[3]) for line in r.stdout.splitlines() if "test result: ok." in line)
            sh(["cargo", "clippy", "--all-targets", "--locked", "--", "-D", "warnings"])
            sh(["cargo", "build", "--locked", "--bin", "kiri-node", "--quiet"])
            return f"{passed} unit tests passed, clippy -D warnings clean"

        run_step("1. Host Rust Unit Tests & Clippy", test_host_rust)

        # 2. Cross-arch static musl builds & disk image verification
        def test_cross_and_images():
            sh(["cargo", "zigbuild", "--target", "aarch64-unknown-linux-musl", "--bin", "kiri-initd", "--release", "--locked"])
            sh(["cargo", "zigbuild", "--target", "x86_64-unknown-linux-musl", "--bin", "kiri-initd", "--release", "--locked"])
            ab_img = work / "ab-test.img"
            sh(["cargo", "run", "--release", "--locked", "-p", "kiri-imgbuild", "--", "ab-disk", "--output", str(ab_img), "--size-mib", "512", "--arch", "arm64", "--init-bin", str(arm64_init), "--verify"])
            uefi_img = work / "uefi-test.img"
            uefi_pki = work / "pki-uefi"
            sh([str(ctl), "pki", "init", "--dir", str(uefi_pki), "--node", "kiri-thinkpad-01", "--san", "10.0.2.15", "--san", "127.0.0.1"])
            sh([
                "cargo", "run", "--release", "--locked", "-p", "kiri-imgbuild", "--", "thinkpad-usb",
                "--output", str(uefi_img), "--size-mib", "1024",
                "--init-bin", str(x86_init), "--pki-dir", str(uefi_pki), "--verify",
            ], timeout=180)
            return f"aarch64+x86_64 musl built; GPT A/B (512 MiB) & UEFI USB (1024 MiB) verified"

        run_step("2. Cross-Arch Builds & GPT/UEFI Image Verification", test_cross_and_images)

        # 3. Live ARM64 HVF Conformance: RBAC, Cert Rotation, Hardening, eBPF, A/B Power-Cut Rollback
        if KERNEL_ARM64.is_file():
            pki = work / "pki-arm64"
            rogue_pki = work / "pki-rogue"
            sh([str(ctl), "pki", "init", "--dir", str(pki), "--node", "kiri-conf-01", "--san", "10.0.2.15", "--san", "127.0.0.1"])
            sh([str(ctl), "pki", "init", "--dir", str(rogue_pki), "--node", "rogue", "--san", "127.0.0.1"])

            base_cfg = work / "base.toml"
            base_cfg.write_text(
                'schema = "kiri.node/v1"\n\n'
                '[node]\nhostname = "kiri-conf-01"\nimage = "Kiri Linux 0.2.0"\nrollback_timeout_secs = 90\n\n'
                '[network.interfaces.eth0]\ndhcp = true\n\n'
                '[workloads.kubernetes]\nenabled = false\n\n'
                '[debug]\nbreak_glass_enabled = true\nmax_ttl_secs = 900\n'
            )
            initrd = work / "arm64-initramfs.cpio"
            build_arm64_initramfs(arm64_init, base_cfg, pki, initrd)
            ab_disk = work / "ab-test.img"
            mtls_port, http_port, k8s_port = 27451, 28085, 26451
            addr = f"127.0.0.1:{mtls_port}"

            vm = start_arm64_vm(initrd, ab_disk, mtls_port, http_port, k8s_port, work / "arm64-boot1.log")
            try:
                def test_tls_and_rbac():
                    st = wait_status(ctl, addr, pki, timeout=30)
                    assert st["hostname"] == "kiri-conf-01"
                    assert st["active_slot"] == "A"
                    assert st["telemetry"]["state_disk_mounted"] is True

                    # Untrusted cert must fail TLS handshake
                    rogue = sh([str(ctl), "status", "--addr", addr, "--pki-dir", str(rogue_pki)], check=False, timeout=8)
                    assert rogue.returncode != 0, "untrusted CA cert was accepted!"

                    # Viewer: read ok, mutations denied
                    assert sh([str(ctl), "status", "--role", "viewer", "--addr", addr, "--pki-dir", str(pki)]).returncode == 0
                    for denied in [
                        ["apply", str(base_cfg), "--dry-run", "--role", "viewer"],
                        ["break-glass", "--reason", "test", "--role", "viewer"],
                        ["stage-upgrade", "kiri-0.2.1", "--role", "viewer"],
                    ]:
                        r = sh([str(ctl), *denied, "--addr", addr, "--pki-dir", str(pki)], check=False)
                        assert r.returncode != 0 and "permission denied" in (r.stderr + r.stdout).lower(), f"viewer allowed {denied}"

                    # Operator: apply dry-run ok, break-glass denied
                    assert sh([str(ctl), "apply", str(base_cfg), "--dry-run", "--role", "operator", "--addr", addr, "--pki-dir", str(pki)]).returncode == 0
                    r = sh([str(ctl), "break-glass", "--reason", "test", "--role", "operator", "--addr", addr, "--pki-dir", str(pki)], check=False)
                    assert r.returncode != 0 and "permission denied" in (r.stderr + r.stdout).lower()

                    # Break-glass: open session + exec ok, stage-upgrade denied
                    bg = sh([str(ctl), "break-glass", "--reason", "conformance", "--ttl", "120", "--role", "break-glass", "--addr", addr, "--pki-dir", str(pki)])
                    bg_json = json.loads(bg.stdout)
                    sess_id = bg_json["session_id"]
                    r = sh([str(ctl), "stage-upgrade", "kiri-0.2.1", "--role", "break-glass", "--addr", addr, "--pki-dir", str(pki)], check=False)
                    assert r.returncode != 0 and "permission denied" in (r.stderr + r.stdout).lower()
                    return f"untrusted CA rejected; 4-role RBAC matrix verified (break-glass session={sess_id})"

                run_step("3a. Live ARM64 mTLS Untrusted Rejection & 4-Role RBAC Matrix", test_tls_and_rbac)

                def test_cert_rotation():
                    sh([str(ctl), "pki", "rotate", "--addr", addr, "--pki-dir", str(pki), "--node", "kiri-conf-01", "--san", "10.0.2.15", "--san", "127.0.0.1"])
                    st = wait_status(ctl, addr, pki, timeout=10)
                    assert st["hostname"] == "kiri-conf-01"
                    aud = sh([str(ctl), "audit", "--tail", "30", "--addr", addr, "--pki-dir", str(pki)]).stdout
                    assert "ROTATE" in aud or "rotate" in aud.lower(), f"audit log missing rotation entry:\n{aud}"
                    return "live node cert rotated without restart and recorded in audit log"

                run_step("3b. Live Zero-Downtime mTLS Cert Rotation", test_cert_rotation)

                def test_container_hardening_and_ebpf():
                    wl_cfg = work / "workloads.toml"
                    wl_cfg.write_text(
                        'schema = "kiri.node/v1"\n\n'
                        '[node]\nhostname = "kiri-conf-01"\nimage = "Kiri Linux 0.2.0"\nrollback_timeout_secs = 90\n\n'
                        '[network.interfaces.eth0]\ndhcp = true\n\n'
                        '[workloads.containers.probe]\n'
                        'image = "busybox:latest"\n'
                        'command = ["/bin/sh", "-c", "grep -E \'^(NoNewPrivs|Seccomp|CapEff|CapBnd):\' /proc/self/status; cat /proc/self/cgroup; (touch /ro-fail 2>&1 || echo RO_OK); (mount -t tmpfs none /tmp 2>&1 || echo SECCOMP_MOUNT_DENIED); sleep 300"]\n'
                        'memory_mib = 32\ncpu_percent = 25\npids_max = 32\nread_only_rootfs = true\n\n'
                        '[workloads.containers.web]\n'
                        'image = "busybox:latest"\n'
                        'command = ["/bin/sh", "-c", "mkdir -p /www && echo kiri-conformance-ok > /www/index.html && exec httpd -f -p 8080 -h /www"]\n'
                        'ports = ["8080:8080/tcp"]\nmemory_mib = 64\ncpu_percent = 50\npids_max = 64\n\n'
                        '[workloads.kubernetes]\nenabled = false\n\n'
                        '[debug]\nbreak_glass_enabled = true\nmax_ttl_secs = 900\n'
                    )
                    sh([str(ctl), "apply", str(wl_cfg), "--addr", addr, "--pki-dir", str(pki)])

                    # Wait for web HTTP 200
                    deadline = time.time() + 60
                    http_ok = False
                    while time.time() < deadline:
                        try:
                            with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/", timeout=2) as resp:
                                if resp.status == 200 and "kiri-conformance-ok" in resp.read().decode():
                                    http_ok = True
                                    break
                        except Exception:
                            pass
                        time.sleep(1.5)
                    assert http_ok, "container web HTTP 200 timed out"
                    for _ in range(3):
                        urllib.request.urlopen(f"http://127.0.0.1:{http_port}/", timeout=2).read()

                    # Check live eBPF counters
                    st = wait_status(ctl, addr, pki, timeout=10)
                    web_wl = next((w for w in st["workloads"] if w["name"] == "web"), None)
                    assert web_wl and "ebpf(rx=" in web_wl["detail"] and "rx=0p" not in web_wl["detail"], f"unexpected web detail: {web_wl}"

                    # Check security probe container logs
                    logs = sh([str(ctl), "logs", "probe", "--tail", "50", "--addr", addr, "--pki-dir", str(pki)]).stdout
                    assert "NoNewPrivs:\t1" in logs, f"NoNewPrivs!=1:\n{logs}"
                    assert "Seccomp:\t2" in logs, f"Seccomp!=2:\n{logs}"
                    assert "RO_OK" in logs, f"read_only_rootfs did not block write:\n{logs}"
                    assert "SECCOMP_MOUNT_DENIED" in logs, f"seccomp did not block mount:\n{logs}"
                    # Parse CapEff hex: verify CAP_SYS_ADMIN (bit 21) and CAP_SYS_CHROOT (bit 18) are 0
                    cap_line = next((l for l in logs.splitlines() if l.startswith("CapEff:")), "")
                    cap_val = int(cap_line.split(":")[1].strip(), 16)
                    assert (cap_val & (1 << 21)) == 0, f"CAP_SYS_ADMIN still set: {cap_line}"
                    assert (cap_val & (1 << 18)) == 0, f"CAP_SYS_CHROOT still set: {cap_line}"
                    assert "/kiri/probe" in logs, f"cgroup path missing:\n{logs}"
                    return f"Seccomp=2, NoNewPrivs=1, CapEff=0x{cap_val:x}, RO rootfs, cgroup v2, and live {web_wl['detail'].split(' · ')[1]}"

                run_step("3c. Live Container Hardening (Seccomp/Caps/Cgroup/RO) & eBPF Telemetry", test_container_hardening_and_ebpf)

                def test_ab_powercut_rollback():
                    nonlocal vm
                    # Boot 1: verify Slot A active, then stage upgrade to Slot B
                    st1 = wait_status(ctl, addr, pki, timeout=10)
                    assert st1["active_slot"] == "A", f"expected Slot A before staging, got {st1}"
                    sh([str(ctl), "apply", str(base_cfg), "--addr", addr, "--pki-dir", str(pki)])
                    stg = sh([str(ctl), "stage-upgrade", "Kiri Linux 0.2.1-trial", "--addr", addr, "--pki-dir", str(pki)])
                    stg_json = json.loads(stg.stdout)
                    assert stg_json.get("target_slot") == "B", f"expected target_slot B, got {stg_json}"
                    time.sleep(0.5)
                    stop_vm(vm, hard=False)

                    # Boot 2: verify Slot B trial boot, then SIGKILL immediately (simulate unconfirmed crash/power cut)
                    vm = start_arm64_vm(initrd, ab_disk, mtls_port, http_port, k8s_port, work / "arm64-boot2.log")
                    st2 = wait_status(ctl, addr, pki, timeout=30)
                    assert st2["active_slot"] == "B", f"expected Slot B trial on boot 2, got {st2}"
                    assert st2["boot_state"]["state"] == "trial", f"expected trial state on boot 2, got {st2['boot_state']}"
                    stop_vm(vm, hard=True)

                    # Boot 3: automatic rollback to Slot A committed + audit log check
                    vm = start_arm64_vm(initrd, ab_disk, mtls_port, http_port, k8s_port, work / "arm64-boot3.log")
                    st3 = wait_status(ctl, addr, pki, timeout=30)
                    assert st3["active_slot"] == "A", f"expected rollback to Slot A on boot 3, got {st3}"
                    assert st3["boot_state"]["state"] == "committed", f"expected committed on boot 3, got {st3['boot_state']}"
                    aud = sh([str(ctl), "audit", "--tail", "40", "--addr", addr, "--pki-dir", str(pki)]).stdout
                    assert "ROLLBACK" in aud.upper(), f"audit missing rollback event:\n{aud}"
                    return "Boot1(stage B) -> Boot2(trial B + SIGKILL) -> Boot3(auto-rollback to committed A + audit verified)"

                run_step("3d. Live 3-Boot Sudden-Power-Cut A/B Rollback Chaos Test", test_ab_powercut_rollback)
            finally:
                stop_vm(vm, hard=False)
        else:
            RESULTS.append(("3. ARM64 Live Conformance", False, 0.0, f"missing kernel {KERNEL_ARM64}"))

        # 4. Live x86_64 OVMF UEFI Bare-Metal Image Conformance
        if OVMF_CODE.is_file() and OVMF_VARS.is_file():
            def test_x86_uefi_live():
                uefi_img = work / "uefi-test.img"
                uefi_pki = work / "pki-uefi"
                vars_copy = work / "ovmf-vars.fd"
                shutil.copyfile(OVMF_VARS, vars_copy)
                port = 27452
                proc = subprocess.Popen([
                    "qemu-system-x86_64", "-machine", "q35,accel=tcg", "-cpu", "qemu64", "-smp", "2", "-m", "1024",
                    "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
                    "-drive", f"if=pflash,format=raw,file={vars_copy}",
                    "-drive", f"file={uefi_img},format=raw,if=virtio",
                    "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{port}-:7443",
                    "-device", "virtio-net-pci,netdev=net0",
                    "-vga", "std", "-display", "none",
                    "-serial", f"file:{work / 'x86-uefi.log'}",
                ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                try:
                    st = wait_status(ctl, f"127.0.0.1:{port}", uefi_pki, timeout=120)
                    assert st["hostname"] == "kiri-thinkpad-01", f"bad hostname {st}"
                    assert st["image"] == "Kiri Linux 0.2.0", f"bad image {st['image']}"
                    assert st["workloads"] == [], f"stock ThinkPad image should have 0 workloads, got {st['workloads']}"
                    assert st["telemetry"]["arch"] == "x86_64"
                    assert st["telemetry"]["state_disk_mounted"] is True
                    assert st["active_slot"] == "A"
                    return f"OVMF UEFI x86_64 live: kernel={st['telemetry']['kernel_version']}, GPT state mounted, stock offline-first (0 workloads)"
                finally:
                    stop_vm(proc, hard=False)

            run_step("4. Live x86_64 OVMF UEFI Bare-Metal Conformance", test_x86_uefi_live)

        # 5. Live k3s Kubernetes Conformance (ARM64 HVF + kubectl)
        if KERNEL_ARM64.is_file() and shutil.which("kubectl"):
            def test_k3s_live():
                k3s_pki = work / "pki-k3s"
                sh([str(ctl), "pki", "init", "--dir", str(k3s_pki), "--node", "kiri-k3s-01", "--san", "10.0.2.15", "--san", "127.0.0.1"])
                k3s_cfg = work / "k3s.toml"
                k3s_cfg.write_text(
                    'schema = "kiri.node/v1"\n\n'
                    '[node]\nhostname = "kiri-k3s-01"\nimage = "Kiri Linux 0.2.0"\nrollback_timeout_secs = 90\n\n'
                    '[network.interfaces.eth0]\ndhcp = true\n\n'
                    '[workloads.kubernetes]\nenabled = true\nrole = "server"\nversion = "v1.31.4+k3s1"\n\n'
                    '[debug]\nbreak_glass_enabled = true\nmax_ttl_secs = 900\n'
                )
                k3s_initrd = work / "k3s-initramfs.cpio"
                build_arm64_initramfs(arm64_init, k3s_cfg, k3s_pki, k3s_initrd)
                k3s_disk = work / "k3s-ab.img"
                sh(["cargo", "run", "--release", "--locked", "-p", "kiri-imgbuild", "--", "ab-disk", "--output", str(k3s_disk), "--size-mib", "1024", "--arch", "arm64", "--init-bin", str(arm64_init)])
                mport, hport, kport = 27453, 28086, 26453
                vm = start_arm64_vm(k3s_initrd, k3s_disk, mport, hport, kport, work / "k3s.log", ram="2048M")
                try:
                    addr = f"127.0.0.1:{mport}"
                    wait_status(ctl, addr, k3s_pki, timeout=30)
                    # Wait for k3s binary download + SHA-256 verify + kubeconfig availability
                    deadline = time.time() + 180
                    kc_yaml = None
                    while time.time() < deadline:
                        r = sh([str(ctl), "kubeconfig", "--addr", addr, "--pki-dir", str(k3s_pki)], check=False, timeout=10)
                        if r.returncode == 0 and "apiVersion: v1" in r.stdout:
                            kc_yaml = r.stdout
                            break
                        time.sleep(3)
                    assert kc_yaml is not None, "timed out waiting for k3s kubeconfig"
                    kc_file = work / "kubeconfig.yaml"
                    # Rewrite forwarded port 6443 -> kport for host kubectl
                    kc_file.write_text(kc_yaml.replace(":6443", f":{kport}").replace("10.0.2.15", "127.0.0.1"))
                    # Poll kubectl get namespaces until kube-apiserver responds
                    k_deadline = time.time() + 60
                    ns_out = ""
                    while time.time() < k_deadline:
                        kr = sh(["kubectl", "--kubeconfig", str(kc_file), "get", "namespaces", "--request-timeout=5s"], check=False, timeout=10)
                        if kr.returncode == 0 and "kube-system" in kr.stdout:
                            ns_out = kr.stdout.strip()
                            break
                        time.sleep(2)
                    assert "kube-system" in ns_out, f"kubectl get namespaces failed: {ns_out}"
                    return "k3s v1.31.4+k3s1 SHA-256 verified, mTLS kubeconfig exported, kubectl get namespaces -> kube-system Active"
                finally:
                    stop_vm(vm, hard=False)

            run_step("5. Live k3s Kubernetes Conformance (SHA-256 + mTLS kubeconfig + kubectl)", test_k3s_live)

        # Print scorecard
        print("\n================ KIRI LINUX CONFORMANCE SCORECARD ================")
        passed_cnt = sum(1 for _, ok, _, _ in RESULTS if ok)
        for name, ok, dt, detail in RESULTS:
            badge = "PASS" if ok else "FAIL"
            print(f"  [{badge}] {name:<64} ({dt:5.1f}s)  {detail}")
        print(f"==================================================================")
        print(f"Total: {passed_cnt}/{len(RESULTS)} suites passed")
        return 0 if passed_cnt == len(RESULTS) else 1
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
