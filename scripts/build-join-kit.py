#!/usr/bin/env python3
"""Build portable multi-arch Kiri Linux join kits for LAN / homelab machines.

Produces:
  dist/join-kit/arm64/  -> for Apple Silicon Macs (M2 Max, M2 Pro, M3 Max) via HVF
  dist/join-kit/amd64/  -> for x86_64 Linux/Framework Desktop via KVM or bare metal
  dist/join-kit/README.md -> exact copy-paste join commands pointing at kiri-fleetd
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
KIRI_REPO = REPO_ROOT.parent / "kiri"
OUT_DIR = REPO_ROOT / "dist" / "join-kit"


def pack_cpio(initd: Path, kiri_bin: Path, kiri_init: Path, out_cpio: Path) -> int:
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        (root / "etc" / "kiri").mkdir(parents=True)
        (root / "usr" / "local" / "bin").mkdir(parents=True)
        shutil.copy2(initd, root / "init")
        (root / "init").chmod(0o755)
        shutil.copy2(kiri_bin, root / "usr" / "local" / "bin" / "kiri")
        (root / "usr" / "local" / "bin" / "kiri").chmod(0o755)
        shutil.copy2(kiri_init, root / "usr" / "local" / "bin" / "kiri-init")
        (root / "usr" / "local" / "bin" / "kiri-init").chmod(0o755)
        (root / "etc" / "kiri" / "node.toml").write_text(
            'schema = "kiri.node/v1"\n'
            "[node]\n"
            'hostname = "kiri-unconfigured"\n'
            'image = "Kiri Linux 0.2.0"\n'
            "[network.interfaces.eth0]\n"
            "dhcp = true\n"
            "[workloads.kubernetes]\n"
            "enabled = false\n"
            "[debug]\n"
            "break_glass_enabled = true\n"
            "max_ttl_secs = 900\n"
        )
        for dirpath, dirnames, _ in os.walk(root):
            os.chmod(dirpath, 0o755)
            for dn in dirnames:
                os.chmod(os.path.join(dirpath, dn), 0o755)
        files = subprocess.check_output(["find", "."], cwd=d)
        out_cpio.parent.mkdir(parents=True, exist_ok=True)
        with out_cpio.open("wb") as out:
            p = subprocess.Popen(
                ["cpio", "-H", "newc", "-o", "--quiet", "-R", "0:0"],
                cwd=d,
                stdin=subprocess.PIPE,
                stdout=out,
            )
            p.communicate(files)
            if p.returncode != 0:
                raise RuntimeError(f"cpio failed for {out_cpio}")
    return out_cpio.stat().st_size


def main() -> int:
    parser = argparse.ArgumentParser(description="Build portable arm64 + amd64 Kiri Linux join kits.")
    parser.add_argument("--fleet-url", default="https://192.168.2.89:9443")
    parser.add_argument("--ca-fp", default="e9ee95398fbb10365ed0719643ecd3db14d5de7c3757b04d2dcb6caef4ffa5ea")
    parser.add_argument("--join-token", default="kjt_db63f958a03dc4b6f5fa603511c76875")
    args = parser.parse_args()

    arm_dir = OUT_DIR / "arm64"
    amd_dir = OUT_DIR / "amd64"
    arm_dir.mkdir(parents=True, exist_ok=True)
    amd_dir.mkdir(parents=True, exist_ok=True)

    # 1. ARM64 kit (M2 Max, M2 Pro, M3 Max)
    arm_kernel = KIRI_REPO / "guest" / "out" / "Image"
    arm_initd = REPO_ROOT / "target" / "aarch64-unknown-linux-musl" / "release" / "kiri-initd"
    arm_kiri = KIRI_REPO / "target" / "aarch64-unknown-linux-musl" / "fast" / "kiri"
    arm_kiri_init = KIRI_REPO / "target" / "aarch64-unknown-linux-musl" / "fast" / "kiri-init"
    shutil.copy2(arm_kernel, arm_dir / "Image")
    arm_cpio = arm_dir / "kiri-linux-arm64.cpio"
    arm_sz = pack_cpio(arm_initd, arm_kiri, arm_kiri_init, arm_cpio)
    shutil.copy2(REPO_ROOT / "scripts" / "build-ab-disk.py", arm_dir / "build-ab-disk.py")

    join_mac = arm_dir / "join-mac.sh"
    join_mac.write_text(
        f"""#!/usr/bin/env bash
# Boot one or more ARM64 Kiri Linux + Kiri CRI nodes on Apple Silicon (M2 Pro / M2 Max / M3 Max)
# and join them to your LAN Kiri Fleet controller.
#
# Usage:
#   ./join-mac.sh <hostname> <host-lan-ip> [wg-port] [ram-mb] [cpus]
# Example (on M2 Max at 192.168.2.91):
#   ./join-mac.sh kiri-m2max-1 192.168.2.91 51821 4096 4
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
HOSTNAME="${{1:?usage: $0 <hostname> <host-lan-ip> [wg-port] [ram-mb] [cpus]}}"
HOST_IP="${{2:?usage: $0 <hostname> <host-lan-ip> [wg-port] [ram-mb] [cpus]}}"
WG_PORT="${{3:-51820}}"
RAM_MB="${{4:-2048}}"
CPUS="${{5:-2}}"
MTLS_PORT="${{MTLS_PORT:-$((7443 + (WG_PORT - 51820)))}}"
FLEET_URL="${{FLEET_URL:-{args.fleet_url}}}"
CA_FP="${{CA_FP:-{args.ca_fp}}}"
JOIN_TOKEN="${{JOIN_TOKEN:-{args.join_token}}}"
LABELS="${{LABELS:-arch=arm64,host=$HOSTNAME}}"

DISK="$DIR/${{HOSTNAME}}.img"
if [ ! -f "$DISK" ]; then
  echo "Creating 4096 MiB Kiri A/B disk at $DISK..."
  python3 "$DIR/build-ab-disk.py" --output "$DISK" --size-mib 4096 --image-tag "Kiri Linux 0.2.0"
fi

echo "Booting Kiri Machine $HOSTNAME (ARM64 HVF, ${{RAM_MB}}M RAM, ${{CPUS}} vCPU, wg=$HOST_IP:$WG_PORT)..."
exec qemu-system-aarch64 \\
  -M virt -accel hvf -cpu host -m "${{RAM_MB}}M" -smp "$CPUS" \\
  -rtc base=utc \\
  -kernel "$DIR/Image" \\
  -initrd "$DIR/kiri-linux-arm64.cpio" \\
  -append "console=hvc0 rdinit=/init quiet kiri.fleet=$FLEET_URL kiri.ca_fp=$CA_FP kiri.join=$JOIN_TOKEN kiri.hostname=$HOSTNAME kiri.labels=$LABELS kiri.endpoint=$HOST_IP:$WG_PORT" \\
  -nographic \\
  -drive "file=$DISK,format=raw,if=virtio" \\
  -netdev "user,id=net0,hostfwd=tcp:0.0.0.0:${{MTLS_PORT}}-:7443,hostfwd=udp:0.0.0.0:${{WG_PORT}}-:51820" \\
  -device virtio-net-pci,netdev=net0
"""
    )
    join_mac.chmod(0o755)

    # 2. AMD64 kit (Framework Desktop: Linux KVM or bare metal)
    amd_kernel = REPO_ROOT / "dist" / "x86_64-cache" / "kernel" / "vmlinuz-lts"
    amd_initd = REPO_ROOT / "target" / "x86_64-unknown-linux-musl" / "release" / "kiri-initd"
    amd_kiri = KIRI_REPO / "target" / "x86_64-unknown-linux-musl" / "fast" / "kiri"
    amd_kiri_init = KIRI_REPO / "target" / "x86_64-unknown-linux-musl" / "fast" / "kiri-init"
    if amd_kernel.is_file():
        shutil.copy2(amd_kernel, amd_dir / "vmlinuz-x86_64")
    amd_cpio = amd_dir / "kiri-linux-amd64.cpio"
    amd_sz = pack_cpio(amd_initd, amd_kiri, amd_kiri_init, amd_cpio)
    shutil.copy2(REPO_ROOT / "scripts" / "build-ab-disk.py", amd_dir / "build-ab-disk.py")

    join_kvm = amd_dir / "join-framework-kvm.sh"
    join_kvm.write_text(
        f"""#!/usr/bin/env bash
# Boot one or more x86_64 Kiri Linux + Kiri CRI nodes on Framework Desktop (Linux KVM)
# and join them to your LAN Kiri Fleet controller (mixed arm64 + amd64 cluster).
#
# Usage:
#   ./join-framework-kvm.sh <hostname> <host-lan-ip> [wg-port] [ram-mb] [cpus]
# Example (on Framework Desktop at 192.168.2.95):
#   ./join-framework-kvm.sh kiri-fw-1 192.168.2.95 51820 8192 8
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
HOSTNAME="${{1:?usage: $0 <hostname> <host-lan-ip> [wg-port] [ram-mb] [cpus]}}"
HOST_IP="${{2:?usage: $0 <hostname> <host-lan-ip> [wg-port] [ram-mb] [cpus]}}"
WG_PORT="${{3:-51820}}"
RAM_MB="${{4:-4096}}"
CPUS="${{5:-4}}"
MTLS_PORT="${{MTLS_PORT:-$((7443 + (WG_PORT - 51820)))}}"
FLEET_URL="${{FLEET_URL:-{args.fleet_url}}}"
CA_FP="${{CA_FP:-{args.ca_fp}}}"
JOIN_TOKEN="${{JOIN_TOKEN:-{args.join_token}}}"
LABELS="${{LABELS:-arch=amd64,hw=framework,host=$HOSTNAME}}"

DISK="$DIR/${{HOSTNAME}}.img"
if [ ! -f "$DISK" ]; then
  echo "Creating 8192 MiB Kiri A/B disk at $DISK..."
  python3 "$DIR/build-ab-disk.py" --output "$DISK" --size-mib 8192 --image-tag "Kiri Linux 0.2.0"
fi

ACCEL="-enable-kvm -cpu host"
[ -w /dev/kvm ] || ACCEL="-cpu max"

echo "Booting Kiri Machine $HOSTNAME (x86_64 KVM, ${{RAM_MB}}M RAM, ${{CPUS}} vCPU, wg=$HOST_IP:$WG_PORT)..."
exec qemu-system-x86_64 \\
  $ACCEL -m "${{RAM_MB}}M" -smp "$CPUS" \\
  -rtc base=utc \\
  -kernel "$DIR/vmlinuz-x86_64" \\
  -initrd "$DIR/kiri-linux-amd64.cpio" \\
  -append "console=ttyS0 rdinit=/init quiet kiri.fleet=$FLEET_URL kiri.ca_fp=$CA_FP kiri.join=$JOIN_TOKEN kiri.hostname=$HOSTNAME kiri.labels=$LABELS kiri.endpoint=$HOST_IP:$WG_PORT" \\
  -nographic \\
  -drive "file=$DISK,format=raw,if=virtio" \\
  -netdev "user,id=net0,hostfwd=tcp:0.0.0.0:${{MTLS_PORT}}-:7443,hostfwd=udp:0.0.0.0:${{WG_PORT}}-:51820" \\
  -device virtio-net-pci,netdev=net0
"""
    )
    join_kvm.chmod(0o755)

    readme = OUT_DIR / "README.md"
    readme.write_text(
        f"""# Kiri Linux Multi-Machine Join Kit (arm64 + amd64)

Everything needed to join your **M2 Max**, **M2 Pro**, **M3 Max**, and **Framework Desktop**
into the exact same **Kiri Fleet** (`{args.fleet_url}`) running **Kiri Linux 0.2.0 + Kiri CRI (`kiri://0.0.0`)**.

- **Fleet Controller:** `{args.fleet_url}`
- **CA Fingerprint (`kiri.ca_fp`):** `{args.ca_fp}`
- **Join Token (`kiri.join`):** `{args.join_token}` (or mint a fresh one in the Fleet Console / `kirictl fleet token create`)

## 1. M2 Max & M2 Pro (Apple Silicon ARM64)

Copy `dist/join-kit/arm64/` to the Mac (requires `brew install qemu e2fsprogs`), then run:

```bash
cd arm64
./join-mac.sh kiri-m2max-1 <M2_MAX_LAN_IP> 51821 4096 4
# Launch additional nodes on the same Mac using sequential WireGuard ports (51822, 51823...):
./join-mac.sh kiri-m2max-2 <M2_MAX_LAN_IP> 51822 4096 4
```

## 2. Framework Desktop (x86_64 Linux KVM or Bare Metal)

Copy `dist/join-kit/amd64/` to the Framework Desktop (requires `qemu-system-x86_64` and `e2fsprogs`), then run:

```bash
cd amd64
./join-framework-kvm.sh kiri-fw-1 <FRAMEWORK_LAN_IP> 51820 8192 8
```

For **bare metal** boot on Framework Desktop (via GRUB/systemd-boot/UKI), boot `vmlinuz-x86_64` + `kiri-linux-amd64.cpio` with kernel command line:

```text
rdinit=/init kiri.fleet={args.fleet_url} kiri.ca_fp={args.ca_fp} kiri.join={args.join_token} kiri.hostname=kiri-fw-baremetal kiri.labels=arch=amd64,hw=framework kiri.endpoint=<FRAMEWORK_LAN_IP>:51820
```

## 3. Approve & Deploy in Fleet Console

All nodes appear automatically in the Fleet Console with their 6-character pairing code, architecture (`aarch64` or `x86_64`), CPU/RAM inventory, and WireGuard mesh IP (`100.88.0.x`).
"""
    )

    print(f"Built arm64 join kit: {arm_cpio} ({arm_sz:,} bytes)")
    print(f"Built amd64 join kit: {amd_cpio} ({amd_sz:,} bytes)")
    print(f"Instructions: {readme}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
