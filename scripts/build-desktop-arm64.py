#!/usr/bin/env python3
"""Build a native Apple Silicon (aarch64 HVF) Kiri Desktop disk image + kernel + initramfs.

Produces:
  - dist/arm64-vmlinuz              (Alpine linux-lts aarch64 kernel)
  - dist/arm64-initramfs.cpio       (kiri-initd + virtio-gpu/virtio-input/virtio-blk/ext4 modules)
  - dist/kiri-desktop-aarch64.img   (GPT disk with KIRI_BOOT, ROOT_A, ROOT_B, KIRI_STATE)

Boot in a live macOS window at native M-series speed with:
  ./scripts/boot-desktop-arm64.sh
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BASE_SCRIPT = REPO_ROOT / "scripts" / "build-thinkpad-usb.py"
DEFAULT_OUTPUT = REPO_ROOT / "dist" / "kiri-desktop-aarch64.img"
DEFAULT_CONFIG = REPO_ROOT / "examples" / "mac-desktop-arm64.toml"
DEFAULT_BASE_IMAGE = "kiri-desktop-rootfs-arm64:latest"
DEFAULT_IMAGE_TAG = "Kiri Linux Desktop 0.2.0 (ARM64)"
ARM64_TARGET = "aarch64-unknown-linux-musl"

ALPINE_ARM64_INDEX = "https://dl-cdn.alpinelinux.org/alpine/v3.21/main/aarch64/APKINDEX.tar.gz"
ALPINE_ARM64_BASE = "https://dl-cdn.alpinelinux.org/alpine/v3.21/main/aarch64/"

ARM64_MODULES = {
    "storage": ["virtio_blk", "virtio_pci", "virtio_ring", "virtio", "virtio_mmio"],
    "filesystems": ["ext4", "jbd2", "mbcache", "crc16", "crc32c_generic", "overlay"],
    "network": ["virtio_net", "net_failover", "failover"],
    "gpu-input": ["virtio-gpu", "virtio_input", "evdev", "hid", "hid-generic", "usbhid"],
}


def load_base_module():
    spec = importlib.util.spec_from_file_location("kiri_thinkpad_base_arm64", BASE_SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"failed to load {BASE_SCRIPT}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def build_arm64_rust_binaries(base) -> dict[str, Path]:
    bins = ["kiri-initd", "kiri-shell", "kiri-theme", "kiri-node"]
    base.log(f"building static {ARM64_TARGET} binaries: {', '.join(bins)}")
    cmd = ["cargo", "zigbuild", "--target", ARM64_TARGET, "--release", "--locked"]
    for b in bins:
        cmd += ["--bin", b]
    res = subprocess.run(cmd, cwd=REPO_ROOT, check=False)
    if res.returncode != 0:
        raise base.BuildError(f"cargo zigbuild for {ARM64_TARGET} failed")
    out_dir = REPO_ROOT / "target" / ARM64_TARGET / "release"
    return {b: out_dir / b for b in bins}


def ensure_arm64_docker_image(base, image_tag: str) -> None:
    check = subprocess.run(["docker", "image", "inspect", image_tag], capture_output=True, check=False)
    if check.returncode == 0:
        return
    base.log(f"building {image_tag} from profiles/desktop/Containerfile.arm64")
    res = subprocess.run(
        [
            "docker", "buildx", "build", "--platform", "linux/arm64", "--load",
            "-t", image_tag,
            "-f", str(REPO_ROOT / "profiles" / "desktop" / "Containerfile.arm64"),
            str(REPO_ROOT / "profiles" / "desktop"),
        ],
        check=False,
    )
    if res.returncode != 0:
        raise base.BuildError(f"failed to build {image_tag}")


def build_arm64_root_a(base, base_image: str, bins: dict[str, Path], dest_img: Path, size_mib: int) -> None:
    base.log(f"packing ARM64 ROOT_A ({size_mib} MiB ext4) from {base_image}")
    cid = subprocess.run(
        ["docker", "create", "--platform", "linux/arm64", base_image, "/bin/true"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()
    try:
        for src, dst in [
            (bins["kiri-initd"], "/sbin/kiri-initd"),
            (bins["kiri-shell"], "/usr/bin/kiri-shell"),
            (bins["kiri-theme"], "/usr/bin/kiri-theme"),
            (bins["kiri-node"], "/usr/bin/kiri-node"),
        ]:
            subprocess.run(["docker", "cp", str(src), f"{cid}:{dst}"], check=True)

        export_proc = subprocess.Popen(["docker", "export", cid], stdout=subprocess.PIPE)
        assert export_proc.stdout is not None
        mkfs_script = (
            "set -e; "
            "apk add --no-cache e2fsprogs >/dev/null; "
            "mkdir -p /tmp/root; "
            "tar -x -C /tmp/root; "
            "rm -rf /tmp/root/.dockerenv /tmp/root/proc/* /tmp/root/sys/* /tmp/root/dev/*; "
            "mkdir -p /tmp/root/dev /tmp/root/proc /tmp/root/sys /tmp/root/run /tmp/root/tmp /tmp/root/home /tmp/root/var/lib/flatpak /tmp/root/var/lib/iwd; "
            "printf 'SLOT=A\\nIMAGE=Kiri Linux Desktop 0.2.0 (ARM64)\\n' > /tmp/root/etc/kiri-release; "
            "chmod 0755 /tmp/root/sbin/kiri-initd /tmp/root/usr/bin/kiri-shell /tmp/root/usr/bin/kiri-theme /tmp/root/usr/bin/kiri-node; "
            "chown -R 1000:1000 /tmp/root/home/kiri 2>/dev/null || true; "
            f"truncate -s {size_mib}M /out/{dest_img.name}; "
            f"mkfs.ext4 -q -F -d /tmp/root -L ROOT_A -O ^metadata_csum_seed /out/{dest_img.name}"
        )
        mkfs_proc = subprocess.run(
            [
                "docker", "run", "--rm", "-i", "--platform", "linux/arm64",
                "-v", f"{dest_img.parent}:/out",
                "alpine:3.21", "sh", "-c", mkfs_script,
            ],
            stdin=export_proc.stdout,
            check=False,
        )
        export_proc.stdout.close()
        export_rc = export_proc.wait()
        if export_rc != 0 or mkfs_proc.returncode != 0:
            raise base.BuildError(f"failed to pack ARM64 ROOT_A (export={export_rc}, mkfs={mkfs_proc.returncode})")
    finally:
        subprocess.run(["docker", "rm", "-f", cid], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


def compute_arm64_layout(base, total_mib: int, root_a_mib: int, root_b_mib: int):
    total_sectors = total_mib * base.MIB // base.SECTOR
    last_usable = total_sectors - 2 - base.ENTRY_ARRAY_SECTORS

    def s(mib: int) -> int:
        return mib * base.ALIGN_SECTORS

    cur = base.ALIGN_SECTORS
    specs = [
        ("KIRI_BOOT", base.LINUX_DATA_TYPE, "KIRI_BOOT", s(32)),
        ("ROOT_A", base.LINUX_DATA_TYPE, "ROOT_A", s(root_a_mib)),
        ("ROOT_B", base.LINUX_DATA_TYPE, "ROOT_B", s(root_b_mib)),
    ]
    parts = []
    for idx, (name, ptype, label, length) in enumerate(specs, start=1):
        parts.append(base.Partition(idx, name, ptype, cur, cur + length - 1, label))
        cur += length
    state_last = (last_usable // base.ALIGN_SECTORS) * base.ALIGN_SECTORS - 1
    parts.append(base.Partition(4, "KIRI_STATE", base.LINUX_DATA_TYPE, cur, state_last, "kiri-state"))
    return base.Layout(total_sectors, base.FIRST_USABLE_LBA, last_usable, tuple(parts))


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(description="Build native ARM64 HVF Kiri Desktop image.")
    p.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    p.add_argument("--size-mib", type=int, default=3072)
    p.add_argument("--root-a-mib", type=int, default=2048)
    p.add_argument("--root-b-mib", type=int, default=128)
    p.add_argument("--base-image", default=DEFAULT_BASE_IMAGE)
    p.add_argument("--node-config", type=Path, default=DEFAULT_CONFIG)
    p.add_argument("--cache-dir", type=Path, default=REPO_ROOT / "dist" / "arm64-cache")
    p.add_argument("--skip-disk", action="store_true", help="Only rebuild kernel + initramfs (skip repacking ROOT_A)")
    args = p.parse_args(argv)

    base = load_base_module()
    base.ALPINE_INDEX_URL = ALPINE_ARM64_INDEX
    base.ALPINE_PKG_BASE = ALPINE_ARM64_BASE
    base.MODULE_SETS = ARM64_MODULES

    mkfs = base.find_tool("mkfs.ext4", base.MKFS_FALLBACK)
    if mkfs is None:
        raise base.BuildError("mkfs.ext4 not found; install e2fsprogs")

    ensure_arm64_docker_image(base, args.base_image)
    bins = build_arm64_rust_binaries(base)

    args.cache_dir.mkdir(parents=True, exist_ok=True)
    kernel = base.kernel_from_alpine(args.cache_dir)
    for note in kernel.notes:
        base.log(note)

    node_config = args.node_config.read_bytes()
    pki = base.load_pki(None, base.node_hostname(node_config))
    initramfs = base.build_initramfs(bins["kiri-initd"], node_config, pki, kernel)

    vmlinuz_out = REPO_ROOT / "dist" / "arm64-vmlinuz"
    initrd_out = REPO_ROOT / "dist" / "arm64-initramfs.cpio"
    vmlinuz_out.parent.mkdir(parents=True, exist_ok=True)
    vmlinuz_out.write_bytes(kernel.vmlinuz)
    initrd_out.write_bytes(initramfs)
    base.log(f"wrote {vmlinuz_out} ({len(kernel.vmlinuz) // 1024} KiB) and {initrd_out} ({len(initramfs) // 1024} KiB)")
    if args.skip_disk and args.output.is_file():
        return 0

    layout = compute_arm64_layout(base, args.size_mib, args.root_a_mib, args.root_b_mib)
    sizes = {part.name: part for part in layout.partitions}

    with tempfile.TemporaryDirectory(prefix="kiri-arm64-desktop-") as tmp_name:
        tmp = Path(tmp_name)
        images: dict[str, Path] = {}

        root_a_img = tmp / "root_a.img"
        build_arm64_root_a(base, args.base_image, bins, root_a_img, args.root_a_mib)
        images["ROOT_A"] = root_a_img

        root_b_src = tmp / "src-root-b"
        (root_b_src / "etc").mkdir(parents=True)
        (root_b_src / "etc" / "kiri-release").write_text("SLOT=B\nIMAGE=standby\n")
        root_b_img = tmp / "root_b.img"
        base.make_ext4(mkfs, root_b_img, sizes["ROOT_B"].size_bytes, "ROOT_B", root_b_src)
        images["ROOT_B"] = root_b_img

        boot_src = tmp / "src-boot"
        boot_src.mkdir()
        meta = base.boot_meta(DEFAULT_IMAGE_TAG, base.sha256_file(root_a_img))
        (boot_src / "boot.json").write_text(json.dumps(meta, indent=2) + "\n")
        boot_img = tmp / "boot.img"
        base.make_ext4(mkfs, boot_img, sizes["KIRI_BOOT"].size_bytes, "KIRI_BOOT", boot_src)
        images["KIRI_BOOT"] = boot_img

        state_img = tmp / "state.img"
        base.make_ext4(mkfs, state_img, sizes["KIRI_STATE"].size_bytes, "kiri-state", None)
        images["KIRI_STATE"] = state_img

        base.write_image(args.output, layout, images)
    base.log(f"ready! Boot natively on Apple Silicon with: ./scripts/boot-desktop-arm64.sh")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
