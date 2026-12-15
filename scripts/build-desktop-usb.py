#!/usr/bin/env python3
"""Build a bootable immutable x86_64 UEFI Kiri Desktop disk image (ThinkPad + QEMU).

Reuses the 5-partition GPT + FAT32 + Limine + Alpine linux-lts kernel pipeline from
scripts/build-thinkpad-usb.py, extends the initramfs with GPU/Wi-Fi/audio/input drivers,
and populates ROOT_A with the frozen glibc + Mesa/Vulkan + Niri + seatd + iwd + PipeWire
+ Flatpak + kiri-shell + kiri-theme desktop rootfs built from profiles/desktop/Containerfile.

Usage:
    python3 scripts/build-desktop-usb.py [--output dist/kiri-desktop-x86_64.img]
        [--size-mib 2560] [--root-a-mib 1536] [--root-b-mib 128]
        [--node-config examples/thinkpad-desktop.toml] [--verify]
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BASE_SCRIPT = REPO_ROOT / "scripts" / "build-thinkpad-usb.py"
DEFAULT_OUTPUT = REPO_ROOT / "dist" / "kiri-desktop-x86_64.img"
DEFAULT_CONFIG = REPO_ROOT / "examples" / "thinkpad-desktop.toml"
DEFAULT_BASE_IMAGE = "kiri-desktop-rootfs-base:latest"
DEFAULT_IMAGE_TAG = "Kiri Linux Desktop 0.2.0"

DESKTOP_LIMINE_CONF = """timeout: 2

/Kiri Linux Desktop (x86_64)
    protocol: linux
    path: boot():/kiri/vmlinuz
    cmdline: console=tty0 console=ttyS0,115200 rdinit=/init quiet loglevel=2
    module_path: boot():/kiri/initramfs.cpio
"""

DESKTOP_EARLY_EXTRA_MODULES = {
    "gpu-early": ["virtio-gpu", "bochs"],
    "input-thinkpad": [
        "evdev", "psmouse", "serio_raw",
        "hid-multitouch", "hid-lenovo", "hid-logitech-dj", "hid-logitech-hidpp",
        "intel-lpss-pci", "intel-lpss-acpi",
        "i2c-designware-pci", "i2c-designware-platform", "i2c-i801",
        "i2c-hid-acpi", "i2c-hid-acpi-prp0001",
        "rmi_smbus", "rmi_i2c", "elan_i2c", "synaptics_i2c",
        "xhci-pci-renesas", "ehci-pci", "ohci-pci",
        "thinkpad_acpi", "acpi-cpufreq",
    ],
}

DESKTOP_LATE_MODULES = {
    "gpu-hw": ["i915", "amdgpu"],
    "wifi": [
        "iwlwifi", "iwlmvm", "iwldvm",
        "mt7921e", "mt7925e",
        "rtw89_8852be", "rtw89_8852ce", "rtw89_8852ae",
        "rtw88_8822ce", "rtw88_8822be",
        "ath11k_pci", "ath10k_pci",
    ],
    "audio": ["snd-hda-intel", "snd-hda-codec-generic"],
}


def load_base_module():
    spec = importlib.util.spec_from_file_location("kiri_thinkpad_base", BASE_SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"failed to load {BASE_SCRIPT}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def build_rust_binaries(base) -> dict[str, Path]:
    """Cross-compiles kiri-initd, kiri-shell, kiri-theme, and kiri-node for x86_64 musl."""
    bins = ["kiri-initd", "kiri-shell", "kiri-theme", "kiri-node"]
    base.log(f"building static x86_64-unknown-linux-musl binaries: {', '.join(bins)}")
    cmd = [
        "cargo",
        "zigbuild",
        "--target",
        base.INIT_TARGET,
        "--release",
        "--locked",
    ]
    for b in bins:
        cmd += ["--bin", b]
    res = subprocess.run(cmd, cwd=REPO_ROOT, check=False)
    if res.returncode != 0:
        raise base.BuildError("cargo zigbuild for desktop binaries failed")
    out_dir = REPO_ROOT / "target" / base.INIT_TARGET / "release"
    paths = {}
    for b in bins:
        p = out_dir / b
        if not p.is_file():
            raise base.BuildError(f"expected compiled binary at {p}")
        paths[b] = p
    return paths


def ensure_base_docker_image(base, image_tag: str) -> None:
    check = subprocess.run(["docker", "image", "inspect", image_tag], capture_output=True, check=False)
    if check.returncode == 0:
        return
    base.log(f"Docker base image {image_tag} not found locally; building from profiles/desktop/Containerfile")
    res = subprocess.run(
        [
            "docker",
            "buildx",
            "build",
            "--platform",
            "linux/amd64",
            "--load",
            "-t",
            image_tag,
            "-f",
            str(REPO_ROOT / "profiles" / "desktop" / "Containerfile"),
            str(REPO_ROOT / "profiles" / "desktop"),
        ],
        check=False,
    )
    if res.returncode != 0:
        raise base.BuildError(f"failed to build Docker base image {image_tag}")


def build_desktop_root_a_ext4(base, base_image: str, bins: dict[str, Path], dest_img: Path, size_mib: int) -> None:
    """Packs ROOT_A inside Linux Docker so ownership, symlinks, and case-sensitivity are exact."""
    base.log(f"packing ROOT_A ({size_mib} MiB ext4) from {base_image} with kiri binaries")
    cid_res = subprocess.run(
        ["docker", "create", "--platform", "linux/amd64", base_image, "/bin/true"],
        capture_output=True,
        text=True,
        check=True,
    )
    cid = cid_res.stdout.strip()
    try:
        copies = [
            (bins["kiri-initd"], "/sbin/kiri-initd"),
            (bins["kiri-shell"], "/usr/bin/kiri-shell"),
            (bins["kiri-theme"], "/usr/bin/kiri-theme"),
            (bins["kiri-node"], "/usr/bin/kiri-node"),
        ]
        for src, dst in copies:
            subprocess.run(["docker", "cp", str(src), f"{cid}:{dst}"], check=True)

        export_proc = subprocess.Popen(["docker", "export", cid], stdout=subprocess.PIPE)
        assert export_proc.stdout is not None
        mkfs_script = (
            "set -e; "
            "apk add --no-cache e2fsprogs >/dev/null; "
            "mkdir -p /tmp/root; "
            "tar -x -C /tmp/root; "
            "rm -rf /tmp/root/.dockerenv /tmp/root/proc/* /tmp/root/sys/* /tmp/root/dev/*; "
            "mkdir -p /tmp/root/dev /tmp/root/proc /tmp/root/sys /tmp/root/run /tmp/root/tmp /tmp/root/home /tmp/root/var/lib/flatpak; "
            "printf 'SLOT=A\\nIMAGE=Kiri Linux Desktop 0.2.0\\n' > /tmp/root/etc/kiri-release; "
            "chmod 0755 /tmp/root/sbin/kiri-initd /tmp/root/usr/bin/kiri-shell /tmp/root/usr/bin/kiri-theme /tmp/root/usr/bin/kiri-node; "
            "chown -R 1000:1000 /tmp/root/home/kiri 2>/dev/null || true; "
            f"truncate -s {size_mib}M /out/{dest_img.name}; "
            f"mkfs.ext4 -q -F -d /tmp/root -L ROOT_A -O ^metadata_csum_seed /out/{dest_img.name}"
        )
        mkfs_proc = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "-i",
                "--platform",
                "linux/amd64",
                "-v",
                f"{dest_img.parent}:/out",
                "alpine:3.21",
                "sh",
                "-c",
                mkfs_script,
            ],
            stdin=export_proc.stdout,
            check=False,
        )
        export_proc.stdout.close()
        export_rc = export_proc.wait()
        if export_rc != 0 or mkfs_proc.returncode != 0:
            raise base.BuildError(f"failed to pack desktop ROOT_A ext4 (export={export_rc}, mkfs={mkfs_proc.returncode})")
    finally:
        subprocess.run(["docker", "rm", "-f", cid], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


def compute_desktop_layout(base, total_mib: int, root_a_mib: int, root_b_mib: int):
    total_sectors = total_mib * base.MIB // base.SECTOR
    last_usable = total_sectors - 2 - base.ENTRY_ARRAY_SECTORS
    min_mib = 1 + base.ESP_MIB + base.BOOT_MIB + root_a_mib + root_b_mib + 64 + 1
    if total_mib < min_mib:
        raise base.BuildError(f"disk too small ({total_mib} MiB); need at least {min_mib} MiB")

    def s(mib: int) -> int:
        return mib * base.ALIGN_SECTORS

    cur = base.ALIGN_SECTORS
    specs = [
        ("EFI", base.EFI_SYSTEM_TYPE, None, s(base.ESP_MIB)),
        ("KIRI_BOOT", base.LINUX_DATA_TYPE, "KIRI_BOOT", s(base.BOOT_MIB)),
        ("ROOT_A", base.LINUX_DATA_TYPE, "ROOT_A", s(root_a_mib)),
        ("ROOT_B", base.LINUX_DATA_TYPE, "ROOT_B", s(root_b_mib)),
    ]
    parts = []
    for idx, (name, ptype, label, length) in enumerate(specs, start=1):
        parts.append(base.Partition(idx, name, ptype, cur, cur + length - 1, label))
        cur += length
    state_last = (last_usable // base.ALIGN_SECTORS) * base.ALIGN_SECTORS - 1
    parts.append(base.Partition(5, "KIRI_STATE", base.LINUX_DATA_TYPE, cur, state_last, "kiri-state"))
    return base.Layout(total_sectors, base.FIRST_USABLE_LBA, last_usable, tuple(parts))


def verify_desktop_image(base, path: Path, layout) -> None:
    size = path.stat().st_size
    if size != layout.total_sectors * base.SECTOR:
        raise base.BuildError(f"unexpected image size {size} (expected {layout.total_sectors * base.SECTOR})")
    with path.open("rb") as f:
        mbr = base.read_at(f, 0, base.SECTOR)
        if mbr[510:512] != base.MBR_SIGNATURE:
            raise base.BuildError("protective MBR missing 0x55AA signature")
        hdr = base.read_at(f, base.SECTOR, base.SECTOR)
        if hdr[:8] != base.GPT_SIGNATURE:
            raise base.BuildError("primary GPT header missing EFI PART signature")
        for part in layout.partitions:
            if part.ext4_label is None:
                continue
            sb = base.read_at(f, part.first * base.SECTOR + 1024, 1024)
            magic = struct.unpack_from("<H", sb, base.EXT4_MAGIC_OFFSET)[0]
            label = sb[base.EXT4_LABEL_OFFSET : base.EXT4_LABEL_OFFSET + 16].split(b"\0", 1)[0].decode()
            if magic != base.EXT4_MAGIC:
                raise base.BuildError(f"{part.name} has no ext4 superblock")
            if label != part.ext4_label:
                raise base.BuildError(f"{part.name} label is {label!r}, expected {part.ext4_label!r}")
            base.log(f"  part {part.index} {part.name:<11} ext4 label={label:<10} ({part.size_bytes // base.MIB} MiB) ok")
    base.log("verify: desktop GPT + ext4 layout ok")


def parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Build a bootable immutable x86_64 UEFI Kiri Desktop image.")
    p.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    p.add_argument("--size-mib", type=int, default=2560)
    p.add_argument("--root-a-mib", type=int, default=1536)
    p.add_argument("--root-b-mib", type=int, default=128)
    p.add_argument("--base-image", default=DEFAULT_BASE_IMAGE)
    p.add_argument("--node-config", type=Path, default=DEFAULT_CONFIG)
    p.add_argument("--image-tag", default=DEFAULT_IMAGE_TAG)
    p.add_argument("--pki-dir", type=Path, default=None)
    p.add_argument("--cache-dir", type=Path, default=REPO_ROOT / "dist" / "x86_64-cache")
    p.add_argument("--verify", action="store_true")
    return p.parse_args(argv)


def build_desktop_initramfs(base, init_bin: Path, node_config: bytes, pki: dict[str, bytes], early_mods: list[tuple[str, bytes]], late_mods: list[tuple[str, bytes]]) -> bytes:
    """Packs /init, node.toml, mTLS PKI, early /lib/modules, and firmware-backed /lib/modules-late."""
    dir_mode, file_mode, exec_mode = 0o40755, 0o100644, 0o100755
    entries = [
        base.CpioEntry("init", exec_mode, init_bin.read_bytes()),
        base.CpioEntry("dev", dir_mode),
        base.CpioEntry("proc", dir_mode),
        base.CpioEntry("run", dir_mode),
        base.CpioEntry("sys", dir_mode),
        base.CpioEntry("tmp", 0o41777),
        base.CpioEntry("etc", dir_mode),
        base.CpioEntry("etc/kiri", dir_mode),
        base.CpioEntry("etc/kiri/pki", 0o40700),
        base.CpioEntry("etc/kiri/node.toml", file_mode, node_config),
        base.CpioEntry("lib", dir_mode),
        base.CpioEntry("lib/firmware", dir_mode),
        base.CpioEntry("lib/modules", dir_mode),
        base.CpioEntry("lib/modules-late", dir_mode),
    ]
    for name, data in sorted(pki.items()):
        entries.append(base.CpioEntry(f"etc/kiri/pki/{name}", 0o100600 if name.endswith(".key") else file_mode, data))
    entries.append(base.CpioEntry("lib/modules/load.order", file_mode, "".join(f"{n}\n" for n, _ in early_mods).encode()))
    for name, data in early_mods:
        entries.append(base.CpioEntry(f"lib/modules/{name}", file_mode, data))
    entries.append(base.CpioEntry("lib/modules-late/load.order", file_mode, "".join(f"{n}\n" for n, _ in late_mods).encode()))
    for name, data in late_mods:
        entries.append(base.CpioEntry(f"lib/modules-late/{name}", file_mode, data))
    return base.cpio_newc(entries)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    base = load_base_module()

    mkfs = base.find_tool("mkfs.ext4", base.MKFS_FALLBACK)
    if mkfs is None:
        raise base.BuildError("mkfs.ext4 not found; install e2fsprogs (brew install e2fsprogs)")

    ensure_base_docker_image(base, args.base_image)
    bins = build_rust_binaries(base)

    args.cache_dir.mkdir(parents=True, exist_ok=True)
    layout = compute_desktop_layout(base, args.size_mib, args.root_a_mib, args.root_b_mib)

    # First resolve early modules (storage, filesystems, Ethernet, simpledrm/virtio-gpu, input).
    for group, mods in DESKTOP_EARLY_EXTRA_MODULES.items():
        base.MODULE_SETS[group] = mods
    early_kernel = base.kernel_from_alpine(args.cache_dir)
    early_names = {n for n, _ in early_kernel.modules}

    # Then resolve the full set including firmware-backed ThinkPad GPU/Wi-Fi/audio drivers.
    for group, mods in DESKTOP_LATE_MODULES.items():
        base.MODULE_SETS[group] = mods
    full_kernel = base.kernel_from_alpine(args.cache_dir)
    for note in full_kernel.notes:
        base.log(note)
    late_mods = [(n, d) for n, d in full_kernel.modules if n not in early_names]
    base.log(f"modules split: {len(early_kernel.modules)} early (initramfs), {len(late_mods)} late (after /lib/firmware mount)")

    efi = base.fetch(base.LIMINE_EFI_URL, args.cache_dir / "limine" / "BOOTX64.EFI").read_bytes()
    node_config = args.node_config.read_bytes()
    pki = base.load_pki(args.pki_dir, base.node_hostname(node_config))
    initramfs = build_desktop_initramfs(base, bins["kiri-initd"], node_config, pki, early_kernel.modules, late_mods)
    kernel = full_kernel

    esp_files = {
        "EFI/BOOT/BOOTX64.EFI": efi,
        "limine.conf": DESKTOP_LIMINE_CONF.encode(),
        "boot/limine/limine.conf": DESKTOP_LIMINE_CONF.encode(),
        "kiri/vmlinuz": kernel.vmlinuz,
        "kiri/initramfs.cpio": initramfs,
    }
    esp_bytes = base.make_fat32(layout.partitions[0].size_bytes, esp_files, "KIRI-EFI")
    base.log(f"EFI: FAT32 with {len(esp_files)} files, initramfs {len(initramfs) // 1024} KiB")

    sizes = {p.name: p for p in layout.partitions}
    with tempfile.TemporaryDirectory(prefix="kiri-desktop-build-") as tmp_name:
        tmp = Path(tmp_name)
        images: dict[str, Path] = {}
        esp_img = tmp / "esp.img"
        esp_img.write_bytes(esp_bytes)
        images["EFI"] = esp_img

        root_a_img = tmp / "root_a.img"
        build_desktop_root_a_ext4(base, args.base_image, bins, root_a_img, args.root_a_mib)
        images["ROOT_A"] = root_a_img

        root_b_src = tmp / "src-root-b"
        (root_b_src / "etc").mkdir(parents=True)
        (root_b_src / "etc" / "kiri-release").write_text("SLOT=B\nIMAGE=standby\n")
        root_b_img = tmp / "root_b.img"
        base.make_ext4(mkfs, root_b_img, sizes["ROOT_B"].size_bytes, "ROOT_B", root_b_src)
        images["ROOT_B"] = root_b_img

        boot_src = tmp / "src-boot"
        boot_src.mkdir()
        meta = base.boot_meta(args.image_tag, base.sha256_file(root_a_img))
        (boot_src / "boot.json").write_text(json.dumps(meta, indent=2) + "\n")
        boot_img = tmp / "boot.img"
        base.make_ext4(mkfs, boot_img, sizes["KIRI_BOOT"].size_bytes, "KIRI_BOOT", boot_src)
        images["KIRI_BOOT"] = boot_img

        state_img = tmp / "state.img"
        base.make_ext4(mkfs, state_img, sizes["KIRI_STATE"].size_bytes, "kiri-state", None)
        images["KIRI_STATE"] = state_img

        base.write_image(args.output, layout, images)

    if args.verify:
        verify_desktop_image(base, args.output, layout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
