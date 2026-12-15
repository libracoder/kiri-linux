#!/usr/bin/env python3
"""Build a bootable UEFI Secure Boot Kiri Linux Desktop ISO (ARM64 and x86_64).

Combines:
  1. Microsoft-signed shim + Debian-signed GRUB2 + Debian-signed Linux kernel + signed .ko modules
     (boots out of the box with UEFI Secure Boot enabled in VirtualBox 7.2, QEMU, and bare metal).
  2. Immutable Kiri Linux Desktop rootfs (/kiri/desktop/rootfs.img, SquashFS zstd) built from
     profiles/desktop/Containerfile.gnome (Debian 13 Trixie + GNOME 48 + Settings + Software Store
     + Nautilus Files + Chromium + Flatpak/Flathub + Dash-to-Dock + elogind + NetworkManager
     + PipeWire + Bluetooth + Kiri Blue wallpaper & Yellow Visor Bot logo + /nix mountpoint).
  3. Live Ubuntu-style Kiri Linux Desktop Graphical Installer (`kiri.install=1 kiri.desktop_install=1`)
     served by PID 1 kiri-initd on http://127.0.0.1:8080/desktop.

Usage:
  python3 scripts/build-desktop-iso.py --edition gnome --arch arm64 --build
  python3 scripts/build-desktop-iso.py --edition studio --arch arm64 --build
  python3 scripts/build-desktop-iso.py --edition studio --arch amd64 --build
"""

from __future__ import annotations

import argparse
import importlib.util
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
ARM64_ISO_SCRIPT = REPO_ROOT / "scripts" / "build-arm64-iso.py"
EDITION_CONTAINERFILES = {
    "gnome": REPO_ROOT / "profiles" / "desktop" / "Containerfile.gnome",
    "studio": REPO_ROOT / "profiles" / "desktop" / "Containerfile.studio",
}

DESKTOP_EXTRA_MODULES = [
    "loop",
    "squashfs",
    "zstd_decompress",
    "drm",
    "drm_kms_helper",
    "vmwgfx",
    "virtio-gpu",
    "virtio_input",
    "evdev",
    "hid",
    "hid-generic",
    "usbhid",
    "bochs",
    "vboxvideo",
    "simpledrm",
    # Audio (load codecs before snd-hda-intel so HDA probing finds them immediately) & Bluetooth
    "snd-hda-codec-generic",
    "snd-hda-codec-realtek",
    "snd-hda-codec-hdmi",
    "snd-hda-intel",
    "snd-usb-audio",
    "snd-ac97-codec",
    "bluetooth",
    "btusb",
    "rfcomm",
    "bnep",
]


def load_arm64_iso_module():
    spec = importlib.util.spec_from_file_location("kiri_arm64_iso", ARM64_ISO_SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"failed to load {ARM64_ISO_SCRIPT}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def build_desktop_rust_binaries(bhi, rust_target: str) -> dict[str, Path]:
    bins = ["kiri-initd", "kiri-shell", "kiri-theme", "kiri-node"]
    bhi.log(f"building static {rust_target} desktop binaries: {', '.join(bins)}")
    cmd = ["cargo", "zigbuild", "--target", rust_target, "--release"]
    for b in bins:
        cmd += ["--bin", b]
    res = subprocess.run(cmd, cwd=REPO_ROOT, check=False)
    if res.returncode != 0:
        raise SystemExit(f"cargo zigbuild failed for {rust_target}")
    out_dir = REPO_ROOT / "target" / rust_target / "release"
    return {b: out_dir / b for b in bins}


def build_desktop_rootfs_img(
    bhi,
    docker_platform: str,
    edition: str,
    containerfile: Path,
    image_tag: str,
    bins: dict[str, Path],
    dest_img: Path,
    rebuild_image: bool,
) -> Path:
    inspect = subprocess.run(["docker", "image", "inspect", image_tag], capture_output=True, check=False)
    if rebuild_image or inspect.returncode != 0:
        bhi.log(f"building {image_tag} ({docker_platform}) from {containerfile.relative_to(REPO_ROOT)}")
        subprocess.run(
            [
                "docker", "buildx", "build", "--platform", docker_platform, "--load",
                "-t", image_tag,
                "-f", str(containerfile),
                str(containerfile.parent),
            ],
            check=True,
        )

    # Generate Kiri Blue procedural wallpaper locally with host kiri-theme so desktop boots
    # straight into Kiri's Obsidian + Blue Visor Bot wallpaper.
    wallpaper_png = dest_img.parent / "kiri-wallpaper.png"
    dest_img.parent.mkdir(parents=True, exist_ok=True)
    bhi.log("rendering 1920x1080 Kiri Blue desktop wallpaper")
    subprocess.run(
        [
            "cargo", "run", "--quiet", "--bin", "kiri-theme", "--",
            "render-wallpaper", str(wallpaper_png),
            "--theme", "kiri-blue", "--style", "visor-emblem",
            "--width", "1920", "--height", "1080",
        ],
        cwd=REPO_ROOT,
        check=True,
    )

    label = "GNOME 48" if edition == "gnome" else "Kiri Studio (Omarchy-Style)"
    bhi.log(f"packing immutable {label} desktop rootfs (SquashFS zstd) -> {dest_img.name}")
    cid = subprocess.run(
        ["docker", "create", "--platform", docker_platform, image_tag, "/bin/true"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()
    try:
        for src, dst in [
            (bins["kiri-initd"], "/sbin/kiri-initd"),
            (bins["kiri-shell"], "/usr/bin/kiri-shell"),
            (bins["kiri-theme"], "/usr/bin/kiri-theme"),
            (bins["kiri-node"], "/usr/bin/kiri-node"),
            (wallpaper_png, "/usr/share/backgrounds/kiri/kiri-wallpaper.png"),
        ]:
            subprocess.run(["docker", "cp", str(src), f"{cid}:{dst}"], check=True)

        export_proc = subprocess.Popen(["docker", "export", cid], stdout=subprocess.PIPE)
        assert export_proc.stdout is not None
        mksq_script = (
            "set -e; "
            "apk add --no-cache squashfs-tools >/dev/null; "
            "mkdir -p /tmp/root; "
            "tar -x -C /tmp/root; "
            "rm -rf /tmp/root/.dockerenv /tmp/root/proc/* /tmp/root/sys/* /tmp/root/dev/*; "
            "mkdir -p /tmp/root/dev /tmp/root/proc /tmp/root/sys /tmp/root/run /tmp/root/tmp "
            "/tmp/root/home /tmp/root/var/lib/flatpak /tmp/root/var/lib/bluetooth "
            "/tmp/root/var/lib/NetworkManager /tmp/root/var/lib/upower /tmp/root/var/lib/AccountsService "
            "/tmp/root/etc/NetworkManager/system-connections /tmp/root/nix; "
            f"printf 'SLOT=A\\nIMAGE=Kiri Linux Desktop 0.2.0 ({label})\\n' > /tmp/root/etc/kiri-release; "
            "chmod 0755 /tmp/root/sbin/kiri-initd /tmp/root/usr/bin/kiri-shell /tmp/root/usr/bin/kiri-theme /tmp/root/usr/bin/kiri-node; "
            "chown -R 1000:1000 /tmp/root/home/kiri 2>/dev/null || true; "
            f"rm -f /out/{dest_img.name}; "
            f"mksquashfs /tmp/root /out/{dest_img.name} -comp zstd -Xcompression-level 9 -noappend -no-progress >/dev/null"
        )
        mksq_proc = subprocess.run(
            [
                "docker", "run", "--rm", "-i", "--platform", docker_platform,
                "-v", f"{dest_img.parent}:/out",
                "alpine:3.21", "sh", "-c", mksq_script,
            ],
            stdin=export_proc.stdout,
            check=False,
        )
        export_proc.stdout.close()
        export_proc.wait()
        if mksq_proc.returncode != 0:
            raise SystemExit(f"failed to build desktop rootfs SquashFS image {dest_img}")
    finally:
        subprocess.run(["docker", "rm", "-f", cid], capture_output=True, check=False)
    return dest_img


def render_desktop_iso_grub_cfg(base_cmdline: str, arm64: bool, edition: str) -> bytes:
    title = "Kiri Linux Studio (Omarchy Style)" if edition == "studio" else "Kiri Linux Desktop (GNOME 48)"
    serial = (
        "terminal_input console\nterminal_output console\n"
        if arm64
        else "serial --unit=0 --speed=115200\nterminal_input serial console\nterminal_output serial console\n"
    )
    cfg = (
        f"# {title} UEFI Secure Boot ISO\n"
        "set timeout=5\n"
        'set default="0"\n'
        f"{serial}"
        "set gfxmode=1280x800x32,1280x720x32,auto\n"
        "set gfxpayload=keep\n\n"
        f'menuentry "Try or Install {title} (UEFI Secure Boot)" --id kiri-desktop-live {{\n'
        f"    linux /kiri/slot-a/vmlinuz {base_cmdline} quiet kiri.slot=a kiri.install=1 kiri.desktop_install=1\n"
        "    initrd /kiri/slot-a/initramfs.cpio.gz\n"
        "}\n\n"
        'menuentry "Kiri Linux Desktop - Safe Text Installer" --id kiri-desktop-tui {\n'
        f"    linux /kiri/slot-a/vmlinuz {base_cmdline} quiet kiri.slot=a kiri.install=1 kiri.tui=1\n"
        "    initrd /kiri/slot-a/initramfs.cpio.gz\n"
        "}\n\n"
        'menuentry "Kiri Linux Desktop - Live RAM Console" --id kiri-desktop-ram {\n'
        f"    linux /kiri/slot-a/vmlinuz {base_cmdline} quiet kiri.slot=a\n"
        "    initrd /kiri/slot-a/initramfs.cpio.gz\n"
        "}\n"
    )
    return cfg.encode("utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Build UEFI Secure Boot Kiri Linux Desktop ISO")
    parser.add_argument("--edition", choices=["gnome", "studio"], default="gnome")
    parser.add_argument("--arch", choices=["arm64", "amd64"], default="arm64")
    parser.add_argument("--out-dir", type=Path, default=None)
    parser.add_argument("--build", action="store_true", help="Cross-compile desktop Rust binaries with cargo zigbuild")
    parser.add_argument("--rebuild-rootfs", action="store_true", help="Rebuild Docker desktop rootfs image")
    parser.add_argument("--rootfs-mib", type=int, default=1600, help="Unused for SquashFS; kept for CLI compatibility")
    parser.add_argument("--rootfs-img", type=Path, default=None, help="Reuse an existing prebuilt rootfs.img")
    args = parser.parse_args()

    iso_mod = load_arm64_iso_module()
    bhi = iso_mod.load_base()
    arch = iso_mod.ARCH_SPECS[args.arch]
    containerfile = EDITION_CONTAINERFILES[args.edition]
    out_dir = args.out_dir or (REPO_ROOT / "dist" / "desktop" / arch.out_subdir)
    cache = out_dir / arch.cache_subdir
    out_dir.mkdir(parents=True, exist_ok=True)
    cache.mkdir(parents=True, exist_ok=True)

    # Extend signed kernel module list with desktop DRM/input/audio/Bluetooth/loop modules.
    for m in DESKTOP_EXTRA_MODULES:
        if m not in iso_mod.ISO_MODULES:
            iso_mod.ISO_MODULES.append(m)

    # Refresh extracted kernel module cache automatically whenever the requested module set changes.
    mod_sig = ",".join(iso_mod.ISO_MODULES)
    mod_stamp = cache / "secureboot" / "kernel" / "desktop-modules.stamp"
    if mod_stamp.parent.is_dir() and (not mod_stamp.is_file() or mod_stamp.read_text().strip() != mod_sig):
        dep_f = mod_stamp.parent / "modules.dep"
        if dep_f.exists():
            dep_f.unlink()

    if args.build:
        bins = build_desktop_rust_binaries(bhi, arch.rust_target)
    else:
        rel = REPO_ROOT / "target" / arch.rust_target / "release"
        bins = {b: rel / b for b in ("kiri-initd", "kiri-shell", "kiri-theme", "kiri-node")}
        missing = [str(p) for p in bins.values() if not p.is_file()]
        if missing:
            raise SystemExit("missing binaries (re-run with --build): " + ", ".join(missing))

    rootfs_img = args.rootfs_img or (out_dir / f"rootfs-{args.edition}.img")
    if args.rootfs_img is None:
        docker_platform = "linux/arm64" if arch.is_arm64 else "linux/amd64"
        image_tag = f"kiri-desktop-{args.edition}-{args.arch}:latest"
        build_desktop_rootfs_img(
            bhi,
            docker_platform,
            args.edition,
            containerfile,
            image_tag,
            bins,
            rootfs_img,
            args.rebuild_rootfs,
        )

    bhi.log(f"fetching Microsoft/Debian UEFI Secure Boot chain for {arch.name} desktop ISO")
    shim_efi, extra_efi, vmlinuz, modules = iso_mod.ensure_secure_boot_chain(bhi, cache, arch)
    mod_stamp.parent.mkdir(parents=True, exist_ok=True)
    mod_stamp.write_text(mod_sig + "\n")
    index = iso_mod.fetch_alpine_index(bhi, cache, arch)
    initramfs_gz = iso_mod.build_initramfs_gz(bhi, cache, arch, index, bins["kiri-initd"].read_bytes(), modules)

    iso_name = (
        f"kiri-linux-studio-{arch.name}.iso"
        if args.edition == "studio"
        else f"kiri-linux-desktop-{arch.name}.iso"
    )
    grub_cfg = render_desktop_iso_grub_cfg(arch.base_cmdline, arm64=arch.is_arm64, edition=args.edition)
    iso_path = bhi.build_iso_image(
        out_dir,
        "",
        shim_efi,
        vmlinuz,
        initramfs_gz,
        efi_name=arch.efi_boot_name,
        iso_name=iso_name,
        base_cmdline=arch.base_cmdline,
        arm64=arch.is_arm64,
        extra_efi_files=extra_efi,
        extra_iso_files={"kiri/desktop/rootfs.img": rootfs_img},
        custom_grub_cfg=grub_cfg,
    )
    bhi.log(f"built UEFI Secure Boot Desktop ISO: {iso_path} ({iso_path.stat().st_size // (1024 * 1024)} MiB)")


if __name__ == "__main__":
    main()
