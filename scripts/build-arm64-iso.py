#!/usr/bin/env python3
"""Build bootable UEFI Secure Boot Kiri Linux ISOs for ARM64 (Apple Silicon) and x86_64.

Ships a full Microsoft-trusted UEFI Secure Boot chain out of the box:
  EFI/BOOT/BOOT{AA64,X64}.EFI (Microsoft-signed shim)
    -> EFI/BOOT/grub{aa64,x64}.efi (Debian-signed GRUB2)
    -> /kiri/slot-a/vmlinuz (Debian-signed Linux kernel + signed .ko modules)
    -> /init (static musl Rust kiri-initd with pure-text TUI + :8080 LAN Web Installer)

Usage:
  python3 scripts/build-arm64-iso.py --build                # builds dist/arm64/kiri-linux-aarch64.iso
  python3 scripts/build-arm64-iso.py --arch amd64 --build   # builds dist/amd64/kiri-linux-x86_64.iso
"""

from __future__ import annotations

import argparse
import base64
import gzip
import importlib.util
import io
import json
import lzma
import os
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
import zlib
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BASE_SCRIPT = REPO_ROOT / "scripts" / "build-hetzner-image.py"
DEBIAN_MIRROR_BASE = "https://deb.debian.org/debian/"


@dataclass(frozen=True)
class ArchSpec:
    name: str
    rust_target: str
    alpine_arch: str
    deb_arch: str
    efi_boot_name: str
    shim_suffix: str
    grub_pkg: str
    grub_suffix: str
    grub_efi_name: str
    mm_pkg: str
    mm_suffix: str
    mm_efi_name: str
    kernel_meta_pkg: str
    iso_name: str
    out_subdir: str
    cache_subdir: str
    base_cmdline: str
    is_arm64: bool


ARCH_SPECS: dict[str, ArchSpec] = {
    "arm64": ArchSpec(
        name="aarch64",
        rust_target="aarch64-unknown-linux-musl",
        alpine_arch="aarch64",
        deb_arch="arm64",
        efi_boot_name="BOOTAA64.EFI",
        shim_suffix="shimaa64.efi.signed",
        grub_pkg="grub-efi-arm64-signed",
        grub_suffix="grubaa64.efi.signed",
        grub_efi_name="grubaa64.efi",
        mm_pkg="shim-helpers-arm64-signed",
        mm_suffix="mmaa64.efi.signed",
        mm_efi_name="mmaa64.efi",
        kernel_meta_pkg="linux-image-arm64",
        iso_name="kiri-linux-aarch64.iso",
        out_subdir="arm64",
        cache_subdir="aarch64-cache",
        base_cmdline="rdinit=/init console=ttyAMA0,115200 console=tty0 net.ifnames=0",
        is_arm64=True,
    ),
    "amd64": ArchSpec(
        name="x86_64",
        rust_target="x86_64-unknown-linux-musl",
        alpine_arch="x86_64",
        deb_arch="amd64",
        efi_boot_name="BOOTX64.EFI",
        shim_suffix="shimx64.efi.signed",
        grub_pkg="grub-efi-amd64-signed",
        grub_suffix="grubx64.efi.signed",
        grub_efi_name="grubx64.efi",
        mm_pkg="shim-helpers-amd64-signed",
        mm_suffix="mmx64.efi.signed",
        mm_efi_name="mmx64.efi",
        kernel_meta_pkg="linux-image-amd64",
        iso_name="kiri-linux-x86_64.iso",
        out_subdir="amd64",
        cache_subdir="x86_64-sb-cache",
        base_cmdline="rdinit=/init console=ttyS0,115200 console=tty0 net.ifnames=0",
        is_arm64=False,
    ),
}

ISO_MODULES = [
    # Storage & VirtIO / SATA / NVMe / CD-ROM
    "scsi_mod",
    "sd_mod",
    "sr_mod",
    "isofs",
    "virtio",
    "virtio_ring",
    "virtio_pci",
    "virtio_pci_modern_dev",
    "virtio_pci_legacy_dev",
    "virtio_mmio",
    "virtio_scsi",
    "virtio_blk",
    "nvme-core",
    "nvme",
    "libahci",
    "ahci",
    "ata_piix",
    "loop",
    # Networking (VirtIO + Intel e1000/e1000e for VirtualBox / UTM / Fusion / bare metal)
    "failover",
    "net_failover",
    "virtio_net",
    "e1000",
    "e1000e",
    # Display / Console drivers
    "simpledrm",
    "virtio-gpu",
    "bochs",
    "vboxvideo",
    "vmwgfx",
    # Input (VirtIO / PS/2 / USB HID keyboard)
    "virtio_input",
    "psmouse",
    "mousedev",
    "evdev",
    "hid-generic",
    "usbhid",
    "xhci-pci",
    "ehci-pci",
    "ohci-pci",
    # Filesystems
    "fat",
    "vfat",
    "nls_cp437",
    "nls_iso8859-1",
    "nls_utf8",
    "nls_ascii",
    "crc16",
    "crc32c_generic",
    "mbcache",
    "jbd2",
    "ext4",
    "overlay",
    # WireGuard + container networking
    "udp_tunnel",
    "ip6_udp_tunnel",
    "wireguard",
    "vxlan",
    "llc",
    "stp",
    "bridge",
    "br_netfilter",
    "veth",
    "tun",
    "nfnetlink",
    "nf_tables",
    "nft_compat",
    "nf_defrag_ipv4",
    "nf_defrag_ipv6",
    "nf_conntrack",
    "nf_nat",
    "x_tables",
    "ip_tables",
    "iptable_filter",
    "iptable_nat",
    "xt_MASQUERADE",
    "xt_conntrack",
    "xt_comment",
    "xt_mark",
    "dm-mod",
    "dm-crypt",
    "dm-verity",
    # KVM virtualization and VFIO GPU/PCI passthrough
    "kvm",
    "kvm_intel",
    "kvm_amd",
    "vhost_net",
    "vfio",
    "vfio_iommu_type1",
    "vfio_pci",
]

REQUIRED_VM_MODULES_COMMON = (
    "kvm",
    "vhost_net",
    "vfio",
    "vfio_iommu_type1",
    "vfio_pci",
)
REQUIRED_VM_MODULES_AMD64_ONE_OF = ("kvm_intel", "kvm_amd")


def load_base():
    spec = importlib.util.spec_from_file_location("kiri_hetzner_base", BASE_SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"failed to load {BASE_SCRIPT}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def build_initd(bhi, arch: ArchSpec, force_build: bool) -> Path:
    initd = REPO_ROOT / "target" / arch.rust_target / "release" / "kiri-initd"
    if force_build or not initd.is_file():
        bhi.log(f"building kiri-initd for {arch.rust_target} via cargo zigbuild")
        res = subprocess.run(
            ["cargo", "zigbuild", "--release", "--target", arch.rust_target, "-p", "kiri-initd"],
            cwd=REPO_ROOT,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            raise bhi.BuildError(f"cargo zigbuild for {arch.rust_target} failed (rc={res.returncode})")
    if not initd.is_file():
        raise bhi.BuildError(f"missing compiled binary: {initd}")
    return initd


def fetch_alpine_index(bhi, cache: Path, arch: ArchSpec) -> dict:
    url = f"https://dl-cdn.alpinelinux.org/alpine/v3.21/main/{arch.alpine_arch}/APKINDEX.tar.gz"
    idx_path = bhi.fetch(url, cache / "alpine" / "APKINDEX.tar.gz")
    index_text = None
    for member in bhi.gzip_members(idx_path):
        with tarfile.open(fileobj=member, mode="r:") as tar:
            for info in tar.getmembers():
                if bhi.normalize_member(info.name) == "APKINDEX":
                    f = tar.extractfile(info)
                    if f is not None:
                        index_text = f.read().decode("utf-8", errors="replace")
        if index_text is not None:
            break
    if index_text is None:
        raise bhi.BuildError(f"APKINDEX missing in {arch.alpine_arch} APKINDEX.tar.gz")
    records = {}
    for block in index_text.strip().split("\n\n"):
        fields = dict(line.split(":", 1) for line in block.splitlines() if ":" in line)
        pkg = fields.get("P")
        ver = fields.get("V")
        chk = fields.get("C", "")
        if pkg and ver and chk.startswith("Q1"):
            records[pkg] = bhi.ApkRecord(
                package=pkg,
                version=ver,
                filename=f"{pkg}-{ver}.apk",
                sha1_digest=base64.b64decode(chk[2:]),
            )
    return records


def fetch_alpine_apk(bhi, cache: Path, arch: ArchSpec, index: dict, pkg_name: str) -> Path:
    rec = index.get(pkg_name)
    if rec is None:
        raise bhi.BuildError(f"Alpine {arch.alpine_arch} package {pkg_name!r} not found")
    url = f"https://dl-cdn.alpinelinux.org/alpine/v3.21/main/{arch.alpine_arch}/{rec.filename}"
    return bhi.fetch(url, cache / "alpine" / rec.filename)


def _parse_deb_stanzas(bhi, cache: Path, arch: ArchSpec) -> dict[str, dict[str, str]]:
    url = f"{DEBIAN_MIRROR_BASE}dists/bookworm/main/binary-{arch.deb_arch}/Packages.gz"
    pkgs_gz = bhi.fetch(url, cache / "grub" / f"Packages-{arch.deb_arch}.gz")
    pkgs_txt = gzip.decompress(pkgs_gz.read_bytes()).decode("utf-8", errors="replace")
    out: dict[str, dict[str, str]] = {}
    for stanza in pkgs_txt.split("\n\n"):
        fields: dict[str, str] = {}
        for line in stanza.splitlines():
            if ":" in line and not line[0].isspace():
                k, v = line.split(":", 1)
                fields[k.strip()] = v.strip()
        if "Package" in fields:
            out[fields["Package"]] = fields
    return out


def _fetch_deb(bhi, cache: Path, pkgs: dict[str, dict[str, str]], pkg_name: str) -> Path:
    st = pkgs.get(pkg_name)
    if not st or "Filename" not in st:
        raise bhi.BuildError(f"Debian package {pkg_name!r} not found")
    dest = cache / "secureboot" / Path(st["Filename"]).name
    return bhi.fetch(DEBIAN_MIRROR_BASE + st["Filename"], dest, expected_sha256=st.get("SHA256"))


def _extract_deb_files(bhi, deb_path: Path, predicate) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    for name, payload in bhi.parse_ar_members(deb_path.read_bytes()):
        if not name.startswith("data.tar"):
            continue
        tar_raw = (
            lzma.decompress(payload)
            if name.endswith(".xz")
            else (gzip.decompress(payload) if name.endswith(".gz") else payload)
        )
        with tarfile.open(fileobj=io.BytesIO(tar_raw), mode="r:") as tar:
            for info in tar.getmembers():
                norm = bhi.normalize_member(info.name)
                if info.isfile() and predicate(norm):
                    f = tar.extractfile(info)
                    if f is not None:
                        out[norm] = f.read()
    return out


def ensure_secure_boot_chain(
    bhi, cache: Path, arch: ArchSpec
) -> tuple[bytes, dict[str, bytes], bytes, list[tuple[str, bytes]]]:
    """Fetches Microsoft-signed shim + Debian-signed GRUB + Debian-signed kernel & signed .ko modules."""
    sb_dir = cache / "secureboot"
    sb_dir.mkdir(parents=True, exist_ok=True)
    shim_p = sb_dir / arch.efi_boot_name
    grub_p = sb_dir / arch.grub_efi_name
    mm_p = sb_dir / arch.mm_efi_name
    kdir = sb_dir / "kernel"
    ko_dir = kdir / "ko"
    vmlinuz_p = kdir / "vmlinuz"
    dep_p = kdir / "modules.dep"
    builtin_p = kdir / "modules.builtin"
    ver_p = kdir / "version"
    req_p = kdir / "modules.requested"
    expected_req = "\n".join(ISO_MODULES) + "\n"

    pkgs = None
    if not (shim_p.is_file() and grub_p.is_file() and mm_p.is_file()):
        pkgs = _parse_deb_stanzas(bhi, cache, arch)
        shim_deb = _fetch_deb(bhi, cache, pkgs, "shim-signed")
        grub_deb = _fetch_deb(bhi, cache, pkgs, arch.grub_pkg)
        mm_deb = _fetch_deb(bhi, cache, pkgs, arch.mm_pkg)

        shim_files = _extract_deb_files(bhi, shim_deb, lambda n: n.endswith(arch.shim_suffix))
        grub_files = _extract_deb_files(bhi, grub_deb, lambda n: n.endswith(arch.grub_suffix))
        mm_files = _extract_deb_files(bhi, mm_deb, lambda n: n.endswith(arch.mm_suffix))
        if not shim_files or not grub_files or not mm_files:
            raise bhi.BuildError(f"missing signed shim/grub/mm binaries for {arch.deb_arch}")
        shim_p.write_bytes(next(iter(shim_files.values())))
        grub_p.write_bytes(next(iter(grub_files.values())))
        mm_p.write_bytes(next(iter(mm_files.values())))
        bhi.log(
            f"Secure Boot ({arch.deb_arch}) EFI chain cached: shim ({shim_p.stat().st_size:,} B) + "
            f"{arch.grub_efi_name} ({grub_p.stat().st_size:,} B) + {arch.mm_efi_name} ({mm_p.stat().st_size:,} B)"
        )

    cache_valid = (
        vmlinuz_p.is_file()
        and dep_p.is_file()
        and builtin_p.is_file()
        and req_p.is_file()
        and req_p.read_text() == expected_req
    )
    if cache_valid:
        cached_files, _ = bhi.parse_modules_dep(dep_p.read_text())
        if not all((ko_dir / fname).is_file() for fname in cached_files.values()):
            cache_valid = False

    if not cache_valid:
        if pkgs is None:
            pkgs = _parse_deb_stanzas(bhi, cache, arch)
        meta = pkgs.get(arch.kernel_meta_pkg)
        if not meta or "Depends" not in meta:
            raise bhi.BuildError(f"{arch.kernel_meta_pkg} missing from Debian {arch.deb_arch} Packages.gz")
        concrete = meta["Depends"].split(",")[0].split("(")[0].strip()
        bhi.log(f"fetching Debian Secure Boot signed kernel package {concrete}")
        kdeb = _fetch_deb(bhi, cache, pkgs, concrete)
        kdir.mkdir(parents=True, exist_ok=True)
        ko_dir.mkdir(parents=True, exist_ok=True)

        vmlinuz_bytes = None
        builtin_bytes = b""
        all_ko: dict[str, tuple[str, bytes]] = {}
        for name, payload in bhi.parse_ar_members(kdeb.read_bytes()):
            if not name.startswith("data.tar"):
                continue
            tar_raw = (
                lzma.decompress(payload)
                if name.endswith(".xz")
                else (gzip.decompress(payload) if name.endswith(".gz") else payload)
            )
            with tarfile.open(fileobj=io.BytesIO(tar_raw), mode="r:") as tar:
                for info in tar.getmembers():
                    if not info.isfile():
                        continue
                    norm = bhi.normalize_member(info.name)
                    if norm.startswith("boot/vmlinuz-"):
                        f = tar.extractfile(info)
                        if f is not None:
                            vmlinuz_bytes = f.read()
                    elif norm.endswith("/modules.builtin"):
                        f = tar.extractfile(info)
                        if f is not None:
                            builtin_bytes = f.read()
                    elif (norm.startswith("lib/modules/") or norm.startswith("usr/lib/modules/")) and norm.endswith(".ko"):
                        f = tar.extractfile(info)
                        if f is not None:
                            all_ko[bhi.module_key(norm)] = (Path(norm).name, f.read())
        if not vmlinuz_bytes:
            raise bhi.BuildError(f"{concrete} missing boot/vmlinuz-*")

        builtin = {bhi.module_key(l.strip()) for l in builtin_bytes.decode("utf-8", errors="replace").splitlines() if l.strip()}
        dep_lines: list[str] = []
        queue = [bhi.module_key(m) for m in ISO_MODULES]
        visited: set[str] = set()
        while queue:
            k = queue.pop(0)
            if k in visited or k in builtin or k not in all_ko:
                continue
            visited.add(k)
            fname, raw = all_ko[k]
            (ko_dir / fname).write_bytes(raw)
            m = re.search(rb"\x00depends=([^\x00]*)\x00", raw)
            dep_keys: list[str] = []
            if m and m.group(1):
                for d in m.group(1).decode("ascii", errors="ignore").split(","):
                    dk = bhi.module_key(d.strip())
                    if dk and dk in all_ko:
                        dep_keys.append(all_ko[dk][0])
                        if dk not in visited:
                            queue.append(dk)
            dep_lines.append(f"{fname}: {' '.join(dep_keys)}")

        vmlinuz_p.write_bytes(vmlinuz_bytes)
        builtin_p.write_bytes(builtin_bytes)
        dep_p.write_text("\n".join(dep_lines) + "\n")
        ver_p.write_text(concrete + "\n")
        req_p.write_text(expected_req)
    else:
        concrete = ver_p.read_text().strip() if ver_p.is_file() else arch.kernel_meta_pkg

    files, deps = bhi.parse_modules_dep(dep_p.read_text())
    builtin = {bhi.module_key(l.strip()) for l in builtin_p.read_text().splitlines() if l.strip()}
    order, missing, built_in = bhi.resolve_modules(ISO_MODULES, files, deps, builtin)
    modules = [(files[k], (ko_dir / files[k]).read_bytes()) for k in order if (ko_dir / files[k]).is_file()]
    present_keys = {k for k in order if (ko_dir / files[k]).is_file()} | builtin
    missing_req = [m for m in REQUIRED_VM_MODULES_COMMON if bhi.module_key(m) not in present_keys]
    if not arch.is_arm64 and not any(bhi.module_key(m) in present_keys for m in REQUIRED_VM_MODULES_AMD64_ONE_OF):
        missing_req.append("kvm_intel|kvm_amd")
    if missing_req:
        raise bhi.BuildError(
            f"Secure Boot kernel ({concrete}) missing required KVM/VFIO modules for {arch.name}: "
            f"{', '.join(missing_req)}"
        )
    bhi.log(
        f"Secure Boot kernel ({concrete}): {len(modules)} signed .ko modules resolved, "
        f"{len(built_in)} built-in, skipped={missing}"
    )
    return (
        shim_p.read_bytes(),
        {
            f"EFI/BOOT/{arch.grub_efi_name}": grub_p.read_bytes(),
            f"EFI/BOOT/{arch.mm_efi_name}": mm_p.read_bytes(),
        },
        vmlinuz_p.read_bytes(),
        modules,
    )


def build_initramfs_gz(
    bhi,
    cache: Path,
    arch: ArchSpec,
    index: dict,
    initd_bytes: bytes,
    modules: list[tuple[str, bytes]],
    os_version: str = "0.2.0-beta.5",
    with_vm_runtime: bool = True,
    with_gpu_drivers: bool = False,
) -> bytes:
    bb_apk = fetch_alpine_apk(bhi, cache, arch, index, "busybox-static")
    bb_found = bhi.extract_from_apk(bb_apk, lambda n, info: info.isfile() and n.endswith("busybox.static"))
    bb_bytes = next(iter(bb_found.values()))[1]

    tool_files: dict[str, tuple[int, bytes]] = {}
    tool_links: dict[str, str] = {}
    for pkg in ("musl", "libeconf", "libblkid", "libuuid", "libcom_err", "e2fsprogs-libs", "e2fsprogs", "dosfstools"):
        if pkg not in index:
            continue
        apk = fetch_alpine_apk(bhi, cache, arch, index, pkg)
        for member in bhi.gzip_members(apk):
            with tarfile.open(fileobj=member, mode="r:") as tar:
                for info in tar.getmembers():
                    norm = bhi.normalize_member(info.name)
                    if not norm:
                        continue
                    want = (
                        norm.startswith("lib/ld-musl-")
                        or norm.startswith("lib/libc.musl-")
                        or norm.startswith("usr/lib/libeconf")
                        or norm.startswith("usr/lib/libext2fs")
                        or norm.startswith("usr/lib/libe2p")
                        or norm.startswith("usr/lib/libcom_err")
                        or norm.startswith("usr/lib/libblkid")
                        or norm.startswith("usr/lib/libuuid")
                        or norm.startswith("lib/libblkid")
                        or norm.startswith("lib/libuuid")
                        or norm in (
                            "etc/mke2fs.conf",
                            "sbin/mkfs.ext4",
                            "usr/sbin/mkfs.ext4",
                            "sbin/mke2fs",
                            "usr/sbin/mke2fs",
                            "sbin/mkfs.vfat",
                            "usr/sbin/mkfs.vfat",
                            "sbin/mkfs.fat",
                            "usr/sbin/mkfs.fat",
                        )
                    )
                    if not want:
                        continue
                    if info.issym():
                        tool_links[norm] = info.linkname
                    elif info.isfile():
                        f = tar.extractfile(info)
                        if f is not None:
                            tool_files[norm] = (info.mode & 0o777, f.read())

    entries: list = []
    seen_paths: set[str] = set()

    def add_entry(path: str, mode: int, data: bytes = b"") -> None:
        if path in seen_paths:
            return
        seen_paths.add(path)
        entries.append(bhi.CpioEntry(path, mode, data))

    dir_mode = stat.S_IFDIR | 0o755
    file_mode = stat.S_IFREG | 0o644
    exec_mode = stat.S_IFREG | 0o755
    link_mode = stat.S_IFLNK | 0o777

    def ensure_parents(path: str) -> None:
        parts = Path(path).parts[:-1]
        cur = ""
        for part in parts:
            cur = f"{cur}/{part}" if cur else part
            add_entry(cur, dir_mode)

    for d in (
        "bin", "sbin", "usr", "usr/bin", "usr/sbin", "usr/lib", "usr/share",
        "lib", "lib/modules", "etc", "etc/kiri", "etc/modules-load.d",
        "etc/modprobe.d", "dev", "proc", "sys", "run", "tmp", "var",
        "var/lib", "var/lib/kiri", "boot", "boot/kiri", "mnt", "root",
    ):
        add_entry(d, dir_mode)

    add_entry("init", exec_mode, initd_bytes)
    add_entry("sbin/kiri-initd", exec_mode, initd_bytes)
    add_entry("bin/busybox", exec_mode, bb_bytes)
    for app in (
        "sh", "ash", "cat", "cp", "dd", "df", "dmesg", "echo", "grep", "ls",
        "mkdir", "mount", "mv", "ping", "ps", "rm", "sleep", "sync", "umount", "uname",
    ):
        add_entry(f"bin/{app}", link_mode, b"busybox")
    for app in ("blkid", "ip", "poweroff", "reboot", "sysctl"):
        add_entry(f"sbin/{app}", link_mode, b"../bin/busybox")

    for path, (mode, data) in sorted(tool_files.items()):
        add_entry(path, stat.S_IFREG | (mode or 0o755), data)
    for path, target in sorted(tool_links.items()):
        add_entry(path, link_mode, target.encode("utf-8"))

    if "usr/sbin/mkfs.fat" in tool_files or "usr/sbin/mkfs.fat" in tool_links:
        add_entry("sbin/mkfs.fat", link_mode, b"../usr/sbin/mkfs.fat")
    if "usr/sbin/mkfs.vfat" in tool_files or "usr/sbin/mkfs.vfat" in tool_links:
        add_entry("sbin/mkfs.vfat", link_mode, b"../usr/sbin/mkfs.vfat")
    if "usr/sbin/mkfs.ext4" in tool_files or "usr/sbin/mkfs.ext4" in tool_links:
        add_entry("sbin/mkfs.ext4", link_mode, b"../usr/sbin/mkfs.ext4")

    add_entry("etc/modules-load.d/kiri-kvm.conf", file_mode, bhi.render_kvm_modules_conf(arch.alpine_arch))
    add_entry("etc/modprobe.d/kiri-kvm.conf", file_mode, bhi.render_kvm_modprobe_conf(arch.alpine_arch))
    add_entry("etc/kiri/gpu-drivers.conf", file_mode, bhi.render_gpu_drivers_conf(with_gpu_drivers))
    if with_gpu_drivers:
        add_entry("etc/modules-load.d/kiri-gpu.conf", file_mode, bhi.render_gpu_modules_conf())

    if with_vm_runtime:
        main_idx = bhi.load_alpine_index(cache, arch=arch.alpine_arch, repo="main")
        vm_runtime_files = bhi.vm_files(
            cache, main_idx, arch=arch.alpine_arch, with_gpu_drivers=with_gpu_drivers
        )
        for rel_path, mode, data, link_target in vm_runtime_files:
            ensure_parents(rel_path)
            if stat.S_ISLNK(mode):
                add_entry(rel_path, link_mode, link_target.encode("utf-8"))
            else:
                add_entry(rel_path, mode, data)
        bhi.log(
            f"Bundled QEMU/KVM + UEFI VM runtime ({arch.alpine_arch}, gpu_drivers={with_gpu_drivers}): "
            f"{len(vm_runtime_files)} files"
        )

    load_order = "\n".join(fname for fname, _ in modules) + "\n"
    add_entry("lib/modules/load.order", file_mode, load_order.encode("utf-8"))
    for fname, raw in modules:
        add_entry(f"lib/modules/{fname}", file_mode, raw)

    os_label = f"Kiri Linux {os_version} ({arch.name})"
    add_entry("etc/kiri/os-version", file_mode, (os_label + "\n").encode("utf-8"))
    default_cfg = (
        'schema = "kiri.node/v1"\n\n'
        "[node]\n"
        f'hostname = "kiri-{arch.deb_arch}"\n'
        f'image = "{os_label}"\n'
        "rollback_timeout_secs = 90\n\n"
        "[network.interfaces.eth0]\n"
        "dhcp = true\n"
    )
    add_entry("etc/kiri/node.toml", file_mode, default_cfg.encode("utf-8"))
    add_entry("etc/passwd", file_mode, b"root:x:0:0:root:/root:/bin/sh\n")
    add_entry("etc/group", file_mode, b"root:x:0:\n")
    add_entry("etc/hosts", file_mode, f"127.0.0.1 localhost kiri-{arch.deb_arch}\n".encode("utf-8"))

    raw_cpio = bhi.cpio_newc(entries)
    buf = io.BytesIO()
    with gzip.GzipFile(filename="initramfs.cpio", mode="wb", fileobj=buf, compresslevel=6, mtime=0) as gz:
        gz.write(raw_cpio)
    return buf.getvalue()


def build_ab_bundle(
    bhi,
    out_dir: Path,
    bundle_name: str,
    manifest_name: str | None,
    os_version: str,
    arch: ArchSpec,
    vmlinuz: bytes,
    initramfs_gz: bytes,
) -> tuple[Path, Path | None, str]:
    bundle_path = out_dir / bundle_name
    os_version_bytes = f"Kiri Linux {os_version} ({arch.name})\n".encode("utf-8")
    mtime = int(os.environ.get("SOURCE_DATE_EPOCH", time.time()))
    partial = bundle_path.with_name(bundle_path.name + ".partial")
    with partial.open("wb") as raw_out:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_out, compresslevel=6, mtime=mtime) as gz:
            with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tar:
                for fname, payload in (
                    ("vmlinuz", vmlinuz),
                    ("initramfs.cpio.gz", initramfs_gz),
                    ("os-version", os_version_bytes),
                ):
                    info = tarfile.TarInfo(name=fname)
                    info.size = len(payload)
                    info.mode = 0o644
                    info.uid = 0
                    info.gid = 0
                    info.uname = "root"
                    info.gname = "root"
                    info.mtime = mtime
                    tar.addfile(info, io.BytesIO(payload))
    os.replace(partial, bundle_path)

    digest = bhi.sha256_file(bundle_path)
    manifest_path: Path | None = None
    if manifest_name:
        manifest_path = out_dir / manifest_name
        manifest = {
            "image": f"Kiri Linux {os_version}",
            "arch": arch.name,
            "bundle_path": f"/v1/releases/{os_version}/{arch.name}/bundle.tar.gz",
            "sha256": digest,
            "size_bytes": bundle_path.stat().st_size,
        }
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
    return bundle_path, manifest_path, digest


def render_cloud_grub_cfg(arch: ArchSpec, cmdline_extra: str) -> str:
    base = arch.base_cmdline
    extra = cmdline_extra.strip()
    if extra:
        filtered = [t for t in extra.split() if not t.startswith("kiri.slot=")]
        if filtered:
            base = f"{base} {' '.join(filtered)}"
    term_block = (
        "terminal_input console\n"
        "terminal_output console\n"
        if arch.is_arm64
        else (
            "serial --unit=0 --speed=115200\n"
            "terminal_input serial console\n"
            "terminal_output serial console\n"
            "set gfxmode=1280x720x32,1024x768x32,auto\n"
            "set gfxpayload=keep\n"
        )
    )
    return (
        "# Generated by build-arm64-iso.py. Rewritten by kiri-initd on A/B slot switch.\n"
        "set timeout=2\n"
        'set default="0"\n'
        'set fallback="1"\n'
        f"{term_block}\n"
        'menuentry "Kiri Linux slot A (active)" --id kiri-slot-a {\n'
        f"    linux /kiri/slot-a/vmlinuz {base} kiri.slot=a\n"
        "    initrd /kiri/slot-a/initramfs.cpio.gz\n"
        "}\n\n"
        'menuentry "Kiri Linux slot B (fallback)" --id kiri-slot-b {\n'
        f"    linux /kiri/slot-b/vmlinuz {base} kiri.slot=b\n"
        "    initrd /kiri/slot-b/initramfs.cpio.gz\n"
        "}\n\n"
        'menuentry "Install Kiri Linux to Disk (Interactive UI)" --id kiri-install {\n'
        f"    linux /kiri/slot-a/vmlinuz {base} kiri.slot=a kiri.install=1\n"
        "    initrd /kiri/slot-a/initramfs.cpio.gz\n"
        "}\n"
    )


def build_cloud_raw_gz(
    bhi,
    out_dir: Path,
    cloud_raw_name: str,
    size_mib: int,
    cmdline_extra: str,
    os_version: str,
    arch: ArchSpec,
    boot_efi: bytes,
    extra_efi: dict[str, bytes],
    vmlinuz: bytes,
    initramfs_gz: bytes,
    bundle_sha256: str,
) -> Path:
    mkfs = bhi.find_mkfs_ext4()
    layout = bhi.compute_layout(size_mib * bhi.MIB // bhi.SECTOR)
    parts = {p.name: p for p in layout.partitions}

    grub_cfg = render_cloud_grub_cfg(arch, cmdline_extra).encode("utf-8")
    forward_cfg = (
        b"search --no-floppy --set=root --label KIRI_BOOT\n"
        b"configfile ($root)/boot/grub/grub.cfg\n"
    )
    os_label = f"Kiri Linux {os_version} ({arch.name})"
    os_ver_bytes = (os_label + "\n").encode("utf-8")

    esp_files: dict[str, bytes] = {
        f"EFI/BOOT/{arch.efi_boot_name}": boot_efi,
        "EFI/BOOT/grub.cfg": grub_cfg,
        "EFI/debian/grub.cfg": forward_cfg,
        "boot/grub/grub.cfg": grub_cfg,
        "grub/grub.cfg": forward_cfg,
        "boot.json": bhi.render_boot_meta(os_label, bundle_sha256),
        "kiri/slot-a/vmlinuz": vmlinuz,
        "kiri/slot-a/initramfs.cpio.gz": initramfs_gz,
        "kiri/slot-a/os-version": os_ver_bytes,
        "kiri/slot-b/vmlinuz": vmlinuz,
        "kiri/slot-b/initramfs.cpio.gz": initramfs_gz,
        "kiri/slot-b/os-version": os_ver_bytes,
    }
    for rel_path, blob in extra_efi.items():
        esp_files[rel_path] = blob

    gz_path = out_dir / cloud_raw_name
    raw_stem = cloud_raw_name[:-3] if cloud_raw_name.endswith(".gz") else cloud_raw_name + ".raw"

    with tempfile.TemporaryDirectory(prefix=f"kiri-cloud-{arch.name}-") as tmp_str:
        tmp = Path(tmp_str)
        esp_img = tmp / "kiri_boot.fat32"
        bhi.log(f"formatting {parts['KIRI_BOOT'].size_bytes // bhi.MIB} MiB FAT32 KIRI_BOOT ({arch.name})")
        bhi.write_fat32_file(esp_img, parts["KIRI_BOOT"].size_bytes, esp_files, "KIRI_BOOT")

        state_img = tmp / "kiri_state.ext4"
        bhi.log(f"formatting {parts['KIRI_STATE'].size_bytes // bhi.MIB} MiB ext4 KIRI_STATE ({arch.name})")
        bhi.make_ext4(mkfs, state_img, parts["KIRI_STATE"].size_bytes, "KIRI_STATE")

        total = layout.total_sectors
        disk_guid = uuid.uuid4().bytes_le
        entries = bhi.entry_array(layout)
        entries_crc = zlib.crc32(entries)
        primary = bhi.gpt_header(
            my_lba=1,
            alt_lba=total - 1,
            entries_lba=2,
            disk_guid=disk_guid,
            entries_crc=entries_crc,
            layout=layout,
        )
        backup = bhi.gpt_header(
            my_lba=total - 1,
            alt_lba=1,
            entries_lba=total - 1 - bhi.ENTRY_ARRAY_SECTORS,
            disk_guid=disk_guid,
            entries_crc=entries_crc,
            layout=layout,
        )

        raw_path = tmp / raw_stem
        with raw_path.open("wb") as f:
            f.truncate(total * bhi.SECTOR)
            f.seek(0)
            f.write(bhi.protective_mbr(total))
            f.seek(bhi.SECTOR)
            f.write(primary)
            f.seek(2 * bhi.SECTOR)
            f.write(entries)
            bhi.copy_sparse_into(esp_img, f, parts["KIRI_BOOT"].first * bhi.SECTOR)
            bhi.copy_sparse_into(state_img, f, parts["KIRI_STATE"].first * bhi.SECTOR)
            f.seek((total - 1 - bhi.ENTRY_ARRAY_SECTORS) * bhi.SECTOR)
            f.write(entries)
            f.seek((total - 1) * bhi.SECTOR)
            f.write(backup)
            f.flush()
            os.fsync(f.fileno())

        bhi.verify_raw_disk(raw_path, layout)
        bhi.log(f"compressing {raw_path.name} -> {gz_path.name}")
        bhi.compress_gzip_file(raw_path, gz_path)

    return gz_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Build UEFI Secure Boot Kiri Linux ISOs, A/B bundles, and cloud GPT disks (arm64 and amd64).")
    parser.add_argument("--arch", choices=("arm64", "amd64"), default="arm64")
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--cache-dir", type=Path, default=None)
    parser.add_argument("--initd", type=Path, default=None, help="Pre-built static kiri-initd binary path")
    parser.add_argument("--version", default="0.2.0-beta.5", help="OS version string baked into /etc/kiri/os-version")
    parser.add_argument("--iso-name", default=None, help="Override output ISO filename")
    parser.add_argument("--bundle-name", default=None, help="Also emit an A/B OS upgrade bundle tarball with this filename")
    parser.add_argument("--manifest-name", default=None, help="Also emit a release manifest JSON alongside --bundle-name")
    parser.add_argument("--cloud-raw-name", default=None, help="Also emit a pre-partitioned GPT .raw.gz cloud disk image with this filename")
    parser.add_argument("--cloud-size-mib", type=int, default=1536, help="Total virtual disk size in MiB for --cloud-raw-name (default: 1536)")
    parser.add_argument("--build", action="store_true", help="Compile kiri-initd via cargo zigbuild")
    parser.add_argument(
        "--no-vm-runtime",
        action="store_true",
        help="Omit QEMU/KVM, qemu-img, and UEFI firmware from the initramfs (default: bundled)",
    )
    parser.add_argument(
        "--with-gpu-drivers",
        action="store_true",
        help="Also bundle open GPU firmware and kernel module autoload hooks",
    )
    parser.add_argument("--cmdline-extra", default="")
    args = parser.parse_args()

    arch = ARCH_SPECS[args.arch]
    bhi = load_base()
    t0 = time.time()
    out_dir = (args.out or (REPO_ROOT / "dist" / arch.out_subdir)).resolve()
    cache_dir = (args.cache_dir or (REPO_ROOT / "dist" / arch.cache_subdir)).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    cache_dir.mkdir(parents=True, exist_ok=True)

    if args.initd is not None:
        initd_path = args.initd.resolve()
        if not initd_path.is_file():
            raise bhi.BuildError(f"missing --initd binary: {initd_path}")
    else:
        initd_path = build_initd(bhi, arch, args.build)
    index = fetch_alpine_index(bhi, cache_dir, arch)
    boot_efi, extra_efi, vmlinuz, modules = ensure_secure_boot_chain(bhi, cache_dir, arch)
    initramfs_gz = build_initramfs_gz(
        bhi,
        cache_dir,
        arch,
        index,
        initd_path.read_bytes(),
        modules,
        os_version=args.version,
        with_vm_runtime=not args.no_vm_runtime,
        with_gpu_drivers=args.with_gpu_drivers,
    )

    iso_path = bhi.build_iso_image(
        out_dir=out_dir,
        cmdline_extra=args.cmdline_extra,
        grub_efi=boot_efi,
        vmlinuz=vmlinuz,
        initramfs_gz=initramfs_gz,
        efi_name=arch.efi_boot_name,
        iso_name=args.iso_name or arch.iso_name,
        base_cmdline=arch.base_cmdline,
        arm64=arch.is_arm64,
        extra_efi_files=extra_efi,
    )
    bundle_sha256 = bhi.sha256_file(iso_path)
    if args.bundle_name:
        bundle_path, manifest_path, bundle_sha256 = build_ab_bundle(
            bhi=bhi,
            out_dir=out_dir,
            bundle_name=args.bundle_name,
            manifest_name=args.manifest_name,
            os_version=args.version,
            arch=arch,
            vmlinuz=vmlinuz,
            initramfs_gz=initramfs_gz,
        )
        bhi.log(
            f"Built {arch.name} A/B bundle: {bundle_path} "
            f"({bundle_path.stat().st_size:,} B, sha256={bundle_sha256})"
        )
        if manifest_path:
            bhi.log(f"Wrote release manifest: {manifest_path}")

    if args.cloud_raw_name:
        gz_path = build_cloud_raw_gz(
            bhi=bhi,
            out_dir=out_dir,
            cloud_raw_name=args.cloud_raw_name,
            size_mib=args.cloud_size_mib,
            cmdline_extra=args.cmdline_extra,
            os_version=args.version,
            arch=arch,
            boot_efi=boot_efi,
            extra_efi=extra_efi,
            vmlinuz=vmlinuz,
            initramfs_gz=initramfs_gz,
            bundle_sha256=bundle_sha256,
        )
        bhi.log(
            f"Built {arch.name} cloud GPT raw.gz: {gz_path} "
            f"({gz_path.stat().st_size:,} B, sha256={bhi.sha256_file(gz_path)})"
        )

    dt = time.time() - t0
    bhi.log(
        f"Built {arch.name} UEFI Secure Boot ISO in {dt:.1f}s: {iso_path} "
        f"({iso_path.stat().st_size:,} B, sha256={bhi.sha256_file(iso_path)})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
