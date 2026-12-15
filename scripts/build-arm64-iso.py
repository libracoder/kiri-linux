#!/usr/bin/env python3
"""Build a bootable Apple Silicon / ARM64 UEFI Kiri Linux ISO (`kiri-linux-aarch64.iso`).

Designed for native-speed booting on Apple Silicon Macs (VirtualBox 7.1+ ARM64, UTM,
VMware Fusion, Parallels, QEMU HVF) as well as ARM64 servers (AWS Graviton, Hetzner CAX,
Ampere, Raspberry Pi UEFI).

Produces inside `--out <dir>` (default `dist/arm64/`):
  - `kiri-linux-aarch64.iso` (bootable UEFI El Torito + Rock Ridge ISO with BOOTAA64.EFI)
"""

from __future__ import annotations

import argparse
import base64
import gzip
import importlib.util
import io
import lzma
import os
import stat
import subprocess
import sys
import tarfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BASE_SCRIPT = REPO_ROOT / "scripts" / "build-hetzner-image.py"
DEFAULT_OUT = REPO_ROOT / "dist" / "arm64"
DEFAULT_CACHE = REPO_ROOT / "dist" / "aarch64-cache"
ARM64_TARGET = "aarch64-unknown-linux-musl"

ALPINE_ARM64_INDEX = "https://dl-cdn.alpinelinux.org/alpine/v3.21/main/aarch64/APKINDEX.tar.gz"
ALPINE_ARM64_BASE = "https://dl-cdn.alpinelinux.org/alpine/v3.21/main/aarch64/"
DEBIAN_MIRROR_BASE = "https://deb.debian.org/debian/"
DEBIAN_ARM64_PACKAGES = "https://deb.debian.org/debian/dists/bookworm/main/binary-arm64/Packages.gz"

ARM64_MODULES = [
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
    "loop",
    # Networking (VirtIO + Intel e1000/e1000e for VirtualBox / UTM / Fusion)
    "failover",
    "net_failover",
    "virtio_net",
    "e1000",
    "e1000e",
    # Display / Framebuffer for /dev/fb0 graphical installer & DCUI
    "simpledrm",
    "virtio-gpu",
    "bochs",
    "ramfb",
    # Input (VirtIO tablet/kbd, PS/2, USB HID for mouse & keyboard)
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
    "nls_ucs2_utils",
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
]


def load_base():
    spec = importlib.util.spec_from_file_location("kiri_hetzner_base", BASE_SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"failed to load {BASE_SCRIPT}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def build_arm64_initd(bhi, force_build: bool) -> Path:
    initd = REPO_ROOT / "target" / ARM64_TARGET / "release" / "kiri-initd"
    if force_build or not initd.is_file():
        bhi.log(f"building kiri-initd for {ARM64_TARGET} via cargo zigbuild")
        res = subprocess.run(
            ["cargo", "zigbuild", "--release", "--target", ARM64_TARGET, "-p", "kiri-initd"],
            cwd=REPO_ROOT,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            raise bhi.BuildError(f"cargo zigbuild for {ARM64_TARGET} failed (rc={res.returncode})")
    if not initd.is_file():
        raise bhi.BuildError(f"missing compiled binary: {initd}")
    return initd


def fetch_arm64_alpine_index(bhi, cache: Path) -> dict:
    idx_path = bhi.fetch(ALPINE_ARM64_INDEX, cache / "alpine" / "APKINDEX.tar.gz")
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
        raise bhi.BuildError("APKINDEX missing in aarch64 APKINDEX.tar.gz")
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


def fetch_arm64_apk(bhi, cache: Path, index: dict, pkg_name: str) -> Path:
    rec = index.get(pkg_name)
    if rec is None:
        raise bhi.BuildError(f"Alpine aarch64 package {pkg_name!r} not found")
    url = f"{ALPINE_ARM64_BASE}{rec.filename}"
    return bhi.fetch(url, cache / "alpine" / rec.filename)


def _parse_deb_stanzas(bhi, cache: Path) -> dict[str, dict[str, str]]:
    pkgs_gz = bhi.fetch(DEBIAN_ARM64_PACKAGES, cache / "grub" / "Packages-arm64.gz")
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


def _fetch_deb(bhi, cache: Path, pkgs: dict[str, dict[str, str]], pkg_name: str, sub: str = "secureboot") -> Path:
    st = pkgs.get(pkg_name)
    if not st or "Filename" not in st:
        raise bhi.BuildError(f"Debian arm64 package {pkg_name!r} not found in Packages-arm64.gz")
    dest = cache / sub / Path(st["Filename"]).name
    return bhi.fetch(DEBIAN_MIRROR_BASE + st["Filename"], dest, expected_sha256=st.get("SHA256"))


def _extract_deb_files(bhi, deb_path: Path, predicate) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    for name, payload in bhi.parse_ar_members(deb_path.read_bytes()):
        if not name.startswith("data.tar"):
            continue
        if name.endswith(".xz"):
            tar_raw = lzma.decompress(payload)
        elif name.endswith(".gz"):
            tar_raw = gzip.decompress(payload)
        else:
            tar_raw = payload
        with tarfile.open(fileobj=io.BytesIO(tar_raw), mode="r:") as tar:
            for info in tar.getmembers():
                norm = bhi.normalize_member(info.name)
                if info.isfile() and predicate(norm):
                    f = tar.extractfile(info)
                    if f is not None:
                        out[norm] = f.read()
    return out


def ensure_arm64_secure_boot_chain(bhi, cache: Path) -> tuple[bytes, dict[str, bytes], bytes, list[tuple[str, bytes]]]:
    """Fetches Microsoft-signed shim + Debian-signed GRUB + Debian-signed arm64 kernel & signed .ko modules."""
    sb_dir = cache / "secureboot"
    sb_dir.mkdir(parents=True, exist_ok=True)
    shim_p = sb_dir / "BOOTAA64.EFI"
    grub_p = sb_dir / "grubaa64.efi"
    mm_p = sb_dir / "mmaa64.efi"
    kdir = sb_dir / "kernel"
    ko_dir = kdir / "ko"
    vmlinuz_p = kdir / "vmlinuz"
    dep_p = kdir / "modules.dep"
    builtin_p = kdir / "modules.builtin"
    ver_p = kdir / "version"

    pkgs = None
    if not (shim_p.is_file() and grub_p.is_file() and mm_p.is_file()):
        pkgs = _parse_deb_stanzas(bhi, cache)
        shim_deb = _fetch_deb(bhi, cache, pkgs, "shim-signed")
        grub_deb = _fetch_deb(bhi, cache, pkgs, "grub-efi-arm64-signed")
        mm_deb = _fetch_deb(bhi, cache, pkgs, "shim-helpers-arm64-signed")

        shim_files = _extract_deb_files(bhi, shim_deb, lambda n: n.endswith("shimaa64.efi.signed"))
        grub_files = _extract_deb_files(bhi, grub_deb, lambda n: n.endswith("grubaa64.efi.signed"))
        mm_files = _extract_deb_files(bhi, mm_deb, lambda n: n.endswith("mmaa64.efi.signed"))
        if not shim_files or not grub_files or not mm_files:
            raise bhi.BuildError("missing signed shim/grub/mm binaries in Debian Secure Boot packages")
        shim_p.write_bytes(next(iter(shim_files.values())))
        grub_p.write_bytes(next(iter(grub_files.values())))
        mm_p.write_bytes(next(iter(mm_files.values())))
        bhi.log(
            f"Secure Boot EFI chain cached: shim ({shim_p.stat().st_size:,} B) + "
            f"grubaa64 ({grub_p.stat().st_size:,} B) + mmaa64 ({mm_p.stat().st_size:,} B)"
        )

    if not (vmlinuz_p.is_file() and dep_p.is_file() and builtin_p.is_file()):
        if pkgs is None:
            pkgs = _parse_deb_stanzas(bhi, cache)
        meta = pkgs.get("linux-image-arm64")
        if not meta or "Depends" not in meta:
            raise bhi.BuildError("linux-image-arm64 missing from Debian arm64 Packages.gz")
        concrete = meta["Depends"].split(",")[0].split("(")[0].strip()
        bhi.log(f"fetching Debian Secure Boot signed kernel package {concrete}")
        kdeb = _fetch_deb(bhi, cache, pkgs, concrete)
        kdir.mkdir(parents=True, exist_ok=True)
        ko_dir.mkdir(parents=True, exist_ok=True)

        # Single streaming pass over data.tar.xz: read vmlinuz, modules.builtin, and all .ko blobs
        # so we can derive exact dependencies from ELF `.modinfo` (`depends=a,b`) without depmod.
        vmlinuz_bytes = None
        builtin_bytes = b""
        all_ko: dict[str, tuple[str, bytes]] = {}
        for name, payload in bhi.parse_ar_members(kdeb.read_bytes()):
            if not name.startswith("data.tar"):
                continue
            tar_raw = lzma.decompress(payload) if name.endswith(".xz") else (gzip.decompress(payload) if name.endswith(".gz") else payload)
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
                            key = bhi.module_key(norm)
                            all_ko[key] = (Path(norm).name, f.read())
        if not vmlinuz_bytes:
            raise bhi.BuildError(f"{concrete} missing boot/vmlinuz-*")

        import re as _re
        builtin = {bhi.module_key(l.strip()) for l in builtin_bytes.decode("utf-8", errors="replace").splitlines() if l.strip()}
        dep_lines: list[str] = []
        queue = [bhi.module_key(m) for m in ARM64_MODULES]
        visited: set[str] = set()
        while queue:
            k = queue.pop(0)
            if k in visited or k in builtin or k not in all_ko:
                continue
            visited.add(k)
            fname, raw = all_ko[k]
            (ko_dir / fname).write_bytes(raw)
            m = _re.search(rb"\x00depends=([^\x00]*)\x00", raw)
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
    else:
        concrete = ver_p.read_text().strip() if ver_p.is_file() else "linux-image-arm64"

    files, deps = bhi.parse_modules_dep(dep_p.read_text())
    builtin = {bhi.module_key(l.strip()) for l in builtin_p.read_text().splitlines() if l.strip()}
    order, missing, built_in = bhi.resolve_modules(ARM64_MODULES, files, deps, builtin)
    modules = [(files[k], (ko_dir / files[k]).read_bytes()) for k in order if (ko_dir / files[k]).is_file()]
    bhi.log(
        f"Secure Boot kernel ({concrete}): {len(modules)} signed .ko modules resolved, "
        f"{len(built_in)} built-in, skipped={missing}"
    )
    return (
        shim_p.read_bytes(),
        {
            "EFI/BOOT/grubaa64.efi": grub_p.read_bytes(),
            "EFI/BOOT/mmaa64.efi": mm_p.read_bytes(),
        },
        vmlinuz_p.read_bytes(),
        modules,
    )


def ensure_arm64_grub_efi(bhi, cache: Path) -> bytes:
    efi_dest = cache / "grub" / "BOOTAA64.EFI"
    if efi_dest.is_file() and efi_dest.stat().st_size > 0:
        raw = efi_dest.read_bytes()
        if raw[:2] == b"MZ":
            return raw
        efi_dest.unlink(missing_ok=True)

    deb_dest = cache / "grub" / "grub-efi-arm64-bin.deb"
    if not deb_dest.is_file():
        bhi.log("resolving Debian Bookworm grub-efi-arm64-bin package")
        pkgs_gz = bhi.fetch(DEBIAN_ARM64_PACKAGES, cache / "grub" / "Packages-arm64.gz")
        pkgs_txt = gzip.decompress(pkgs_gz.read_bytes()).decode("utf-8", errors="replace")
        rel_path = None
        rel_sha = None
        for stanza in pkgs_txt.split("\n\n"):
            if stanza.startswith("Package: grub-efi-arm64-bin\n"):
                for line in stanza.splitlines():
                    if line.startswith("Filename:"):
                        rel_path = line.split(":", 1)[1].strip()
                    elif line.startswith("SHA256:"):
                        rel_sha = line.split(":", 1)[1].strip()
                break
        if not rel_path or not rel_sha:
            raise bhi.BuildError("could not locate grub-efi-arm64-bin in Debian arm64 Packages.gz")
        bhi.fetch(DEBIAN_MIRROR_BASE + rel_path, deb_dest, expected_sha256=rel_sha)

    efi_bytes = None
    for name, payload in bhi.parse_ar_members(deb_dest.read_bytes()):
        if not name.startswith("data.tar"):
            continue
        if name.endswith(".xz"):
            tar_raw = lzma.decompress(payload)
        elif name.endswith(".gz"):
            tar_raw = gzip.decompress(payload)
        else:
            tar_raw = payload
        with tarfile.open(fileobj=io.BytesIO(tar_raw), mode="r:") as tar:
            for info in tar.getmembers():
                norm = bhi.normalize_member(info.name)
                if info.isfile() and norm.endswith("grubaa64.efi"):
                    f = tar.extractfile(info)
                    if f is not None:
                        efi_bytes = f.read()
                        break
        if efi_bytes:
            break
    if not efi_bytes or efi_bytes[:2] != b"MZ":
        raise bhi.BuildError("failed to extract monolithic grubaa64.efi from grub-efi-arm64-bin.deb")
    efi_dest.parent.mkdir(parents=True, exist_ok=True)
    efi_dest.write_bytes(efi_bytes)
    bhi.log(f"GRUB ARM64 UEFI BOOTAA64.EFI cached ({len(efi_bytes):,} bytes)")
    return efi_bytes


def load_arm64_kernel(bhi, cache: Path, index: dict):
    rec = index.get("linux-lts")
    if rec is None:
        raise bhi.BuildError("linux-lts missing from Alpine aarch64 APKINDEX")
    apk = fetch_arm64_apk(bhi, cache, index, "linux-lts")
    kdir = cache / "kernel"
    ko_dir = kdir / "ko"
    ko_dir.mkdir(parents=True, exist_ok=True)
    vmlinuz_path = kdir / "vmlinuz-lts"
    dep_path = kdir / "modules.dep"
    builtin_path = kdir / "modules.builtin"
    ver_stamp = kdir / "linux-lts.version"

    if (
        not vmlinuz_path.is_file()
        or not dep_path.is_file()
        or (ver_stamp.is_file() and ver_stamp.read_text().strip() != rec.version)
    ):
        bhi.log(f"extracting aarch64 vmlinuz-lts and module index from linux-lts {rec.version}")
        found = bhi.extract_from_apk(
            apk,
            lambda n, info: info.isfile()
            and (
                n == "boot/vmlinuz-lts"
                or n.endswith("/modules.dep")
                or n.endswith("/modules.builtin")
            ),
        )
        vmlinuz_path.write_bytes(found["boot/vmlinuz-lts"][1])
        dep_entry = next(v[1] for k, v in found.items() if k.endswith("/modules.dep"))
        builtin_entry = next((v[1] for k, v in found.items() if k.endswith("/modules.builtin")), b"")
        dep_path.write_bytes(dep_entry)
        builtin_path.write_bytes(builtin_entry)
        ver_stamp.write_text(rec.version + "\n")

    files, deps = bhi.parse_modules_dep(dep_path.read_text())
    builtin = {bhi.module_key(l.strip()) for l in builtin_path.read_text().splitlines() if l.strip()}
    order, missing, built_in = bhi.resolve_modules(ARM64_MODULES, files, deps, builtin)
    needed = {k for k in order if not (ko_dir / files[k]).is_file()}
    if needed:
        bhi.log(f"extracting {len(needed)} aarch64 kernel modules from linux-lts {rec.version}")
        extracted = bhi.extract_from_apk(
            apk,
            lambda n, info: info.isfile()
            and n.startswith("lib/modules/")
            and bhi.module_key(n) in needed
            and n.rsplit("/", 1)[-1].endswith((".ko", ".ko.gz", ".ko.xz", ".ko.zst")),
        )
        for name, (_info, raw) in extracted.items():
            key = bhi.module_key(name)
            plain = bhi.decompress_ko(name, raw)
            (ko_dir / files[key]).write_bytes(plain)

    modules = [(files[k], (ko_dir / files[k]).read_bytes()) for k in order]
    bhi.log(
        f"aarch64 kernel: Alpine linux-lts {rec.version}, {len(modules)} modules resolved, "
        f"{len(built_in)} built-in, skipped={missing}"
    )
    return vmlinuz_path.read_bytes(), modules


def build_arm64_initramfs_gz(bhi, cache: Path, index: dict, initd_bytes: bytes, modules: list[tuple[str, bytes]]) -> bytes:
    bb_apk = fetch_arm64_apk(bhi, cache, index, "busybox-static")
    bb_found = bhi.extract_from_apk(bb_apk, lambda n, info: info.isfile() and n.endswith("busybox.static"))
    bb_bytes = next(iter(bb_found.values()))[1]

    # Collect mkfs.ext4 / mkfs.vfat + musl dynamic linker & libs for live ISO disk installation
    tool_files: dict[str, tuple[int, bytes]] = {}
    tool_links: dict[str, str] = {}
    for pkg in ("musl", "libeconf", "libblkid", "libuuid", "libcom_err", "e2fsprogs-libs", "e2fsprogs", "dosfstools"):
        if pkg not in index:
            continue
        apk = fetch_arm64_apk(bhi, cache, index, pkg)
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
                        or norm in ("etc/mke2fs.conf", "sbin/mkfs.ext4", "usr/sbin/mkfs.ext4", "sbin/mke2fs", "usr/sbin/mke2fs", "sbin/mkfs.vfat", "usr/sbin/mkfs.vfat", "sbin/mkfs.fat", "usr/sbin/mkfs.fat")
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

    for d in (
        "bin", "sbin", "usr", "usr/bin", "usr/sbin", "usr/lib", "lib", "lib/modules",
        "etc", "etc/kiri", "dev", "proc", "sys", "run", "tmp", "var", "var/lib",
        "var/lib/kiri", "boot", "boot/kiri", "mnt", "root",
    ):
        add_entry(d, dir_mode)

    add_entry("init", exec_mode, initd_bytes)
    add_entry("sbin/kiri-initd", exec_mode, initd_bytes)
    add_entry("bin/busybox", exec_mode, bb_bytes)
    for app in ("sh", "ash", "cat", "cp", "dd", "df", "dmesg", "echo", "grep", "ls", "mkdir", "mount", "mv", "ping", "ps", "rm", "sleep", "sync", "umount", "uname"):
        add_entry(f"bin/{app}", link_mode, b"busybox")
    for app in ("blkid", "ip", "poweroff", "reboot", "sysctl"):
        add_entry(f"sbin/{app}", link_mode, b"../bin/busybox")

    for path, (mode, data) in sorted(tool_files.items()):
        add_entry(path, stat.S_IFREG | (mode or 0o755), data)
    for path, target in sorted(tool_links.items()):
        add_entry(path, link_mode, target.encode("utf-8"))

    # Ensure /sbin/mkfs.fat, /sbin/mkfs.vfat, and /sbin/mkfs.ext4 resolve cleanly
    if "usr/sbin/mkfs.fat" in tool_files or "usr/sbin/mkfs.fat" in tool_links:
        add_entry("sbin/mkfs.fat", link_mode, b"../usr/sbin/mkfs.fat")
    if "usr/sbin/mkfs.vfat" in tool_files or "usr/sbin/mkfs.vfat" in tool_links:
        add_entry("sbin/mkfs.vfat", link_mode, b"../usr/sbin/mkfs.vfat")
    if "usr/sbin/mkfs.ext4" in tool_files or "usr/sbin/mkfs.ext4" in tool_links:
        add_entry("sbin/mkfs.ext4", link_mode, b"../usr/sbin/mkfs.ext4")

    # Kernel modules & load.order
    load_order = "\n".join(fname for fname, _ in modules) + "\n"
    add_entry("lib/modules/load.order", file_mode, load_order.encode("utf-8"))
    for fname, raw in modules:
        add_entry(f"lib/modules/{fname}", file_mode, raw)

    # Default node.toml + os-version
    add_entry("etc/kiri/os-version", file_mode, b"Kiri Linux 0.2.0 (aarch64)\n")
    default_cfg = (
        'schema = "kiri.node/v1"\n\n'
        "[node]\n"
        'hostname = "kiri-arm64"\n'
        'image = "Kiri Linux 0.2.0 (aarch64)"\n'
        "rollback_timeout_secs = 90\n\n"
        "[network.interfaces.eth0]\n"
        "dhcp = true\n"
    )
    add_entry("etc/kiri/node.toml", file_mode, default_cfg.encode("utf-8"))
    add_entry("etc/passwd", file_mode, b"root:x:0:0:root:/root:/bin/sh\n")
    add_entry("etc/group", file_mode, b"root:x:0:\n")
    add_entry("etc/hosts", file_mode, b"127.0.0.1 localhost kiri-arm64\n")

    raw_cpio = bhi.cpio_newc(entries)
    buf = io.BytesIO()
    with gzip.GzipFile(filename="initramfs.cpio", mode="wb", fileobj=buf, compresslevel=6, mtime=0) as gz:
        gz.write(raw_cpio)
    return buf.getvalue()


def main() -> int:
    parser = argparse.ArgumentParser(description="Build bootable ARM64 / Apple Silicon UEFI Kiri Linux ISO.")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE)
    parser.add_argument("--build", action="store_true", help="Compile kiri-initd for aarch64-unknown-linux-musl")
    parser.add_argument("--no-secure-boot", action="store_true", help="Use unsigned Alpine kernel + GRUB instead of Microsoft/Debian Secure Boot chain")
    parser.add_argument("--cmdline-extra", default="")
    args = parser.parse_args()

    bhi = load_base()
    t0 = time.time()
    out_dir = args.out.resolve()
    cache_dir = args.cache_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    cache_dir.mkdir(parents=True, exist_ok=True)

    initd_path = build_arm64_initd(bhi, args.build)
    index = fetch_arm64_alpine_index(bhi, cache_dir)
    if args.no_secure_boot:
        vmlinuz, modules = load_arm64_kernel(bhi, cache_dir, index)
        boot_efi = ensure_arm64_grub_efi(bhi, cache_dir)
        extra_efi: dict[str, bytes] | None = None
    else:
        boot_efi, extra_efi, vmlinuz, modules = ensure_arm64_secure_boot_chain(bhi, cache_dir)
    initramfs_gz = build_arm64_initramfs_gz(bhi, cache_dir, index, initd_path.read_bytes(), modules)

    iso_path = bhi.build_iso_image(
        out_dir=out_dir,
        cmdline_extra=args.cmdline_extra,
        grub_efi=boot_efi,
        vmlinuz=vmlinuz,
        initramfs_gz=initramfs_gz,
        efi_name="BOOTAA64.EFI",
        iso_name="kiri-linux-aarch64.iso",
        base_cmdline="rdinit=/init console=ttyAMA0,115200 console=tty0 net.ifnames=0",
        arm64=True,
        extra_efi_files=extra_efi,
    )
    dt = time.time() - t0
    mode = "unsigned" if args.no_secure_boot else "UEFI Secure Boot (shim + signed GRUB + signed kernel)"
    bhi.log(
        f"Built Apple Silicon / ARM64 {mode} ISO in {dt:.1f}s: {iso_path} "
        f"({iso_path.stat().st_size:,} B, sha256={bhi.sha256_file(iso_path)})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
