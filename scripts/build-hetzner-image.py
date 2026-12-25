#!/usr/bin/env python3
"""Build real bootable x86_64 Kiri Linux Hetzner Cloud artifacts and A/B release bundles.

Produces inside `--out <dir>` (default `dist/hetzner/`):
  - `releases/0.2.0/x86_64/bundle.tar.gz` + `manifest.json`
  - `releases/0.2.1/x86_64/bundle.tar.gz` + `manifest.json`
  - `kiri-linux-hetzner-x86_64.raw` (hybrid BIOS_BOOT + FAT32 KIRI_BOOT ESP + ext4 KIRI_STATE)
  - `kiri-linux-hetzner-x86_64.raw.gz` (compressed raw disk image)

Uses only the Python 3 standard library plus `mkfs.ext4` (PATH or Homebrew `e2fsprogs`) for
formatting the `KIRI_STATE` ext4 partition, and `cargo zigbuild` when `--build` is passed.
All external downloads (Alpine 3.21 `linux-lts`, `busybox-static`, `curl-static`, `iptables`,
official `k3s` x86_64 `v1.31.4+k3s1`, official `containernetworking/plugins` `v1.5.1`, and
monolithic GRUB2 `BOOTX64.EFI`) are integrity-checked and cached under `dist/x86_64-cache/`.
"""

from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import io
import json
import lzma
import math
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import uuid
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterator

# ---------------------------------------------------------------- constants

SECTOR = 512
MIB = 1024 * 1024
ALIGN_SECTORS = MIB // SECTOR
ENTRY_COUNT = 128
ENTRY_SIZE = 128
ENTRY_ARRAY_BYTES = ENTRY_COUNT * ENTRY_SIZE
ENTRY_ARRAY_SECTORS = ENTRY_ARRAY_BYTES // SECTOR
FIRST_USABLE_LBA = 2 + ENTRY_ARRAY_SECTORS
GPT_REVISION = 0x00010000
GPT_HEADER_SIZE = 92
GPT_HEADER_FMT = "<8sIIIIQQQQ16sQIII"
GPT_SIGNATURE = b"EFI PART"
MBR_SIGNATURE = b"\x55\xaa"
PROTECTIVE_MBR_TYPE = 0xEE

BIOS_BOOT_TYPE = uuid.UUID("21686148-6449-6E6F-744E-656564454649")
EFI_SYSTEM_TYPE = uuid.UUID("C12A7328-F81F-11D2-BA4B-00A0C93EB93B")
LINUX_DATA_TYPE = uuid.UUID("0FC63DAF-8483-4772-8E79-3D69D8477DE4")

EXT4_MAGIC = 0xEF53
EXT4_LABEL_OFFSET = 120
EXT4_MAGIC_OFFSET = 56
MIN_FAT32_CLUSTERS = 65525
SHORT_CHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'()-@^_`{}~")

BIOS_BOOT_MIB = 1
KIRI_BOOT_MIB = 1024
DEFAULT_DISK_MIB = 2560

MKFS_FALLBACK = "/opt/homebrew/opt/e2fsprogs/sbin/mkfs.ext4"

REPO_ROOT = Path(__file__).resolve().parent.parent
KIRI_REPO = REPO_ROOT.parent / "kiri"
DEFAULT_OUT = REPO_ROOT / "dist" / "hetzner"
DEFAULT_CACHE = REPO_ROOT / "dist" / "x86_64-cache"
MUSL_TARGET = "x86_64-unknown-linux-musl"

DEFAULT_K3S_VERSION = "v1.31.4+k3s1"
DEFAULT_CNI_VERSION = "v1.5.1"
OS_VERSIONS = ("0.2.0", "0.2.1")

ALPINE_BASE = "https://dl-cdn.alpinelinux.org/alpine/v3.21"
KVM_MODULES_COMMON = ["kvm", "vhost_net", "vfio", "vfio_iommu_type1", "vfio_pci"]
KVM_MODULES_X86 = ["kvm_intel", "kvm_amd"]
GPU_MODULES = ["nouveau", "amdgpu", "i915", "xe"]
GPU_FIRMWARE = ["linux-firmware-nvidia", "linux-firmware-amdgpu", "linux-firmware-i915", "linux-firmware-xe"]

DEBIAN_MIRROR_BASE = "https://deb.debian.org/debian/"
DEBIAN_PACKAGES_URL = "https://deb.debian.org/debian/dists/bookworm/main/binary-amd64/Packages.gz"
PINNED_GRUB_DEB_PATH = "pool/main/g/grub2/grub-efi-amd64-bin_2.06-13+deb12u2_amd64.deb"
PINNED_GRUB_DEB_SHA256 = "c04786d9f64fbf7cd181013266a8af52b463599cc54189915d03f1459e743135"

USER_AGENT = "kiri-hetzner-build/1.0"

CNI_PLUGINS = ("bridge", "loopback", "host-local", "portmap", "firewall", "tuning")

HETZNER_MODULES = [
    # Storage & VirtIO (Hetzner cx22/cx32 virtio_scsi /dev/sda + virtio_blk + NVMe/SATA)
    "scsi_mod",
    "sd_mod",
    "virtio_mod",
    "virtio",
    "virtio_ring",
    "virtio_pci",
    "virtio_pci_modern_dev",
    "virtio_pci_legacy_dev",
    "virtio_scsi",
    "virtio_blk",
    "nvme-core",
    "nvme",
    "libahci",
    "ahci",
    "ata_piix",
    "sr_mod",
    "isofs",
    "loop",
    # Network (VirtIO NIC + Intel e1000/e1000e for VirtualBox & bare metal)
    "failover",
    "net_failover",
    "virtio_net",
    "e1000",
    "e1000e",
    # Framebuffer / DRM display drivers for /dev/fb0 graphical installer & DCUI
    "simpledrm",
    "vboxvideo",
    "bochs",
    "virtio-gpu",
    "vmwgfx",
    # Mouse & USB/HID input for /dev/input/mice in VirtualBox, QEMU & bare metal
    "psmouse",
    "mousedev",
    "evdev",
    "hid-generic",
    "usbhid",
    "xhci-pci",
    "ehci-pci",
    "ohci-pci",
    # Filesystems (FAT32 KIRI_BOOT, ext4 KIRI_STATE, container overlayfs)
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
    # WireGuard mesh & Crypto
    "udp_tunnel",
    "ip6_udp_tunnel",
    "libcurve25519-generic",
    "chacha-x86_64",
    "poly1305-x86_64",
    "libchacha20poly1305",
    "wireguard",
    # Kubernetes / Flannel / CNI networking
    "vxlan",
    "llc",
    "stp",
    "bridge",
    "br_netfilter",
    "veth",
    "tun",
    # Netfilter / iptables / nftables / ipset for kube-proxy, Flannel & CNI portmap/firewall
    "nfnetlink",
    "nf_tables",
    "nft_compat",
    "nf_defrag_ipv4",
    "nf_defrag_ipv6",
    "nf_conntrack",
    "nf_nat",
    "x_tables",
    "ip_tables",
    "ip6_tables",
    "iptable_filter",
    "iptable_nat",
    "iptable_mangle",
    "iptable_raw",
    "ip6table_filter",
    "ip6table_nat",
    "ip6table_mangle",
    "ip_set",
    "ip_set_hash_ip",
    "ip_set_hash_net",
    "xt_MASQUERADE",
    "xt_REDIRECT",
    "xt_conntrack",
    "xt_comment",
    "xt_mark",
    "xt_addrtype",
    "xt_tcpudp",
    "xt_multiport",
    "xt_statistic",
    "xt_nat",
    "xt_set",
    "xt_limit",
    "xt_owner",
    "xt_recent",
    "xt_rpfilter",
    "xt_physdev",
    # Device-mapper / LUKS / dm-verity
    "dm-mod",
    "dm-crypt",
    "dm-verity",
]

BUSYBOX_BIN_APPLETS = (
    "sh",
    "ash",
    "cat",
    "chmod",
    "chown",
    "cp",
    "date",
    "dd",
    "df",
    "dmesg",
    "echo",
    "egrep",
    "false",
    "fgrep",
    "grep",
    "gunzip",
    "gzip",
    "hostname",
    "kill",
    "ln",
    "ls",
    "mkdir",
    "mknod",
    "mktemp",
    "mount",
    "mv",
    "netstat",
    "pidof",
    "ping",
    "ps",
    "pwd",
    "rm",
    "rmdir",
    "sed",
    "sleep",
    "stat",
    "sync",
    "tar",
    "touch",
    "true",
    "umount",
    "uname",
    "zcat",
)

BUSYBOX_SBIN_APPLETS = (
    "blkid",
    "ip",
    "losetup",
    "poweroff",
    "reboot",
    "route",
    "swapoff",
    "sysctl",
)

BUSYBOX_USR_BIN_APPLETS = (
    "[",
    "awk",
    "basename",
    "cut",
    "dirname",
    "du",
    "env",
    "expr",
    "find",
    "free",
    "head",
    "id",
    "install",
    "nc",
    "nohup",
    "nsenter",
    "pkill",
    "printf",
    "readlink",
    "realpath",
    "seq",
    "setsid",
    "sha256sum",
    "sort",
    "tail",
    "tee",
    "test",
    "tr",
    "uniq",
    " uptime".strip(),
    "wc",
    "wget",
    "which",
    "xargs",
)

BUSYBOX_USR_SBIN_APPLETS = ("chroot",)

STANDALONE_CNI_CONFLIST = """{
  "cniVersion": "1.0.0",
  "name": "kiri-standalone-bridge",
  "plugins": [
    {
      "type": "bridge",
      "bridge": "cni0",
      "isGateway": true,
      "ipMasq": true,
      "hairpinMode": true,
      "ipam": {
        "type": "host-local",
        "ranges": [[{"subnet": "10.88.0.0/16"}]],
        "routes": [{"dst": "0.0.0.0/0"}]
      }
    },
    {"type": "portmap", "capabilities": {"portMappings": true}},
    {"type": "loopback"}
  ]
}
"""

DEFAULT_BASE_CMDLINE = "rdinit=/init console=ttyS0,115200 console=tty0 net.ifnames=0"


class BuildError(Exception):
    """Build or verification failure."""


def log(msg: str) -> None:
    print(msg, flush=True)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------- HTTP downloads & APK helpers


def fetch(url: str, dest: Path, expected_sha256: str | None = None) -> Path:
    if dest.is_file() and dest.stat().st_size > 0:
        if expected_sha256 is None or sha256_file(dest) == expected_sha256.lower():
            return dest
        dest.unlink(missing_ok=True)
    dest.parent.mkdir(parents=True, exist_ok=True)
    partial = dest.with_name(dest.name + ".partial")
    log(f"downloading {url}")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=180) as resp, partial.open("wb") as out:
            shutil.copyfileobj(resp, out, length=1 << 20)
    except OSError as err:
        partial.unlink(missing_ok=True)
        raise BuildError(f"failed to download {url}: {err}") from err
    if expected_sha256 is not None:
        actual = sha256_file(partial)
        if actual != expected_sha256.lower():
            partial.unlink(missing_ok=True)
            raise BuildError(
                f"SHA-256 mismatch for {url}: expected {expected_sha256.lower()}, got {actual}"
            )
    os.replace(partial, dest)
    return dest


def gzip_members(path: Path) -> Iterator[io.BufferedRandom]:
    chunk_size = 1 << 20
    with path.open("rb") as src:
        data = src.read(chunk_size)
        while data:
            decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
            out = tempfile.TemporaryFile()
            while True:
                out.write(decomp.decompress(data))
                if decomp.eof:
                    break
                data = src.read(chunk_size)
                if not data:
                    out.close()
                    raise BuildError(f"{path.name} ends inside a gzip stream")
            out.seek(0)
            try:
                yield out
            finally:
                out.close()
            data = decomp.unused_data or src.read(chunk_size)


def normalize_member(name: str) -> str:
    return re.sub(r"^(\./)+", "", name)


@dataclass(frozen=True)
class ApkRecord:
    package: str
    version: str
    filename: str
    sha1_digest: bytes
    base_url: str = ""
    requires: tuple[str, ...] = ()
    provides: tuple[str, ...] = ()


def load_alpine_index(cache: Path, arch: str = "x86_64", repo: str = "main") -> dict[str, ApkRecord]:
    base_url = f"{ALPINE_BASE}/{repo}/{arch}/"
    filename = "APKINDEX.tar.gz" if (repo == "main" and arch == "x86_64") else f"{repo}-{arch}-APKINDEX.tar.gz"
    index_path = fetch(base_url + "APKINDEX.tar.gz", cache / "alpine" / filename)
    index_text: str | None = None
    for member in gzip_members(index_path):
        with tarfile.open(fileobj=member, mode="r:") as tar:
            for info in tar.getmembers():
                if normalize_member(info.name) == "APKINDEX":
                    extracted = tar.extractfile(info)
                    if extracted is not None:
                        index_text = extracted.read().decode("utf-8", errors="replace")
        if index_text is not None:
            break
    if index_text is None:
        raise BuildError("Alpine APKINDEX.tar.gz contains no APKINDEX entry")

    records: dict[str, ApkRecord] = {}
    for block in index_text.strip().split("\n\n"):
        fields = dict(line.split(":", 1) for line in block.splitlines() if ":" in line)
        pkg = fields.get("P")
        ver = fields.get("V")
        chk = fields.get("C", "")
        if pkg and ver and chk.startswith("Q1"):
            records[pkg] = ApkRecord(
                package=pkg,
                version=ver,
                filename=f"{pkg}-{ver}.apk",
                sha1_digest=base64.b64decode(chk[2:]),
                base_url=base_url,
                requires=tuple(fields.get("D", "").split()),
                provides=tuple(fields.get("p", "").split()),
            )
    return records


def apk_control_sha1(apk: Path) -> bytes:
    with apk.open("rb") as f:
        head = f.read(128 * 1024)
    first = zlib.decompressobj(16 + zlib.MAX_WBITS)
    first.decompress(head)
    if not first.eof:
        raise BuildError(f"{apk.name}: signature gzip stream exceeds 128 KiB")
    rest = head[len(head) - len(first.unused_data) :]
    control = zlib.decompressobj(16 + zlib.MAX_WBITS)
    control.decompress(rest)
    if not control.eof:
        raise BuildError(f"{apk.name}: control gzip stream exceeds 128 KiB")
    used = len(rest) - len(control.unused_data)
    return hashlib.sha1(rest[:used]).digest()


def fetch_apk(cache: Path, index: dict[str, ApkRecord], pkg_name: str) -> Path:
    rec = index.get(pkg_name)
    if rec is None:
        raise BuildError(f"package {pkg_name!r} not found in Alpine APKINDEX")
    base_url = rec.base_url or f"{ALPINE_BASE}/main/x86_64/"
    apk_dir = cache / "alpine" / "aarch64" if "/aarch64/" in base_url else cache / "alpine"
    apk = fetch(base_url + rec.filename, apk_dir / rec.filename)
    if apk_control_sha1(apk) != rec.sha1_digest:
        apk.unlink(missing_ok=True)
        raise BuildError(f"{rec.filename} failed APKINDEX SHA-1 verification")
    return apk


def extract_from_apk(
    apk: Path, wanted: Callable[[str, tarfile.TarInfo], bool]
) -> dict[str, tuple[tarfile.TarInfo, bytes]]:
    found: dict[str, tuple[tarfile.TarInfo, bytes]] = {}
    for member in gzip_members(apk):
        with tarfile.open(fileobj=member, mode="r:") as tar:
            for info in tar.getmembers():
                name = normalize_member(info.name)
                if not name or name.startswith("."):
                    continue
                if wanted(name, info):
                    data = b""
                    if info.isfile():
                        fobj = tar.extractfile(info)
                        if fobj is not None:
                            data = fobj.read()
                    found[name] = (info, data)
    return found


# ---------------------------------------------------------------- Kernel & Modules


@dataclass
class KernelBundle:
    version: str
    vmlinuz: bytes
    modules: list[tuple[str, bytes]]
    notes: list[str] = field(default_factory=list)


def module_key(file_name: str) -> str:
    base = file_name.rsplit("/", 1)[-1]
    for suffix in (".zst", ".gz", ".xz", ".ko"):
        if base.endswith(suffix):
            base = base[: -len(suffix)]
    return base.replace("-", "_")


def parse_modules_dep(text: str) -> tuple[dict[str, str], dict[str, list[str]]]:
    files: dict[str, str] = {}
    deps: dict[str, list[str]] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        target, _, needs = line.partition(":")
        key = module_key(target)
        raw_name = target.rsplit("/", 1)[-1]
        for comp in (".gz", ".xz", ".zst"):
            if raw_name.endswith(comp):
                raw_name = raw_name[: -len(comp)]
        files[key] = raw_name
        deps[key] = [module_key(dep) for dep in needs.split()]
    return files, deps


def resolve_modules(
    requested: list[str],
    files: dict[str, str],
    deps: dict[str, list[str]],
    builtin: set[str],
) -> tuple[list[str], list[str], list[str]]:
    order: list[str] = []
    missing: list[str] = []
    built_in: list[str] = []
    seen: set[str] = set()

    def visit(key: str) -> None:
        if key in seen:
            return
        seen.add(key)
        for dep in deps.get(key, []):
            if dep in files:
                visit(dep)
            elif dep not in builtin:
                raise BuildError(f"kernel module {key} depends on {dep}, which is missing")
        order.append(key)

    for name in requested:
        key = module_key(name)
        if key in builtin:
            built_in.append(name)
        elif key in files:
            visit(key)
        else:
            missing.append(name)
    return order, missing, built_in


def decompress_ko(name: str, data: bytes) -> bytes:
    if name.endswith(".gz"):
        return gzip.decompress(data)
    if name.endswith(".xz"):
        return lzma.decompress(data)
    if name.endswith(".zst"):
        zstd = shutil.which("zstd")
        if not zstd:
            raise BuildError(f"zstd is required to decompress {name}")
        res = subprocess.run([zstd, "-d", "-c"], input=data, capture_output=True, check=True)
        return res.stdout
    return data


def load_alpine_kernel(
    cache: Path, index: dict[str, ApkRecord], arch: str = "x86_64", with_gpu_drivers: bool = False,
) -> KernelBundle:
    rec = index.get("linux-lts")
    if rec is None:
        raise BuildError("linux-lts missing from Alpine APKINDEX")
    apk = fetch_apk(cache, index, "linux-lts")

    kdir = cache / "kernel" if arch == "x86_64" else cache / f"kernel-{arch}"
    ko_dir = kdir / rec.version / "ko"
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
        log(f"extracting vmlinuz-lts and module index from linux-lts {rec.version}")
        found = extract_from_apk(
            apk,
            lambda n, info: info.isfile()
            and (
                n == "boot/vmlinuz-lts"
                or n.endswith("/modules.dep")
                or n.endswith("/modules.builtin")
            ),
        )
        if "boot/vmlinuz-lts" not in found:
            raise BuildError("linux-lts APK has no boot/vmlinuz-lts")
        dep_entry = next((v[1] for k, v in found.items() if k.endswith("/modules.dep")), None)
        if dep_entry is None:
            raise BuildError("linux-lts APK has no modules.dep")
        builtin_entry = next(
            (v[1] for k, v in found.items() if k.endswith("/modules.builtin")), b""
        )
        vmlinuz_path.write_bytes(found["boot/vmlinuz-lts"][1])
        dep_path.write_bytes(dep_entry)
        builtin_path.write_bytes(builtin_entry)
        ver_stamp.write_text(rec.version + "\n")
    elif not ver_stamp.is_file():
        ver_stamp.write_text(rec.version + "\n")

    files, deps = parse_modules_dep(dep_path.read_text())
    builtin = {
        module_key(line.strip())
        for line in builtin_path.read_text().splitlines()
        if line.strip()
    }
    # PID 1 reads load.order directly. ARM KVM is normally built into the kernel.
    modules_vm = list(KVM_MODULES_COMMON)
    if arch == "x86_64":
        modules_vm += KVM_MODULES_X86
    requested = HETZNER_MODULES + modules_vm + (GPU_MODULES if with_gpu_drivers else [])
    order, missing, built_in = resolve_modules(requested, files, deps, builtin)
    required = set(modules_vm)
    if arch == "aarch64":
        required.discard("kvm")
    if required.intersection(missing):
        raise BuildError(f"linux-lts lacks VM drivers: {sorted(required.intersection(missing))}")

    needed = {key for key in order if not (ko_dir / files[key]).is_file()}
    if needed:
        log(f"extracting {len(needed)} kernel modules from linux-lts {rec.version}")
        extracted = extract_from_apk(
            apk,
            lambda n, info: info.isfile()
            and n.startswith("lib/modules/")
            and module_key(n) in needed
            and n.rsplit("/", 1)[-1].endswith((".ko", ".ko.gz", ".ko.xz", ".ko.zst")),
        )
        for name, (_info, raw) in extracted.items():
            key = module_key(name)
            plain = decompress_ko(name, raw)
            if plain[:4] != b"\x7fELF":
                raise BuildError(f"decompressed module {name} is not an ELF object")
            (ko_dir / files[key]).write_bytes(plain)

    modules: list[tuple[str, bytes]] = []
    for key in order:
        fname = files[key]
        ko_path = ko_dir / fname
        if not ko_path.is_file():
            raise BuildError(f"resolved module {fname} was not extracted into {ko_dir}")
        data = ko_path.read_bytes()
        if data[:4] != b"\x7fELF":
            raise BuildError(f"cached module {ko_path} is not a raw ELF .ko")
        modules.append((fname, data))

    notes = [f"kernel: Alpine linux-lts {rec.version}, {len(modules)} raw .ko modules resolved"]
    if built_in:
        notes.append("built-in modules: " + ", ".join(built_in))
    if missing:
        notes.append("optional aliases not in package (skipped): " + ", ".join(missing))
    return KernelBundle(
        version=rec.version,
        vmlinuz=vmlinuz_path.read_bytes(),
        modules=modules,
        notes=notes,
    )


# ---------------------------------------------------------------- Userspace Binaries & Cache


def verify_elf_x86_64(path: Path, label: str) -> None:
    if not path.is_file():
        raise BuildError(f"missing {label} binary at {path}")
    with path.open("rb") as f:
        hdr = f.read(20)
    if len(hdr) < 20 or hdr[:4] != b"\x7fELF":
        raise BuildError(f"{label} at {path} is not an ELF binary")
    e_machine = struct.unpack_from("<H", hdr, 18)[0]
    if e_machine != 0x3E:
        raise BuildError(f"{label} at {path} is not x86_64 (e_machine=0x{e_machine:x})")


def resolve_local_binaries(do_build: bool, bin_dir: Path | None = None) -> tuple[Path, Path, Path]:
    if bin_dir is not None:
        initd_path = bin_dir / "kiri-initd"
        kiri_bin = bin_dir / "kiri"
        kiri_init_bin = bin_dir / "kiri-init"
        verify_elf_x86_64(initd_path, "kiri-initd")
        verify_elf_x86_64(kiri_bin, "kiri")
        verify_elf_x86_64(kiri_init_bin, "kiri-init")
        return initd_path, kiri_bin, kiri_init_bin

    initd_path = REPO_ROOT / "target" / MUSL_TARGET / "release" / "kiri-initd"
    if do_build or not initd_path.is_file():
        if not do_build:
            raise BuildError(
                f"missing prebuilt kiri-initd at {initd_path} (pass --build to compile)"
            )
        log(f"building kiri-initd, kiri-fleetd, kirictl for {MUSL_TARGET}")
        res = subprocess.run(
            [
                "cargo",
                "zigbuild",
                "--target",
                MUSL_TARGET,
                "--bin",
                "kiri-initd",
                "--bin",
                "kiri-fleetd",
                "--bin",
                "kirictl",
                "--release",
            ],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0 or not initd_path.is_file():
            tail = "\n".join((res.stderr or res.stdout).strip().splitlines()[-10:])
            raise BuildError(f"cargo zigbuild in kiri-linux failed:\n{tail}")

    kiri_candidates = [
        KIRI_REPO / "target" / MUSL_TARGET / "fast" / "kiri",
        KIRI_REPO / "target" / MUSL_TARGET / "release" / "kiri",
    ]
    kiri_init_candidates = [
        KIRI_REPO / "target" / MUSL_TARGET / "fast" / "kiri-init",
        KIRI_REPO / "target" / MUSL_TARGET / "release" / "kiri-init",
    ]
    kiri_bin = next((p for p in kiri_candidates if p.is_file()), None)
    kiri_init_bin = next((p for p in kiri_init_candidates if p.is_file()), None)

    if (kiri_bin is None or kiri_init_bin is None) and do_build:
        log(f"building kiri and kiri-init in {KIRI_REPO} for {MUSL_TARGET}")
        res = subprocess.run(
            [
                "cargo",
                "zigbuild",
                "--target",
                MUSL_TARGET,
                "--profile",
                "fast",
                "--bin",
                "kiri",
                "--bin",
                "kiri-init",
            ],
            cwd=KIRI_REPO,
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            tail = "\n".join((res.stderr or res.stdout).strip().splitlines()[-10:])
            raise BuildError(f"cargo zigbuild in kiri repo failed:\n{tail}")
        kiri_bin = next((p for p in kiri_candidates if p.is_file()), None)
        kiri_init_bin = next((p for p in kiri_init_candidates if p.is_file()), None)

    if kiri_bin is None or kiri_init_bin is None:
        raise BuildError(
            f"missing x86_64 musl kiri / kiri-init under {KIRI_REPO / 'target' / MUSL_TARGET} "
            "(pass --build to compile)"
        )

    verify_elf_x86_64(initd_path, "kiri-initd")
    verify_elf_x86_64(kiri_bin, "kiri")
    verify_elf_x86_64(kiri_init_bin, "kiri-init")
    return initd_path, kiri_bin, kiri_init_bin


def ensure_k3s_cached(cache: Path, version: str) -> Path:
    k3s_dest = cache / "k3s"
    encoded = version.replace("+", "%2B")
    sums_url = f"https://github.com/k3s-io/k3s/releases/download/{encoded}/sha256sum-amd64.txt"
    bin_url = f"https://github.com/k3s-io/k3s/releases/download/{encoded}/k3s"
    sums_file = fetch(sums_url, cache / f"k3s-{version.replace('+', '_')}-sha256sum-amd64.txt")

    expected_sha: str | None = None
    for line in sums_file.read_text().splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and parts[1].lstrip("*") == "k3s":
            expected_sha = parts[0].lower()
            break
    if not expected_sha or len(expected_sha) != 64:
        raise BuildError(f"could not parse k3s sha256 from {sums_url}")

    fetch(bin_url, k3s_dest, expected_sha256=expected_sha)
    k3s_dest.chmod(0o755)
    verify_elf_x86_64(k3s_dest, "k3s")
    log(f"k3s {version}: cached at {k3s_dest} (sha256={expected_sha[:16]}...)")
    return k3s_dest


def ensure_cni_cached(cache: Path, version: str) -> dict[str, bytes]:
    cni_dir = cache / "cni"
    cni_dir.mkdir(parents=True, exist_ok=True)
    if all((cni_dir / name).is_file() for name in CNI_PLUGINS):
        out: dict[str, bytes] = {}
        for name in CNI_PLUGINS:
            p = cni_dir / name
            verify_elf_x86_64(p, f"cni/{name}")
            out[name] = p.read_bytes()
        return out

    base = f"https://github.com/containernetworking/plugins/releases/download/{version}"
    tgz_name = f"cni-plugins-linux-amd64-{version}.tgz"
    sha_file = fetch(f"{base}/{tgz_name}.sha256", cni_dir / f"{tgz_name}.sha256")
    expected_sha = sha_file.read_text().strip().split()[0].lower()
    if len(expected_sha) != 64:
        raise BuildError(f"invalid CNI sha256 in {sha_file}")
    tgz_path = fetch(f"{base}/{tgz_name}", cni_dir / tgz_name, expected_sha256=expected_sha)

    with tarfile.open(tgz_path, mode="r:gz") as tar:
        for info in tar.getmembers():
            bname = normalize_member(info.name).rsplit("/", 1)[-1]
            if info.isfile() and bname in CNI_PLUGINS:
                fobj = tar.extractfile(info)
                if fobj is None:
                    continue
                target = cni_dir / bname
                target.write_bytes(fobj.read())
                target.chmod(0o755)

    out = {}
    for name in CNI_PLUGINS:
        p = cni_dir / name
        verify_elf_x86_64(p, f"cni/{name}")
        out[name] = p.read_bytes()
    log(f"CNI plugins {version}: cached {', '.join(CNI_PLUGINS)}")
    return out


@dataclass
class AlpineUserspace:
    busybox: bytes
    curl: bytes
    extra_files: list[tuple[str, int, bytes, str]]  # (path, mode, data, link_target)


def vm_files(
    cache: Path, index: dict[str, ApkRecord], arch: str = "x86_64", with_gpu_drivers: bool = False
) -> list[tuple[str, int, bytes, str]]:
    """Resolve Alpine's QEMU/KVM, qemu-img, and UEFI firmware packages with their musl library closure."""
    community = load_alpine_index(cache, arch, "community")
    merged = {**community, **index}
    emulator = f"qemu-system-{arch}"
    packages = [emulator, "qemu-img"]
    if arch == "x86_64":
        packages.append("ovmf")
        firmware = "usr/share/OVMF/OVMF_CODE.fd"
    else:
        # Alpine aavmf provides AAVMF_CODE.fd and QEMU_EFI.fd (equivalent to Debian qemu-efi-aarch64).
        packages += ["aavmf", "qemu-hw-display-virtio-gpu", "qemu-hw-display-virtio-gpu-pci"]
        firmware = "usr/share/AAVMF/QEMU_EFI.fd"
    if with_gpu_drivers:
        packages += GPU_FIRMWARE

    providers: dict[str, str] = {}
    for source in (community, index):
        for rec in source.values():
            for prov in rec.provides:
                if prov.startswith("so:"):
                    providers[re.split(r"[=<>~]", prov, maxsplit=1)[0]] = rec.package

    seen: set[str] = set()
    files: dict[str, tuple[int, bytes, str]] = {}
    binaries = {f"usr/bin/{emulator}", "usr/bin/qemu-img"}
    while packages:
        package = packages.pop()
        if package in seen:
            continue
        seen.add(package)
        apk = fetch_apk(cache, merged, package)
        for dep in merged[package].requires:
            base_dep = re.split(r"[=<>~]", dep, maxsplit=1)[0]
            if base_dep.startswith("so:"):
                if base_dep not in providers:
                    raise BuildError(f"cannot resolve {dep} required by {package}")
                packages.append(providers[base_dep])
            elif base_dep == "qemu":
                packages.append(base_dep)
        members = extract_from_apk(
            apk,
            lambda n, info: (info.isfile() or info.issym()) and (
                n in binaries
                or n == firmware
                or n.startswith((
                    "usr/share/qemu/",
                    "usr/share/OVMF/",
                    "usr/share/AAVMF/",
                    "usr/lib/qemu/",
                    "lib/firmware/",
                ))
                or (n.startswith(("usr/lib/", "lib/")) and ".so" in n)
            ),
        )
        for name, (info, data) in members.items():
            if name.startswith("/") or ".." in Path(name).parts:
                raise BuildError(f"unsafe APK path: {name}")
            mode = 0o120777 if info.issym() else (0o100755 if info.mode & 0o111 else 0o100644)
            files[name] = (mode, data, info.linkname)
    for path in binaries | {firmware}:
        if path not in files:
            raise BuildError(f"missing VM runtime file: {path}")
    if arch == "aarch64":
        files["usr/share/qemu-efi-aarch64/QEMU_EFI.fd"] = (0o120777, b"", "../AAVMF/QEMU_EFI.fd")
    return [(path, *entry) for path, entry in sorted(files.items())]


def render_kvm_modules_conf(arch: str = "x86_64") -> bytes:
    modules = list(KVM_MODULES_COMMON)
    if arch == "x86_64":
        modules = ["kvm", *KVM_MODULES_X86, "vhost_net", "vfio", "vfio_iommu_type1", "vfio_pci"]
    header = "# Autoload KVM virtualization and VFIO passthrough kernel modules\n"
    return (header + "\n".join(modules) + "\n").encode("utf-8")


def render_kvm_modprobe_conf(arch: str = "x86_64") -> bytes:
    lines = ["# KVM and VFIO defaults for Kiri Linux nodes"]
    if arch == "x86_64":
        lines.append("options kvm ignore_msrs=1 report_ignored_msrs=0")
    lines.append("softdep vfio_pci pre: vfio vfio_iommu_type1")
    return ("\n".join(lines) + "\n").encode("utf-8")


def render_gpu_modules_conf() -> bytes:
    header = "# Opt-in open GPU kernel modules for #observe/gpus telemetry and passthrough\n"
    return (header + "\n".join(GPU_MODULES) + "\n").encode("utf-8")


def render_gpu_drivers_conf(enabled: bool) -> bytes:
    lines = [
        "# Kiri Linux GPU driver hook metadata for #observe/gpus",
        f"enabled={'true' if enabled else 'false'}",
        f"modules={','.join(GPU_MODULES) if enabled else ''}",
        f"firmware_packages={','.join(GPU_FIRMWARE) if enabled else ''}",
    ]
    return ("\n".join(lines) + "\n").encode("utf-8")


def ensure_alpine_userspace(cache: Path, index: dict[str, ApkRecord]) -> AlpineUserspace:
    bb_cache = cache / "busybox-x86_64"
    if not bb_cache.is_file():
        bb_apk = fetch_apk(cache, index, "busybox-static")
        found = extract_from_apk(
            bb_apk, lambda n, info: info.isfile() and n == "bin/busybox.static"
        )
        if "bin/busybox.static" not in found:
            raise BuildError("busybox-static APK missing bin/busybox.static")
        bb_cache.write_bytes(found["bin/busybox.static"][1])
        bb_cache.chmod(0o755)
    verify_elf_x86_64(bb_cache, "busybox-static")

    curl_cache = cache / "curl-x86_64"
    if not curl_cache.is_file():
        curl_apk = fetch_apk(cache, index, "curl")
        found = extract_from_apk(
            curl_apk,
            lambda n, info: info.isfile() and n in ("usr/bin/curl", "bin/curl"),
        )
        if not found:
            raise BuildError("curl APK missing curl binary")
        curl_bytes = next(iter(found.values()))[1]
        curl_cache.write_bytes(curl_bytes)
        curl_cache.chmod(0o755)
    verify_elf_x86_64(curl_cache, "curl")

    # Extract minimal musl + curl/TLS + iptables-legacy + iptables-nft libraries/binaries so
    # curl HTTPS/unix-socket, CNI bridge (ipMasq), and portmap work out of the box even when k3s
    # is disabled (standalone Kiri CRI).
    ipt_pkgs = (
        "musl",
        "libcurl",
        "libssl3",
        "libcrypto3",
        "nghttp2-libs",
        "brotli-libs",
        "zstd-libs",
        "libidn2",
        "libunistring",
        "libpsl",
        "c-ares",
        "zlib",
        "ca-certificates-bundle",
        "libmnl",
        "libnftnl",
        "libip4tc",
        "libip6tc",
        "libxtables",
        "iptables-legacy",
        "iptables",
        "util-linux-misc",
        "dosfstools",
        "e2fsprogs",
        "e2fsprogs-libs",
        "libblkid",
        "libeconf",
        "libuuid",
        "libcom_err",
    )
    extra_map: dict[str, tuple[int, bytes, str]] = {}
    for pkg in ipt_pkgs:
        if pkg not in index:
            continue
        apk = fetch_apk(cache, index, pkg)
        if pkg == "util-linux-misc":
            members = extract_from_apk(
                apk,
                lambda n, info: info.isfile()
                and n in ("usr/bin/ipcmk", "usr/bin/ipcrm", "usr/bin/ipcs", "usr/bin/nsenter"),
            )
        elif pkg == "dosfstools":
            members = extract_from_apk(
                apk,
                lambda n, info: (info.isfile() or info.issym())
                and n in ("sbin/mkfs.fat", "sbin/mkfs.vfat", "usr/sbin/mkfs.fat", "usr/sbin/mkfs.vfat"),
            )
        elif pkg == "e2fsprogs":
            members = extract_from_apk(
                apk,
                lambda n, info: (info.isfile() or info.issym())
                and n in ("sbin/mke2fs", "sbin/mkfs.ext4", "usr/sbin/mke2fs", "usr/sbin/mkfs.ext4"),
            )
        else:
            members = extract_from_apk(
                apk,
                lambda n, info: (info.isfile() or info.issym())
                and (
                    n.startswith(("lib/", "usr/lib/", "etc/ssl/", "sbin/xtables", "usr/sbin/xtables"))
                    or "libxt_" in n
                    or "libipt_" in n
                    or "libip6t_" in n
                ),
            )
        for name, (info, data) in members.items():
            if info.issym():
                extra_map[name] = (0o120777, b"", info.linkname)
            elif info.isfile():
                perm = 0o755 if (info.mode & 0o111 or name.endswith(".so")) else 0o644
                extra_map[name] = (0o100000 | perm, data, "")

    extra_files = [
        (path, mode, data, link_target)
        for path, (mode, data, link_target) in sorted(extra_map.items())
    ]
    return AlpineUserspace(
        busybox=bb_cache.read_bytes(),
        curl=curl_cache.read_bytes(),
        extra_files=extra_files,
    )


def parse_ar_members(deb_bytes: bytes) -> Iterator[tuple[str, bytes]]:
    if not deb_bytes.startswith(b"!<arch>\n"):
        raise BuildError(".deb file is not a valid ar archive")
    pos = 8
    n = len(deb_bytes)
    while pos + 60 <= n:
        hdr = deb_bytes[pos : pos + 60]
        if hdr[58:60] != b"`\n":
            raise BuildError("corrupt ar member header in .deb")
        name = hdr[0:16].decode("ascii", errors="replace").strip().rstrip("/")
        size = int(hdr[48:58].decode("ascii").strip())
        start = pos + 60
        end = start + size
        if end > n:
            raise BuildError("truncated ar member in .deb")
        yield name, deb_bytes[start:end]
        pos = end + (end % 2)


def ensure_grub_efi_cached(cache: Path) -> bytes:
    efi_dest = cache / "grub" / "BOOTX64.EFI"
    if efi_dest.is_file() and efi_dest.stat().st_size > 0:
        raw = efi_dest.read_bytes()
        if raw[:2] == b"MZ":
            return raw
        efi_dest.unlink(missing_ok=True)

    deb_dest = cache / "grub" / "grub-efi-amd64-bin.deb"
    try:
        fetch(
            DEBIAN_MIRROR_BASE + PINNED_GRUB_DEB_PATH,
            deb_dest,
            expected_sha256=PINNED_GRUB_DEB_SHA256,
        )
    except BuildError:
        log("pinned Debian grub-efi-amd64-bin moved; resolving current Bookworm Packages.gz")
        pkgs_gz = fetch(DEBIAN_PACKAGES_URL, cache / "grub" / "Packages.gz")
        pkgs_txt = gzip.decompress(pkgs_gz.read_bytes()).decode("utf-8", errors="replace")
        rel_path: str | None = None
        rel_sha: str | None = None
        for stanza in pkgs_txt.split("\n\n"):
            if stanza.startswith("Package: grub-efi-amd64-bin\n"):
                for line in stanza.splitlines():
                    if line.startswith("Filename:"):
                        rel_path = line.split(":", 1)[1].strip()
                    elif line.startswith("SHA256:"):
                        rel_sha = line.split(":", 1)[1].strip()
                break
        if not rel_path or not rel_sha:
            raise BuildError("could not locate grub-efi-amd64-bin in Debian Packages.gz")
        fetch(DEBIAN_MIRROR_BASE + rel_path, deb_dest, expected_sha256=rel_sha)

    efi_bytes: bytes | None = None
    for name, payload in parse_ar_members(deb_dest.read_bytes()):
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
                norm = normalize_member(info.name)
                if info.isfile() and norm.endswith("x86_64-efi/monolithic/grubx64.efi"):
                    fobj = tar.extractfile(info)
                    if fobj is not None:
                        efi_bytes = fobj.read()
                        break
        if efi_bytes is not None:
            break

    if efi_bytes is None or efi_bytes[:2] != b"MZ":
        raise BuildError("failed to extract monolithic grubx64.efi PE binary from Debian package")
    efi_dest.parent.mkdir(parents=True, exist_ok=True)
    efi_dest.write_bytes(efi_bytes)
    log(f"GRUB UEFI BOOTX64.EFI cached ({len(efi_bytes):,} bytes, sha256={sha256_bytes(efi_bytes)[:16]}...)")
    return efi_bytes


# ---------------------------------------------------------------- Initramfs (cpio newc + gzip)


@dataclass(frozen=True)
class CpioEntry:
    name: str
    mode: int
    data: bytes = b""


def cpio_newc(entries: list[CpioEntry]) -> bytes:
    out = bytearray()
    ino = 1

    def emit(name: str, mode: int, data: bytes) -> None:
        nonlocal ino
        encoded = name.encode("utf-8") + b"\0"
        nlink = 2 if stat.S_ISDIR(mode) else 1
        header = "070701" + "".join(
            f"{v:08x}"
            for v in (ino, mode, 0, 0, nlink, 0, len(data), 0, 0, 0, 0, len(encoded), 0)
        )
        out.extend(header.encode("ascii"))
        out.extend(encoded)
        out.extend(b"\0" * (-len(out) % 4))
        out.extend(data)
        out.extend(b"\0" * (-len(out) % 4))
        ino += 1

    for entry in entries:
        emit(entry.name, entry.mode, entry.data)
    emit("TRAILER!!!", 0, b"")
    return bytes(out)


def render_init_wrapper(k3s_sanitized_ver: str) -> bytes:
    """PID 1 entry wrapper that preserves PID 1 across switch_root and handles Hetzner /32 routing.

    On first entry (ramfs), immediately execs `/sbin/kiri-initd` as PID 1 so `ensure_pivotable_root`
    moves `/` onto tmpfs and re-execs `/init`. On the second entry (`/.kiri-root-switched` exists),
    spawns a short-lived background helper that:
      1. Seeds `/var/lib/kiri/bin/k3s-<ver>` from bundled `/usr/local/bin/k3s` once `KIRI_STATE` mounts.
      2. Adds Hetzner Cloud's on-link `172.31.1.1/32` gateway route when DHCP assigns a `/32` lease
         without an active default route.
    Then immediately execs `/sbin/kiri-initd` in place as PID 1.
    """
    script = f"""#!/bin/sh
if [ -f /.kiri-root-switched ]; then
  (
    i=0
    route_ok=0
    k3s_ok=0
    while [ "$i" -lt 80 ]; do
      if [ "$k3s_ok" -eq 0 ] && [ -d /var/lib/kiri ] && grep -q " /var/lib/kiri " /proc/mounts 2>/dev/null; then
        mkdir -p /var/lib/kiri/bin 2>/dev/null || true
        if [ -x /usr/local/bin/k3s ] && [ ! -s "/var/lib/kiri/bin/k3s-{k3s_sanitized_ver}" ]; then
          cp /usr/local/bin/k3s "/var/lib/kiri/bin/k3s-{k3s_sanitized_ver}.tmp" 2>/dev/null && \\
            chmod 0755 "/var/lib/kiri/bin/k3s-{k3s_sanitized_ver}.tmp" 2>/dev/null && \\
            mv "/var/lib/kiri/bin/k3s-{k3s_sanitized_ver}.tmp" "/var/lib/kiri/bin/k3s-{k3s_sanitized_ver}" 2>/dev/null || true
        fi
        k3s_ok=1
      fi
      if [ "$route_ok" -eq 0 ]; then
        if ip route show default 2>/dev/null | grep -q default; then
          route_ok=1
        else
          for d in /sys/class/net/*; do
            n="${{d##*/}}"
            case "$n" in
              lo|wg*|veth*|cni*|flannel*|docker*|br-*|virbr*) continue ;;
            esac
            if ip -4 addr show dev "$n" 2>/dev/null | grep -q "inet "; then
              ip route add 172.31.1.1/32 dev "$n" 2>/dev/null || true
              ip route add default via 172.31.1.1 dev "$n" onlink 2>/dev/null || \\
                ip route add default via 172.31.1.1 dev "$n" 2>/dev/null || true
              if ip route show default 2>/dev/null | grep -q default; then
                route_ok=1
              fi
              break
            fi
          done
        fi
      fi
      if [ "$route_ok" -eq 1 ] && [ "$k3s_ok" -eq 1 ]; then
        break
      fi
      sleep 0.25
      i=$((i + 1))
    done
  ) >/dev/null 2>&1 &
fi
exec /sbin/kiri-initd "$@"
"""
    return script.encode("utf-8")


def render_node_toml(version: str) -> bytes:
    return (
        'schema = "kiri.node/v1"\n\n'
        "[node]\n"
        'hostname = "kiri-hetzner"\n'
        f'image = "Kiri Linux {version}"\n'
        "rollback_timeout_secs = 90\n\n"
        "[network.interfaces.auto]\n"
        "dhcp = true\n\n"
        "[workloads.kubernetes]\n"
        "enabled = false\n\n"
        "[debug]\n"
        "break_glass_enabled = true\n"
        "max_ttl_secs = 900\n"
    ).encode("utf-8")


def render_os_release(version: str) -> bytes:
    return (
        'NAME="Kiri Linux"\n'
        "ID=kiri\n"
        f'VERSION="{version}"\n'
        f'VERSION_ID="{version}"\n'
        f'PRETTY_NAME="Kiri Linux {version}"\n'
    ).encode("utf-8")


def sanitize_k3s_version(version: str) -> str:
    return "".join(c if (c.isalnum() or c in ".-") else "_" for c in version)


def find_elf_strip() -> str | None:
    """Returns an ELF-capable strip binary (never macOS Mach-O BSD strip)."""
    for cand in ("llvm-strip", "x86_64-linux-gnu-strip", "x86_64-alpine-linux-musl-strip", "strip"):
        path = shutil.which(cand)
        if not path:
            continue
        if cand == "strip" and sys.platform == "darwin":
            continue
        return path
    for extra in (
        Path("/opt/homebrew/opt/llvm/bin/llvm-strip"),
        *sorted(Path("/opt/homebrew/Cellar").glob("llvm*/*/bin/llvm-strip"), reverse=True),
    ):
        if extra.is_file():
            return str(extra)
    return None


def maybe_strip_elf(data: bytes, *, unneeded_only: bool = False) -> bytes:
    """Strips debug/symbol sections from ELF x86_64 binaries or .ko modules when an ELF strip tool is installed."""
    if not data.startswith(b"\x7fELF"):
        return data
    strip_bin = find_elf_strip()
    if not strip_bin:
        return data
    flag = "--strip-unneeded" if unneeded_only else "--strip-all"
    with tempfile.NamedTemporaryFile(prefix="kiri-strip-", delete=False) as tf:
        tmp_path = Path(tf.name)
        tf.write(data)
    try:
        res = subprocess.run([strip_bin, flag, str(tmp_path)], capture_output=True)
        if res.returncode == 0:
            stripped = tmp_path.read_bytes()
            if stripped.startswith(b"\x7fELF") and len(stripped) <= len(data):
                return stripped
        return data
    finally:
        tmp_path.unlink(missing_ok=True)


def compress_initramfs(raw_cpio: bytes, method: str) -> bytes:
    """Compresses initramfs CPIO using kernel-safe zstd -19 (default), xz crc32, or gzip -9.
    Linux init/initramfs.c detects compression from magic bytes regardless of the initramfs.cpio.gz filename."""
    if method == "zstd":
        zstd = shutil.which("zstd")
        if zstd:
            res = subprocess.run([zstd, "-19", "-T0", "-c"], input=raw_cpio, capture_output=True, check=True)
            return res.stdout
        log("zstd not found in PATH; falling back to gzip -9 for initramfs")
    elif method == "xz":
        xz = shutil.which("xz")
        if xz:
            res = subprocess.run(
                [xz, "-6", "-T0", "--check=crc32", "-c"], input=raw_cpio, capture_output=True, check=True
            )
            return res.stdout
        log("xz not found in PATH; falling back to gzip -9 for initramfs")
    comp = zlib.compressobj(level=9, wbits=16 + zlib.MAX_WBITS)
    return comp.compress(raw_cpio) + comp.flush()


def build_version_initramfs_gz(
    version: str,
    *,
    initd_bytes: bytes,
    kiri_bytes: bytes,
    kiri_init_bytes: bytes,
    k3s_bytes: bytes,
    k3s_version: str,
    cni_plugins: dict[str, bytes],
    userspace: AlpineUserspace,
    kernel: KernelBundle,
    initramfs_compress: str = "zstd",
    arch: str = "x86_64",
    with_gpu_drivers: bool = False,
) -> bytes:
    dir_mode = 0o040755
    file_mode = 0o100644
    exec_mode = 0o100755
    sym_mode = 0o120777

    entries_by_path: dict[str, CpioEntry] = {}

    def ensure_dirs(rel_dir: str, mode: int = dir_mode) -> None:
        parts = [p for p in rel_dir.split("/") if p]
        cur = ""
        for p in parts:
            cur = f"{cur}/{p}" if cur else p
            if cur not in entries_by_path:
                entries_by_path[cur] = CpioEntry(cur, mode)

    def add_file(path: str, mode: int, data: bytes) -> None:
        if "/" in path:
            ensure_dirs(path.rsplit("/", 1)[0])
        entries_by_path[path] = CpioEntry(path, mode, data)

    def add_symlink(path: str, target: str) -> None:
        if "/" in path:
            ensure_dirs(path.rsplit("/", 1)[0])
        entries_by_path[path] = CpioEntry(path, sym_mode, target.encode("utf-8"))

    # Standard FHS directories with strict 0755 permissions (Kiri CRI refuses group/world-writable ancestors).
    for d in (
        "bin",
        "sbin",
        "etc",
        "etc/kiri",
        "etc/cni",
        "etc/cni/net.d",
        "etc/ssl",
        "etc/ssl/certs",
        "dev",
        "proc",
        "sys",
        "run",
        "run/kiri",
        "lib",
        "lib/modules",
        "opt",
        "opt/cni",
        "opt/cni/bin",
        "usr",
        "usr/bin",
        "usr/sbin",
        "usr/lib",
        "usr/local",
        "usr/local/bin",
        "usr/local/sbin",
        "var",
        "var/lib",
        "var/lib/kiri",
        "boot",
        "boot/kiri",
    ):
        ensure_dirs(d, dir_mode)
    entries_by_path["tmp"] = CpioEntry("tmp", 0o041777)
    add_symlink("lib64", "lib")

    k3s_san = sanitize_k3s_version(k3s_version)
    add_file("init", exec_mode, render_init_wrapper(k3s_san))
    add_file("sbin/kiri-initd", exec_mode, maybe_strip_elf(initd_bytes, unneeded_only=False))

    # Kiri Linux OS identity & zero-PKI node config (verify zero PKI keys/certs exist).
    add_file("etc/kiri/os-version", file_mode, f"Kiri Linux {version}\n".encode("utf-8"))
    add_file("etc/os-release", file_mode, render_os_release(version))
    add_file("etc/kiri/node.toml", file_mode, render_node_toml(version))
    add_file("etc/cni/net.d/10-kiri-bridge.conflist", file_mode, STANDALONE_CNI_CONFLIST.encode("utf-8"))
    add_file("etc/modules-load.d/kiri-kvm.conf", file_mode, render_kvm_modules_conf(arch))
    add_file("etc/modprobe.d/kiri-kvm.conf", file_mode, render_kvm_modprobe_conf(arch))
    add_file("etc/kiri/gpu-drivers.conf", file_mode, render_gpu_drivers_conf(with_gpu_drivers))
    if with_gpu_drivers:
        add_file("etc/modules-load.d/kiri-gpu.conf", file_mode, render_gpu_modules_conf())

    # Core Kiri CRI + k3s binaries (strip debug symbols from Kiri Rust binaries; keep k3s untouched).
    add_file("usr/local/bin/kiri", exec_mode, maybe_strip_elf(kiri_bytes, unneeded_only=False))
    add_file("usr/local/bin/kiri-init", exec_mode, maybe_strip_elf(kiri_init_bytes, unneeded_only=False))
    add_file("usr/local/bin/k3s", exec_mode, k3s_bytes)
    add_symlink(f"usr/local/bin/k3s-{k3s_san}", "k3s")
    add_symlink("usr/local/bin/kubectl", "k3s")
    add_symlink("usr/local/bin/crictl", "k3s")
    add_symlink("usr/bin/k3s", "/usr/local/bin/k3s")

    # CNI plugins in /opt/cni/bin (strip debug symbols when ELF strip is available; keep all plugins).
    for name, data in sorted(cni_plugins.items()):
        add_file(f"opt/cni/bin/{name}", exec_mode, maybe_strip_elf(data, unneeded_only=False))

    # BusyBox static + applets + curl static.
    add_file("bin/busybox", exec_mode, userspace.busybox)
    for app in BUSYBOX_BIN_APPLETS:
        add_symlink(f"bin/{app}", "busybox")
    for app in BUSYBOX_SBIN_APPLETS:
        add_symlink(f"sbin/{app}", "/bin/busybox")
    for app in BUSYBOX_USR_BIN_APPLETS:
        add_symlink(f"usr/bin/{app}", "/bin/busybox")
    for app in BUSYBOX_USR_SBIN_APPLETS:
        add_symlink(f"usr/sbin/{app}", "/bin/busybox")
    # modprobe no-op wrapper (all modules in /lib/modules/load.order are preloaded by PID 1).
    add_file("sbin/modprobe", exec_mode, b"#!/bin/sh\nexit 0\n")

    add_file("usr/bin/curl", exec_mode, userspace.curl)
    add_symlink("usr/local/bin/curl", "/usr/bin/curl")

    # Alpine musl + xtables-legacy-multi / xtables-nft-multi so iptables works standalone without k3s.
    for rel_path, mode, data, link_target in userspace.extra_files:
        if stat.S_ISLNK(mode):
            add_symlink(rel_path, link_target)
        else:
            add_file(rel_path, mode, data)

    xtables_target = "/sbin/xtables-legacy-multi"
    if "sbin/xtables-legacy-multi" not in entries_by_path:
        if "usr/sbin/xtables-legacy-multi" in entries_by_path:
            xtables_target = "/usr/sbin/xtables-legacy-multi"
        elif "sbin/xtables-nft-multi" in entries_by_path:
            xtables_target = "/sbin/xtables-nft-multi"
    for tool in (
        "iptables",
        "iptables-save",
        "iptables-restore",
        "ip6tables",
        "ip6tables-save",
        "ip6tables-restore",
    ):
        add_symlink(f"sbin/{tool}", xtables_target)
        add_symlink(f"usr/sbin/{tool}", xtables_target)

    # Kernel modules & dependency-ordered load.order (strip unneeded symbols safely for insmod).
    load_order = "".join(f"{fname}\n" for fname, _ in kernel.modules).encode("utf-8")
    add_file("lib/modules/load.order", file_mode, load_order)
    for fname, data in kernel.modules:
        add_file(f"lib/modules/{fname}", file_mode, maybe_strip_elf(data, unneeded_only=True))

    # Sanity check: zero pre-baked Kiri PKI files in fleet image (allow public Mozilla root CAs).
    allowed_public_roots = {"etc/ssl/certs/ca-certificates.crt", "etc/ssl/cert.pem"}
    forbidden = [
        p
        for p in entries_by_path
        if p not in allowed_public_roots and (p.startswith("etc/kiri/pki") or p.endswith((".crt", ".key")))
    ]
    if forbidden:
        raise BuildError(f"zero-PKI fleet initramfs must not contain PKI files: {forbidden}")

    # Emit directories before files in deterministic order, with `init` right after root dirs.
    ordered: list[CpioEntry] = []
    for path in sorted(entries_by_path):
        entry = entries_by_path[path]
        if stat.S_ISDIR(entry.mode):
            ordered.append(entry)
    for path in sorted(entries_by_path):
        entry = entries_by_path[path]
        if not stat.S_ISDIR(entry.mode):
            ordered.append(entry)

    raw_cpio = cpio_newc(ordered)
    return compress_initramfs(raw_cpio, initramfs_compress)


# ---------------------------------------------------------------- Release Bundles


@dataclass(frozen=True)
class ReleaseBuildResult:
    version: str
    bundle_path: Path
    manifest_path: Path
    sha256: str
    size_bytes: int
    initramfs_gz: bytes


def package_release_bundle(
    out_dir: Path,
    version: str,
    vmlinuz: bytes,
    initramfs_gz: bytes,
) -> ReleaseBuildResult:
    rel_dir = out_dir / "releases" / version / "x86_64"
    rel_dir.mkdir(parents=True, exist_ok=True)
    bundle_path = rel_dir / "bundle.tar.gz"
    manifest_path = rel_dir / "manifest.json"
    os_version_bytes = f"Kiri Linux {version}\n".encode("utf-8")

    mtime = int(os.environ.get("SOURCE_DATE_EPOCH", time.time()))
    partial = bundle_path.with_name("bundle.tar.gz.partial")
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

    digest = sha256_file(bundle_path)
    size_bytes = bundle_path.stat().st_size
    manifest = {
        "image": f"Kiri Linux {version}",
        "arch": "x86_64",
        "bundle_path": f"/v1/releases/{version}/x86_64/bundle.tar.gz",
        "sha256": digest,
        "size_bytes": size_bytes,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
    return ReleaseBuildResult(
        version=version,
        bundle_path=bundle_path,
        manifest_path=manifest_path,
        sha256=digest,
        size_bytes=size_bytes,
        initramfs_gz=initramfs_gz,
    )


# ---------------------------------------------------------------- FAT32 & GPT Disk Image


def short_checksum(name11: bytes) -> int:
    total = 0
    for byte in name11:
        total = (((total & 1) << 7) + (total >> 1) + byte) & 0xFF
    return total


def split_83(name: str) -> tuple[str, str] | None:
    if name.count(".") > 1:
        return None
    base, _, ext = name.partition(".")
    if not base or len(base) > 8 or len(ext) > 3:
        return None
    if any(ch not in SHORT_CHARS for ch in base + ext):
        return None
    return base, ext


def alias_for(name: str, taken: set[str], is_dir: bool) -> str:
    upper = name.upper()
    base_src, ext_src = upper, ""
    if not is_dir and "." in upper:
        base_src, _, ext_src = upper.rpartition(".")
    base = "".join(ch for ch in base_src if ch in SHORT_CHARS) or "FILE"
    ext = "".join(ch for ch in ext_src if ch in SHORT_CHARS)[:3]
    for n in range(1, 1_000_000):
        tail = f"~{n}"
        candidate = base[: 8 - len(tail)] + tail + (f".{ext}" if ext else "")
        if candidate not in taken:
            return candidate
    raise BuildError(f"no free 8.3 alias for {name}")


def lfn_entries(name: str, checksum: int) -> list[bytes]:
    encoded = name.encode("utf-16-le")
    units = list(struct.unpack(f"<{len(encoded) // 2}H", encoded))
    count = math.ceil((len(units) + 1) / 13)
    padded = units + [0] + [0xFFFF] * (count * 13 - len(units) - 1)
    records = []
    for seq in range(count):
        chunk = padded[seq * 13 : (seq + 1) * 13]
        order = (seq + 1) | (0x40 if seq == count - 1 else 0)
        records.append(
            struct.pack(
                "<B5HBBB6HH2H",
                order,
                *chunk[0:5],
                0x0F,
                0,
                checksum,
                *chunk[5:11],
                0,
                *chunk[11:13],
            )
        )
    return records[::-1]


def dir_record(name11: bytes, attr: int, cluster: int, size: int, stamp: tuple[int, int]) -> bytes:
    date, time_ = stamp
    return struct.pack(
        "<11sBBBHHHHHHHI",
        name11,
        attr,
        0,
        0,
        time_,
        date,
        date,
        (cluster >> 16) & 0xFFFF,
        time_,
        date,
        cluster & 0xFFFF,
        size,
    )


def fat_timestamp() -> tuple[int, int]:
    now = time.localtime(int(os.environ.get("SOURCE_DATE_EPOCH", time.time())))
    date = ((max(now.tm_year, 1980) - 1980) << 9) | (now.tm_mon << 5) | now.tm_mday
    time_ = (now.tm_hour << 11) | (now.tm_min << 5) | (now.tm_sec // 2)
    return date, time_


@dataclass
class _FatNode:
    name: str
    is_dir: bool
    data: bytes = b""
    children: dict[str, "_FatNode"] = field(default_factory=dict)
    short: str = ""
    cluster: int = 0
    run: list[int] = field(default_factory=list)


def _fat_insert(root: _FatNode, path: str, data: bytes) -> None:
    parts = [p for p in path.split("/") if p]
    node = root
    for part in parts[:-1]:
        if part not in node.children:
            node.children[part] = _FatNode(part, True)
        node = node.children[part]
    if parts[-1] in node.children:
        raise BuildError(f"duplicate FAT32 entry {path}")
    node.children[parts[-1]] = _FatNode(parts[-1], False, data)


def _exact_short(child: _FatNode) -> tuple[str, str] | None:
    if not child.is_dir:
        return split_83(child.name)
    if child.name and len(child.name) <= 8 and all(ch in SHORT_CHARS for ch in child.name):
        return child.name, ""
    return None


def _assign_shorts(node: _FatNode) -> None:
    taken: set[str] = set()
    for child in sorted(node.children.values(), key=lambda c: c.name):
        exact = _exact_short(child)
        if exact is not None:
            base, ext = exact
            child.short = base + (f".{ext}" if ext else "")
        else:
            child.short = alias_for(child.name, taken, child.is_dir)
        taken.add(child.short)
        if child.is_dir:
            _assign_shorts(child)


def _short11(short: str) -> bytes:
    base, _, ext = short.partition(".")
    return base.ljust(8).encode("ascii") + ext.ljust(3).encode("ascii")


def _dir_bytes(node: _FatNode, parent_cluster: int | None, stamp: tuple[int, int], volume_label: str | None = None) -> bytes:
    out = bytearray()
    if parent_cluster is None and volume_label:
        # Root directory volume label entry so `blkid` / GRUB `search --label KIRI_BOOT` sees it.
        out += dir_record(volume_label.encode("ascii").ljust(11)[:11], 0x08, 0, 0, stamp)
    if parent_cluster is not None:
        out += dir_record(b".".ljust(11), 0x10, node.cluster, 0, stamp)
        out += dir_record(b"..".ljust(11), 0x10, parent_cluster, 0, stamp)
    for child in sorted(node.children.values(), key=lambda c: c.name):
        name11 = _short11(child.short)
        if child.name != child.short:
            out += b"".join(lfn_entries(child.name, short_checksum(name11)))
        if child.is_dir:
            out += dir_record(name11, 0x10, child.cluster, 0, stamp)
        else:
            out += dir_record(name11, 0x20, child.cluster, len(child.data), stamp)
    return bytes(out)


def _boot_sector(total_sectors: int, spc: int, reserved: int, fat_sectors: int, label: str) -> bytes:
    sector = bytearray(SECTOR)
    sector[0:3] = b"\xeb\x58\x90"
    sector[3:11] = b"KIRIBOOT"
    struct.pack_into(
        "<HBHBHHBHHHIIIHHIHH12sBBBI11s8s",
        sector,
        11,
        SECTOR,
        spc,
        reserved,
        2,
        0,
        0,
        0xF8,
        0,
        63,
        255,
        0,
        total_sectors,
        fat_sectors,
        0,
        0,
        2,
        1,
        6,
        bytes(12),
        0x80,
        0,
        0x29,
        0x4B495249,
        label.encode("ascii").ljust(11)[:11],
        b"FAT32   ",
    )
    sector[510:512] = b"\x55\xaa"
    return bytes(sector)


def _fsinfo(free: int, next_free: int) -> bytes:
    sector = bytearray(SECTOR)
    struct.pack_into("<I", sector, 0, 0x41615252)
    struct.pack_into("<I", sector, 484, 0x61417272)
    struct.pack_into("<I", sector, 488, free)
    struct.pack_into("<I", sector, 492, next_free)
    struct.pack_into("<I", sector, 508, 0xAA550000)
    return bytes(sector)


def write_fat32_file(dest: Path, size_bytes: int, files: dict[str, bytes], label: str) -> None:
    total_sectors = size_bytes // SECTOR
    spc = 8 if total_sectors >= 532_480 else 1
    reserved = 32
    fat_sectors = 1
    while True:
        clusters = (total_sectors - reserved - 2 * fat_sectors) // spc
        needed = math.ceil((clusters + 2) * 4 / SECTOR)
        if needed <= fat_sectors:
            break
        fat_sectors = needed
    if clusters < MIN_FAT32_CLUSTERS:
        raise BuildError(f"FAT32 volume of {size_bytes // MIB} MiB has too few clusters ({clusters})")
    cluster_bytes = spc * SECTOR
    data_start = (reserved + 2 * fat_sectors) * SECTOR

    root = _FatNode("", True)
    for path, data in files.items():
        _fat_insert(root, path, data)
    _assign_shorts(root)

    order: list[_FatNode] = [root]
    parents: dict[int, _FatNode | None] = {id(root): None}
    for node in order:
        for child in sorted(node.children.values(), key=lambda c: c.name):
            if child.is_dir:
                parents[id(child)] = node
                order.append(child)
    all_files = [c for node in order for c in node.children.values() if not c.is_dir]

    fat = [0] * (fat_sectors * SECTOR // 4)
    fat[0] = 0x0FFFFFF8
    fat[1] = 0x0FFFFFFF
    next_cluster = 3

    def allocate(count: int) -> list[int]:
        nonlocal next_cluster
        if count <= 0:
            return []
        if next_cluster + count - 1 > clusters + 1:
            raise BuildError(f"FAT32 volume {label} ({size_bytes // MIB} MiB) out of space")
        run = list(range(next_cluster, next_cluster + count))
        next_cluster += count
        return run

    def link(run: list[int]) -> None:
        for a, b in zip(run, run[1:]):
            fat[a] = b
        if run:
            fat[run[-1]] = 0x0FFFFFFF

    stamp = fat_timestamp()
    for node in order:
        vol_lbl = label if node is root else None
        size = len(_dir_bytes(node, None if node is root else 0, stamp, vol_lbl))
        count = max(1, math.ceil(size / cluster_bytes))
        node.run = [2] + allocate(count - 1) if node is root else allocate(count)
        node.cluster = node.run[0]
        link(node.run)
    for node in all_files:
        node.run = allocate(math.ceil(len(node.data) / cluster_bytes)) if node.data else []
        node.cluster = node.run[0] if node.run else 0
        link(node.run)

    with dest.open("wb") as f:
        f.truncate(size_bytes)
        boot = _boot_sector(total_sectors, spc, reserved, fat_sectors, label)
        fsinfo = _fsinfo(free=clusters - (next_cluster - 2), next_free=next_cluster)
        f.seek(0)
        f.write(boot)
        f.seek(SECTOR)
        f.write(fsinfo)
        f.seek(6 * SECTOR)
        f.write(boot)
        f.seek(7 * SECTOR)
        f.write(fsinfo)

        fat_bytes = struct.pack(f"<{len(fat)}I", *fat)
        for copy in range(2):
            f.seek((reserved + copy * fat_sectors) * SECTOR)
            f.write(fat_bytes)

        def write_run(run: list[int], payload: bytes) -> None:
            if not run or not payload:
                return
            # Runs allocated above are contiguous, so write in one seek!
            start = data_start + (run[0] - 2) * cluster_bytes
            f.seek(start)
            f.write(payload)

        for node in order:
            parent = parents[id(node)]
            parent_cluster = None if node is root else (0 if parent is root else parent.cluster)
            vol_lbl = label if node is root else None
            write_run(node.run, _dir_bytes(node, parent_cluster, stamp, vol_lbl))
        for node in all_files:
            write_run(node.run, node.data)


@dataclass(frozen=True)
class Partition:
    index: int
    name: str
    type_guid: uuid.UUID
    first: int
    last: int

    @property
    def sectors(self) -> int:
        return self.last - self.first + 1

    @property
    def size_bytes(self) -> int:
        return self.sectors * SECTOR


@dataclass(frozen=True)
class Layout:
    total_sectors: int
    first_usable: int
    last_usable: int
    partitions: tuple[Partition, ...]


PARTITION_SPECS: list[tuple[str, uuid.UUID, int | None]] = [
    ("BIOS_BOOT", BIOS_BOOT_TYPE, BIOS_BOOT_MIB),
    ("KIRI_BOOT", EFI_SYSTEM_TYPE, KIRI_BOOT_MIB),
    ("KIRI_STATE", LINUX_DATA_TYPE, None),
]


def compute_layout(total_sectors: int) -> Layout:
    last_usable = total_sectors - FIRST_USABLE_LBA
    parts: list[Partition] = []
    cursor = ALIGN_SECTORS
    for idx, (name, tguid, mib) in enumerate(PARTITION_SPECS, start=1):
        if mib is None:
            sectors = (last_usable - cursor + 1) // ALIGN_SECTORS * ALIGN_SECTORS
            if sectors < 64 * ALIGN_SECTORS:
                raise BuildError(f"disk of {total_sectors * SECTOR // MIB} MiB is too small for {name}")
        else:
            sectors = mib * MIB // SECTOR
        first = cursor
        last = first + sectors - 1
        if last > last_usable:
            raise BuildError(f"partition {name} exceeds disk size")
        parts.append(Partition(idx, name, tguid, first, last))
        cursor = last + 1
    return Layout(total_sectors, FIRST_USABLE_LBA, last_usable, tuple(parts))


def protective_mbr(total_sectors: int) -> bytes:
    size = min(total_sectors - 1, 0xFFFFFFFF)
    entry = struct.pack("<B3sB3sII", 0x00, b"\x00\x02\x00", PROTECTIVE_MBR_TYPE, b"\xff\xff\xff", 1, size)
    return bytes(446) + entry + bytes(48) + MBR_SIGNATURE


def entry_array(layout: Layout) -> bytes:
    raw = bytearray()
    for part in layout.partitions:
        raw += struct.pack(
            "<16s16sQQQ72s",
            part.type_guid.bytes_le,
            uuid.uuid4().bytes_le,
            part.first,
            part.last,
            0,
            part.name.encode("utf-16-le").ljust(72, b"\0"),
        )
    raw += bytes(ENTRY_ARRAY_BYTES - len(raw))
    return bytes(raw)


def gpt_header(
    *,
    my_lba: int,
    alt_lba: int,
    entries_lba: int,
    disk_guid: bytes,
    entries_crc: int,
    layout: Layout,
) -> bytes:
    body = struct.pack(
        GPT_HEADER_FMT,
        GPT_SIGNATURE,
        GPT_REVISION,
        GPT_HEADER_SIZE,
        0,
        0,
        my_lba,
        alt_lba,
        layout.first_usable,
        layout.last_usable,
        disk_guid,
        entries_lba,
        ENTRY_COUNT,
        ENTRY_SIZE,
        entries_crc,
    )
    crc = zlib.crc32(body)
    body = body[:16] + struct.pack("<I", crc) + body[20:]
    return body.ljust(SECTOR, b"\0")


def render_grub_cfg(cmdline_extra: str) -> str:
    base = DEFAULT_BASE_CMDLINE
    extra = cmdline_extra.strip()
    if extra:
        # Strip any explicit kiri.slot= from extra because each slot entry appends its own kiri.slot=.
        filtered = [t for t in extra.split() if not t.startswith("kiri.slot=")]
        if filtered:
            base = f"{base} {' '.join(filtered)}"
    return (
        "# Generated by build-hetzner-image.py. Rewritten by kiri-initd on A/B slot switch.\n"
        "set timeout=2\n"
        'set default="0"\n'
        'set fallback="1"\n'
        "serial --unit=0 --speed=115200\n"
        "terminal_input serial console\n"
        "terminal_output serial console\n"
        "set gfxmode=1280x720x32,1024x768x32,auto\n"
        "set gfxpayload=keep\n\n"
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


def render_boot_meta(image_tag: str, bundle_sha256: str) -> bytes:
    meta = {
        "active_slot": "A",
        "committed_slot": "A",
        "trial_active": False,
        "boot_attempts": 0,
        "max_attempts": 1,
        "slot_a_image": image_tag,
        "slot_b_image": image_tag,
        "slot_a_sha256": bundle_sha256,
        "slot_b_sha256": bundle_sha256,
    }
    return (json.dumps(meta, indent=2) + "\n").encode("utf-8")


def find_mkfs_ext4() -> str:
    found = shutil.which("mkfs.ext4")
    if found:
        return found
    if Path(MKFS_FALLBACK).is_file():
        return MKFS_FALLBACK
    raise BuildError("mkfs.ext4 not found; install e2fsprogs (brew install e2fsprogs)")


def make_ext4(mkfs: str, image: Path, size_bytes: int, label: str, source_dir: Path | None = None) -> None:
    with image.open("wb") as f:
        f.truncate(size_bytes)
    cmd = [mkfs, "-q", "-F", "-L", label, "-E", "root_owner=0:0"]
    if source_dir is not None:
        cmd += ["-d", str(source_dir)]
    cmd.append(str(image))
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        detail = (res.stderr or res.stdout).strip()
        raise BuildError(f"mkfs.ext4 failed (rc={res.returncode}): {detail}")


def copy_sparse_into(src: Path, dst_fh: io.BufferedWriter, dst_offset: int) -> None:
    """Copy `src` into `dst_fh` at `dst_offset`, skipping all-zero 1 MiB chunks to keep raw file sparse."""
    chunk_sz = 1 << 20
    zero_chunk = bytes(chunk_sz)
    pos = 0
    with src.open("rb") as sf:
        while True:
            buf = sf.read(chunk_sz)
            if not buf:
                break
            if buf != zero_chunk[: len(buf)]:
                dst_fh.seek(dst_offset + pos)
                dst_fh.write(buf)
            pos += len(buf)


def compress_gzip_file(src: Path, dst: Path) -> None:
    partial = dst.with_name(dst.name + ".partial")
    mtime = int(os.environ.get("SOURCE_DATE_EPOCH", time.time()))
    with src.open("rb") as sf, partial.open("wb") as raw_out:
        with gzip.GzipFile(filename=src.name, mode="wb", fileobj=raw_out, compresslevel=4, mtime=mtime) as gz:
            shutil.copyfileobj(sf, gz, length=1 << 20)
    os.replace(partial, dst)


def build_raw_disk_image(
    out_dir: Path,
    size_mib: int,
    cmdline_extra: str,
    grub_efi: bytes,
    vmlinuz: bytes,
    rel_020: ReleaseBuildResult,
    k3s_path: Path,
    k3s_version: str,
) -> tuple[Path, Path]:
    mkfs = find_mkfs_ext4()
    layout = compute_layout(size_mib * MIB // SECTOR)
    parts = {p.name: p for p in layout.partitions}

    grub_cfg = render_grub_cfg(cmdline_extra).encode("utf-8")
    # Forwarder for Debian monolithic grubx64.efi (whose built-in prefix is /EFI/debian) and
    # legacy /grub/grub.cfg paths so every GRUB build loads /boot/grub/grub.cfg dynamically.
    forward_cfg = (
        b"search --no-floppy --set=root --label KIRI_BOOT\n"
        b"configfile ($root)/boot/grub/grub.cfg\n"
    )
    os_ver_bytes = b"Kiri Linux 0.2.0\n"

    esp_files = {
        "EFI/BOOT/BOOTX64.EFI": grub_efi,
        "EFI/BOOT/grub.cfg": grub_cfg,
        "EFI/debian/grub.cfg": forward_cfg,
        "boot/grub/grub.cfg": grub_cfg,
        "grub/grub.cfg": forward_cfg,
        "boot.json": render_boot_meta("Kiri Linux 0.2.0", rel_020.sha256),
        "kiri/slot-a/vmlinuz": vmlinuz,
        "kiri/slot-a/initramfs.cpio.gz": rel_020.initramfs_gz,
        "kiri/slot-a/os-version": os_ver_bytes,
        "kiri/slot-b/vmlinuz": vmlinuz,
        "kiri/slot-b/initramfs.cpio.gz": rel_020.initramfs_gz,
        "kiri/slot-b/os-version": os_ver_bytes,
    }

    raw_path = out_dir / "kiri-linux-hetzner-x86_64.raw"
    gz_path = out_dir / "kiri-linux-hetzner-x86_64.raw.gz"

    with tempfile.TemporaryDirectory(prefix="kiri-hetzner-disk-") as tmp_str:
        tmp = Path(tmp_str)
        esp_img = tmp / "kiri_boot.fat32"
        log(f"formatting {parts['KIRI_BOOT'].size_bytes // MIB} MiB FAT32 KIRI_BOOT partition")
        write_fat32_file(esp_img, parts["KIRI_BOOT"].size_bytes, esp_files, "KIRI_BOOT")

        state_seed = tmp / "state-seed"
        (state_seed / "bin").mkdir(parents=True)
        k3s_san = sanitize_k3s_version(k3s_version)
        seeded_k3s = state_seed / "bin" / f"k3s-{k3s_san}"
        shutil.copy2(k3s_path, seeded_k3s)
        seeded_k3s.chmod(0o755)

        state_img = tmp / "kiri_state.ext4"
        log(f"formatting {parts['KIRI_STATE'].size_bytes // MIB} MiB ext4 KIRI_STATE partition")
        make_ext4(mkfs, state_img, parts["KIRI_STATE"].size_bytes, "KIRI_STATE", state_seed)

        total = layout.total_sectors
        disk_guid = uuid.uuid4().bytes_le
        entries = entry_array(layout)
        entries_crc = zlib.crc32(entries)
        primary = gpt_header(
            my_lba=1,
            alt_lba=total - 1,
            entries_lba=2,
            disk_guid=disk_guid,
            entries_crc=entries_crc,
            layout=layout,
        )
        backup = gpt_header(
            my_lba=total - 1,
            alt_lba=1,
            entries_lba=total - 1 - ENTRY_ARRAY_SECTORS,
            disk_guid=disk_guid,
            entries_crc=entries_crc,
            layout=layout,
        )

        partial = raw_path.with_name(raw_path.name + ".partial")
        with partial.open("wb") as f:
            f.truncate(total * SECTOR)
            f.seek(0)
            f.write(protective_mbr(total))
            f.seek(SECTOR)
            f.write(primary)
            f.seek(2 * SECTOR)
            f.write(entries)
            # BIOS_BOOT (p1) is intentionally left zeroed for GRUB i386-pc core.img installation.
            copy_sparse_into(esp_img, f, parts["KIRI_BOOT"].first * SECTOR)
            copy_sparse_into(state_img, f, parts["KIRI_STATE"].first * SECTOR)
            f.seek((total - 1 - ENTRY_ARRAY_SECTORS) * SECTOR)
            f.write(entries)
            f.seek((total - 1) * SECTOR)
            f.write(backup)
            f.flush()
            os.fsync(f.fileno())
        os.replace(partial, raw_path)

    verify_raw_disk(raw_path, layout)
    log(f"compressing {raw_path.name} -> {gz_path.name}")
    compress_gzip_file(raw_path, gz_path)
    return raw_path, gz_path


def render_iso_grub_cfg(
    cmdline_extra: str,
    base_cmdline: str = DEFAULT_BASE_CMDLINE,
    arm64: bool = False,
) -> str:
    base = base_cmdline
    extra = cmdline_extra.strip()
    if extra:
        filtered = [t for t in extra.split() if not t.startswith("kiri.slot=")]
        if filtered:
            base = f"{base} {' '.join(filtered)}"
    term_block = (
        "terminal_input console\n"
        "terminal_output console\n"
        if arm64
        else (
            "serial --unit=0 --speed=115200\n"
            "terminal_input serial console\n"
            "terminal_output serial console\n"
        )
    )
    return (
        "# Generated by build-hetzner-image.py for bootable UEFI ISO media.\n"
        "set timeout=4\n"
        'set default="0"\n'
        f"{term_block}"
        "insmod all_video\n"
        "set gfxmode=1280x720x32,1024x768x32,auto\n"
        "set gfxpayload=keep\n\n"
        'menuentry "Install Kiri Linux to Disk (Interactive TUI)" --id kiri-install {\n'
        '    echo "Loading Kiri Linux kernel and initramfs..."\n'
        f"    linux /kiri/slot-a/vmlinuz {base} kiri.slot=a kiri.install=1\n"
        "    initrd /kiri/slot-a/initramfs.cpio.gz\n"
        "}\n\n"
        'menuentry "Boot Kiri Linux Live (RAM Mode, No Disk Wipe)" --id kiri-live {\n'
        '    echo "Loading Kiri Linux live system..."\n'
        f"    linux /kiri/slot-a/vmlinuz {base} kiri.slot=a\n"
        "    initrd /kiri/slot-a/initramfs.cpio.gz\n"
        "}\n"
    )


def _fat16_short_name(name: str) -> bytes:
    if "." in name:
        stem, ext = name.rsplit(".", 1)
    else:
        stem, ext = name, ""
    return stem.upper().encode("ascii")[:8].ljust(8, b" ") + ext.upper().encode("ascii")[:3].ljust(3, b" ")


def _build_fat16_efi_img(files: dict[str, bytes], size_mib: int = 8) -> bytes:
    """Builds a minimal, spec-compliant FAT16 EFI System Partition image for El Torito boot."""
    bps = 512
    spc = 2
    cluster_bytes = bps * spc
    reserved = 1
    num_fats = 2
    root_entries = 512
    root_sectors = (root_entries * 32) // bps
    total_sectors = size_mib * 2048
    fat_sectors = 32
    data_start = reserved + num_fats * fat_sectors + root_sectors
    max_clusters = (total_sectors - data_start) // spc
    if not (4085 <= max_clusters < 65525):
        raise BuildError(f"FAT16 cluster count out of range: {max_clusters}")

    img = bytearray(total_sectors * bps)
    # FAT16 Boot Sector / BPB
    img[0:3] = b"\xeb\x3c\x90"
    img[3:11] = b"KIRIISO "
    struct.pack_into("<H", img, 11, bps)
    img[13] = spc
    struct.pack_into("<H", img, 14, reserved)
    img[16] = num_fats
    struct.pack_into("<H", img, 17, root_entries)
    struct.pack_into("<H", img, 19, total_sectors if total_sectors < 65536 else 0)
    img[21] = 0xF8
    struct.pack_into("<H", img, 22, fat_sectors)
    struct.pack_into("<H", img, 24, 32)
    struct.pack_into("<H", img, 26, 64)
    struct.pack_into("<I", img, 28, 0)
    struct.pack_into("<I", img, 32, 0 if total_sectors < 65536 else total_sectors)
    img[36] = 0x80
    img[38] = 0x29
    struct.pack_into("<I", img, 39, 0x4B495249)
    img[43:54] = b"KIRI_EFI   "
    img[54:62] = b"FAT16   "
    img[510:512] = b"\x55\xaa"

    fat = [0] * (fat_sectors * bps // 2)
    fat[0] = 0xFFF8
    fat[1] = 0xFFFF
    next_cluster = 2

    def alloc_chain(data: bytes) -> int:
        nonlocal next_cluster
        n_cl = max(1, (len(data) + cluster_bytes - 1) // cluster_bytes)
        start = next_cluster
        if start + n_cl >= max_clusters + 2:
            raise BuildError("FAT16 efiboot.img out of space")
        for i in range(n_cl):
            c = start + i
            fat[c] = (c + 1) if i + 1 < n_cl else 0xFFFF
            off = (data_start + (c - 2) * spc) * bps
            chunk = data[i * cluster_bytes : (i + 1) * cluster_bytes]
            img[off : off + len(chunk)] = chunk
        next_cluster += n_cl
        return start

    def make_entry(name83: bytes, attr: int, cluster: int, size: int) -> bytes:
        e = bytearray(32)
        e[0:11] = name83
        e[11] = attr
        struct.pack_into("<H", e, 26, cluster)
        struct.pack_into("<I", e, 28, size)
        return bytes(e)

    # Build directory tree
    tree: dict[str, object] = {}
    for rel, data in files.items():
        parts = [p for p in rel.strip("/").split("/") if p]
        cur = tree
        for d in parts[:-1]:
            cur = cur.setdefault(d, {})  # type: ignore[assignment]
        cur[parts[-1]] = data

    def write_dir(node: dict[str, object], parent_cluster: int, is_root: bool) -> int:
        entries = bytearray()
        my_cluster = 0 if is_root else next_cluster
        if not is_root:
            my_cluster = alloc_chain(b"\x00" * cluster_bytes)
            entries.extend(make_entry(b".          ", 0x10, my_cluster, 0))
            entries.extend(make_entry(b"..         ", 0x10, parent_cluster, 0))
        for name in sorted(node.keys()):
            val = node[name]
            if isinstance(val, dict):
                sub_cl = write_dir(val, my_cluster, False)
                entries.extend(make_entry(_fat16_short_name(name), 0x10, sub_cl, 0))
            else:
                assert isinstance(val, (bytes, bytearray))
                f_cl = alloc_chain(val) if len(val) > 0 else 0
                entries.extend(make_entry(_fat16_short_name(name), 0x20, f_cl, len(val)))
        if is_root:
            root_off = (reserved + num_fats * fat_sectors) * bps
            img[root_off : root_off + len(entries)] = entries
        else:
            if len(entries) > cluster_bytes:
                raise BuildError("FAT16 directory exceeds 1 cluster")
            off = (data_start + (my_cluster - 2) * spc) * bps
            img[off : off + len(entries)] = entries
        return my_cluster

    write_dir(tree, 0, True)
    fat_bytes = struct.pack(f"<{len(fat)}H", *fat)
    for fi in range(num_fats):
        foff = (reserved + fi * fat_sectors) * bps
        img[foff : foff + len(fat_bytes)] = fat_bytes
    return bytes(img)


def _iso_both16(v: int) -> bytes:
    return struct.pack("<H", v) + struct.pack(">H", v)


def _iso_both32(v: int) -> bytes:
    return struct.pack("<I", v) + struct.pack(">I", v)


def _rr_nm(name: str) -> bytes:
    raw = name.encode("utf-8")
    return b"NM" + bytes([5 + len(raw), 1, 0]) + raw


def _rr_px(is_dir: bool) -> bytes:
    mode = 0o040755 if is_dir else 0o100644
    nlink = 2 if is_dir else 1
    return b"PX" + bytes([36, 1]) + _iso_both32(mode) + _iso_both32(nlink) + _iso_both32(0) + _iso_both32(0)


def _iso_dir_record(
    iso_name: bytes,
    lba: int,
    size: int,
    is_dir: bool,
    sys_use: bytes = b"",
) -> bytes:
    rec = bytearray(33 + len(iso_name))
    rec[2:10] = _iso_both32(lba)
    rec[10:18] = _iso_both32(size)
    # Fixed deterministic timestamp (2026-12-15 12:00:00 UTC)
    rec[18:25] = bytes([126, 12, 15, 12, 0, 0, 0])
    rec[25] = 0x02 if is_dir else 0x00
    rec[28:32] = _iso_both16(1)
    rec[32] = len(iso_name)
    rec[33 : 33 + len(iso_name)] = iso_name
    if len(iso_name) % 2 == 0:
        rec.append(0)
    if sys_use:
        rec.extend(sys_use)
    if len(rec) % 2 == 1:
        rec.append(0)
    rec[0] = len(rec)
    return bytes(rec)


def _iso_short_id(name: str, is_dir: bool) -> bytes:
    clean = re.sub(r"[^A-Z0-9_.]", "_", name.upper())
    if is_dir:
        return clean.replace(".", "_")[:30].encode("ascii")
    if "." in clean:
        stem, ext = clean.rsplit(".", 1)
        stem = stem.replace(".", "_")[:20]
        ext = ext[:8]
        return f"{stem}.{ext};1".encode("ascii")
    return f"{clean[:24]}.;1".encode("ascii")


def build_iso_image(
    out_dir: Path,
    cmdline_extra: str,
    grub_efi: bytes,
    vmlinuz: bytes,
    initramfs_gz: bytes,
    *,
    efi_name: str = "BOOTX64.EFI",
    iso_name: str = "kiri-linux-x86_64.iso",
    base_cmdline: str = DEFAULT_BASE_CMDLINE,
    arm64: bool = False,
    extra_efi_files: dict[str, bytes] | None = None,
    extra_iso_files: dict[str, Path] | None = None,
    custom_grub_cfg: bytes | None = None,
) -> Path:
    """Builds a pure-Python UEFI bootable El Torito ISO 9660 + Rock Ridge image (no xorriso required)."""
    ISO_BLK = 2048
    iso_path = out_dir / iso_name
    partial = out_dir / f"{iso_name}.partial"

    iso_grub_cfg = (
        custom_grub_cfg
        if custom_grub_cfg is not None
        else render_iso_grub_cfg(cmdline_extra, base_cmdline=base_cmdline, arm64=arm64).encode("utf-8")
    )
    efi_forward_cfg = (
        "insmod iso9660\n"
        "search --no-floppy --set=root --file /kiri/slot-a/vmlinuz\n"
        "configfile /boot/grub/grub.cfg\n"
    ).encode("utf-8")

    efi_map: dict[str, bytes] = {
        f"EFI/BOOT/{efi_name}": grub_efi,
        "EFI/BOOT/grub.cfg": efi_forward_cfg,
        "EFI/debian/grub.cfg": efi_forward_cfg,
    }
    if extra_efi_files:
        for rel, data in extra_efi_files.items():
            efi_map[rel] = data

    efiboot_img = _build_fat16_efi_img(efi_map, size_mib=8)

    iso_files: dict[str, bytes] = {
        "boot/grub/grub.cfg": iso_grub_cfg,
        "grub/grub.cfg": efi_forward_cfg,
        f"EFI/BOOT/{efi_name}": grub_efi,
        "EFI/BOOT/grub.cfg": efi_forward_cfg,
        "EFI/debian/grub.cfg": efi_forward_cfg,
        "kiri/slot-a/vmlinuz": vmlinuz,
        "kiri/slot-a/initramfs.cpio.gz": initramfs_gz,
        "efiboot.img": efiboot_img,
    }
    if extra_efi_files:
        for rel, data in extra_efi_files.items():
            iso_files[rel] = data

    # Build directory tree
    class _Node:
        def __init__(self, name: str, is_dir: bool, data: bytes = b"", src_path: Path | None = None) -> None:
            self.name = name
            self.is_dir = is_dir
            self.data = data
            self.src_path = src_path
            self.children: dict[str, _Node] = {}
            self.parent: _Node | None = None
            self.lba = 0
            self.size = src_path.stat().st_size if src_path is not None else len(data)
            self.dir_bytes = b""

    def _add_file_node(rel: str, data: bytes = b"", src_path: Path | None = None) -> None:
        parts = [p for p in rel.strip("/").split("/") if p]
        cur = root
        for d in parts[:-1]:
            if d not in cur.children:
                child = _Node(d, True)
                child.parent = cur
                cur.children[d] = child
            cur = cur.children[d]
        fnode = _Node(parts[-1], False, data=data, src_path=src_path)
        fnode.parent = cur
        cur.children[parts[-1]] = fnode

    root = _Node("", True)
    root.parent = root
    for rel, data in iso_files.items():
        _add_file_node(rel, data=data)
    if extra_iso_files:
        for rel, fpath in extra_iso_files.items():
            _add_file_node(rel, src_path=fpath)

    # Collect directories and files in deterministic BFS order
    dirs: list[_Node] = []
    files: list[_Node] = []
    queue = [root]
    while queue:
        d = queue.pop(0)
        dirs.append(d)
        for cname in sorted(d.children.keys()):
            ch = d.children[cname]
            if ch.is_dir:
                queue.append(ch)
            else:
                files.append(ch)

    # Reserve sectors: 0..15 system area, 16 PVD, 17 Boot Record, 18 Terminator, 19 Boot Catalog
    # 20.. directory extents (each dir fits in 1 block = 2048 B), then file extents
    next_lba = 20
    for d in dirs:
        d.lba = next_lba
        d.size = ISO_BLK
        next_lba += 1
    for fn in files:
        fn.lba = next_lba
        n_blks = max(1, (fn.size + ISO_BLK - 1) // ISO_BLK)
        next_lba += n_blks
    total_blocks = next_lba

    # Serialize directory extents with Rock Ridge SUSP (SP + ER on root '.', PX + NM on entries)
    rr_sp = b"SP" + bytes([7, 1, 0xBE, 0xEF, 0])
    rr_er_id = b"RRIP_1991A"
    rr_er_desc = b"THE ROCK RIDGE INTERCHANGE PROTOCOL PROVIDES SUPPORT FOR POSIX FILE SYSTEM SEMANTICS"
    rr_er_src = b"PLEASE CONTACT DISC PUBLISHER FOR SPECIFICATION SOURCE."
    rr_er = (
        b"ER"
        + bytes([8 + len(rr_er_id) + len(rr_er_desc) + len(rr_er_src), 1, len(rr_er_id), len(rr_er_desc), len(rr_er_src), 1])
        + rr_er_id
        + rr_er_desc
        + rr_er_src
    )
    for d in dirs:
        buf = bytearray()
        dot_su = (rr_sp + rr_er if d is root else b"") + _rr_px(True)
        buf.extend(_iso_dir_record(b"\x00", d.lba, d.size, True, dot_su))
        parent = d.parent or root
        buf.extend(_iso_dir_record(b"\x01", parent.lba, parent.size, True, _rr_px(True)))
        for cname in sorted(d.children.keys()):
            ch = d.children[cname]
            su = _rr_px(ch.is_dir) + _rr_nm(ch.name)
            rec = _iso_dir_record(_iso_short_id(ch.name, ch.is_dir), ch.lba, ch.size, ch.is_dir, su)
            if len(buf) + len(rec) > ISO_BLK:
                raise BuildError(f"ISO directory {d.name!r} exceeded 1 logical block")
            buf.extend(rec)
        d.dir_bytes = bytes(buf).ljust(ISO_BLK, b"\x00")

    # Primary Volume Descriptor (sector 16)
    pvd = bytearray(ISO_BLK)
    pvd[0] = 1
    pvd[1:6] = b"CD001"
    pvd[6] = 1
    pvd[8:40] = b"LINUX".ljust(32, b" ")
    pvd[40:72] = b"KIRI_LINUX".ljust(32, b" ")
    pvd[80:88] = _iso_both32(total_blocks)
    pvd[120:124] = _iso_both16(1)
    pvd[124:128] = _iso_both16(1)
    pvd[128:132] = _iso_both16(ISO_BLK)
    root_rec = _iso_dir_record(b"\x00", root.lba, root.size, True)
    pvd[156 : 156 + len(root_rec)] = root_rec
    pvd[190:318] = b"KIRI LINUX".ljust(128, b" ")
    pvd[318:446] = b"KIRI LINUX".ljust(128, b" ")
    pvd[574:702] = b"KIRI ISO BUILDER".ljust(128, b" ")
    pvd[813:830] = b"2026121512000000\x00"
    pvd[830:847] = b"2026121512000000\x00"
    pvd[847:864] = b"0000000000000000\x00"
    pvd[864:881] = b"0000000000000000\x00"
    pvd[881] = 1

    # El Torito Boot Record Volume Descriptor (sector 17)
    brvd = bytearray(ISO_BLK)
    brvd[0] = 0
    brvd[1:6] = b"CD001"
    brvd[6] = 1
    brvd[7:39] = b"EL TORITO SPECIFICATION".ljust(32, b"\x00")
    struct.pack_into("<I", brvd, 71, 19)  # Boot Catalog at LBA 19

    # Volume Descriptor Set Terminator (sector 18)
    term = bytearray(ISO_BLK)
    term[0] = 255
    term[1:6] = b"CD001"
    term[6] = 1

    # El Torito Boot Catalog (sector 19)
    efiboot_node = root.children["efiboot.img"]
    cat = bytearray(ISO_BLK)
    # Validation Entry: Platform ID 0xEF = UEFI
    val = bytearray(32)
    val[0] = 0x01
    val[1] = 0xEF
    val[4:28] = b"KIRI LINUX UEFI".ljust(24, b"\x00")
    val[30] = 0x55
    val[31] = 0xAA
    words = struct.unpack("<16H", val)
    csum = (-sum(words)) & 0xFFFF
    struct.pack_into("<H", val, 28, csum)
    cat[0:32] = val
    # Initial/Default Boot Entry (No Emulation, 4 MiB = 8192 x 512B sectors)
    ent = bytearray(32)
    ent[0] = 0x88
    ent[1] = 0x00
    struct.pack_into("<H", ent, 6, len(efiboot_img) // 512)
    struct.pack_into("<I", ent, 8, efiboot_node.lba)
    cat[32:64] = ent

    log(f"building UEFI El Torito ISO {iso_path.name} ({total_blocks * ISO_BLK // MIB} MiB)")
    with partial.open("wb") as f:
        f.write(b"\x00" * (16 * ISO_BLK))
        f.write(pvd)
        f.write(brvd)
        f.write(term)
        f.write(cat)
        for d in dirs:
            f.write(d.dir_bytes)
        for fn in files:
            if fn.src_path is not None:
                with fn.src_path.open("rb") as sf:
                    while True:
                        chunk = sf.read(4 * 1024 * 1024)
                        if not chunk:
                            break
                        f.write(chunk)
            else:
                f.write(fn.data)
            rem = fn.size % ISO_BLK
            if rem:
                f.write(b"\x00" * (ISO_BLK - rem))
        f.flush()
        os.fsync(f.fileno())
    os.replace(partial, iso_path)
    return iso_path


def verify_raw_disk(path: Path, layout: Layout) -> None:
    size = path.stat().st_size
    if size != layout.total_sectors * SECTOR:
        raise BuildError(f"raw disk size mismatch: got {size}, expected {layout.total_sectors * SECTOR}")
    with path.open("rb") as f:
        mbr = f.read(SECTOR)
        if mbr[510:512] != MBR_SIGNATURE or mbr[450] != PROTECTIVE_MBR_TYPE:
            raise BuildError("protective MBR verification failed")
        hdr = f.read(SECTOR)
        if hdr[:8] != GPT_SIGNATURE:
            raise BuildError("primary GPT header signature missing")
        esp_part = layout.partitions[1]
        f.seek(esp_part.first * SECTOR)
        bpb = f.read(SECTOR)
        if bpb[510:512] != MBR_SIGNATURE or bpb[82:90] != b"FAT32   ":
            raise BuildError("KIRI_BOOT FAT32 superblock verification failed")
        state_part = layout.partitions[2]
        f.seek(state_part.first * SECTOR + 1024)
        sb = f.read(1024)
        magic = struct.unpack_from("<H", sb, EXT4_MAGIC_OFFSET)[0]
        label = sb[EXT4_LABEL_OFFSET : EXT4_LABEL_OFFSET + 16].split(b"\0", 1)[0].decode("ascii")
        if magic != EXT4_MAGIC or label != "KIRI_STATE":
            raise BuildError(f"KIRI_STATE ext4 superblock check failed (magic=0x{magic:x}, label={label!r})")


# ---------------------------------------------------------------- CLI


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build bootable x86_64 Kiri Linux Hetzner Cloud images and 0.2.0/0.2.1 A/B release bundles."
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=DEFAULT_OUT,
        help="output directory for Hetzner Cloud artifacts (default: dist/hetzner)",
    )
    parser.add_argument(
        "--cache-dir",
        type=Path,
        default=DEFAULT_CACHE,
        help="cache directory for Alpine kernel, k3s, CNI, BusyBox, and GRUB (default: dist/x86_64-cache)",
    )
    parser.add_argument("--with-gpu-drivers", action="store_true",
                        help="include GPU firmware and Nouveau, AMDGPU and Intel DRM drivers")
    parser.add_argument(
        "--build",
        action="store_true",
        help="compile static x86_64-unknown-linux-musl Rust binaries via cargo zigbuild",
    )
    parser.add_argument(
        "--cmdline-extra",
        default="",
        help="extra kernel command-line parameters (e.g. 'kiri.fleet=... kiri.ca_fp=... kiri.join=...')",
    )
    parser.add_argument(
        "--size-mib",
        type=int,
        default=DEFAULT_DISK_MIB,
        help=f"raw GPT disk image size in MiB (default: {DEFAULT_DISK_MIB})",
    )
    parser.add_argument(
        "--k3s-version",
        default=DEFAULT_K3S_VERSION,
        help=f"k3s x86_64 version to bundle (default: {DEFAULT_K3S_VERSION})",
    )
    parser.add_argument(
        "--cni-version",
        default=DEFAULT_CNI_VERSION,
        help=f"containernetworking/plugins version to bundle (default: {DEFAULT_CNI_VERSION})",
    )
    parser.add_argument(
        "--skip-raw-image",
        action="store_true",
        help="only build 0.2.0 and 0.2.1 release bundles, skip raw GPT disk image",
    )
    parser.add_argument(
        "--bin-dir",
        type=Path,
        default=None,
        help="directory containing prebuilt x86_64 kiri-initd, kiri, and kiri-init binaries",
    )
    parser.add_argument(
        "--initramfs-compress",
        choices=("zstd", "xz", "gzip"),
        default="zstd",
        help="initramfs compression (default: zstd -19 for <100 MiB bundle and faster boot)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        min_mib = BIOS_BOOT_MIB + KIRI_BOOT_MIB + 128
        if not args.skip_raw_image and args.size_mib < min_mib:
            raise BuildError(f"--size-mib must be at least {min_mib} MiB")

        out_dir: Path = args.out.resolve()
        cache_dir: Path = args.cache_dir.resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
        cache_dir.mkdir(parents=True, exist_ok=True)

        t0 = time.time()
        initd_path, kiri_path, kiri_init_path = resolve_local_binaries(args.build, args.bin_dir)
        log(
            f"reusing musl binaries: kiri-initd ({initd_path.stat().st_size:,} B), "
            f"kiri ({kiri_path.stat().st_size:,} B), kiri-init ({kiri_init_path.stat().st_size:,} B)"
        )

        k3s_path = ensure_k3s_cached(cache_dir, args.k3s_version)
        cni_plugins = ensure_cni_cached(cache_dir, args.cni_version)

        alpine_index = load_alpine_index(cache_dir)
        kernel = load_alpine_kernel(cache_dir, alpine_index, with_gpu_drivers=args.with_gpu_drivers)
        for note in kernel.notes:
            log(note)
        userspace = ensure_alpine_userspace(cache_dir, alpine_index)
        userspace.extra_files.extend(vm_files(cache_dir, alpine_index, "x86_64", args.with_gpu_drivers))

        initd_bytes = initd_path.read_bytes()
        kiri_bytes = kiri_path.read_bytes()
        kiri_init_bytes = kiri_init_path.read_bytes()
        k3s_bytes = k3s_path.read_bytes()

        releases: dict[str, ReleaseBuildResult] = {}
        for ver in OS_VERSIONS:
            log(f"building Kiri Linux {ver} x86_64 initramfs.cpio.gz and release bundle")
            initramfs_gz = build_version_initramfs_gz(
                ver,
                initd_bytes=initd_bytes,
                kiri_bytes=kiri_bytes,
                kiri_init_bytes=kiri_init_bytes,
                k3s_bytes=k3s_bytes,
                k3s_version=args.k3s_version,
                cni_plugins=cni_plugins,
                userspace=userspace,
                kernel=kernel,
                initramfs_compress=args.initramfs_compress,
                arch="x86_64",
                with_gpu_drivers=args.with_gpu_drivers,
            )
            rel = package_release_bundle(out_dir, ver, kernel.vmlinuz, initramfs_gz)
            releases[ver] = rel

        artifacts: list[tuple[str, Path, str, int]] = []
        for ver in OS_VERSIONS:
            rel = releases[ver]
            artifacts.append(
                (
                    f"release {ver} bundle",
                    rel.bundle_path,
                    rel.sha256,
                    rel.size_bytes,
                )
            )
            m_sha = sha256_file(rel.manifest_path)
            artifacts.append(
                (
                    f"release {ver} manifest",
                    rel.manifest_path,
                    m_sha,
                    rel.manifest_path.stat().st_size,
                )
            )

        if not args.skip_raw_image:
            grub_efi = ensure_grub_efi_cached(cache_dir)
            raw_path, gz_path = build_raw_disk_image(
                out_dir=out_dir,
                size_mib=args.size_mib,
                cmdline_extra=args.cmdline_extra,
                grub_efi=grub_efi,
                vmlinuz=kernel.vmlinuz,
                rel_020=releases["0.2.0"],
                k3s_path=k3s_path,
                k3s_version=args.k3s_version,
            )
            artifacts.append(
                ("raw UEFI/BIOS GPT disk", raw_path, sha256_file(raw_path), raw_path.stat().st_size)
            )
            artifacts.append(
                ("compressed GPT disk", gz_path, sha256_file(gz_path), gz_path.stat().st_size)
            )
            iso_path = build_iso_image(
                out_dir=out_dir,
                cmdline_extra=args.cmdline_extra,
                grub_efi=grub_efi,
                vmlinuz=kernel.vmlinuz,
                initramfs_gz=releases["0.2.0"].initramfs_gz,
            )
            artifacts.append(
                ("bootable UEFI ISO", iso_path, sha256_file(iso_path), iso_path.stat().st_size)
            )

        dt = time.time() - t0
        log(f"\nBuilt Kiri Linux Hetzner Cloud x86_64 artifacts in {dt:.1f}s ({out_dir}):")
        for label, path, digest, sz in artifacts:
            rel_disp = path.relative_to(out_dir) if path.is_relative_to(out_dir) else path
            log(f"  {label:<24} {str(rel_disp):<44} {sz:>13,} B  sha256={digest}")
        return 0
    except BuildError as err:
        print(f"error: {err}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
