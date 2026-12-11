#!/usr/bin/env python3
"""Build a bootable raw GPT disk image for a ThinkPad (x86_64 UEFI) as a USB stick or a QEMU disk.

The image is `dist/kiri-thinkpad-x86_64.img` by default. Flash it with dd or Etcher, pick the
USB stick in the F12 boot menu, or boot it with scripts/boot-uefi-x86_64.sh. The layout is:

    /dev/vda1  EFI          128 MiB  FAT32, Limine BOOTX64.EFI, limine.conf, kiri/vmlinuz,
                                      kiri/initramfs.cpio (ESP, type C12A7328-...)
    /dev/vda2  KIRI_BOOT     32 MiB  ext4, boot.json (A/B metadata)
    /dev/vda3  ROOT_A        64 MiB  ext4, /sbin/kiri-initd and /etc/kiri-release (slot A)
    /dev/vda4  ROOT_B        64 MiB  ext4, /etc/kiri-release (standby slot)
    /dev/vda5  KIRI_STATE    rest    ext4 (label kiri-state), persistent node state

Kiri finds its partitions by GPT label (see crates/kiri-initd/src/hw.rs), so the same image runs
from virtio, NVMe, SATA, USB or eMMC device names. The initramfs carries kiri-initd as /init, the
node config, the mTLS PKI in /etc/kiri/pki (generated per build with `kiri-node pki init`, or
given with --pki-dir), and the kernel modules from Alpine's linux-lts package, with
/lib/modules/load.order listing them dependencies first. The CA key is inside the image, so
treat the image as a secret and do not publish it.

Only the Python standard library is used, plus mkfs.ext4 (PATH or Homebrew e2fsprogs), cargo zigbuild
for kiri-initd, and network access to Alpine, Limine and the Alpine package mirror. Downloads are
cached in dist/x86_64-cache/.

Usage:
    python3 scripts/build-thinkpad-usb.py [--output dist/kiri-thinkpad-x86_64.img] [--size-mib 2048]
        [--kernel PATH [--modules-dir PATH]] [--efi-loader PATH] [--init-bin PATH]
        [--node-config examples/thinkpad-node.toml] [--image-tag ghcr.io/kiri/linux:0.1.0]
        [--pki-dir PATH] [--cache-dir dist/x86_64-cache] [--verify]

--verify re-reads the written image and checks: the protective MBR, both GPT headers and entry
arrays (CRC32, LBAs, alignment, overlap), the EFI partition type, the FAT32 BPB and both FATs, the
boot files on the ESP (read back through the FAT32 reader with long file names), the cpio
initramfs (/init, node config, load.order and every module it lists), and the ext4 superblocks.
"""

from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import io
import json
import math
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import uuid
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterator

# ---------------------------------------------------------------- constants

SECTOR = 512
MIB = 1024 * 1024
ALIGN_SECTORS = MIB // SECTOR  # partitions start and end on 1 MiB boundaries
ENTRY_COUNT = 128
ENTRY_SIZE = 128
ENTRY_ARRAY_BYTES = ENTRY_COUNT * ENTRY_SIZE
ENTRY_ARRAY_SECTORS = ENTRY_ARRAY_BYTES // SECTOR  # 32 sectors
FIRST_USABLE_LBA = 2 + ENTRY_ARRAY_SECTORS  # 34
GPT_REVISION = 0x00010000
GPT_HEADER_SIZE = 92
GPT_HEADER_FMT = "<8sIIIIQQQQ16sQIII"
GPT_SIGNATURE = b"EFI PART"
MBR_SIGNATURE = b"\x55\xaa"
PROTECTIVE_MBR_TYPE = 0xEE
EFI_SYSTEM_TYPE = uuid.UUID("C12A7328-F81F-11D2-BA4B-00A0C93EB93B")
LINUX_DATA_TYPE = uuid.UUID("0FC63DAF-8483-4772-8E79-3D69D8477DE4")
EXT4_MAGIC = 0xEF53
EXT4_LABEL_OFFSET = 120
EXT4_MAGIC_OFFSET = 56
DEFAULT_IMAGE_TAG = "ghcr.io/kiri/linux:0.1.0"
MKFS_FALLBACK = "/opt/homebrew/opt/e2fsprogs/sbin/mkfs.ext4"
DEBUGFS_FALLBACK = "/opt/homebrew/opt/e2fsprogs/sbin/debugfs"

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT = REPO_ROOT / "dist" / "kiri-thinkpad-x86_64.img"
DEFAULT_CACHE = REPO_ROOT / "dist" / "x86_64-cache"
DEFAULT_NODE_CONFIG = REPO_ROOT / "examples" / "thinkpad-node.toml"
INIT_TARGET = "x86_64-unknown-linux-musl"

ALPINE_INDEX_URL = "https://dl-cdn.alpinelinux.org/alpine/v3.21/main/x86_64/APKINDEX.tar.gz"
ALPINE_PKG_BASE = "https://dl-cdn.alpinelinux.org/alpine/v3.21/main/x86_64/"
LIMINE_EFI_URL = "https://raw.githubusercontent.com/limine-bootloader/limine/v8.x-binary/BOOTX64.EFI"
USER_AGENT = "kiri-build/1.0"

KERNEL_CMDLINE = "console=tty0 console=ttyS0,115200 rdinit=/init quiet loglevel=2"
LIMINE_CONF = """timeout: 2

/Kiri Linux (ThinkPad x86_64)
    protocol: linux
    path: boot():/kiri/vmlinuz
    cmdline: console=tty0 console=ttyS0,115200 rdinit=/init quiet loglevel=2
    module_path: boot():/kiri/initramfs.cpio
"""

# Modules the ThinkPad and QEMU need. Their dependencies are added automatically.
MODULE_SETS = {
    "storage": ["nvme", "nvme-core", "ahci", "libahci", "sd_mod", "scsi_mod", "usb-storage", "uas", "xhci-pci",
                "xhci-hcd", "usbcore", "usb-common", "virtio_blk", "virtio_pci", "virtio_ring", "virtio"],
    "filesystems": ["ext4", "jbd2", "mbcache", "crc16", "crc32c_generic", "vfat", "fat", "nls_cp437",
                    "nls_iso8859-1", "overlay"],
    "network": ["e1000e", "igb", "igc", "r8169", "realtek", "r8152", "cdc_ether", "ax88179_178a", "virtio_net", "net_failover", "failover"],
    "display-input": ["simpledrm", "efifb", "usbhid", "hid", "hid-generic", "atkbd", "i8042"],
}

ESP_MIB = 128
BOOT_MIB = 32
ROOT_MIB = 64
MIN_FAT32_CLUSTERS = 65525
SHORT_CHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'()-@^_`{}~")


class BuildError(Exception):
    """A build or verification failure with a message for the user."""


def log(message: str) -> None:
    print(message, flush=True)


# ---------------------------------------------------------------- downloads and tar streams

def fetch(url: str, dest: Path) -> Path:
    """Download `url` into `dest` once. Reuses the cached copy."""
    if dest.is_file() and dest.stat().st_size > 0:
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    partial = dest.with_name(dest.name + ".partial")
    log(f"downloading {url}")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=120) as resp, partial.open("wb") as out:
            shutil.copyfileobj(resp, out, length=1 << 20)
    except OSError as err:
        partial.unlink(missing_ok=True)
        raise BuildError(f"could not download {url}: {err}") from err
    os.replace(partial, dest)
    return dest


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def gzip_members(path: Path) -> Iterator[io.BufferedRandom]:
    """Yield each gzip member of `path` as a seekable temporary file.

    Alpine .apk files and APKINDEX.tar.gz are several gzip streams in a row (signature, control,
    data). Each one holds its own tar archive. Members are decompressed one at a time, so a
    128 MiB package never sits in memory whole.
    """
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
                    raise BuildError(f"{path.name} ends inside a gzip member")
            out.seek(0)
            yield out
            out.close()
            data = decomp.unused_data or src.read(chunk_size)


def normalize_member(name: str) -> str:
    return re.sub(r"^(\./)+", "", name)


# ---------------------------------------------------------------- Alpine linux-lts

@dataclass(frozen=True)
class ApkRecord:
    package: str
    version: str
    filename: str
    sha1_digest: bytes


def alpine_linux_lts(cache: Path) -> ApkRecord:
    """Read Alpine's current APKINDEX and return the linux-lts package record."""
    index_path = fetch(ALPINE_INDEX_URL, cache / "alpine" / "APKINDEX.tar.gz")
    index_text: str | None = None
    for member in gzip_members(index_path):
        with tarfile.open(fileobj=member, mode="r:") as tar:
            for info in tar.getmembers():
                if normalize_member(info.name) == "APKINDEX":
                    index_text = tar.extractfile(info).read().decode()
        if index_text is not None:
            break
    if index_text is None:
        raise BuildError("APKINDEX tar has no APKINDEX file")
    for block in index_text.strip().split("\n\n"):
        fields = dict(line.split(":", 1) for line in block.splitlines() if ":" in line)
        if fields.get("P") == "linux-lts":
            checksum = fields["C"]
            if not checksum.startswith("Q1"):
                raise BuildError(f"unexpected APKINDEX checksum form {checksum!r}")
            version = fields["V"]
            return ApkRecord("linux-lts", version, f"linux-lts-{version}.apk", base64.b64decode(checksum[2:]))
    raise BuildError("linux-lts is not listed in Alpine's APKINDEX")


def apk_control_sha1(apk: Path) -> bytes:
    """SHA-1 of the control segment (the second gzip stream). APKINDEX's C:Q1 field holds this digest."""
    with apk.open("rb") as f:
        head = f.read(64 * 1024)
    first = zlib.decompressobj(16 + zlib.MAX_WBITS)
    first.decompress(head)
    if not first.eof:
        raise BuildError(f"{apk.name}: the signature segment is larger than 64 KiB")
    rest = head[len(head) - len(first.unused_data) :]
    control = zlib.decompressobj(16 + zlib.MAX_WBITS)
    control.decompress(rest)
    if not control.eof:
        raise BuildError(f"{apk.name}: the control segment is larger than 64 KiB")
    used = len(rest) - len(control.unused_data)
    return hashlib.sha1(rest[:used]).digest()


def fetch_linux_lts(cache: Path) -> Path:
    record = alpine_linux_lts(cache)
    apk = fetch(ALPINE_PKG_BASE + record.filename, cache / "alpine" / record.filename)
    if apk_control_sha1(apk) != record.sha1_digest:
        apk.unlink()
        raise BuildError(f"{record.filename} does not match its APKINDEX SHA-1; the download was discarded")
    log(f"linux-lts {record.version}: {record.filename} verified against APKINDEX")
    return apk


def extract_from_apk(apk: Path, wanted: Callable[[str], bool]) -> dict[str, bytes]:
    """Return the bytes of every package member for which `wanted(name)` is true."""
    found: dict[str, bytes] = {}
    for member in gzip_members(apk):
        with tarfile.open(fileobj=member, mode="r:") as tar:
            for info in tar.getmembers():
                name = normalize_member(info.name)
                if info.isfile() and wanted(name):
                    found[name] = tar.extractfile(info).read()
    return found


@dataclass
class KernelSet:
    vmlinuz: bytes
    modules: list[tuple[str, bytes]]  # (file name, plain .ko bytes) in load order
    notes: list[str] = field(default_factory=list)


def module_key(file_name: str) -> str:
    """'crc32c_generic.ko.gz' -> 'crc32c_generic'. Kernel module names treat '-' and '_' as equal."""
    base = file_name.rsplit("/", 1)[-1]
    for suffix in (".gz", ".ko"):
        if base.endswith(suffix):
            base = base[: -len(suffix)]
    return base.replace("-", "_")


def parse_modules_dep(text: str) -> tuple[dict[str, str], dict[str, list[str]]]:
    """Return (key -> file name, key -> dependency keys) from a modules.dep file."""
    files: dict[str, str] = {}
    deps: dict[str, list[str]] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        target, _, needs = line.partition(":")
        key = module_key(target)
        files[key] = target.rsplit("/", 1)[-1].removesuffix(".gz")
        deps[key] = [module_key(dep) for dep in needs.split()]
    return files, deps


def resolve_modules(
    requested: list[str], files: dict[str, str], deps: dict[str, list[str]], builtin: set[str]
) -> tuple[list[str], list[str], list[str]]:
    """Dependency closure of `requested`, deps first. Returns (keys in load order, missing, built-in)."""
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
                raise BuildError(f"module {key} needs {dep}, which is neither shipped nor built in")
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


def all_module_names() -> list[str]:
    names: list[str] = []
    for group in MODULE_SETS.values():
        names.extend(group)
    return names


def kernel_from_alpine(cache: Path) -> KernelSet:
    apk = fetch_linux_lts(cache)
    kdir = cache / "kernel"
    ko_dir = kdir / "ko"
    ko_dir.mkdir(parents=True, exist_ok=True)
    vmlinuz_path = kdir / "vmlinuz-lts"
    dep_path = kdir / "modules.dep"
    builtin_path = kdir / "modules.builtin"
    if not (vmlinuz_path.is_file() and dep_path.is_file()):
        log("extracting boot/vmlinuz-lts and module metadata from linux-lts")
        found = extract_from_apk(
            apk,
            lambda n: n == "boot/vmlinuz-lts" or n.endswith("/modules.dep") or n.endswith("/modules.builtin"),
        )
        try:
            vmlinuz_bytes = found["boot/vmlinuz-lts"]
            dep_bytes = next(v for k, v in found.items() if k.endswith("/modules.dep"))
        except (KeyError, StopIteration) as err:
            raise BuildError("linux-lts package lacks vmlinuz-lts or modules.dep") from err
        builtin_bytes = next((v for k, v in found.items() if k.endswith("/modules.builtin")), b"")
        vmlinuz_path.write_bytes(vmlinuz_bytes)
        dep_path.write_bytes(dep_bytes)
        builtin_path.write_bytes(builtin_bytes)

    files, deps = parse_modules_dep(dep_path.read_text())
    builtin = {module_key(line.strip()) for line in builtin_path.read_text().splitlines() if line.strip()}
    order, missing, built_in = resolve_modules(all_module_names(), files, deps, builtin)

    needed = {key for key in order if not (ko_dir / files[key].removesuffix(".gz")).is_file()}
    if needed:
        log(f"extracting {len(needed)} kernel modules from linux-lts")
        members = extract_from_apk(apk, lambda n: n.startswith("lib/modules/") and module_key(n) in needed
                                   and n.rsplit("/", 1)[-1].endswith((".ko", ".ko.gz")))
        for name, data in members.items():
            key = module_key(name)
            plain = data if not name.endswith(".gz") else gzip.decompress(data)
            (ko_dir / files[key].removesuffix(".gz")).write_bytes(plain)
    modules: list[tuple[str, bytes]] = []
    for key in order:
        file_name = files[key]
        modules.append((file_name, (ko_dir / file_name).read_bytes()))
    notes = [f"kernel: {len(modules)} modules (with dependencies) from linux-lts"]
    if built_in:
        notes.append("built into the kernel, not loaded: " + ", ".join(built_in))
    if missing:
        notes.append("not in this kernel package, skipped: " + ", ".join(missing))
    return KernelSet(vmlinuz=vmlinuz_path.read_bytes(), modules=modules, notes=notes)


def kernel_from_paths(kernel: Path, modules_dir: Path | None) -> KernelSet:
    notes = [f"kernel: {kernel}"]
    modules: list[tuple[str, bytes]] = []
    if modules_dir is not None:
        dep_file = modules_dir / "modules.dep"
        available: dict[str, Path] = {}
        for path in modules_dir.rglob("*.ko*"):
            if path.name.endswith((".ko", ".ko.gz")):
                available[module_key(path.name)] = path
        files = {key: path.name.removesuffix(".gz") for key, path in available.items()}
        deps: dict[str, list[str]] = {}
        if dep_file.is_file():
            _, deps = parse_modules_dep(dep_file.read_text())
        order, missing, _ = resolve_modules(all_module_names(), files, deps, set())
        for key in order:
            raw = available[key].read_bytes()
            modules.append((files[key], gzip.decompress(raw) if available[key].name.endswith(".gz") else raw))
        if missing:
            notes.append("not found in --modules-dir, skipped: " + ", ".join(missing))
    else:
        notes.append("no --modules-dir given: the initramfs ships no kernel modules")
    return KernelSet(vmlinuz=kernel.read_bytes(), modules=modules, notes=notes)


# ---------------------------------------------------------------- cpio (newc) initramfs

@dataclass(frozen=True)
class CpioEntry:
    name: str  # relative, no leading slash
    mode: int  # full st_mode (type bits included)
    data: bytes = b""


def cpio_newc(entries: list[CpioEntry]) -> bytes:
    """Serialise entries as a newc cpio archive, ending with the TRAILER!!! record."""
    out = bytearray()
    ino = 1

    def record(name: str, mode: int, data: bytes) -> None:
        nonlocal ino
        encoded = name.encode() + b"\0"
        header = "070701" + "".join(
            f"{value:08x}"
            for value in (ino, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(encoded), 0)
        )
        out.extend(header.encode())
        out.extend(encoded)
        out.extend(b"\0" * (-len(out) % 4))
        out.extend(data)
        out.extend(b"\0" * (-len(out) % 4))
        ino += 1

    for entry in entries:
        record(entry.name, entry.mode, entry.data)
    record("TRAILER!!!", 0, b"")
    return bytes(out)


def cpio_read(archive: bytes) -> dict[str, tuple[int, bytes]]:
    """Parse a newc archive into name -> (mode, data). Raises BuildError on anything malformed."""
    files: dict[str, tuple[int, bytes]] = {}
    pos = 0
    while True:
        if archive[pos : pos + 6] != b"070701":
            raise BuildError(f"cpio header magic missing at byte {pos}")
        fields = [int(archive[pos + 6 + 8 * i : pos + 14 + 8 * i], 16) for i in range(13)]
        mode, filesize, namesize = fields[1], fields[6], fields[11]
        name_start = pos + 110
        name = archive[name_start : name_start + namesize - 1].decode()
        data_start = name_start + namesize
        data_start += -data_start % 4
        if name == "TRAILER!!!":
            return files
        files[name] = (mode, archive[data_start : data_start + filesize])
        pos = data_start + filesize
        pos += -pos % 4


def build_initramfs(init_bin: Path, node_config: bytes, pki: dict[str, bytes], kernel: KernelSet) -> bytes:
    """/init is kiri-initd. The node config, the mTLS PKI and the modules sit beside it."""
    dir_mode, file_mode, exec_mode = 0o40755, 0o100644, 0o100755
    entries = [
        CpioEntry("dev", dir_mode),
        CpioEntry("proc", dir_mode),
        CpioEntry("run", dir_mode),
        CpioEntry("sys", dir_mode),
        CpioEntry("tmp", 0o41777),
        CpioEntry("etc", dir_mode),
        CpioEntry("etc/kiri", dir_mode),
        CpioEntry("etc/kiri/pki", 0o40700),
        CpioEntry("etc/kiri/node.toml", file_mode, node_config),
        CpioEntry("lib", dir_mode),
        CpioEntry("lib/modules", dir_mode),
    ]
    for name, data in sorted(pki.items()):
        entries.append(CpioEntry(f"etc/kiri/pki/{name}", 0o100600 if name.endswith(".key") else file_mode, data))
    load_order = "".join(f"{name}\n" for name, _ in kernel.modules)
    entries.append(CpioEntry("lib/modules/load.order", file_mode, load_order.encode()))
    for name, data in kernel.modules:
        entries.append(CpioEntry(f"lib/modules/{name}", file_mode, data))
    entries.insert(0, CpioEntry("init", exec_mode, init_bin.read_bytes()))
    return cpio_newc(entries)


# ---------------------------------------------------------------- FAT32 (writer and reader)

def short_checksum(name11: bytes) -> int:
    total = 0
    for byte in name11:
        total = (((total & 1) << 7) + (total >> 1) + byte) & 0xFF
    return total


def split_83(name: str) -> tuple[str, str] | None:
    """(base, ext) when `name` is a legal 8.3 name exactly as written, else None."""
    if name.count(".") > 1:
        return None
    base, _, ext = name.partition(".")
    if not base or len(base) > 8 or len(ext) > 3:
        return None
    if any(ch not in SHORT_CHARS for ch in base + ext):
        return None
    return base, ext


def alias_for(name: str, taken: set[str], is_dir: bool) -> str:
    """A unique 8.3 alias such as LIMINE~1.CON for a long name."""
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
    """VFAT long-name records for `name`, last part first, as they appear on disk."""
    units = list(struct.unpack(f"<{len(name.encode('utf-16-le')) // 2}H", name.encode("utf-16-le")))
    count = math.ceil((len(units) + 1) / 13)
    padded = units + [0] + [0xFFFF] * (count * 13 - len(units) - 1)
    records = []
    for seq in range(count):
        chunk = padded[seq * 13 : (seq + 1) * 13]
        order = (seq + 1) | (0x40 if seq == count - 1 else 0)
        records.append(
            struct.pack("<B5HBBB6HH2H", order, *chunk[0:5], 0x0F, 0, checksum, *chunk[5:11], 0, *chunk[11:13])
        )
    return records[::-1]


def dir_record(name11: bytes, attr: int, cluster: int, size: int, stamp: tuple[int, int]) -> bytes:
    date, time_ = stamp
    return struct.pack(
        "<11sBBBHHHHHHHI", name11, attr, 0, 0, time_, date, date, (cluster >> 16) & 0xFFFF, time_, date,
        cluster & 0xFFFF, size,
    )


def fat_timestamp() -> tuple[int, int]:
    now = time.localtime(int(os.environ.get("SOURCE_DATE_EPOCH", time.time())))
    date = ((max(now.tm_year, 1980) - 1980) << 9) | (now.tm_mon << 5) | now.tm_mday
    time_ = (now.tm_hour << 11) | (now.tm_min << 5) | (now.tm_sec // 2)
    return date, time_


@dataclass
class _Node:
    name: str
    is_dir: bool
    data: bytes = b""
    children: dict[str, "_Node"] = field(default_factory=dict)
    short: str = ""
    cluster: int = 0
    run: list[int] = field(default_factory=list)


def _insert(root: _Node, path: str, data: bytes) -> None:
    parts = [p for p in path.split("/") if p]
    node = root
    for part in parts[:-1]:
        if part not in node.children:
            node.children[part] = _Node(part, True)
        node = node.children[part]
    if parts[-1] in node.children:
        raise BuildError(f"duplicate FAT32 entry {path}")
    node.children[parts[-1]] = _Node(parts[-1], False, data)


def _exact_short(child: _Node) -> tuple[str, str] | None:
    """The name itself when it is already a legal 8.3 name, so no long-name record is needed."""
    if not child.is_dir:
        return split_83(child.name)
    if child.name and len(child.name) <= 8 and all(ch in SHORT_CHARS for ch in child.name):
        return child.name, ""
    return None


def _assign_shorts(node: _Node) -> None:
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
    return base.ljust(8).encode() + ext.ljust(3).encode()


def _dir_bytes(node: _Node, parent_cluster: int | None, stamp: tuple[int, int]) -> bytes:
    """The 32-byte records of one directory. `parent_cluster` is None for the root, which has no dot entries."""
    out = bytearray()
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


def make_fat32(size_bytes: int, files: dict[str, bytes], label: str) -> bytes:
    """A FAT32 volume of `size_bytes` holding `files` (path -> bytes), with VFAT long names."""
    total_sectors = size_bytes // SECTOR
    spc = 1 if total_sectors <= 2 * 1024 * 1024 else 8  # 512-byte clusters up to 1 GiB
    reserved = 32
    fat_sectors = 1
    while True:
        clusters = (total_sectors - reserved - 2 * fat_sectors) // spc
        needed = math.ceil((clusters + 2) * 4 / SECTOR)
        if needed <= fat_sectors:
            break
        fat_sectors = needed
    if clusters < MIN_FAT32_CLUSTERS:
        raise BuildError(f"a {size_bytes // MIB} MiB FAT32 volume is too small for FAT32 ({clusters} clusters)")
    cluster_bytes = spc * SECTOR
    data_start = (reserved + 2 * fat_sectors) * SECTOR

    root = _Node("", True)
    for path, data in files.items():
        _insert(root, path, data)
    _assign_shorts(root)

    # Breadth-first list of directories; each parent is remembered for its ".." entry.
    order: list[_Node] = [root]
    parents: dict[int, _Node | None] = {id(root): None}
    for node in order:
        for child in sorted(node.children.values(), key=lambda c: c.name):
            if child.is_dir:
                parents[id(child)] = node
                order.append(child)
    all_files = [c for node in order for c in node.children.values() if not c.is_dir]

    fat = [0] * (fat_sectors * SECTOR // 4)
    fat[0] = 0x0FFFFFF8
    fat[1] = 0x0FFFFFFF
    next_cluster = 3  # cluster 2 is the root directory

    def allocate(count: int) -> list[int]:
        nonlocal next_cluster
        if next_cluster + count - 1 > clusters + 1:
            raise BuildError(f"FAT32 volume {label} is too small for its files ({size_bytes // MIB} MiB)")
        run = list(range(next_cluster, next_cluster + count))
        next_cluster += count
        return run

    def link(run: list[int]) -> None:
        for a, b in zip(run, run[1:]):
            fat[a] = b
        if run:
            fat[run[-1]] = 0x0FFFFFFF

    stamp = fat_timestamp()
    # Directory sizes depend on names, not on cluster numbers, so they can be sized before allocation.
    for node in order:
        size = len(_dir_bytes(node, None if node is root else 0, stamp))
        count = max(1, math.ceil(size / cluster_bytes))
        node.run = [2] + allocate(count - 1) if node is root else allocate(count)
        node.cluster = node.run[0]
        link(node.run)
    for node in all_files:
        node.run = allocate(math.ceil(len(node.data) / cluster_bytes)) if node.data else []
        node.cluster = node.run[0] if node.run else 0
        link(node.run)

    buf = bytearray(size_bytes)

    def write_run(run: list[int], payload: bytes) -> None:
        for i, cluster in enumerate(run):
            piece = payload[i * cluster_bytes : (i + 1) * cluster_bytes]
            start = data_start + (cluster - 2) * cluster_bytes
            buf[start : start + len(piece)] = piece

    for node in order:
        parent = parents[id(node)]
        parent_cluster = None if node is root else (0 if parent is root else parent.cluster)
        write_run(node.run, _dir_bytes(node, parent_cluster, stamp))
    for node in all_files:
        write_run(node.run, node.data)

    fat_bytes = struct.pack(f"<{len(fat)}I", *fat)
    for copy in range(2):
        start = (reserved + copy * fat_sectors) * SECTOR
        buf[start : start + len(fat_bytes)] = fat_bytes
    boot = _boot_sector(total_sectors, spc, reserved, fat_sectors, clusters, label)
    fsinfo = _fsinfo(free=clusters - (next_cluster - 2), next_free=next_cluster)
    buf[0:SECTOR] = boot
    buf[SECTOR : 2 * SECTOR] = fsinfo
    buf[6 * SECTOR : 7 * SECTOR] = boot  # backup boot sector
    buf[7 * SECTOR : 8 * SECTOR] = fsinfo  # backup FSInfo
    return bytes(buf)


def _boot_sector(total_sectors: int, spc: int, reserved: int, fat_sectors: int, clusters: int, label: str) -> bytes:
    sector = bytearray(SECTOR)
    sector[0:3] = b"\xeb\x58\x90"
    sector[3:11] = b"KIRIBOOT"
    struct.pack_into(
        "<HBHBHHBHHHIIIHHIHH12sBBBI11s8s",
        sector,
        11,
        SECTOR,  # BytesPerSec
        spc,  # SecPerClus
        reserved,  # RsvdSecCnt
        2,  # NumFATs
        0,  # RootEntCnt (FAT32 has none)
        0,  # TotSec16
        0xF8,  # Media
        0,  # FATSz16
        63,  # SecPerTrk
        255,  # NumHeads
        0,  # HiddenSec (a GPT partition starts at LBA 0 of its own volume)
        total_sectors,  # TotSec32
        fat_sectors,  # FATSz32
        0,  # ExtFlags
        0,  # FSVer
        2,  # RootClus
        1,  # FSInfo sector
        6,  # BkBootSec
        bytes(12),
        0x80,  # DrvNum
        0,
        0x29,  # BootSig
        0x4B495249,  # VolID
        label.encode().ljust(11)[:11],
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


@dataclass(frozen=True)
class Fat32Boot:
    bytes_per_sector: int
    sectors_per_cluster: int
    reserved: int
    fats: int
    fat_sectors: int
    total_sectors: int
    root_cluster: int
    clusters: int


class Fat32Reader:
    """Reads back a FAT32 volume written by make_fat32, including VFAT long names."""

    def __init__(self, volume: bytes) -> None:
        self.vol = volume
        sector = volume[0:SECTOR]
        if sector[510:512] != MBR_SIGNATURE:
            raise BuildError("ESP boot sector lacks 0x55AA")
        if sector[82:90] != b"FAT32   ":
            raise BuildError("ESP boot sector is not FAT32")
        (bps, spc, reserved, fats) = struct.unpack_from("<HBHB", sector, 11)
        (rootent,) = struct.unpack_from("<H", sector, 17)
        (fat_sectors,) = struct.unpack_from("<I", sector, 36)
        (total,) = struct.unpack_from("<I", sector, 32)
        (root,) = struct.unpack_from("<I", sector, 44)
        (fsinfo, backup) = struct.unpack_from("<HH", sector, 48)
        if bps != SECTOR or rootent != 0 or fats != 2 or spc == 0:
            raise BuildError("ESP BPB is not a valid FAT32 layout")
        self.boot = Fat32Boot(bps, spc, reserved, fats, fat_sectors, total, root, 0)
        self.data_start = (reserved + fats * fat_sectors) * SECTOR
        clusters = (total - reserved - fats * fat_sectors) // spc
        if clusters < MIN_FAT32_CLUSTERS:
            raise BuildError(f"ESP has {clusters} clusters, which is not FAT32")
        self.boot = Fat32Boot(bps, spc, reserved, fats, fat_sectors, total, root, clusters)
        if fsinfo != 1 or backup != 6:
            raise BuildError("ESP FSInfo or backup boot sector location is wrong")
        if volume[6 * SECTOR : 7 * SECTOR] != volume[0:SECTOR]:
            raise BuildError("ESP backup boot sector differs from the primary")
        fat1 = volume[reserved * SECTOR : (reserved + fat_sectors) * SECTOR]
        fat2 = volume[(reserved + fat_sectors) * SECTOR : (reserved + 2 * fat_sectors) * SECTOR]
        if fat1 != fat2:
            raise BuildError("ESP FAT copies differ")
        if struct.unpack_from("<I", fat1, 0)[0] & 0x0FFFFFFF != 0x0FFFFFF8:
            raise BuildError("ESP FAT[0] media marker is wrong")
        self.fat = struct.unpack_from(f"<{len(fat1) // 4}I", fat1)
        fs_sig = struct.unpack_from("<I", volume, SECTOR)[0]
        if fs_sig != 0x41615252:
            raise BuildError("ESP FSInfo lead signature is wrong")

    def _cluster_bytes(self, cluster: int) -> bytes:
        size = self.boot.sectors_per_cluster * SECTOR
        start = self.data_start + (cluster - 2) * size
        return self.vol[start : start + size]

    def _chain(self, first: int) -> list[int]:
        run = []
        cluster = first
        while 2 <= cluster < 0x0FFFFFF8:
            run.append(cluster)
            cluster = self.fat[cluster] & 0x0FFFFFFF
            if len(run) > self.boot.clusters:
                raise BuildError("FAT chain loops")
        return run

    def _entries(self, first: int) -> list[tuple[str, int, int, int]]:
        raw = b"".join(self._cluster_bytes(c) for c in self._chain(first))
        found = []
        lfn: dict[int, str] = {}
        for pos in range(0, len(raw), 32):
            rec = raw[pos : pos + 32]
            if rec[0] == 0:
                break
            if rec[0] == 0xE5:
                lfn = {}
                continue
            attr = rec[11]
            if attr == 0x0F:
                order = rec[0] & 0x1F
                units = struct.unpack("<5H6H2H", rec[1:11] + rec[14:26] + rec[28:32])
                lfn[order] = "".join(chr(u) for u in units if u not in (0, 0xFFFF))
                continue
            short = rec[0:8].decode().rstrip(" ")
            ext = rec[8:11].decode().rstrip(" ")
            short_name = short + ("." + ext if ext else "")
            name = short_name
            if lfn:
                name = "".join(lfn[k] for k in sorted(lfn))
            lfn = {}
            hi, lo = struct.unpack_from("<HH", rec, 20)[0], struct.unpack_from("<H", rec, 26)[0]
            cluster = (hi << 16) | lo
            (size,) = struct.unpack_from("<I", rec, 28)
            found.append((name, attr, cluster, size))
        return found

    def read(self, path: str) -> bytes:
        node_cluster = self.boot.root_cluster
        parts = [p for p in path.split("/") if p]
        for depth, part in enumerate(parts):
            match = next((e for e in self._entries(node_cluster) if e[0].lower() == part.lower() and e[0] not in (".", "..")), None)
            if match is None:
                raise BuildError(f"ESP has no {path} (missing {part})")
            name, attr, cluster, size = match
            last = depth == len(parts) - 1
            if not last and not attr & 0x10:
                raise BuildError(f"ESP path {path}: {part} is not a directory")
            if last:
                if attr & 0x10:
                    raise BuildError(f"ESP path {path} is a directory")
                run = self._chain(cluster) if size else []
                data = b"".join(self._cluster_bytes(c) for c in run)
                return data[:size]
            node_cluster = cluster
        raise BuildError("empty path")

    def listing(self, path: str) -> list[str]:
        node_cluster = self.boot.root_cluster
        for part in [p for p in path.split("/") if p]:
            match = next((e for e in self._entries(node_cluster) if e[0].lower() == part.lower()), None)
            if match is None:
                raise BuildError(f"ESP has no directory {path}")
            node_cluster = match[2]
        return [e[0] for e in self._entries(node_cluster) if e[0] not in (".", "..")]


# ---------------------------------------------------------------- ext4 partitions

def find_tool(name: str, fallback: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    if Path(fallback).is_file():
        return fallback
    return None


def run_tool(cmd: list[str]) -> None:
    result = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        raise BuildError(f"{cmd[0]} failed with exit {result.returncode}: {detail}")


def make_ext4(mkfs: str, image: Path, size_bytes: int, label: str, source: Path | None) -> None:
    with image.open("wb") as f:
        f.truncate(size_bytes)
    cmd = [mkfs, "-q", "-F", "-L", label, "-E", "root_owner=0:0"]
    if source is not None:
        cmd += ["-d", str(source)]
    cmd.append(str(image))
    run_tool(cmd)


def boot_meta(image_tag: str, root_a_sha256: str) -> dict:
    """The initial BootMeta, matching `kiri-initd::ab::BootMeta` field for field."""
    return {
        "active_slot": "A",
        "committed_slot": "A",
        "trial_active": False,
        "boot_attempts": 0,
        "max_attempts": 1,
        "slot_a_image": image_tag,
        "slot_b_image": "",
        "slot_a_sha256": root_a_sha256,
        "slot_b_sha256": "",
    }


# ---------------------------------------------------------------- GPT

@dataclass(frozen=True)
class Partition:
    index: int  # 1-based, as the kernel numbers /dev/vdaN
    name: str  # GPT partition name (PARTNAME in sysfs)
    type_guid: uuid.UUID
    first: int
    last: int
    ext4_label: str | None  # None for the FAT32 ESP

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


# (GPT name, type, ext4 label or None, size in MiB or None for the rest of the disk)
PARTITION_SPECS: list[tuple[str, uuid.UUID, str | None, int | None]] = [
    ("EFI", EFI_SYSTEM_TYPE, None, ESP_MIB),
    ("KIRI_BOOT", LINUX_DATA_TYPE, "KIRI_BOOT", BOOT_MIB),
    ("ROOT_A", LINUX_DATA_TYPE, "ROOT_A", ROOT_MIB),
    ("ROOT_B", LINUX_DATA_TYPE, "ROOT_B", ROOT_MIB),
    ("KIRI_STATE", LINUX_DATA_TYPE, "kiri-state", None),
]


def compute_layout(total_sectors: int) -> Layout:
    last_usable = total_sectors - FIRST_USABLE_LBA
    parts: list[Partition] = []
    cursor = ALIGN_SECTORS
    for index, (name, type_guid, label, mib) in enumerate(PARTITION_SPECS, start=1):
        if mib is None:
            sectors = (last_usable - cursor + 1) // ALIGN_SECTORS * ALIGN_SECTORS
            if sectors < ALIGN_SECTORS:
                raise BuildError(f"a {total_sectors * SECTOR // MIB} MiB disk leaves no room for {name}")
        else:
            sectors = mib * MIB // SECTOR
        first = cursor
        last = first + sectors - 1
        if last > last_usable:
            raise BuildError(f"{name} does not fit on a {total_sectors * SECTOR // MIB} MiB disk")
        parts.append(Partition(index, name, type_guid, first, last, label))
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
            "<16s16sQQQ72s", part.type_guid.bytes_le, uuid.uuid4().bytes_le, part.first, part.last, 0,
            part.name.encode("utf-16-le").ljust(72, b"\0"),
        )
    raw += bytes(ENTRY_ARRAY_BYTES - len(raw))
    return bytes(raw)


def gpt_header(*, my_lba: int, alt_lba: int, entries_lba: int, disk_guid: bytes, entries_crc: int, layout: Layout) -> bytes:
    body = struct.pack(
        GPT_HEADER_FMT, GPT_SIGNATURE, GPT_REVISION, GPT_HEADER_SIZE, 0, 0, my_lba, alt_lba, layout.first_usable,
        layout.last_usable, disk_guid, entries_lba, ENTRY_COUNT, ENTRY_SIZE, entries_crc,
    )
    crc = zlib.crc32(body)
    body = body[:16] + struct.pack("<I", crc) + body[20:]
    return body.ljust(SECTOR, b"\0")


def write_image(output: Path, layout: Layout, images: dict[str, Path]) -> None:
    total = layout.total_sectors
    disk_guid = uuid.uuid4().bytes_le
    entries = entry_array(layout)
    entries_crc = zlib.crc32(entries)
    primary = gpt_header(my_lba=1, alt_lba=total - 1, entries_lba=2, disk_guid=disk_guid, entries_crc=entries_crc, layout=layout)
    backup = gpt_header(
        my_lba=total - 1, alt_lba=1, entries_lba=total - 1 - ENTRY_ARRAY_SECTORS, disk_guid=disk_guid,
        entries_crc=entries_crc, layout=layout,
    )
    output.parent.mkdir(parents=True, exist_ok=True)
    partial = output.with_name(output.name + ".partial")
    with partial.open("wb") as f:
        f.truncate(total * SECTOR)
        f.seek(0)
        f.write(protective_mbr(total))
        f.seek(SECTOR)
        f.write(primary)
        f.seek(2 * SECTOR)
        f.write(entries)
        for part in layout.partitions:
            f.seek(part.first * SECTOR)
            with images[part.name].open("rb") as src:
                shutil.copyfileobj(src, f, length=1 << 20)
        f.seek((total - 1 - ENTRY_ARRAY_SECTORS) * SECTOR)
        f.write(entries)
        f.seek((total - 1) * SECTOR)
        f.write(backup)
        f.flush()
        os.fsync(f.fileno())
    os.replace(partial, output)


# ---------------------------------------------------------------- build

def build_init_bin(init_bin: Path | None) -> Path:
    if init_bin is not None:
        if not init_bin.is_file():
            raise BuildError(f"--init-bin {init_bin} is not a file")
        return init_bin
    log(f"building kiri-initd for {INIT_TARGET} (cargo zigbuild --release)")
    result = subprocess.run(
        ["cargo", "zigbuild", "--target", INIT_TARGET, "--bin", "kiri-initd", "--release"],
        cwd=REPO_ROOT, capture_output=True, text=True, check=False,
    )
    built = REPO_ROOT / "target" / INIT_TARGET / "release" / "kiri-initd"
    if result.returncode != 0 or not built.is_file():
        detail = (result.stderr or result.stdout).strip().splitlines()[-5:]
        raise BuildError("cargo zigbuild failed: " + " | ".join(detail))
    return built


def node_hostname(config: bytes) -> str:
    match = re.search(rb'^hostname\s*=\s*"([^"]+)"', config, re.MULTILINE)
    if match is None:
        raise BuildError("the node config has no [node] hostname")
    return match.group(1).decode()


PKI_NODE_FILES = ("ca.crt", "node.crt", "node.key")
DEFAULT_PKI_DIR = REPO_ROOT / "dist" / "pki-thinkpad"


def load_pki(pki_dir: Path | None, hostname: str) -> dict[str, bytes]:
    """Loads only node-safe PKI files (ca.crt, node.crt, node.key) for /etc/kiri/pki.

    Never packs ca.key or client private keys into the boot image. When --pki-dir is omitted,
    generates or reuses dist/pki-thinkpad on the build host so the operator keeps client certs.
    """
    target_dir = pki_dir if pki_dir is not None else DEFAULT_PKI_DIR
    if not (target_dir / "ca.crt").is_file():
        if pki_dir is not None and not target_dir.is_dir():
            raise BuildError(f"--pki-dir {target_dir} is not a directory")
        log(f"generating mTLS PKI in {target_dir} with kiri-node pki init")
        cmd = ["cargo", "run", "-q", "--bin", "kiri-node", "--", "pki", "init", "--dir", str(target_dir), "--node", hostname]
        for san in (hostname, "localhost", "127.0.0.1", "10.0.2.15"):
            cmd += ["--san", san]
        result = subprocess.run(cmd, cwd=REPO_ROOT, capture_output=True, text=True, check=False)
        if result.returncode != 0:
            detail = (result.stderr or result.stdout).strip().splitlines()[-3:]
            raise BuildError("kiri-node pki init failed: " + " | ".join(detail))
    files = {}
    for name in PKI_NODE_FILES:
        path = target_dir / name
        if not path.is_file():
            raise BuildError(f"the mTLS PKI in {target_dir} lacks {name}")
        files[name] = path.read_bytes()
    return files


def build(args: argparse.Namespace) -> Layout:
    mkfs = find_tool("mkfs.ext4", MKFS_FALLBACK)
    if mkfs is None:
        raise BuildError("mkfs.ext4 not found; install e2fsprogs (brew install e2fsprogs)")
    cache: Path = args.cache_dir
    cache.mkdir(parents=True, exist_ok=True)
    layout = compute_layout(args.size_mib * MIB // SECTOR)

    if args.kernel is not None:
        kernel = kernel_from_paths(args.kernel, args.modules_dir)
    else:
        kernel = kernel_from_alpine(cache)
    for note in kernel.notes:
        log(note)

    if args.efi_loader is not None:
        efi = args.efi_loader.read_bytes()
        efi_source = str(args.efi_loader)
    else:
        efi = fetch(LIMINE_EFI_URL, cache / "limine" / "BOOTX64.EFI").read_bytes()
        efi_source = LIMINE_EFI_URL
    if efi[:2] != b"MZ":
        raise BuildError("the EFI loader is not a PE binary (no MZ header)")
    log(f"EFI loader {efi_source} sha256 {hashlib.sha256(efi).hexdigest()}")

    init_bin = build_init_bin(args.init_bin)
    if not args.node_config.is_file():
        raise BuildError(f"--node-config {args.node_config} is not a file")
    node_config = args.node_config.read_bytes()
    pki = load_pki(args.pki_dir, node_hostname(node_config))
    log(f"mTLS PKI: {', '.join(sorted(pki))}")
    initramfs = build_initramfs(init_bin, node_config, pki, kernel)

    files = {
        "EFI/BOOT/BOOTX64.EFI": efi,
        "limine.conf": LIMINE_CONF.encode(),
        "boot/limine/limine.conf": LIMINE_CONF.encode(),
        "kiri/vmlinuz": kernel.vmlinuz,
        "kiri/initramfs.cpio": initramfs,
    }
    esp_bytes = make_fat32(layout.partitions[0].size_bytes, files, "KIRI-EFI")
    log(f"EFI: FAT32 with {len(files)} files, initramfs {len(initramfs) // 1024} KiB")

    sizes = {part.name: part for part in layout.partitions}
    with tempfile.TemporaryDirectory(prefix="kiri-thinkpad-build-") as tmp_name:
        tmp = Path(tmp_name)
        images: dict[str, Path] = {}
        esp_img = tmp / "esp.img"
        esp_img.write_bytes(esp_bytes)
        images["EFI"] = esp_img

        root_a_src = tmp / "src-root-a"
        (root_a_src / "etc").mkdir(parents=True)
        (root_a_src / "etc" / "kiri-release").write_text(f"SLOT=A\nIMAGE={args.image_tag}\n")
        (root_a_src / "sbin").mkdir()
        shutil.copy2(init_bin, root_a_src / "sbin" / "kiri-initd")
        (root_a_src / "sbin" / "kiri-initd").chmod(0o755)
        root_a_img = tmp / "root_a.img"
        make_ext4(mkfs, root_a_img, sizes["ROOT_A"].size_bytes, "ROOT_A", root_a_src)
        images["ROOT_A"] = root_a_img

        root_b_src = tmp / "src-root-b"
        (root_b_src / "etc").mkdir(parents=True)
        (root_b_src / "etc" / "kiri-release").write_text("SLOT=B\nIMAGE=standby\n")
        root_b_img = tmp / "root_b.img"
        make_ext4(mkfs, root_b_img, sizes["ROOT_B"].size_bytes, "ROOT_B", root_b_src)
        images["ROOT_B"] = root_b_img

        boot_src = tmp / "src-boot"
        boot_src.mkdir()
        meta = boot_meta(args.image_tag, sha256_file(root_a_img))
        (boot_src / "boot.json").write_text(json.dumps(meta, indent=2) + "\n")
        boot_img = tmp / "boot.img"
        make_ext4(mkfs, boot_img, sizes["KIRI_BOOT"].size_bytes, "KIRI_BOOT", boot_src)
        images["KIRI_BOOT"] = boot_img

        state_img = tmp / "state.img"
        make_ext4(mkfs, state_img, sizes["KIRI_STATE"].size_bytes, "kiri-state", None)
        images["KIRI_STATE"] = state_img

        write_image(args.output, layout, images)
    return layout


# ---------------------------------------------------------------- verify

def read_at(f, offset: int, length: int) -> bytes:
    f.seek(offset)
    data = f.read(length)
    if len(data) != length:
        raise BuildError(f"short read at byte {offset}: wanted {length}, got {len(data)}")
    return data


def verify_gpt(path: Path) -> tuple[list[str], Layout]:
    size = path.stat().st_size
    if size % SECTOR or size < 1 * MIB:
        raise BuildError(f"{path} is not a whole-sector disk image")
    total = size // SECTOR
    layout = compute_layout(total)
    notes: list[str] = []
    with path.open("rb") as f:
        mbr = read_at(f, 0, SECTOR)
        if mbr[510:512] != MBR_SIGNATURE:
            raise BuildError("protective MBR signature 0x55AA is missing")
        ptype = mbr[450]
        pstart, psize = struct.unpack_from("<II", mbr, 454)
        if ptype != PROTECTIVE_MBR_TYPE or pstart != 1 or psize != min(total - 1, 0xFFFFFFFF):
            raise BuildError("protective MBR does not cover the disk with a type 0xEE entry at LBA 1")
        notes.append("MBR: protective type 0xEE entry covers LBA 1..end")

        primary_hdr = read_at(f, SECTOR, SECTOR)
        primary = _parse_header(primary_hdr, my=1, alt=total - 1, elba=2, layout=layout, label="primary")
        primary_entries = read_at(f, 2 * SECTOR, ENTRY_ARRAY_BYTES)
        _verify_entries(primary_entries, primary[1], layout, "primary")

        backup_elba = total - 1 - ENTRY_ARRAY_SECTORS
        backup_hdr = read_at(f, (total - 1) * SECTOR, SECTOR)
        backup = _parse_header(backup_hdr, my=total - 1, alt=1, elba=backup_elba, layout=layout, label="backup")
        backup_entries = read_at(f, backup_elba * SECTOR, ENTRY_ARRAY_BYTES)
        _verify_entries(backup_entries, backup[1], layout, "backup")
        if backup_entries != primary_entries:
            raise BuildError("backup and primary partition entry arrays differ")
        if backup[0] != primary[0]:
            raise BuildError("backup and primary GPT headers carry different disk GUIDs")
        notes.append(f"GPT: primary (LBA 1) and backup (LBA {total - 1}) headers and entry arrays pass CRC32")
        notes.append(f"GPT: {len(layout.partitions)} partitions, 1 MiB aligned, no overlap")

        for part in layout.partitions:
            if part.ext4_label is None:
                notes.append(f"  /dev/vda{part.index}  {part.name:<11} EFI System Partition type ok, FAT32 checked below")
                continue
            sb = read_at(f, part.first * SECTOR + 1024, 1024)
            magic = struct.unpack_from("<H", sb, EXT4_MAGIC_OFFSET)[0]
            label = sb[EXT4_LABEL_OFFSET : EXT4_LABEL_OFFSET + 16].split(b"\0", 1)[0].decode()
            if magic != EXT4_MAGIC:
                raise BuildError(f"{part.name} (/dev/vda{part.index}) has no ext4 superblock")
            if label != part.ext4_label:
                raise BuildError(f"{part.name} ext4 label is {label!r}, expected {part.ext4_label!r}")
            notes.append(
                f"  /dev/vda{part.index}  {part.name:<11} ext4 label={label:<10} "
                f"LBA {part.first}..{part.last} ({part.size_bytes // MIB} MiB) superblock ok"
            )
        esp = layout.partitions[0]
        if esp.name != "EFI" or esp.type_guid != EFI_SYSTEM_TYPE:
            raise BuildError("the first partition is not an EFI System Partition")
    return notes, layout


def _parse_header(raw: bytes, *, my: int, alt: int, elba: int, layout: Layout, label: str) -> tuple[bytes, int]:
    if len(raw) != SECTOR:
        raise BuildError(f"{label} GPT header is not one sector")
    (sig, revision, hsize, crc, reserved, m, a, first, last, guid, e, count, esize, ecrc) = struct.unpack_from(
        GPT_HEADER_FMT, raw, 0
    )
    if sig != GPT_SIGNATURE:
        raise BuildError(f"{label} GPT header signature is {sig!r}")
    if revision != GPT_REVISION or hsize != GPT_HEADER_SIZE or reserved != 0:
        raise BuildError(f"{label} GPT header revision or size is wrong")
    header = bytearray(raw[:GPT_HEADER_SIZE])
    header[16:20] = b"\0\0\0\0"
    if zlib.crc32(bytes(header)) != crc:
        raise BuildError(f"{label} GPT header CRC32 mismatch")
    if (m, a, e) != (my, alt, elba):
        raise BuildError(f"{label} GPT header LBAs are MyLBA={m} AlternateLBA={a} EntriesLBA={e}")
    if (first, last) != (layout.first_usable, layout.last_usable):
        raise BuildError(f"{label} GPT usable range is {first}..{last}")
    if (count, esize) != (ENTRY_COUNT, ENTRY_SIZE):
        raise BuildError(f"{label} GPT lists {count} entries of {esize} bytes")
    return guid, ecrc


def _verify_entries(array: bytes, expected_crc: int, layout: Layout, label: str) -> None:
    if zlib.crc32(array) != expected_crc:
        raise BuildError(f"{label} partition entry array CRC32 mismatch")
    found = []
    for i in range(ENTRY_COUNT):
        raw = array[i * ENTRY_SIZE : (i + 1) * ENTRY_SIZE]
        type_guid, _unique, first, last, _attrs, name = struct.unpack("<16s16sQQQ72s", raw)
        if type_guid == bytes(16):
            continue
        text = name.decode("utf-16-le").rstrip("\x00")
        found.append((i + 1, uuid.UUID(bytes_le=type_guid), first, last, text))
    if len(found) != len(layout.partitions):
        raise BuildError(f"{label} lists {len(found)} partitions, expected {len(layout.partitions)}")
    for (slot, type_guid, first, last, text), part in zip(found, layout.partitions, strict=True):
        if slot != part.index or text != part.name or type_guid != part.type_guid:
            raise BuildError(f"{label} entry {slot} is {text!r} type {type_guid}, expected {part.name!r}")
        if (first, last) != (part.first, part.last):
            raise BuildError(f"{part.name} spans LBA {first}..{last}, expected {part.first}..{part.last}")
        if first % ALIGN_SECTORS or (last + 1) % ALIGN_SECTORS:
            raise BuildError(f"{part.name} is not 1 MiB aligned")


def verify_esp(path: Path, layout: Layout) -> list[str]:
    esp = layout.partitions[0]
    with path.open("rb") as f:
        volume = read_at(f, esp.first * SECTOR, esp.size_bytes)
    reader = Fat32Reader(volume)
    notes = [f"FAT32: BPB ok, {reader.boot.clusters} clusters, {reader.boot.sectors_per_cluster * 512} B per cluster, two FATs match"]
    efi = reader.read("EFI/BOOT/BOOTX64.EFI")
    if efi[:2] != b"MZ":
        raise BuildError("EFI/BOOT/BOOTX64.EFI is not a PE binary")
    notes.append(f"EFI/BOOT/BOOTX64.EFI read back ({len(efi) // 1024} KiB, PE header ok)")
    conf = reader.read("boot/limine/limine.conf")
    if reader.read("limine.conf") != conf or conf.decode() != LIMINE_CONF:
        raise BuildError("limine.conf copies differ from the expected config")
    if b"boot():/kiri/vmlinuz" not in conf or b"module_path: boot():/kiri/initramfs.cpio" not in conf:
        raise BuildError("limine.conf does not boot kiri/vmlinuz with the initramfs")
    if KERNEL_CMDLINE.encode() not in conf:
        raise BuildError("limine.conf cmdline is wrong")
    notes.append("boot/limine/limine.conf and limine.conf read back (LFN), boot():/kiri paths ok")
    vmlinuz = reader.read("kiri/vmlinuz")
    if vmlinuz[:2] != b"MZ":
        raise BuildError("kiri/vmlinuz does not start with an MZ/bzImage header")
    notes.append(f"kiri/vmlinuz read back ({len(vmlinuz) // 1024} KiB)")
    initramfs = reader.read("kiri/initramfs.cpio")
    notes.append(f"kiri/initramfs.cpio read back ({len(initramfs) // 1024} KiB)")
    notes.extend(verify_initramfs(initramfs))
    return notes


def verify_initramfs(archive: bytes) -> list[str]:
    files = cpio_read(archive)
    for required in ("init", "etc/kiri/node.toml", "lib/modules/load.order") + tuple(
        f"etc/kiri/pki/{name}" for name in PKI_NODE_FILES
    ):
        if required not in files:
            raise BuildError(f"initramfs lacks {required}")
    for forbidden in ("etc/kiri/pki/ca.key", "etc/kiri/pki/client.key"):
        if forbidden in files:
            raise BuildError(f"initramfs must not contain secret host key {forbidden}")
    if files["etc/kiri/pki/node.key"][0] & 0o077:
        raise BuildError("initramfs node.key is readable by group or others")
    if files["init"][1][:4] != b"\x7fELF":
        raise BuildError("initramfs /init is not an ELF binary")
    if files["init"][0] & 0o111 == 0:
        raise BuildError("initramfs /init is not executable")
    order = [line for line in files["lib/modules/load.order"][1].decode().splitlines() if line]
    for name in order:
        entry = files.get(f"lib/modules/{name}")
        if entry is None:
            raise BuildError(f"load.order lists {name}, which is missing from the initramfs")
        if entry[1][:4] != b"\x7fELF":
            raise BuildError(f"{name} is not an ELF module")
    return [
        f"initramfs: /init (ELF), /etc/kiri/node.toml, /etc/kiri/pki (keys 0600), "
        f"/lib/modules/load.order ({len(order)} modules, all present)"
    ]


def verify_ext4_debugfs(path: Path, layout: Layout, debugfs: str | None) -> list[str]:
    if debugfs is None:
        return ["boot.json deep check skipped: debugfs not found"]
    boot = layout.partitions[1]
    root = layout.partitions[2]
    with path.open("rb") as f:
        root_bytes = read_at(f, root.first * SECTOR, root.size_bytes)
        boot_bytes = read_at(f, boot.first * SECTOR, boot.size_bytes)
    with tempfile.TemporaryDirectory(prefix="kiri-thinkpad-verify-") as tmp_name:
        tmp = Path(tmp_name)
        boot_img = tmp / "boot.img"
        boot_img.write_bytes(boot_bytes)
        result = subprocess.run([debugfs, "-R", "cat /boot.json", str(boot_img)], capture_output=True, check=False)
        if result.returncode != 0 or not result.stdout:
            raise BuildError("debugfs could not read /boot.json")
        meta = json.loads(result.stdout)
        if meta.get("slot_a_sha256") != hashlib.sha256(root_bytes).hexdigest():
            raise BuildError("boot.json slot_a_sha256 does not match the ROOT_A partition bytes")
        if meta.get("active_slot") != "A" or meta.get("trial_active"):
            raise BuildError("boot.json is not a committed slot A record")
    return ["boot.json: committed slot A, slot_a_sha256 matches ROOT_A bytes"]


def verify_image(path: Path, debugfs: str | None) -> list[str]:
    notes, layout = verify_gpt(path)
    notes.extend(verify_esp(path, layout))
    notes.extend(verify_ext4_debugfs(path, layout, debugfs))
    return notes


# ---------------------------------------------------------------- CLI

def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Build a bootable Kiri USB/QEMU image for x86_64 UEFI ThinkPads.")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help="image path (default: dist/kiri-thinkpad-x86_64.img)")
    parser.add_argument("--size-mib", type=int, default=2048, help="total disk size in MiB (default: 2048)")
    parser.add_argument("--image-tag", default=DEFAULT_IMAGE_TAG, help="OCI image reference recorded for slot A")
    parser.add_argument("--kernel", type=Path, default=None, help="x86_64 vmlinuz to use instead of Alpine linux-lts")
    parser.add_argument("--modules-dir", type=Path, default=None, help="with --kernel: directory of matching .ko/.ko.gz files")
    parser.add_argument("--efi-loader", type=Path, default=None, help="Limine BOOTX64.EFI (default: download and cache)")
    parser.add_argument("--init-bin", type=Path, default=None, help="prebuilt kiri-initd (default: cargo zigbuild)")
    parser.add_argument("--node-config", type=Path, default=DEFAULT_NODE_CONFIG, help="node config placed at /etc/kiri/node.toml")
    parser.add_argument("--pki-dir", type=Path, default=None, help="mTLS bundle for /etc/kiri/pki (default: generate one)")
    parser.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE, help="download cache (default: dist/x86_64-cache)")
    parser.add_argument("--verify", action="store_true", help="re-read the image and check every layer")
    args = parser.parse_args(argv)
    if args.modules_dir is not None and args.kernel is None:
        parser.error("--modules-dir needs --kernel (modules must match the kernel)")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.size_mib < 1:
            raise BuildError("--size-mib must be at least 1")
        if args.kernel is not None and not args.kernel.is_file():
            raise BuildError(f"--kernel {args.kernel} is not a file")
        layout = build(args)
        log(f"wrote {args.output} ({args.size_mib} MiB, GPT with {len(layout.partitions)} partitions)")
        if args.verify:
            for line in verify_image(args.output, find_tool("debugfs", DEBUGFS_FALLBACK)):
                log(line)
            log("verify: ok")
    except BuildError as err:
        print(f"error: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
