#!/usr/bin/env python3
"""Build a Kiri A/B immutable GPT disk image.

The image has four partitions, which kiri-initd expects as PID 1 under virtio_blk:

    /dev/vda1  KIRI_BOOT   32 MiB  ext4, boot.json (A/B metadata)
    /dev/vda2  ROOT_A      64 MiB  ext4, slot A root (mounted read-only at runtime; larger with --with-vm-runtime)
    /dev/vda3  ROOT_B      64 MiB  ext4, slot B root (standby)
    /dev/vda4  KIRI_STATE  rest    ext4, persistent node state

Everything GPT is written here with the Python standard library: the protective MBR,
the primary and backup GPT headers, and both partition entry arrays, each with CRC32
checksums. Filesystems come from mkfs.ext4. Partitions start and end on 1 MiB boundaries.

By default this builds a small, 100% offline A/B test disk (64 MiB ROOT_A/ROOT_B) with
KVM and VFIO kernel module autoload configs in /etc/modules-load.d/kiri-kvm.conf.
Pass --with-vm-runtime to bundle QEMU/KVM (qemu-system-x86_64 or qemu-system-aarch64),
qemu-img, and UEFI firmware (OVMF on x86_64, AAVMF/qemu-efi-aarch64 on arm64) into ROOT_A.
Pass --with-gpu-drivers (opt-in) to add open NVIDIA/AMD/Intel firmware and kernel module
hooks for #observe/gpus.

Usage:
    python3 scripts/build-ab-disk.py [--output dist/ab-disk.img] [--size-mib 2048]
                                     [--image-tag "Kiri Linux 0.2.0"]
                                     [--arch x86_64|arm64] [--with-vm-runtime]
                                     [--with-gpu-drivers]
                                     [--init-bin path/to/kiri-initd] [--verify]

--verify re-reads the written image and checks the MBR, both GPT headers and both entry
arrays (CRC32, LBAs, boundaries, alignment, overlap), then each partition's ext4 label.
If debugfs is installed it also checks that boot.json points at the ROOT_A bytes on disk.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import uuid
import zlib
from dataclasses import dataclass
from pathlib import Path

SECTOR = 512
MIB = 1024 * 1024
ALIGN_SECTORS = MIB // SECTOR  # partitions start and end on 1 MiB boundaries (2048 sectors)
ENTRY_COUNT = 128
ENTRY_SIZE = 128
ENTRY_ARRAY_BYTES = ENTRY_COUNT * ENTRY_SIZE
ENTRY_ARRAY_SECTORS = ENTRY_ARRAY_BYTES // SECTOR  # 32 sectors: LBA 2..33
FIRST_USABLE_LBA = 2 + ENTRY_ARRAY_SECTORS  # 34
GPT_REVISION = 0x00010000
GPT_HEADER_SIZE = 92
GPT_HEADER_FMT = "<8sIIIIQQQQ16sQIII"
GPT_SIGNATURE = b"EFI PART"
MBR_SIGNATURE = b"\x55\xaa"
PROTECTIVE_MBR_TYPE = 0xEE
LINUX_DATA_TYPE = uuid.UUID("0FC63DAF-8483-4772-8E79-3D69D8477DE4")  # "Linux filesystem data"
EXT4_MAGIC = 0xEF53
EXT4_LABEL_OFFSET = 120  # within the superblock, which starts at byte 1024
EXT4_MAGIC_OFFSET = 56
DEFAULT_IMAGE_TAG = "Kiri Linux 0.2.0"
MKFS_FALLBACK = "/opt/homebrew/opt/e2fsprogs/sbin/mkfs.ext4"
DEBUGFS_FALLBACK = "/opt/homebrew/opt/e2fsprogs/sbin/debugfs"
REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT = REPO_ROOT / "dist" / "ab-disk.img"
DEFAULT_BOOT_MIB = 32
DEFAULT_ROOT_MIB = 64
VM_RUNTIME_ROOT_MIB = 512
VM_GPU_ROOT_MIB = 768

KVM_MODULES_COMMON = ("kvm", "vhost_net", "vfio", "vfio_iommu_type1", "vfio_pci")
KVM_MODULES_X86 = ("kvm_intel", "kvm_amd")
GPU_MODULES = ("nouveau", "amdgpu", "i915", "xe")
GPU_FIRMWARE = (
    "linux-firmware-nvidia",
    "linux-firmware-amdgpu",
    "linux-firmware-i915",
    "linux-firmware-xe",
)

assert struct.calcsize(GPT_HEADER_FMT) == GPT_HEADER_SIZE

# (GPT name, ext4 label, size in MiB; None means the rest of the disk)
PARTITION_SPECS: list[tuple[str, str, int | None]] = [
    ("KIRI_BOOT", "KIRI_BOOT", DEFAULT_BOOT_MIB),
    ("ROOT_A", "ROOT_A", DEFAULT_ROOT_MIB),
    ("ROOT_B", "ROOT_B", DEFAULT_ROOT_MIB),
    ("KIRI_STATE", "kiri-state", None),
]


def normalize_arch(arch: str) -> str:
    value = arch.strip().lower()
    if value in ("x86_64", "amd64"):
        return "x86_64"
    if value in ("aarch64", "arm64"):
        return "aarch64"
    raise BuildError(f"unsupported architecture {arch!r}; expected x86_64 or arm64")


def partition_specs(root_size_mib: int = DEFAULT_ROOT_MIB) -> list[tuple[str, str, int | None]]:
    if root_size_mib < DEFAULT_ROOT_MIB:
        raise BuildError(f"--root-size-mib must be at least {DEFAULT_ROOT_MIB}")
    return [
        ("KIRI_BOOT", "KIRI_BOOT", DEFAULT_BOOT_MIB),
        ("ROOT_A", "ROOT_A", root_size_mib),
        ("ROOT_B", "ROOT_B", root_size_mib),
        ("KIRI_STATE", "kiri-state", None),
    ]


def resolved_root_size_mib(
    root_size_mib: int | None, with_vm_runtime: bool, with_gpu_drivers: bool
) -> int:
    if root_size_mib is not None:
        return root_size_mib
    if with_vm_runtime and with_gpu_drivers:
        return VM_GPU_ROOT_MIB
    if with_vm_runtime:
        return VM_RUNTIME_ROOT_MIB
    return DEFAULT_ROOT_MIB


class BuildError(Exception):
    """A build or verification failure with a message for the user."""


@dataclass(frozen=True)
class Partition:
    index: int  # 1-based, as the kernel numbers /dev/vdaN
    name: str
    label: str
    first: int  # first LBA, inclusive
    last: int  # last LBA, inclusive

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


def compute_layout(total_sectors: int, root_size_mib: int = DEFAULT_ROOT_MIB) -> Layout:
    """Lay out the four partitions on a disk of `total_sectors` 512-byte sectors."""
    # The disk ends with the backup entry array (LBA total-33..total-2) and the backup header (total-1).
    specs = partition_specs(root_size_mib)
    min_disk_mib = DEFAULT_BOOT_MIB + 2 * root_size_mib + 3
    last_usable = total_sectors - FIRST_USABLE_LBA
    partitions: list[Partition] = []
    cursor = ALIGN_SECTORS  # the first partition starts at 1 MiB
    for index, (name, label, mib) in enumerate(specs, start=1):
        if mib is None:
            sectors = (last_usable - cursor + 1) // ALIGN_SECTORS * ALIGN_SECTORS
            if sectors < ALIGN_SECTORS:
                raise BuildError(
                    f"disk of {total_sectors * SECTOR // MIB} MiB leaves no room for {name}; "
                    f"the four partitions need about {min_disk_mib} MiB"
                )
        else:
            sectors = mib * MIB // SECTOR
        first = cursor
        last = first + sectors - 1
        if last > last_usable:
            raise BuildError(f"{name} does not fit on a disk of {total_sectors * SECTOR // MIB} MiB")
        partitions.append(Partition(index, name, label, first, last))
        cursor = last + 1
    return Layout(total_sectors, FIRST_USABLE_LBA, last_usable, tuple(partitions))


def protective_mbr(total_sectors: int) -> bytes:
    """LBA 0: one type-0xEE partition covering the disk, so legacy tools leave the GPT alone."""
    size = min(total_sectors - 1, 0xFFFFFFFF)
    entry = struct.pack("<B3sB3sII", 0x00, b"\x00\x02\x00", PROTECTIVE_MBR_TYPE, b"\xff\xff\xff", 1, size)
    return bytes(446) + entry + bytes(48) + MBR_SIGNATURE


def entry_array(layout: Layout) -> bytes:
    """The 128-entry partition array (16384 bytes). Unused entries are zero."""
    raw = bytearray()
    for part in layout.partitions:
        raw += struct.pack(
            "<16s16sQQQ72s",
            LINUX_DATA_TYPE.bytes_le,
            uuid.uuid4().bytes_le,
            part.first,
            part.last,
            0,
            part.name.encode("utf-16-le").ljust(72, b"\0"),
        )
    raw += bytes(ENTRY_ARRAY_BYTES - len(raw))
    return bytes(raw)


def gpt_header(*, my_lba: int, alt_lba: int, entries_lba: int, disk_guid: bytes, entries_crc: int, layout: Layout) -> bytes:
    """One 512-byte GPT header with its own CRC32 filled in."""
    body = struct.pack(
        GPT_HEADER_FMT,
        GPT_SIGNATURE,
        GPT_REVISION,
        GPT_HEADER_SIZE,
        0,  # header CRC32, computed over the header with this field zeroed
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


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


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
    """Create a sparse file of `size_bytes` and format it as ext4, optionally seeded from `source`."""
    with image.open("wb") as f:
        f.truncate(size_bytes)
    cmd = [mkfs, "-q", "-F", "-L", label, "-E", "root_owner=0:0"]
    if source is not None:
        cmd += ["-d", str(source)]
    cmd.append(str(image))
    run_tool(cmd)


def kvm_modules_for_arch(arch: str) -> list[str]:
    if arch == "x86_64":
        return ["kvm", *KVM_MODULES_X86, "vhost_net", "vfio", "vfio_iommu_type1", "vfio_pci"]
    return list(KVM_MODULES_COMMON)


def load_image_builder():
    script = REPO_ROOT / "scripts" / "build-hetzner-image.py"
    if not script.is_file():
        raise BuildError(f"missing helper script {script}")
    spec = importlib.util.spec_from_file_location("kiri_hetzner_image", script)
    if spec is None or spec.loader is None:
        raise BuildError(f"failed to load {script}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def materialize_vm_runtime(root: Path, arch: str, with_gpu_drivers: bool, cache_dir: Path) -> None:
    """Populate QEMU/KVM, qemu-img, UEFI firmware, and optional GPU firmware into ROOT_A."""
    bhi = load_image_builder()
    cache_dir.mkdir(parents=True, exist_ok=True)
    alpine_index = bhi.load_alpine_index(cache_dir, arch=arch, repo="main")
    entries = bhi.vm_files(cache_dir, alpine_index, arch=arch, with_gpu_drivers=with_gpu_drivers)
    for rel_path, mode, data, link_target in entries:
        dest = root / rel_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.exists() or dest.is_symlink():
            dest.unlink()
        if stat.S_ISLNK(mode):
            os.symlink(link_target, dest)
        else:
            dest.write_bytes(data)
            dest.chmod(mode & 0o777)


def apply_rootfs_overlay(root: Path, overlay: Path) -> None:
    """Copy an extra directory tree into ROOT_A, preserving symlinks and permissions."""
    for dirpath, dirnames, filenames in os.walk(overlay):
        rel = Path(dirpath).relative_to(overlay)
        dst_dir = root / rel
        dst_dir.mkdir(parents=True, exist_ok=True)
        for name in dirnames:
            src_d = Path(dirpath) / name
            dst_d = dst_dir / name
            if src_d.is_symlink():
                if dst_d.exists() or dst_d.is_symlink():
                    dst_d.unlink()
                os.symlink(os.readlink(src_d), dst_d)
        for name in filenames:
            src_f = Path(dirpath) / name
            dst_f = dst_dir / name
            if dst_f.exists() or dst_f.is_symlink():
                dst_f.unlink()
            if src_f.is_symlink():
                os.symlink(os.readlink(src_f), dst_f)
            else:
                shutil.copy2(src_f, dst_f)


def write_root_a_tree(
    root: Path,
    image_tag: str,
    init_bin: Path | None,
    *,
    arch: str = "x86_64",
    with_vm_runtime: bool = False,
    with_gpu_drivers: bool = False,
    cache_dir: Path | None = None,
    rootfs_overlay: Path | None = None,
) -> None:
    (root / "etc" / "modules-load.d").mkdir(parents=True, exist_ok=True)
    (root / "etc" / "modprobe.d").mkdir(parents=True, exist_ok=True)
    (root / "etc" / "kiri").mkdir(parents=True, exist_ok=True)
    (root / "etc" / "kiri-release").write_text(f"SLOT=A\nIMAGE={image_tag}\nARCH={arch}\n")

    kvm_mods = kvm_modules_for_arch(arch)
    (root / "etc" / "modules-load.d" / "kiri-kvm.conf").write_text(
        "# Autoload KVM virtualization and VFIO passthrough kernel modules\n"
        + "\n".join(kvm_mods)
        + "\n"
    )
    modprobe_lines = ["# KVM and VFIO defaults for Kiri Linux nodes"]
    if arch == "x86_64":
        modprobe_lines.append("options kvm ignore_msrs=1 report_ignored_msrs=0")
    modprobe_lines.append("softdep vfio_pci pre: vfio vfio_iommu_type1")
    (root / "etc" / "modprobe.d" / "kiri-kvm.conf").write_text("\n".join(modprobe_lines) + "\n")

    (root / "etc" / "kiri" / "gpu-drivers.conf").write_text(
        "# Kiri Linux GPU driver hook metadata for #observe/gpus\n"
        f"enabled={'true' if with_gpu_drivers else 'false'}\n"
        f"modules={','.join(GPU_MODULES) if with_gpu_drivers else ''}\n"
        f"firmware_packages={','.join(GPU_FIRMWARE) if with_gpu_drivers else ''}\n"
    )
    if with_gpu_drivers:
        (root / "etc" / "modules-load.d" / "kiri-gpu.conf").write_text(
            "# Opt-in open GPU kernel modules for #observe/gpus telemetry and passthrough\n"
            + "\n".join(GPU_MODULES)
            + "\n"
        )

    if init_bin is not None:
        (root / "sbin").mkdir(exist_ok=True)
        dest = root / "sbin" / "kiri-initd"
        shutil.copy2(init_bin, dest)
        dest.chmod(0o755)

    if with_vm_runtime:
        effective_cache = cache_dir or (REPO_ROOT / "dist" / f"{arch}-cache")
        materialize_vm_runtime(root, arch, with_gpu_drivers, effective_cache)

    if rootfs_overlay is not None:
        apply_rootfs_overlay(root, rootfs_overlay)


def write_root_b_tree(root: Path, arch: str = "x86_64") -> None:
    (root / "etc").mkdir(parents=True)
    (root / "etc" / "kiri-release").write_text(f"SLOT=B\nIMAGE=standby\nARCH={arch}\n")


def boot_meta(image_tag: str, root_a_sha256: str) -> dict:
    """The initial BootMeta JSON, matching `kiri-initd::ab::BootMeta` field for field."""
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


def write_image(output: Path, layout: Layout, images: dict[str, Path]) -> None:
    total = layout.total_sectors
    disk_guid = uuid.uuid4().bytes_le
    entries = entry_array(layout)
    entries_crc = zlib.crc32(entries)
    mbr = protective_mbr(total)
    primary = gpt_header(
        my_lba=1, alt_lba=total - 1, entries_lba=2, disk_guid=disk_guid, entries_crc=entries_crc, layout=layout
    )
    backup = gpt_header(
        my_lba=total - 1,
        alt_lba=1,
        entries_lba=total - 1 - ENTRY_ARRAY_SECTORS,
        disk_guid=disk_guid,
        entries_crc=entries_crc,
        layout=layout,
    )

    output.parent.mkdir(parents=True, exist_ok=True)
    partial = output.with_name(output.name + ".partial")
    with partial.open("wb") as f:
        f.truncate(total * SECTOR)
        f.seek(0)
        f.write(mbr)
        f.seek(1 * SECTOR)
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


def build(
    output: Path,
    size_mib: int,
    image_tag: str,
    init_bin: Path | None,
    state_dir: Path | None = None,
    *,
    arch: str = "x86_64",
    with_vm_runtime: bool = False,
    with_gpu_drivers: bool = False,
    root_size_mib: int | None = None,
    cache_dir: Path | None = None,
    rootfs_overlay: Path | None = None,
    emit_manifest: Path | None = None,
) -> Layout:
    arch = normalize_arch(arch)
    mkfs = find_tool("mkfs.ext4", MKFS_FALLBACK)
    if mkfs is None:
        raise BuildError("mkfs.ext4 not found; install e2fsprogs (brew install e2fsprogs)")
    effective_root_mib = resolved_root_size_mib(root_size_mib, with_vm_runtime, with_gpu_drivers)
    layout = compute_layout(size_mib * MIB // SECTOR, root_size_mib=effective_root_mib)
    sizes = {part.name: part for part in layout.partitions}

    with tempfile.TemporaryDirectory(prefix="kiri-ab-build-") as tmp_name:
        tmp = Path(tmp_name)
        images: dict[str, Path] = {}

        root_a_img = tmp / "root_a.img"
        root_a_src = tmp / "src-root-a"
        write_root_a_tree(
            root_a_src,
            image_tag,
            init_bin,
            arch=arch,
            with_vm_runtime=with_vm_runtime,
            with_gpu_drivers=with_gpu_drivers,
            cache_dir=cache_dir,
            rootfs_overlay=rootfs_overlay,
        )
        make_ext4(mkfs, root_a_img, sizes["ROOT_A"].size_bytes, "ROOT_A", root_a_src)
        images["ROOT_A"] = root_a_img

        root_b_img = tmp / "root_b.img"
        root_b_src = tmp / "src-root-b"
        write_root_b_tree(root_b_src, arch=arch)
        make_ext4(mkfs, root_b_img, sizes["ROOT_B"].size_bytes, "ROOT_B", root_b_src)
        images["ROOT_B"] = root_b_img

        # boot.json pins slot A to the exact bytes of ROOT_A, so the boot record is built after it.
        boot_img = tmp / "boot.img"
        boot_src = tmp / "src-boot"
        boot_src.mkdir()
        root_a_sha = sha256_file(root_a_img)
        meta = boot_meta(image_tag, root_a_sha)
        (boot_src / "boot.json").write_text(json.dumps(meta, indent=2) + "\n")
        make_ext4(mkfs, boot_img, sizes["KIRI_BOOT"].size_bytes, "KIRI_BOOT", boot_src)
        images["KIRI_BOOT"] = boot_img

        state_img = tmp / "state.img"
        make_ext4(mkfs, state_img, sizes["KIRI_STATE"].size_bytes, "kiri-state", state_dir)
        images["KIRI_STATE"] = state_img

        write_image(output, layout, images)

    if emit_manifest is not None:
        manifest = {
            "image": image_tag,
            "arch": arch,
            "disk_file": output.name,
            "disk_sha256": sha256_file(output),
            "disk_size_bytes": output.stat().st_size,
            "root_a_sha256": root_a_sha,
            "root_size_mib": effective_root_mib,
            "vm_runtime": with_vm_runtime,
            "gpu_drivers": with_gpu_drivers,
            "kvm_modules": kvm_modules_for_arch(arch),
            "gpu_modules": list(GPU_MODULES) if with_gpu_drivers else [],
            "uefi_firmware": (
                "/usr/share/OVMF/OVMF_CODE.fd"
                if arch == "x86_64"
                else "/usr/share/qemu-efi-aarch64/QEMU_EFI.fd"
            ),
        }
        emit_manifest.parent.mkdir(parents=True, exist_ok=True)
        emit_manifest.write_text(json.dumps(manifest, indent=2) + "\n")
    return layout


def read_at(f, offset: int, length: int) -> bytes:
    f.seek(offset)
    data = f.read(length)
    if len(data) != length:
        raise BuildError(f"short read at byte {offset}: wanted {length}, got {len(data)}")
    return data


@dataclass(frozen=True)
class ParsedHeader:
    disk_guid: bytes
    entries_crc: int


def parse_header(raw: bytes, *, my_lba: int, alt_lba: int, entries_lba: int, layout: Layout, label: str) -> ParsedHeader:
    if len(raw) != SECTOR:
        raise BuildError(f"{label} GPT header is not one sector")
    (sig, revision, hsize, crc, reserved, my, alt, first, last, guid, elba, count, esize, ecrc) = struct.unpack_from(
        GPT_HEADER_FMT, raw, 0
    )
    if sig != GPT_SIGNATURE:
        raise BuildError(f"{label} GPT header signature is {sig!r}")
    if revision != GPT_REVISION or hsize != GPT_HEADER_SIZE or reserved != 0:
        raise BuildError(f"{label} GPT header revision/size is wrong")
    header = bytearray(raw[:GPT_HEADER_SIZE])
    header[16:20] = b"\0\0\0\0"
    if zlib.crc32(bytes(header)) != crc:
        raise BuildError(f"{label} GPT header CRC32 mismatch")
    if (my, alt, elba) != (my_lba, alt_lba, entries_lba):
        raise BuildError(f"{label} GPT header LBAs are MyLBA={my} AlternateLBA={alt} EntriesLBA={elba}")
    if (first, last) != (layout.first_usable, layout.last_usable):
        raise BuildError(f"{label} GPT usable range is {first}..{last}, expected {layout.first_usable}..{layout.last_usable}")
    if (count, esize) != (ENTRY_COUNT, ENTRY_SIZE):
        raise BuildError(f"{label} GPT lists {count} entries of {esize} bytes")
    return ParsedHeader(disk_guid=guid, entries_crc=ecrc)


def verify_entries(array: bytes, expected_crc: int, layout: Layout, label: str) -> None:
    if len(array) != ENTRY_ARRAY_BYTES:
        raise BuildError(f"{label} entry array is {len(array)} bytes")
    if zlib.crc32(array) != expected_crc:
        raise BuildError(f"{label} partition entry array CRC32 mismatch")
    found: list[tuple[int, uuid.UUID, int, int, str]] = []
    for i in range(ENTRY_COUNT):
        raw = array[i * ENTRY_SIZE : (i + 1) * ENTRY_SIZE]
        type_guid, _unique, first, last, _attrs, name = struct.unpack("<16s16sQQQ72s", raw)
        if type_guid == bytes(16):
            if raw != bytes(ENTRY_SIZE):
                raise BuildError(f"{label} entry {i + 1} has no type but is not zero")
            continue
        text = name.decode("utf-16-le").rstrip("\x00")
        found.append((i + 1, uuid.UUID(bytes_le=type_guid), first, last, text))

    expected = layout.partitions
    if len(found) != len(expected):
        raise BuildError(f"{label} lists {len(found)} partitions, expected {len(expected)}")
    for (slot, type_guid, first, last, text), part in zip(found, expected, strict=True):
        if slot != part.index or text != part.name or type_guid != LINUX_DATA_TYPE:
            raise BuildError(f"{label} entry {slot} is {text!r} type {type_guid}, expected {part.name!r}")
        if (first, last) != (part.first, part.last):
            raise BuildError(f"{part.name} spans LBA {first}..{last}, expected {part.first}..{part.last}")
        if first % ALIGN_SECTORS or (last + 1) % ALIGN_SECTORS:
            raise BuildError(f"{part.name} is not 1 MiB aligned")
        if first < layout.first_usable or last > layout.last_usable:
            raise BuildError(f"{part.name} lies outside the usable range")


def verify_image(
    path: Path,
    debugfs: str | None,
    *,
    root_size_mib: int = DEFAULT_ROOT_MIB,
    arch: str = "x86_64",
    with_vm_runtime: bool = False,
    with_gpu_drivers: bool = False,
) -> list[str]:
    """Parse a written image back and check everything Linux needs to expose /dev/vda1..4."""
    arch = normalize_arch(arch)
    size = path.stat().st_size
    if size % SECTOR or size < 1 * MIB:
        raise BuildError(f"{path} is not a whole-sector disk image")
    total = size // SECTOR
    layout = compute_layout(total, root_size_mib=root_size_mib)
    notes: list[str] = []

    with path.open("rb") as f:
        mbr = read_at(f, 0, SECTOR)
        if mbr[510:512] != MBR_SIGNATURE:
            raise BuildError("protective MBR signature 0x55AA is missing")
        ptype = mbr[450]
        pstart, psize = struct.unpack_from("<II", mbr, 454)
        if ptype != PROTECTIVE_MBR_TYPE or pstart != 1 or psize != min(total - 1, 0xFFFFFFFF):
            raise BuildError("protective MBR does not cover the disk with a type 0xEE entry at LBA 1")
        if mbr[462:510] != bytes(48):
            raise BuildError("protective MBR has extra partition entries")
        notes.append("MBR: protective entry type 0xEE covers LBA 1..end")

        primary = parse_header(
            read_at(f, SECTOR, SECTOR),
            my_lba=1,
            alt_lba=total - 1,
            entries_lba=2,
            layout=layout,
            label="primary",
        )
        primary_entries = read_at(f, 2 * SECTOR, ENTRY_ARRAY_BYTES)
        verify_entries(primary_entries, primary.entries_crc, layout, "primary")

        backup_lba_entries = total - 1 - ENTRY_ARRAY_SECTORS
        backup = parse_header(
            read_at(f, (total - 1) * SECTOR, SECTOR),
            my_lba=total - 1,
            alt_lba=1,
            entries_lba=backup_lba_entries,
            layout=layout,
            label="backup",
        )
        backup_entries = read_at(f, backup_lba_entries * SECTOR, ENTRY_ARRAY_BYTES)
        verify_entries(backup_entries, backup.entries_crc, layout, "backup")
        if backup_entries != primary_entries:
            raise BuildError("backup and primary partition entry arrays differ")
        if backup.disk_guid != primary.disk_guid:
            raise BuildError("backup and primary GPT headers carry different disk GUIDs")
        notes.append(
            f"GPT: primary (LBA 1) and backup (LBA {total - 1}) headers and both entry arrays pass CRC32"
        )
        notes.append(
            f"GPT: {len(layout.partitions)} partitions, 1 MiB aligned, no overlap, "
            f"inside LBA {layout.first_usable}..{layout.last_usable}"
        )

        for part in layout.partitions:
            sb = read_at(f, part.first * SECTOR + 1024, 1024)
            magic = struct.unpack_from("<H", sb, EXT4_MAGIC_OFFSET)[0]
            label = sb[EXT4_LABEL_OFFSET : EXT4_LABEL_OFFSET + 16].split(b"\0", 1)[0].decode()
            if magic != EXT4_MAGIC:
                raise BuildError(f"{part.name} (/dev/vda{part.index}) has no ext4 superblock")
            if label != part.label:
                raise BuildError(f"{part.name} ext4 label is {label!r}, expected {part.label!r}")
            notes.append(
                f"  /dev/vda{part.index}  {part.name:<11} label={label:<11} "
                f"LBA {part.first}..{part.last} ({part.size_bytes // MIB} MiB) ext4 ok"
            )

        if debugfs is None:
            notes.append("deep check skipped: debugfs not found")
        else:
            notes.extend(
                deep_check(
                    f,
                    layout,
                    debugfs,
                    arch=arch,
                    with_vm_runtime=with_vm_runtime,
                    with_gpu_drivers=with_gpu_drivers,
                )
            )
    return notes


def deep_check(
    f,
    layout: Layout,
    debugfs: str,
    *,
    arch: str = "x86_64",
    with_vm_runtime: bool = False,
    with_gpu_drivers: bool = False,
) -> list[str]:
    """Reads boot.json and the release file back out of the partitions with debugfs."""
    parts = {part.name: part for part in layout.partitions}
    with tempfile.TemporaryDirectory(prefix="kiri-ab-verify-") as tmp_name:
        tmp = Path(tmp_name)
        root_a_bytes = read_at(f, parts["ROOT_A"].first * SECTOR, parts["ROOT_A"].size_bytes)
        root_a_path = tmp / "root_a.img"
        root_a_path.write_bytes(root_a_bytes)
        boot_path = tmp / "boot.img"
        boot_path.write_bytes(read_at(f, parts["KIRI_BOOT"].first * SECTOR, parts["KIRI_BOOT"].size_bytes))

        def cat(image: Path, path: str) -> bytes:
            result = subprocess.run([debugfs, "-R", f"cat {path}", str(image)], capture_output=True, check=False)
            if result.returncode != 0 or not result.stdout:
                raise BuildError(f"debugfs could not read {path} from {image.name}")
            return result.stdout

        def require_path(image: Path, path: str) -> None:
            result = subprocess.run([debugfs, "-R", f"stat {path}", str(image)], capture_output=True, text=True, check=False)
            if result.returncode != 0 or "Inode:" not in result.stdout:
                raise BuildError(f"debugfs could not find {path} in {image.name}")

        meta = json.loads(cat(boot_path, "/boot.json"))
        expected_sha = hashlib.sha256(root_a_bytes).hexdigest()
        if meta.get("slot_a_sha256") != expected_sha:
            raise BuildError("boot.json slot_a_sha256 does not match the ROOT_A partition bytes")
        if meta.get("active_slot") != "A" or meta.get("committed_slot") != "A" or meta.get("trial_active"):
            raise BuildError("boot.json is not a committed slot A record")
        release = cat(root_a_path, "/etc/kiri-release").decode()
        if not release.startswith("SLOT=A\n"):
            raise BuildError("ROOT_A /etc/kiri-release does not say SLOT=A")
        kvm_conf = cat(root_a_path, "/etc/modules-load.d/kiri-kvm.conf").decode()
        if "vfio_pci" not in kvm_conf or "vfio_iommu_type1" not in kvm_conf or "vhost_net" not in kvm_conf:
            raise BuildError("ROOT_A /etc/modules-load.d/kiri-kvm.conf missing KVM/VFIO modules")

        results = [
            "boot.json: committed slot A, slot_a_sha256 matches ROOT_A bytes",
            "ROOT_A: /etc/kiri-release says SLOT=A and /etc/modules-load.d/kiri-kvm.conf ok",
        ]
        if with_gpu_drivers:
            gpu_conf = cat(root_a_path, "/etc/modules-load.d/kiri-gpu.conf").decode()
            if "amdgpu" not in gpu_conf or "nouveau" not in gpu_conf:
                raise BuildError("ROOT_A /etc/modules-load.d/kiri-gpu.conf missing GPU modules")
            results.append("ROOT_A: /etc/modules-load.d/kiri-gpu.conf ok")
        if with_vm_runtime:
            emulator = f"/usr/bin/qemu-system-{arch}"
            firmware = (
                "/usr/share/OVMF/OVMF_CODE.fd"
                if arch == "x86_64"
                else "/usr/share/qemu-efi-aarch64/QEMU_EFI.fd"
            )
            for req in (emulator, "/usr/bin/qemu-img", firmware):
                require_path(root_a_path, req)
            results.append(f"ROOT_A: VM runtime verified ({emulator}, /usr/bin/qemu-img, {firmware})")
        return results


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Build a Kiri A/B immutable GPT disk image.")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help="image path (default: dist/ab-disk.img in the repo)")
    parser.add_argument("--size-mib", type=int, default=2048, help="total disk size in MiB (default: 2048)")
    parser.add_argument("--image-tag", default=DEFAULT_IMAGE_TAG, help="OCI image reference recorded for slot A")
    parser.add_argument(
        "--arch",
        choices=("x86_64", "amd64", "arm64", "aarch64"),
        default="x86_64",
        help="target node architecture for module autoloading and VM runtime (default: x86_64)",
    )
    parser.add_argument("--init-bin", type=Path, default=None, help="kiri-initd binary to place at /sbin/kiri-initd in ROOT_A")
    parser.add_argument("--state-dir", type=Path, default=None, help="optional directory tree to pre-seed into KIRI_STATE")
    parser.add_argument(
        "--with-vm-runtime",
        action="store_true",
        help="bundle QEMU/KVM (qemu-system-x86_64 or qemu-system-aarch64), qemu-img, and UEFI firmware into ROOT_A",
    )
    parser.add_argument(
        "--with-gpu-drivers",
        action="store_true",
        help="include opt-in open NVIDIA/AMD/Intel GPU driver hooks (and firmware with --with-vm-runtime) for #observe/gpus",
    )
    parser.add_argument(
        "--root-size-mib",
        type=int,
        default=None,
        help="ROOT_A and ROOT_B partition size in MiB (default: 64 offline, 512 with --with-vm-runtime, 768 with --with-gpu-drivers)",
    )
    parser.add_argument(
        "--cache-dir",
        type=Path,
        default=None,
        help="cache directory for Alpine APK downloads when --with-vm-runtime is set (default: dist/<arch>-cache)",
    )
    parser.add_argument(
        "--rootfs-overlay",
        type=Path,
        default=None,
        help="optional directory tree overlaid into ROOT_A before formatting",
    )
    parser.add_argument(
        "--emit-manifest",
        type=Path,
        default=None,
        help="optional JSON manifest output path recording SHA-256 checksums, arch, and bundled features",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="re-read the written image and check the MBR, both GPT headers, CRC32s, boundaries and filesystems",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.size_mib < 1:
            raise BuildError("--size-mib must be at least 1")
        if args.init_bin is not None and not args.init_bin.is_file():
            raise BuildError(f"--init-bin {args.init_bin} is not a file")
        if args.state_dir is not None and not args.state_dir.is_dir():
            raise BuildError(f"--state-dir {args.state_dir} is not a directory")
        if args.rootfs_overlay is not None and not args.rootfs_overlay.is_dir():
            raise BuildError(f"--rootfs-overlay {args.rootfs_overlay} is not a directory")
        arch = normalize_arch(args.arch)
        root_mib = resolved_root_size_mib(args.root_size_mib, args.with_vm_runtime, args.with_gpu_drivers)
        layout = build(
            args.output,
            args.size_mib,
            args.image_tag,
            args.init_bin,
            args.state_dir,
            arch=arch,
            with_vm_runtime=args.with_vm_runtime,
            with_gpu_drivers=args.with_gpu_drivers,
            root_size_mib=root_mib,
            cache_dir=args.cache_dir,
            rootfs_overlay=args.rootfs_overlay,
            emit_manifest=args.emit_manifest,
        )
        print(f"wrote {args.output} ({args.size_mib} MiB, {arch}, GPT with {len(layout.partitions)} partitions)")
        if args.verify:
            for line in verify_image(
                args.output,
                find_tool("debugfs", DEBUGFS_FALLBACK),
                root_size_mib=root_mib,
                arch=arch,
                with_vm_runtime=args.with_vm_runtime,
                with_gpu_drivers=args.with_gpu_drivers,
            ):
                print(line)
            print("verify: ok")
    except BuildError as err:
        print(f"error: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
