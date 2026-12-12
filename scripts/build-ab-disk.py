#!/usr/bin/env python3
"""Build a Kiri A/B immutable GPT disk image.

The image has four partitions, which kiri-initd expects as PID 1 under virtio_blk:

    /dev/vda1  KIRI_BOOT   32 MiB  ext4, boot.json (A/B metadata)
    /dev/vda2  ROOT_A      64 MiB  ext4, slot A root (mounted read-only at runtime)
    /dev/vda3  ROOT_B      64 MiB  ext4, slot B root (standby)
    /dev/vda4  KIRI_STATE  rest    ext4, persistent node state

Everything GPT is written here with the Python standard library: the protective MBR,
the primary and backup GPT headers, and both partition entry arrays, each with CRC32
checksums. Filesystems come from mkfs.ext4. Partitions start and end on 1 MiB boundaries.

Usage:
    python3 scripts/build-ab-disk.py [--output dist/ab-disk.img] [--size-mib 2048]
                                     [--image-tag "Kiri Linux 0.2.0"]
                                     [--init-bin path/to/kiri-initd] [--verify]

--verify re-reads the written image and checks the MBR, both GPT headers and both entry
arrays (CRC32, LBAs, boundaries, alignment, overlap), then each partition's ext4 label.
If debugfs is installed it also checks that boot.json points at the ROOT_A bytes on disk.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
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

assert struct.calcsize(GPT_HEADER_FMT) == GPT_HEADER_SIZE

# (GPT name, ext4 label, size in MiB; None means the rest of the disk)
PARTITION_SPECS: list[tuple[str, str, int | None]] = [
    ("KIRI_BOOT", "KIRI_BOOT", 32),
    ("ROOT_A", "ROOT_A", 64),
    ("ROOT_B", "ROOT_B", 64),
    ("KIRI_STATE", "kiri-state", None),
]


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


def compute_layout(total_sectors: int) -> Layout:
    """Lay out the four partitions on a disk of `total_sectors` 512-byte sectors."""
    # The disk ends with the backup entry array (LBA total-33..total-2) and the backup header (total-1).
    last_usable = total_sectors - FIRST_USABLE_LBA
    partitions: list[Partition] = []
    cursor = ALIGN_SECTORS  # the first partition starts at 1 MiB
    for index, (name, label, mib) in enumerate(PARTITION_SPECS, start=1):
        if mib is None:
            sectors = (last_usable - cursor + 1) // ALIGN_SECTORS * ALIGN_SECTORS
            if sectors < ALIGN_SECTORS:
                raise BuildError(
                    f"disk of {total_sectors * SECTOR // MIB} MiB leaves no room for {name}; "
                    "the four partitions need about 163 MiB"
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


def write_root_a_tree(root: Path, image_tag: str, init_bin: Path | None) -> None:
    (root / "etc").mkdir(parents=True)
    (root / "etc" / "kiri-release").write_text(f"SLOT=A\nIMAGE={image_tag}\n")
    if init_bin is not None:
        (root / "sbin").mkdir()
        dest = root / "sbin" / "kiri-initd"
        shutil.copy2(init_bin, dest)
        dest.chmod(0o755)


def write_root_b_tree(root: Path) -> None:
    (root / "etc").mkdir(parents=True)
    (root / "etc" / "kiri-release").write_text("SLOT=B\nIMAGE=standby\n")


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


def build(output: Path, size_mib: int, image_tag: str, init_bin: Path | None, state_dir: Path | None = None) -> Layout:
    mkfs = find_tool("mkfs.ext4", MKFS_FALLBACK)
    if mkfs is None:
        raise BuildError("mkfs.ext4 not found; install e2fsprogs (brew install e2fsprogs)")
    layout = compute_layout(size_mib * MIB // SECTOR)
    sizes = {part.name: part for part in layout.partitions}

    with tempfile.TemporaryDirectory(prefix="kiri-ab-build-") as tmp_name:
        tmp = Path(tmp_name)
        images: dict[str, Path] = {}

        root_a_img = tmp / "root_a.img"
        root_a_src = tmp / "src-root-a"
        write_root_a_tree(root_a_src, image_tag, init_bin)
        make_ext4(mkfs, root_a_img, sizes["ROOT_A"].size_bytes, "ROOT_A", root_a_src)
        images["ROOT_A"] = root_a_img

        root_b_img = tmp / "root_b.img"
        root_b_src = tmp / "src-root-b"
        write_root_b_tree(root_b_src)
        make_ext4(mkfs, root_b_img, sizes["ROOT_B"].size_bytes, "ROOT_B", root_b_src)
        images["ROOT_B"] = root_b_img

        # boot.json pins slot A to the exact bytes of ROOT_A, so the boot record is built after it.
        boot_img = tmp / "boot.img"
        boot_src = tmp / "src-boot"
        boot_src.mkdir()
        meta = boot_meta(image_tag, sha256_file(root_a_img))
        (boot_src / "boot.json").write_text(json.dumps(meta, indent=2) + "\n")
        make_ext4(mkfs, boot_img, sizes["KIRI_BOOT"].size_bytes, "KIRI_BOOT", boot_src)
        images["KIRI_BOOT"] = boot_img

        state_img = tmp / "state.img"
        make_ext4(mkfs, state_img, sizes["KIRI_STATE"].size_bytes, "kiri-state", state_dir)
        images["KIRI_STATE"] = state_img

        write_image(output, layout, images)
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


def verify_image(path: Path, debugfs: str | None) -> list[str]:
    """Parse a written image back and check everything Linux needs to expose /dev/vda1..4."""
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
            notes.extend(deep_check(f, layout, debugfs))
    return notes


def deep_check(f, layout: Layout, debugfs: str) -> list[str]:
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

        meta = json.loads(cat(boot_path, "/boot.json"))
        expected_sha = hashlib.sha256(root_a_bytes).hexdigest()
        if meta.get("slot_a_sha256") != expected_sha:
            raise BuildError("boot.json slot_a_sha256 does not match the ROOT_A partition bytes")
        if meta.get("active_slot") != "A" or meta.get("committed_slot") != "A" or meta.get("trial_active"):
            raise BuildError("boot.json is not a committed slot A record")
        release = cat(root_a_path, "/etc/kiri-release").decode()
        if not release.startswith("SLOT=A\n"):
            raise BuildError("ROOT_A /etc/kiri-release does not say SLOT=A")
        return [
            "boot.json: committed slot A, slot_a_sha256 matches ROOT_A bytes",
            "ROOT_A: /etc/kiri-release says SLOT=A",
        ]


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Build a Kiri A/B immutable GPT disk image.")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help="image path (default: dist/ab-disk.img in the repo)")
    parser.add_argument("--size-mib", type=int, default=2048, help="total disk size in MiB (default: 2048)")
    parser.add_argument("--image-tag", default=DEFAULT_IMAGE_TAG, help="OCI image reference recorded for slot A")
    parser.add_argument("--init-bin", type=Path, default=None, help="kiri-initd binary to place at /sbin/kiri-initd in ROOT_A")
    parser.add_argument("--state-dir", type=Path, default=None, help="optional directory tree to pre-seed into KIRI_STATE")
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
        layout = build(args.output, args.size_mib, args.image_tag, args.init_bin, args.state_dir)
        print(f"wrote {args.output} ({args.size_mib} MiB, GPT with {len(layout.partitions)} partitions)")
        if args.verify:
            for line in verify_image(args.output, find_tool("debugfs", DEBUGFS_FALLBACK)):
                print(line)
            print("verify: ok")
    except BuildError as err:
        print(f"error: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
