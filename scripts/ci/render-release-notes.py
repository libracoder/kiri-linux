#!/usr/bin/env python3
"""Render the Component Versions section for Kiri Linux GitHub Release notes.

Reads the built per-architecture release manifests (`*-manifest.json`), optional
release metadata (`rustc-version-*.txt`), and pinned repo defaults (k3s, CNI
plugins, Kiri container runtime) so every published release changelog lists the
exact Linux kernel and core component versions shipped in that build.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
from typing import Any


def read_regex(path: pathlib.Path, pattern: str, label: str) -> str:
    text = path.read_text(encoding="utf-8")
    m = re.search(pattern, text, re.MULTILINE)
    if not m:
        raise SystemExit(f"render-release-notes: could not find {label} in {path}")
    return m.group(1).strip()


def clean_str(val: Any) -> str | None:
    if not isinstance(val, str):
        return None
    s = val.strip()
    return s if s else None


def md_code(text: str) -> str:
    safe = text.replace("\r", " ").replace("\n", " ").replace("|", "\\|").replace("`", "'")
    return f"`{safe}`"


def md_cell(text: str) -> str:
    return text.replace("\r", " ").replace("\n", " ").replace("|", "\\|").replace("`", "\\`")


def load_manifests(
    artifacts_dir: pathlib.Path,
    required_arches: list[str] | None = None,
) -> dict[str, dict[str, Any]]:
    manifests: dict[str, dict[str, Any]] = {}
    for p in sorted(artifacts_dir.glob("*-manifest.json")):
        data = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise SystemExit(f"render-release-notes: manifest {p} must be a JSON object")
        arch = clean_str(data.get("arch"))
        if not arch:
            raise SystemExit(f"render-release-notes: manifest {p} missing non-empty string 'arch'")
        if arch in manifests:
            raise SystemExit(f"render-release-notes: duplicate manifest for architecture '{arch}'")
        components = data.get("components")
        if not isinstance(components, dict) or not clean_str(components.get("linux_kernel")):
            raise SystemExit(
                f"render-release-notes: manifest {p} missing non-empty string 'components.linux_kernel'"
            )
        manifests[arch] = data
    if not manifests:
        raise SystemExit(
            f"render-release-notes: no *-manifest.json files found in {artifacts_dir}"
        )
    for req in required_arches or []:
        if req not in manifests:
            raise SystemExit(
                f"render-release-notes: missing required architecture manifest '{req}' "
                f"(found: {', '.join(sorted(manifests))})"
            )
    return manifests


def format_per_arch(
    manifests: dict[str, dict[str, Any]],
    key: str,
    as_code: bool = True,
) -> str | None:
    values: list[tuple[str, str]] = []
    for arch in sorted(manifests):
        comps = manifests[arch].get("components", {})
        raw = clean_str(comps.get(key))
        if not raw:
            continue
        formatted = md_code(raw) if as_code else md_cell(raw)
        values.append((arch, formatted))
    if not values:
        return None

    unique_vals = {v for _, v in values}
    if len(unique_vals) == 1 and len(values) == len(manifests):
        return values[0][1]

    return ", ".join(f"{md_cell(arch)}: {val}" for arch, val in values)


def format_kernel_cell(manifests: dict[str, dict[str, Any]]) -> str:
    by_arch: list[tuple[str, str, str | None]] = []
    for arch in sorted(manifests):
        comps = manifests[arch].get("components", {})
        ver = clean_str(comps.get("linux_kernel"))
        assert ver is not None
        pkg = clean_str(comps.get("linux_kernel_package"))
        by_arch.append((arch, ver, pkg))

    versions = {v for _, v, _ in by_arch}
    if len(versions) == 1:
        ver = by_arch[0][1]
        pkgs = [p for _, _, p in by_arch if p]
        if pkgs:
            stems = {re.sub(r"-(amd64|arm64)$", "", p) for p in pkgs}
            if len(stems) == 1 and len(pkgs) == len(by_arch) and len(pkgs) > 1:
                stem = next(iter(stems))
                return f"{md_code(ver)} ({md_code(stem + '-*')})"
            if len(set(pkgs)) == 1 and len(pkgs) == len(by_arch):
                return f"{md_code(ver)} ({md_code(pkgs[0])})"
            joined = ", ".join(f"{md_cell(a)}: {md_code(p)}" for a, _, p in by_arch if p)
            return f"{md_code(ver)} ({joined})"
        return md_code(ver)

    parts = []
    for arch, ver, pkg in by_arch:
        if pkg:
            parts.append(f"{md_cell(arch)}: {md_code(ver)} ({md_code(pkg)})")
        else:
            parts.append(f"{md_cell(arch)}: {md_code(ver)}")
    return ", ".join(parts)


def load_rustc_version(meta_dir: pathlib.Path | None) -> str | None:
    if meta_dir is None or not meta_dir.is_dir():
        return None
    versions: list[str] = []
    for p in sorted(meta_dir.glob("rustc-version-*.txt")):
        raw = p.read_text(encoding="utf-8").strip()
        if raw:
            m = re.search(r"rustc\s+(\S+)", raw)
            versions.append(m.group(1) if m else raw)
    if not versions:
        return None
    unique = sorted(set(versions))
    return ", ".join(md_code(v) for v in unique)


def render_markdown(
    manifests: dict[str, dict[str, Any]],
    repo_root: pathlib.Path,
    meta_dir: pathlib.Path | None,
) -> str:
    k3s_ver = read_regex(
        repo_root / "crates/kiri-initd/src/k3s.rs",
        r'pub const DEFAULT_K3S_VERSION:\s*&str\s*=\s*"([^"]+)"',
        "DEFAULT_K3S_VERSION",
    )
    cni_ver = read_regex(
        repo_root / "crates/kiri-imgbuild/src/cmd/hetzner.rs",
        r'(?:pub\s+)?const DEFAULT_CNI_VERSION:\s*&str\s*=\s*"([^"]+)"',
        "DEFAULT_CNI_VERSION",
    )
    kiri_runtime_ver = read_regex(
        repo_root / ".github/workflows/node-image.yml",
        r"KIRI_RUNTIME_VERSION:\s*([0-9A-Za-z._-]+)",
        "KIRI_RUNTIME_VERSION",
    )

    arches = " / ".join(md_cell(a) for a in sorted(manifests))
    rows: list[tuple[str, str, str]] = [
        (
            f"Linux Kernel ({arches})",
            format_kernel_cell(manifests),
            "Debian 12 (Bookworm) Secure Boot signed",
        ),
    ]

    shim = format_per_arch(manifests, "shim")
    grub = format_per_arch(manifests, "grub")
    if shim or grub:
        sb_parts = []
        if shim:
            sb_parts.append(f"shim {shim}")
        if grub:
            sb_parts.append(f"GRUB {grub}")
        rows.append(
            (
                "UEFI Secure Boot",
                ", ".join(sb_parts),
                "Debian 12 (Bookworm)",
            )
        )

    grub_bios = format_per_arch(manifests, "grub_bios")
    if grub_bios:
        rows.append(
            (
                "Legacy BIOS (SeaBIOS)",
                f"GRUB i386-pc {grub_bios}",
                "GNU GRUB (hybrid BIOS+UEFI)",
            )
        )

    busybox = format_per_arch(manifests, "busybox")
    musl = format_per_arch(manifests, "musl")
    alpine_label = format_per_arch(manifests, "alpine_base", as_code=False) or "3.21"
    if busybox or musl:
        us_parts = []
        if busybox:
            us_parts.append(f"BusyBox {busybox}")
        if musl:
            us_parts.append(f"musl {musl}")
        rows.append(
            (
                "Initramfs Userspace",
                ", ".join(us_parts),
                f"Alpine Linux {alpine_label}",
            )
        )

    qemu = format_per_arch(manifests, "qemu")
    fw = format_per_arch(manifests, "uefi_firmware")
    if qemu or fw:
        vm_parts = []
        if qemu:
            vm_parts.append(f"QEMU {qemu}")
        if fw:
            vm_parts.append(f"OVMF/AAVMF {fw}")
        rows.append(
            (
                "VM Runtime",
                ", ".join(vm_parts),
                f"Alpine Linux {alpine_label}",
            )
        )

    rows.append(("Kubernetes (`k3s` default)", md_code(k3s_ver), "k3s-io/k3s"))
    rows.append(("CNI Plugins (default)", md_code(cni_ver), "containernetworking/plugins"))
    rows.append(("Kiri Container Runtime (`kiri`)", md_code(f"v{kiri_runtime_ver}"), "libracoder/kiri"))

    rustc = load_rustc_version(meta_dir)
    if rustc:
        rows.append(("Rust Toolchain", rustc, "rustc"))

    lines = [
        "## Component Versions",
        "",
        "| Component | Version | Source |",
        "| --- | --- | --- |",
    ]
    for name, ver, src in rows:
        lines.append(f"| {name} | {ver} | {src} |")
    lines.append("")
    lines.append(
        "Per-architecture component metadata is also embedded in each `kiri-linux-*-manifest.json` release asset."
    )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", required=True, type=pathlib.Path)
    parser.add_argument("--meta-dir", type=pathlib.Path, default=None)
    parser.add_argument(
        "--require-arch",
        action="append",
        default=[],
        help="Require a manifest for this architecture (repeatable)",
    )
    parser.add_argument(
        "--repo-root",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parents[2],
    )
    parser.add_argument("--output", type=pathlib.Path, default=None)
    args = parser.parse_args(argv)

    manifests = load_manifests(args.artifacts, required_arches=args.require_arch)
    md = render_markdown(manifests, args.repo_root, args.meta_dir)
    if args.output:
        args.output.write_text(md, encoding="utf-8")
    else:
        sys.stdout.write(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
