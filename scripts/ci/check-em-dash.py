#!/usr/bin/env python3
"""Fail CI if any tracked text file contains an em dash (U+2014)."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

EM_DASH = "\u2014"
SKIP_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".woff", ".woff2",
    ".ttf", ".pdf", ".gz", ".tgz", ".zip", ".img", ".raw", ".qcow2",
    ".erofs", ".lock",
}
SKIP_FILES = {
    "crates/kiri-fleetd/assets/fleet-console.html",
    "crates/kiri-fleetd/web/package-lock.json",
}


def main() -> int:
    out = subprocess.check_output(["git", "ls-files", "-z"])
    hits: list[str] = []
    for raw in out.split(b"\0"):
        if not raw:
            continue
        rel = raw.decode("utf-8", errors="surrogateescape")
        p = Path(rel)
        if rel in SKIP_FILES or p.suffix.lower() in SKIP_EXTS or not p.is_file():
            continue
        data = p.read_bytes()
        if b"\0" in data[:8192]:
            continue
        text = data.decode("utf-8", errors="ignore")
        for lineno, line in enumerate(text.splitlines(), 1):
            if EM_DASH in line:
                hits.append(f"{rel}:{lineno}: contains disallowed em dash (U+2014)")
    if hits:
        print("\n".join(hits[:50]), file=sys.stderr)
        print(f"ERROR: {len(hits)} em dash occurrence(s) found.", file=sys.stderr)
        return 1
    print("check-em-dash: 0 em dashes found across tracked files.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
