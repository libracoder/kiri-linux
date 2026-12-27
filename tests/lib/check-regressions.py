#!/usr/bin/env python3
"""Verify that the regression ledger (tests/regressions.tsv or
tests/regressions/*.tsv) names only checks that CI actually executes.

Each non-comment line has three tab-separated columns:
    CHECK_NAME<tab>REF<tab>WHAT_BROKE

Allowed REF values:
  - #N: GitHub pull request or issue number.
  - <7-40 hex>: commit hash for fixes that landed before PR tracking.

Allowed CHECK_NAME values:
  - crates/.../<file>.rs::<test_fn>: a Rust #[test] function in that file,
    not marked #[ignore].
  - crates/kiri-fleetd/web/tests/<file>.spec.ts::<test_title>: an active
    Playwright test(...) title in that spec file (not test.skip / test.fixme).

Reads repository files only (no cargo, no browser, no network); prints every
problem and exits 1 if anything is wrong.

    python3 tests/lib/check-regressions.py
    python3 tests/lib/check-regressions.py --changed HEAD^1 HEAD
    python3 tests/lib/check-regressions.py --list-prefix crates/kiri-imgbuild/
"""

from __future__ import annotations

import argparse
import os
import pathlib
import re
import subprocess
import sys

TESTS = pathlib.Path(__file__).resolve().parent.parent
REPO = TESTS.parent

IDENT = re.compile(r"[^\W\d]\w*")
RAW_STR = re.compile(r'(?:b|c)?r(#*)"')
NUMBER = re.compile(r"\d[\w]*(?:\.\d[\w]*)?")
RUST_FN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
REF_RE = re.compile(r"(?:#[0-9]+|[0-9a-f]{7,40})")
PLAYWRIGHT_SPEC_RE = re.compile(
    r"crates/kiri-fleetd/web/tests/[A-Za-z0-9._-]+\.spec\.ts"
)
PLAYWRIGHT_TEST_CALL = re.compile(
    r"(?<![\w.$])test\s*\(\s*(?P<quote>[\"'`])(?P<title>(?:\\.|(?!(?P=quote))[^\\\n])*)(?P=quote)\s*,"
)
FULL_SCAN_TRIGGERS = frozenset({"tests/lib/check-regressions.py"})


def _rel_posix(path: pathlib.Path, repo: pathlib.Path) -> str:
    if path.is_relative_to(repo):
        return pathlib.Path(os.path.relpath(path, repo)).as_posix()
    return str(path)


def _has_symlink_component(repo: pathlib.Path, rel_posix: str) -> bool:
    cur = pathlib.Path(repo)
    for part in pathlib.PurePosixPath(rel_posix).parts:
        cur = cur / part
        if cur.is_symlink():
            return True
    return False


def tokenize_rust(src: str) -> list[tuple[str, str]]:
    toks: list[tuple[str, str]] = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c.isspace():
            i += 1
        elif src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j < 0 else j
        elif src.startswith("/*", i):
            depth, j = 0, i
            while j < n:
                if src.startswith("/*", j):
                    depth += 1
                    j += 2
                elif src.startswith("*/", j):
                    depth -= 1
                    j += 2
                    if depth == 0:
                        break
                else:
                    j += 1
            if depth != 0:
                raise ValueError("unclosed block comment")
            i = j
        elif (m := RAW_STR.match(src, i)) is not None:
            close = '"' + m.group(1)
            j = src.find(close, m.end())
            if j < 0:
                raise ValueError("unclosed raw string")
            toks.append(("str", src[i : j + len(close)]))
            i = j + len(close)
        elif c == '"' or (c in "bc" and src.startswith('"', i + 1)):
            j = i + (1 if c == '"' else 2)
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            if j >= n:
                raise ValueError("unclosed string")
            toks.append(("str", src[i : j + 1]))
            i = j + 1
        elif c == "'" or (c == "b" and src.startswith("'", i + 1)):
            q = i if c == "'" else i + 1
            if src.startswith("\\", q + 1):
                j = src.find("'", q + 3)
                if j < 0 or "\n" in src[q:j]:
                    raise ValueError("unclosed char literal")
                toks.append(("char", src[i : j + 1]))
                i = j + 1
            elif q + 2 < n and src[q + 2] == "'" and src[q + 1] != "\n":
                toks.append(("char", src[i : q + 3]))
                i = q + 3
            elif c == "'" and (m := IDENT.match(src, q + 1)) is not None:
                toks.append(("life", src[i : m.end()]))
                i = m.end()
            else:
                toks.append(("punct", c))
                i += 1
        elif (
            c == "r"
            and src.startswith("#", i + 1)
            and (m := IDENT.match(src, i + 2)) is not None
        ):
            toks.append(("ident", src[i + 2 : m.end()]))
            i = m.end()
        elif (m := IDENT.match(src, i)) is not None:
            toks.append(("ident", m.group()))
            i = m.end()
        elif c.isdigit():
            m = NUMBER.match(src, i)
            assert m is not None
            toks.append(("num", m.group()))
            i = m.end()
        else:
            toks.append(("punct", c))
            i += 1
    return toks


def match_brackets(toks: list[tuple[str, str]]) -> dict[int, int]:
    opens, closes = "([{", ")]}"
    pairs: dict[int, int] = {}
    stack: list[int] = []
    for idx, (kind, text) in enumerate(toks):
        if kind != "punct":
            continue
        if text in opens:
            stack.append(idx)
        elif text in closes:
            if not stack or opens.index(toks[stack[-1]][1]) != closes.index(text):
                raise ValueError(f"unbalanced {text!r}")
            o = stack.pop()
            pairs[o], pairs[idx] = idx, o
    if stack:
        raise ValueError(f"unclosed {toks[stack[-1]][1]!r}")
    return pairs


def _attr_is_test(tokens: list[tuple[str, str]]) -> bool:
    names = [t for k, t in tokens if k == "ident"]
    if not names:
        return False
    # Strip trailing argument list such as #[tokio::test(flavor = "multi_thread")]
    head = tokens
    if ("punct", "(") in tokens and tokens[0] != ("ident", "cfg_attr"):
        head = tokens[: tokens.index(("punct", "("))]
    if head and head[0] == ("ident", "test") and len(head) == 1:
        return True
    if head and head[-1] == ("ident", "test") and all(
        (k == "punct" and t == ":") or k == "ident" for k, t in head[:-1]
    ):
        return True
    if tokens[0] == ("ident", "cfg_attr") and ("ident", "test") in tokens[1:]:
        return True
    return False


def _attr_is_ignore(tokens: list[tuple[str, str]]) -> bool:
    if not tokens:
        return False
    if tokens[0] == ("ident", "ignore"):
        return True
    if tokens[0] == ("ident", "cfg_attr") and ("ident", "ignore") in tokens[1:]:
        return True
    return False


def rust_tests_in_file(path: pathlib.Path) -> dict[str, bool]:
    """Return mapping of fn_name -> is_ignored for every #[test] fn in path."""
    toks = tokenize_rust(path.read_text(encoding="utf-8"))
    pairs = match_brackets(toks)
    found: dict[str, bool] = {}
    i, n = 0, len(toks)
    while i < n:
        attrs: list[list[tuple[str, str]]] = []
        while (
            i + 1 < n
            and toks[i] == ("punct", "#")
            and toks[i + 1] == ("punct", "[")
            and (i + 1) in pairs
        ):
            close = pairs[i + 1]
            attrs.append(toks[i + 2 : close])
            i = close + 1
        if attrs and i < n:
            j = i
            if j < n and toks[j] == ("ident", "pub"):
                j += 1
                if j < n and toks[j] == ("punct", "(") and j in pairs:
                    j = pairs[j] + 1
            while (
                j < n
                and toks[j][0] == "ident"
                and toks[j][1] in ("async", "unsafe", "const", "extern")
            ):
                j += 1
                if j < n and toks[j][0] == "str":
                    j += 1
            if j + 1 < n and toks[j] == ("ident", "fn") and toks[j + 1][0] == "ident":
                fn_name = toks[j + 1][1]
                if any(_attr_is_test(a) for a in attrs):
                    ignored = any(_attr_is_ignore(a) for a in attrs)
                    found[fn_name] = found.get(fn_name, False) or ignored
                i = j + 2
                continue
        i += 1
    return found


def _strip_js_comments(src: str) -> str:
    """Strip // and /* */ comments while preserving string/template literals."""
    out: list[str] = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c in ("'", '"', "`"):
            quote = c
            out.append(c)
            i += 1
            while i < n:
                ch = src[i]
                out.append(ch)
                if ch == "\\" and i + 1 < n:
                    out.append(src[i + 1])
                    i += 2
                    continue
                i += 1
                if ch == quote:
                    break
        elif src.startswith("//", i):
            j = src.find("\n", i)
            if j < 0:
                break
            out.append("\n")
            i = j + 1
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2)
            if j < 0:
                break
            out.append(" ")
            i = j + 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


def playwright_tests_in_file(path: pathlib.Path) -> set[str]:
    """Return active Playwright test(...) titles declared in a .spec.ts file."""
    cleaned = _strip_js_comments(path.read_text(encoding="utf-8"))
    titles: set[str] = set()
    for m in PLAYWRIGHT_TEST_CALL.finditer(cleaned):
        title = m.group("title")
        # Unescape simple JS string escapes (\" \' \\).
        title = re.sub(r"\\([\"'`\\])", r"\1", title)
        titles.add(title)
    return titles


def discover_tables(
    repo: pathlib.Path = REPO, table_path: pathlib.Path | None = None
) -> tuple[list[pathlib.Path], list[str]]:
    repo = pathlib.Path(repo)
    if table_path is not None:
        target = pathlib.Path(table_path)
        rel_target = _rel_posix(target, repo)
        if target.is_symlink() or (
            target.is_relative_to(repo) and _has_symlink_component(repo, rel_target)
        ):
            return [], [
                f"{rel_target}: symlinked regressions table or directory is not allowed"
            ]
        if target.is_dir():
            files: list[pathlib.Path] = []
            errors: list[str] = []
            for entry in sorted(target.iterdir()):
                rel = _rel_posix(entry, repo)
                if entry.is_symlink():
                    errors.append(
                        f"{rel}: symlinked entry in regressions directory is not allowed"
                    )
                elif (
                    entry.is_file()
                    and entry.name.endswith(".tsv")
                    and not entry.name.startswith(".")
                ):
                    files.append(entry)
                else:
                    errors.append(
                        f"{rel}: unexpected entry in regressions directory "
                        "(only non-hidden *.tsv files are allowed)"
                    )
            if not files and not errors:
                errors.append(f"{rel_target}: no *.tsv files found")
            return files, errors
        if target.is_file():
            return [target], []
        return [], [f"{rel_target}: regressions table not found"]

    reg_dir = repo / "tests/regressions"
    single = repo / "tests/regressions.tsv"
    if (repo / "tests").is_symlink():
        return [], ["tests: symlinked tests directory is not allowed"]
    reg_present = reg_dir.exists() or reg_dir.is_symlink()
    single_present = single.exists() or single.is_symlink()
    if reg_present and single_present:
        return [], [
            "tests/regressions/ and tests/regressions.tsv both exist; keep only one"
        ]
    if reg_dir.is_symlink():
        return [], ["tests/regressions: symlinked regressions directory is not allowed"]
    if single.is_symlink():
        return [], ["tests/regressions.tsv: symlinked regressions table is not allowed"]
    if reg_dir.is_dir():
        return discover_tables(repo, reg_dir)
    if single.is_file():
        return [single], []
    return [], ["no tests/regressions.tsv or tests/regressions/*.tsv found"]


def git_changed_files(repo: pathlib.Path, base: str, head: str) -> set[str] | None:
    proc = subprocess.run(
        ["git", "-C", str(repo), "diff", "--name-only", "--no-renames", "-z", base, head],
        capture_output=True,
    )
    if proc.returncode != 0:
        return None
    raw = proc.stdout.decode("utf-8", errors="surrogateescape")
    return {p for p in raw.split("\0") if p}


def git_base_lines(
    repo: pathlib.Path, base: str, rel_paths: list[str]
) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for rel in rel_paths:
        proc = subprocess.run(
            ["git", "-C", str(repo), "cat-file", "blob", f"{base}:{rel}"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if proc.returncode == 0:
            out[rel] = set(proc.stdout.splitlines())
        else:
            out[rel] = set()
    return out


def list_checks_with_prefix(
    prefix: str, repo: pathlib.Path = REPO, table_path: pathlib.Path | None = None
) -> tuple[list[str], list[str]]:
    tables, errors = discover_tables(repo, table_path)
    if errors:
        return [], errors
    found: list[str] = []
    seen: set[str] = set()
    for table in tables:
        for line in table.read_text(encoding="utf-8").splitlines():
            if not line.strip() or line.startswith("#"):
                continue
            cols = line.split("\t")
            if len(cols) == 3 and REF_RE.fullmatch(cols[1]) and cols[2].strip():
                name = cols[0]
                if name.startswith(prefix) and name not in seen:
                    seen.add(name)
                    found.append(name)
    found.sort()
    return found, []


def check_table(
    repo: pathlib.Path = REPO,
    table_path: pathlib.Path | None = None,
    changed_files: set[str] | None = None,
    base_lines_by_table: dict[str, set[str]] | None = None,
    return_checked: bool = False,
    require_prefixes: tuple[str, ...] | list[str] = (),
):
    repo = pathlib.Path(repo)
    tables, disc_errors = discover_tables(repo, table_path)
    if disc_errors:
        return (0, 0, disc_errors) if return_checked else (0, disc_errors)

    full_scan = changed_files is None or bool(FULL_SCAN_TRIGGERS & changed_files)
    rust_cache: dict[str, dict[str, bool] | None] = {}
    pw_cache: dict[str, set[str]] = {}
    errors: list[str] = []
    seen: dict[str, str] = {}
    rows = 0
    checked = 0

    for table in tables:
        rel_table = _rel_posix(table, repo)
        table_changed = (not full_scan) and (rel_table in (changed_files or set()))
        base_lines = (
            base_lines_by_table.get(rel_table)
            if (table_changed and base_lines_by_table is not None)
            else None
        )
        table_rows = 0

        for n, line in enumerate(table.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip() or line.startswith("#"):
                continue
            rows += 1
            table_rows += 1
            cols = line.split("\t")
            where = f"{rel_table}:{n}"
            if len(cols) != 3 or not REF_RE.fullmatch(cols[1]) or not cols[2].strip():
                errors.append(
                    f"{where}: want CHECK_NAME<tab>#N|SHA<tab>what broke, got {line!r}"
                )
                continue
            name = cols[0]
            if name in seen:
                errors.append(f"{where}: {name} is listed twice (first at {seen[name]})")
            else:
                seen[name] = where

            row_changed = table_changed and (base_lines is None or line not in base_lines)

            if "::" not in name:
                errors.append(
                    f"{where}: check must name a concrete test as "
                    "crates/.../<file>.rs::<test_fn> or "
                    "crates/kiri-fleetd/web/tests/<file>.spec.ts::<test_title>, "
                    f"got {name!r}"
                )
                continue

            parts = name.split("::", 1)
            rel_file, target_name = parts[0], parts[1]
            norm = pathlib.PurePosixPath(rel_file)
            if ".." in norm.parts or rel_file != norm.as_posix():
                errors.append(f"{where}: non-normalized path {rel_file!r}")
                continue
            if _has_symlink_component(repo, rel_file):
                errors.append(f"{where}: symlinked test path {rel_file} is not allowed")
                continue

            if rel_file.endswith(".rs"):
                if not rel_file.startswith("crates/") or not RUST_FN.fullmatch(target_name):
                    errors.append(
                        f"{where}: Rust check must be crates/.../<file>.rs::<test_fn>, "
                        f"got {name!r}"
                    )
                    continue
                if not (full_scan or row_changed or rel_file in (changed_files or set())):
                    continue
                checked += 1
                rs_path = repo / rel_file
                if not rs_path.is_file():
                    errors.append(f"{where}: no Rust file {rel_file}")
                    continue
                if rel_file not in rust_cache:
                    try:
                        rust_cache[rel_file] = rust_tests_in_file(rs_path)
                    except ValueError as exc:
                        errors.append(f"{where}: cannot scan {rel_file}: {exc}")
                        rust_cache[rel_file] = None
                        continue
                tests = rust_cache[rel_file]
                if tests is None:
                    continue
                if target_name not in tests:
                    errors.append(f"{where}: no #[test] fn {target_name} in {rel_file}")
                elif tests[target_name]:
                    errors.append(
                        f"{where}: #[test] fn {target_name} in {rel_file} is marked #[ignore]"
                    )
            elif PLAYWRIGHT_SPEC_RE.fullmatch(rel_file):
                if not target_name.strip():
                    errors.append(f"{where}: empty Playwright test title in {name!r}")
                    continue
                if not (full_scan or row_changed or rel_file in (changed_files or set())):
                    continue
                checked += 1
                spec_path = repo / rel_file
                if not spec_path.is_file():
                    errors.append(f"{where}: no Playwright spec {rel_file}")
                    continue
                if rel_file not in pw_cache:
                    pw_cache[rel_file] = playwright_tests_in_file(spec_path)
                if target_name not in pw_cache[rel_file]:
                    errors.append(
                        f"{where}: no active Playwright test {target_name!r} in {rel_file}"
                    )
            else:
                errors.append(
                    f"{where}: {rel_file} is not an executed CI test file "
                    "(use crates/.../<file>.rs::<test_fn> or "
                    "crates/kiri-fleetd/web/tests/<file>.spec.ts::<test_title>)"
                )

        if table_rows == 0:
            errors.append(f"{rel_table}: regressions table has no entries")

    if rows == 0 and not any(e.endswith(": regressions table has no entries") for e in errors):
        errors.append("regressions table has no entries")
    for prefix in require_prefixes:
        if not any(name.startswith(prefix) for name in seen):
            errors.append(
                f"regressions table must list at least one check starting with {prefix}"
            )

    return (rows, checked, errors) if return_checked else (rows, errors)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=pathlib.Path, default=REPO)
    parser.add_argument(
        "--changed",
        nargs=2,
        metavar=("BASE", "HEAD"),
        help="Validate syntax/duplicates across all tables and targets for changed rows/files",
    )
    parser.add_argument(
        "--list-prefix",
        metavar="PREFIX",
        help="Print registered check names starting with PREFIX, one per line",
    )
    parser.add_argument(
        "--require-prefix",
        action="append",
        default=[],
        metavar="PREFIX",
        help="Fail unless at least one registered check starts with PREFIX (repeatable)",
    )
    args = parser.parse_args(argv)

    if args.list_prefix is not None:
        names, errors = list_checks_with_prefix(args.list_prefix, args.repo)
        for err in errors:
            print(err, file=sys.stderr)
        if errors:
            return 1
        for name in names:
            print(name)
        return 0

    changed_files = None
    base_lines_by_table = None
    if args.changed is not None:
        base, head = args.changed
        changed_files = git_changed_files(args.repo, base, head)
        if changed_files is not None and not (FULL_SCAN_TRIGGERS & changed_files):
            tables, _ = discover_tables(args.repo)
            touched_tables = [
                _rel_posix(t, args.repo)
                for t in tables
                if _rel_posix(t, args.repo) in changed_files
            ]
            if touched_tables:
                base_lines_by_table = git_base_lines(args.repo, base, touched_tables)

    rows, checked, errors = check_table(
        args.repo,
        changed_files=changed_files,
        base_lines_by_table=base_lines_by_table,
        return_checked=True,
        require_prefixes=args.require_prefix,
    )
    for err in errors:
        print(err, file=sys.stderr)
    if changed_files is not None and not (FULL_SCAN_TRIGGERS & changed_files):
        print(
            f"check-regressions: {rows} regression checks listed "
            f"({checked} verified for changed files), {len(errors)} problem(s)"
        )
    else:
        print(
            f"check-regressions: {rows} regression checks listed, {len(errors)} problem(s)"
        )
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
