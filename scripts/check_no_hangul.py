#!/usr/bin/env python3
"""Fail if any Hangul character appears in files, staged changes or a commit message.

This repository is English-only. The guard scans for code points in the Hangul
blocks below and prints ``path:line:col`` for every hit.

Usage:
    check_no_hangul.py FILE [FILE ...]   scan whole files
    check_no_hangul.py --staged          scan lines added in the git index
    check_no_hangul.py --msg FILE        scan a commit message file

The modes can be combined. Exit status: 0 clean, 1 Hangul found, 2 usage or
git error. Binary files (containing a NUL byte) are skipped.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

# Inclusive code point ranges.
HANGUL_RANGES: tuple[tuple[int, int], ...] = (
    (0x1100, 0x11FF),  # Hangul Jamo
    (0x3130, 0x318F),  # Hangul Compatibility Jamo
    (0xA960, 0xA97F),  # Hangul Jamo Extended-A
    (0xAC00, 0xD7AF),  # Hangul Syllables
    (0xD7B0, 0xD7FF),  # Hangul Jamo Extended-B
)

_HUNK_RE = re.compile(r"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def is_hangul(ch: str) -> bool:
    cp = ord(ch)
    return any(lo <= cp <= hi for lo, hi in HANGUL_RANGES)


def find_hangul(text: str) -> list[int]:
    """Return 1-based column numbers of Hangul characters in one line."""
    return [i + 1 for i, ch in enumerate(text) if is_hangul(ch)]


def _report(label: str, lineno: int, text: str) -> int:
    hits = find_hangul(text)
    for col in hits:
        cp = ord(text[col - 1])
        print(f"{label}:{lineno}:{col}: Hangul character U+{cp:04X}")
    return len(hits)


def scan_text(label: str, text: str, skip_comments: bool = False) -> int:
    total = 0
    for lineno, line in enumerate(text.splitlines(), start=1):
        if skip_comments and line.startswith("#"):
            continue
        total += _report(label, lineno, line)
    return total


def scan_file(path: str) -> int:
    total = _report(f"{path} (file name)", 0, path) if find_hangul(path) else 0
    try:
        data = Path(path).read_bytes()
    except (IsADirectoryError, FileNotFoundError):
        return total
    if b"\0" in data:
        return total
    return total + scan_text(path, data.decode("utf-8", errors="replace"))


def scan_message(path: str) -> int:
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    # Lines starting with '#' are stripped by git before the commit is stored.
    return scan_text(f"{path} (commit message)", text, skip_comments=True)


def staged_diff() -> str:
    cmd = [
        "git", "-c", "core.quotePath=false", "diff", "--cached", "-U0",
        "--no-color", "--no-ext-diff", "--diff-filter=ACMR",
    ]
    result = subprocess.run(cmd, capture_output=True, check=False)
    if result.returncode != 0:
        sys.stderr.write(result.stderr.decode("utf-8", errors="replace"))
        raise RuntimeError("git diff --cached failed")
    return result.stdout.decode("utf-8", errors="replace")


def scan_diff(diff: str) -> int:
    """Scan the added lines of a ``git diff -U0`` output."""
    total = 0
    path = "<unknown>"
    lines = diff.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("+++ "):
            target = line[4:]
            path = target[2:] if target.startswith("b/") else target
            if find_hangul(path):
                total += _report(f"{path} (file name)", 0, path)
            i += 1
            continue
        m = _HUNK_RE.match(line)
        if m is None:
            i += 1
            continue
        old_count = int(m.group(1)) if m.group(1) is not None else 1
        new_start = int(m.group(2))
        new_count = int(m.group(3)) if m.group(3) is not None else 1
        remaining = old_count + new_count
        lineno = new_start
        i += 1
        while remaining > 0 and i < len(lines):
            body = lines[i]
            i += 1
            if body.startswith("\\"):  # "\ No newline at end of file"
                continue
            remaining -= 1
            if body.startswith("+"):
                total += _report(path, lineno, body[1:])
                lineno += 1
    return total


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("files", nargs="*", help="files to scan")
    parser.add_argument("--staged", action="store_true",
                        help="scan lines added in the git index")
    parser.add_argument("--msg", metavar="FILE", help="scan a commit message file")
    args = parser.parse_args(argv)

    if not (args.files or args.staged or args.msg):
        parser.print_usage(sys.stderr)
        return 2

    total = 0
    for f in args.files:
        total += scan_file(f)
    if args.staged:
        try:
            total += scan_diff(staged_diff())
        except RuntimeError:
            return 2
    if args.msg:
        total += scan_message(args.msg)

    if total:
        print(f"check_no_hangul: {total} Hangul character(s) found; "
              "this repository is English-only.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
