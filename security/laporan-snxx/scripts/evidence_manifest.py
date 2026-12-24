#!/usr/bin/env python3
"""Build and verify SHA-256 evidence manifests for offensive security reports.

The manifest never hashes itself. Output is a small text file:

    # snxx-evidence-manifest v1
    <sha256>  <relative/path>
    ...

All paths are relative to the evidence root and use forward slashes.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import sys
from pathlib import Path

HEADER = "# snxx-evidence-manifest v1"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build(evidence_dir: Path, out: Path, excludes: list[str]) -> int:
    root = evidence_dir.resolve()
    if not root.is_dir():
        print(f"evidence directory not found: {evidence_dir}", file=sys.stderr)
        return 2
    manifest_path = out.resolve()
    skip = {manifest_path}
    excluded = [(root / pattern).resolve() for pattern in excludes]

    def is_excluded(candidate: Path) -> bool:
        for blocked in excluded:
            if candidate == blocked:
                return True
            if blocked.is_dir() and candidate.is_relative_to(blocked):
                return True
        return False

    rows: list[tuple[str, str]] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        for name in sorted(filenames):
            path = Path(dirpath) / name
            resolved = path.resolve()
            if resolved in skip or name == ".DS_Store" or is_excluded(resolved):
                continue
            rel = path.relative_to(root).as_posix()
            rows.append((sha256_file(path), rel))

    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    lines = [HEADER]
    lines += [f"{digest}  {rel}" for digest, rel in rows]
    manifest_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {len(rows)} hashes to {manifest_path}")
    return 0


def verify(manifest: Path, root: Path | None, quiet: bool = False) -> int:
    if not manifest.is_file():
        print(f"manifest not found: {manifest}", file=sys.stderr)
        return 2
    base = (root if root is not None else manifest.parent).resolve()
    failures = 0
    checked = 0
    for lineno, raw in enumerate(manifest.read_text(encoding="utf-8-sig").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2 or len(parts[0]) != 64:
            print(f"line {lineno}: malformed manifest row")
            failures += 1
            continue
        expected, rel = parts[0].lower(), parts[1].strip()
        target = (base / rel).resolve()
        try:
            target.relative_to(base)
        except ValueError:
            print(f"line {lineno}: path escapes evidence root: {rel}")
            failures += 1
            continue
        checked += 1
        if not target.is_file():
            print(f"line {lineno}: missing file: {rel}")
            failures += 1
            continue
        actual = sha256_file(target)
        if actual != expected:
            print(f"line {lineno}: hash mismatch: {rel}")
            failures += 1
    if failures:
        print(f"{failures} manifest problem(s) across {checked} file(s)")
        return 1
    if not quiet:
        print(f"manifest ok: {checked} file(s) verified")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    build_parser = sub.add_parser("build", help="build a manifest for an evidence directory")
    build_parser.add_argument("evidence_dir", type=Path)
    build_parser.add_argument(
        "--out",
        type=Path,
        default=Path("evidence.sha256"),
        help="manifest output path; relative paths are from the current directory",
    )
    build_parser.add_argument("--exclude", action="append", default=[], metavar="REL_PATH")

    verify_parser = sub.add_parser("verify", help="verify files against a manifest")
    verify_parser.add_argument("manifest", type=Path)
    verify_parser.add_argument("--root", type=Path, default=None)
    verify_parser.add_argument("--quiet", action="store_true")

    args = parser.parse_args(argv)
    if args.command == "build":
        return build(args.evidence_dir, args.out, args.exclude)
    return verify(args.manifest, args.root, args.quiet)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
