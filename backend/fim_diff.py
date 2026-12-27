#!/usr/bin/env python3
"""
fim_diff.py — BlueTeam Workbench File Integrity Monitor (FIM) CLI
Creates and verifies SHA-256 baselines for critical directories/configs.
Zero external dependencies (Python 3.10+ stdlib only). Read-only & defensive.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def snapshot_dir(target: Path) -> dict[str, str]:
    manifest: dict[str, str] = {}
    if target.is_file():
        manifest[target.name] = sha256_file(target)
        return manifest
    for p in sorted(target.rglob("*")):
        if p.is_file() and ".git" not in p.parts and "node_modules" not in p.parts:
            manifest[str(p.relative_to(target))] = sha256_file(p)
    return manifest


def diff_manifests(baseline: dict[str, str], current: dict[str, str]) -> dict:
    added = sorted(k for k in current if k not in baseline)
    removed = sorted(k for k in baseline if k not in current)
    modified = sorted(k for k in current if k in baseline and current[k] != baseline[k])
    return {
        "clean": not (added or removed or modified),
        "added": added,
        "removed": removed,
        "modified": modified,
    }


def main() -> None:
    if len(sys.argv) < 3:
        print("Usage: fim_diff.py snapshot <dir> <out.json> | verify <dir> <baseline.json>", file=sys.stderr)
        sys.exit(2)
    cmd = sys.argv[1]
    target = Path(sys.argv[2])
    if cmd == "snapshot":
        manifest = snapshot_dir(target)
        if len(sys.argv) >= 4:
            Path(sys.argv[3]).write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        print(json.dumps({"files": len(manifest), "manifest": manifest}, indent=2))
    elif cmd == "verify" and len(sys.argv) >= 4:
        base = json.loads(Path(sys.argv[3]).read_text(encoding="utf-8"))
        print(json.dumps(diff_manifests(base, snapshot_dir(target)), indent=2))
    else:
        print("Invalid arguments.", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
