#!/usr/bin/env python3
"""Verify an extracted RR-001 recovery capsule using only the Python standard library."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <extracted-capsule>", file=sys.stderr)
        return 2
    root = Path(sys.argv[1]).resolve()
    manifest_path = root / "CAPSULE-MANIFEST.json"
    manifest_hash_path = root / "CAPSULE-MANIFEST.sha256"
    if not manifest_path.is_file() or not manifest_hash_path.is_file():
        print("capsule manifest files are missing", file=sys.stderr)
        return 1
    expected_manifest_hash = manifest_hash_path.read_text(encoding="utf-8").split()[0]
    actual_manifest_hash = sha256(manifest_path)
    if actual_manifest_hash != expected_manifest_hash:
        print("capsule manifest hash mismatch", file=sys.stderr)
        return 1
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("format") != "RR-001-RECOVERY-CAPSULE-V1":
        print("unsupported capsule format", file=sys.stderr)
        return 1
    if manifest.get("requires_network") or manifest.get("requires_cloud_api"):
        print("capsule has an invalid network requirement", file=sys.stderr)
        return 1
    for entry in manifest["files"]:
        path = root / entry["path"]
        if not path.is_file():
            print(f"missing capsule file: {entry['path']}", file=sys.stderr)
            return 1
        if path.stat().st_size != entry["bytes"] or sha256(path) != entry["sha256"]:
            print(f"capsule file hash mismatch: {entry['path']}", file=sys.stderr)
            return 1
    print(f"verified {len(manifest['files'])} capsule files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
