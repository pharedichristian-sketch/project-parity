#!/usr/bin/env python3
"""Verify an extracted RR-001 recovery capsule using only the Python standard library."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path, PurePosixPath

MANIFEST_NAME = "CAPSULE-MANIFEST.json"
MANIFEST_HASH_NAME = "CAPSULE-MANIFEST.sha256"
FORMAT = "RR-001-RECOVERY-CAPSULE-V1"
MANIFEST_FIELDS = {"format", "purpose", "requires_network", "requires_cloud_api", "pqc", "files"}
PQC_FIELDS = {
    "signature_profile",
    "algorithm",
    "standard",
    "implementation",
    "status",
    "key_generation_included",
    "private_key_custody_included",
}


class CapsuleVerificationError(ValueError):
    """Raised when an extracted capsule is malformed or its inventory disagrees."""


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise CapsuleVerificationError(f"duplicate JSON object key: {key}")
        result[key] = value
    return result


def _scan_tree(root: Path) -> tuple[set[str], set[str]]:
    files: set[str] = set()
    directories: set[str] = set()

    def visit(directory: Path, relative: str) -> None:
        try:
            entries = sorted(os.scandir(directory), key=lambda entry: entry.name)
        except OSError as error:
            location = relative or "."
            raise CapsuleVerificationError(f"cannot inspect capsule directory {location}: {error}") from error
        for entry in entries:
            child_relative = f"{relative}/{entry.name}" if relative else entry.name
            try:
                mode = entry.stat(follow_symlinks=False).st_mode
            except OSError as error:
                raise CapsuleVerificationError(f"cannot inspect capsule path {child_relative}: {error}") from error
            if stat.S_ISLNK(mode):
                raise CapsuleVerificationError(f"symlink is not allowed in capsule: {child_relative}")
            if stat.S_ISDIR(mode):
                directories.add(child_relative)
                visit(Path(entry.path), child_relative)
            elif stat.S_ISREG(mode):
                files.add(child_relative)
            else:
                raise CapsuleVerificationError(f"non-regular capsule entry is not allowed: {child_relative}")

    visit(root, "")
    return files, directories


def _canonical_inventory_path(value: object) -> str:
    if not isinstance(value, str) or not value:
        raise CapsuleVerificationError("manifest file path must be a non-empty string")
    if "\\" in value or ":" in value or value.startswith("/"):
        raise CapsuleVerificationError(f"non-portable or absolute capsule path: {value!r}")
    if any(ord(character) < 0x20 for character in value):
        raise CapsuleVerificationError("capsule path contains a control character")
    parts = value.split("/")
    if any(part in {"", ".", ".."} or part.endswith((".", " ")) for part in parts):
        raise CapsuleVerificationError(f"non-canonical capsule path: {value!r}")
    if PurePosixPath(value).as_posix() != value:
        raise CapsuleVerificationError(f"non-canonical capsule path: {value!r}")
    if value in {MANIFEST_NAME, MANIFEST_HASH_NAME}:
        raise CapsuleVerificationError(f"reserved capsule path listed as payload: {value}")
    return value


def _validate_manifest(manifest: object) -> list[dict[str, object]]:
    if not isinstance(manifest, dict) or set(manifest) != MANIFEST_FIELDS:
        raise CapsuleVerificationError("capsule manifest has an invalid top-level schema")
    if manifest["format"] != FORMAT:
        raise CapsuleVerificationError("unsupported capsule format")
    if not isinstance(manifest["purpose"], str) or not manifest["purpose"]:
        raise CapsuleVerificationError("capsule purpose must be a non-empty string")
    if manifest["requires_network"] is not False or manifest["requires_cloud_api"] is not False:
        raise CapsuleVerificationError("capsule has an invalid network requirement")

    pqc = manifest["pqc"]
    if not isinstance(pqc, dict) or set(pqc) != PQC_FIELDS:
        raise CapsuleVerificationError("capsule PQC description has an invalid schema")
    for name in PQC_FIELDS - {"key_generation_included", "private_key_custody_included"}:
        if not isinstance(pqc[name], str) or not pqc[name]:
            raise CapsuleVerificationError(f"capsule PQC field must be a non-empty string: {name}")
    for name in ("key_generation_included", "private_key_custody_included"):
        if not isinstance(pqc[name], bool):
            raise CapsuleVerificationError(f"capsule PQC field must be boolean: {name}")

    files = manifest["files"]
    if not isinstance(files, list) or not files:
        raise CapsuleVerificationError("capsule manifest files must be a non-empty array")
    validated: list[dict[str, object]] = []
    seen: set[str] = set()
    seen_casefold: set[str] = set()
    for entry in files:
        if not isinstance(entry, dict) or set(entry) != {"path", "sha256", "bytes"}:
            raise CapsuleVerificationError("capsule file entry has an invalid schema")
        path = _canonical_inventory_path(entry["path"])
        digest = entry["sha256"]
        size = entry["bytes"]
        if path in seen:
            raise CapsuleVerificationError(f"duplicate capsule inventory path: {path}")
        if path.casefold() in seen_casefold:
            raise CapsuleVerificationError(f"case-insensitive capsule path collision: {path}")
        if not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
            raise CapsuleVerificationError(f"invalid SHA-256 digest for capsule file: {path}")
        if type(size) is not int or size < 0:
            raise CapsuleVerificationError(f"invalid byte count for capsule file: {path}")
        validated.append({"path": path, "sha256": digest, "bytes": size})
        seen.add(path)
        seen_casefold.add(path.casefold())
    return validated


def verify_capsule(root_argument: str | Path) -> int:
    """Verify exact capsule inventory and file digests, returning payload file count."""
    raw_root = Path(root_argument)
    try:
        root_mode = raw_root.lstat().st_mode
    except OSError as error:
        raise CapsuleVerificationError(f"capsule directory is unavailable: {error}") from error
    if stat.S_ISLNK(root_mode) or not stat.S_ISDIR(root_mode):
        raise CapsuleVerificationError("capsule root must be a real directory, not a symlink")
    try:
        root = raw_root.resolve(strict=True)
    except OSError as error:
        raise CapsuleVerificationError(f"capsule directory is unavailable: {error}") from error

    actual_files, actual_directories = _scan_tree(root)
    manifest_path = root / MANIFEST_NAME
    manifest_hash_path = root / MANIFEST_HASH_NAME
    if MANIFEST_NAME not in actual_files or MANIFEST_HASH_NAME not in actual_files:
        raise CapsuleVerificationError("capsule manifest files are missing")

    try:
        manifest_bytes = manifest_path.read_bytes()
        hash_sidecar = manifest_hash_path.read_bytes()
    except OSError as error:
        raise CapsuleVerificationError(f"cannot read capsule manifest: {error}") from error
    match = re.fullmatch(rb"([0-9a-f]{64})  CAPSULE-MANIFEST\.json\n", hash_sidecar)
    if match is None:
        raise CapsuleVerificationError("capsule manifest hash file has an invalid format")
    if hashlib.sha256(manifest_bytes).hexdigest().encode("ascii") != match.group(1):
        raise CapsuleVerificationError("capsule manifest hash mismatch")

    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"), object_pairs_hook=_unique_object)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise CapsuleVerificationError(f"capsule manifest is malformed JSON: {error}") from error
    entries = _validate_manifest(manifest)

    expected_payload = {str(entry["path"]) for entry in entries}
    expected_files = expected_payload | {MANIFEST_NAME, MANIFEST_HASH_NAME}
    if actual_files != expected_files:
        missing = sorted(expected_files - actual_files)
        extra = sorted(actual_files - expected_files)
        if missing:
            raise CapsuleVerificationError(f"missing capsule file: {missing[0]}")
        raise CapsuleVerificationError(f"unlisted capsule file: {extra[0]}")

    expected_directories = {
        parent.as_posix()
        for name in expected_files
        for parent in PurePosixPath(name).parents
        if parent.as_posix() != "."
    }
    if actual_directories != expected_directories:
        extra = sorted(actual_directories - expected_directories)
        missing = sorted(expected_directories - actual_directories)
        if extra:
            raise CapsuleVerificationError(f"unlisted capsule directory: {extra[0]}")
        raise CapsuleVerificationError(f"missing capsule directory: {missing[0]}")

    for entry in entries:
        relative = str(entry["path"])
        path = root.joinpath(*PurePosixPath(relative).parts)
        try:
            size = path.stat(follow_symlinks=False).st_size
        except OSError as error:
            raise CapsuleVerificationError(f"cannot inspect capsule file {relative}: {error}") from error
        if size != entry["bytes"] or sha256(path) != entry["sha256"]:
            raise CapsuleVerificationError(f"capsule file hash or size mismatch: {relative}")
    return len(entries)


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <extracted-capsule>", file=sys.stderr)
        return 2
    try:
        count = verify_capsule(sys.argv[1])
    except (CapsuleVerificationError, OSError) as error:
        print(str(error), file=sys.stderr)
        return 1
    print(f"verified {count} capsule files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
