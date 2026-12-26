#!/usr/bin/env python3
"""Safely preflight and extract an RR-001 capsule archive into a new directory.

A caller-supplied SHA-256 can authenticate the archive only when that digest was
obtained independently. The capsule's internal inventory proves consistency,
not who published the capsule.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import sys
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

try:
    from .verify_capsule import CapsuleVerificationError, verify_capsule
except ImportError:  # pragma: no cover - direct execution from an extracted capsule
    from verify_capsule import CapsuleVerificationError, verify_capsule

MAX_ARCHIVE_BYTES = 512 * 1024 * 1024
MAX_MEMBER_BYTES = 256 * 1024 * 1024
MAX_TOTAL_BYTES = 512 * 1024 * 1024
MAX_MEMBERS = 20_000


class CapsuleArchiveError(ValueError):
    """Raised when an archive is unsafe, malformed, or exceeds intake limits."""


def archive_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            total += len(block)
            if total > MAX_ARCHIVE_BYTES:
                raise CapsuleArchiveError("compressed archive exceeds intake size limit")
            digest.update(block)
    return digest.hexdigest()


def _canonical_member_path(member: tarfile.TarInfo) -> str:
    name = member.name
    if not name or "\\" in name or "\x00" in name:
        raise CapsuleArchiveError(f"non-canonical archive path: {name!r}")
    if name.startswith("/"):
        raise CapsuleArchiveError(f"absolute archive path is forbidden: {name!r}")
    trimmed = name[:-1] if member.isdir() and name.endswith("/") else name
    parts = trimmed.split("/")
    if not trimmed or any(part in ("", ".", "..") for part in parts):
        raise CapsuleArchiveError(f"non-canonical archive path: {name!r}")
    path = PurePosixPath(trimmed)
    if path.is_absolute() or path.as_posix() != trimmed:
        raise CapsuleArchiveError(f"non-canonical archive path: {name!r}")
    return trimmed


def preflight(archive_path: Path) -> list[tuple[tarfile.TarInfo, str]]:
    """Read all headers and enforce path/type/count/declared-size limits."""
    if archive_path.stat().st_size > MAX_ARCHIVE_BYTES:
        raise CapsuleArchiveError("compressed archive exceeds intake size limit")
    members: list[tuple[tarfile.TarInfo, str]] = []
    kinds: dict[str, bool] = {}
    total_bytes = 0
    try:
        with tarfile.open(archive_path, mode="r:gz") as archive:
            for member in archive:
                if len(members) >= MAX_MEMBERS:
                    raise CapsuleArchiveError("archive has too many members")
                if not (member.isdir() or member.isfile()):
                    raise CapsuleArchiveError(f"links and special entries are forbidden: {member.name!r}")
                relative = _canonical_member_path(member)
                if relative in kinds:
                    raise CapsuleArchiveError(f"duplicate archive path: {relative!r}")
                is_directory = member.isdir()
                kinds[relative] = is_directory
                if not is_directory:
                    if member.size < 0 or member.size > MAX_MEMBER_BYTES:
                        raise CapsuleArchiveError(f"archive member exceeds size limit: {relative!r}")
                    total_bytes += member.size
                    if total_bytes > MAX_TOTAL_BYTES:
                        raise CapsuleArchiveError("archive exceeds total uncompressed size limit")
                elif member.size != 0:
                    raise CapsuleArchiveError(f"directory has a nonzero size: {relative!r}")
                members.append((member, relative))
    except (OSError, EOFError, tarfile.TarError) as error:
        raise CapsuleArchiveError(f"cannot read capsule tar archive: {error}") from error

    for relative, _is_directory in kinds.items():
        parts = relative.split("/")
        for index in range(1, len(parts)):
            parent = "/".join(parts[:index])
            if parent in kinds and not kinds[parent]:
                raise CapsuleArchiveError(f"file/directory path collision: {parent!r} blocks {relative!r}")
    return members


def _extract_members(archive_path: Path, stage: Path,
                     expected_members: list[tuple[tarfile.TarInfo, str]]) -> None:
    try:
        with tarfile.open(archive_path, mode="r:gz") as archive:
            actual = iter(archive)
            for expected, relative in expected_members:
                try:
                    member = next(actual)
                except StopIteration as error:
                    raise CapsuleArchiveError("archive ended during extraction") from error
                if (member.name, member.type, member.size) != (expected.name, expected.type, expected.size):
                    raise CapsuleArchiveError("archive headers changed between preflight and extraction")
                destination = stage.joinpath(*relative.split("/"))
                if member.isdir():
                    destination.mkdir(parents=True, exist_ok=False)
                    continue
                destination.parent.mkdir(parents=True, exist_ok=True)
                source = archive.extractfile(member)
                if source is None:
                    raise CapsuleArchiveError(f"cannot read regular archive member: {relative!r}")
                remaining = member.size
                executable = bool(member.mode & 0o111)
                mode = 0o755 if executable else 0o644
                with source, destination.open("xb") as output:
                    while remaining:
                        block = source.read(min(1024 * 1024, remaining))
                        if not block:
                            raise CapsuleArchiveError(f"truncated archive member: {relative!r}")
                        output.write(block)
                        remaining -= len(block)
                    if source.read(1):
                        raise CapsuleArchiveError(f"archive member exceeds declared size: {relative!r}")
                destination.chmod(mode)
            try:
                next(actual)
            except StopIteration:
                return
            raise CapsuleArchiveError("archive has additional members after preflight")
    except (OSError, EOFError, tarfile.TarError) as error:
        raise CapsuleArchiveError(f"cannot extract capsule archive: {error}") from error


def extract_capsule(archive_path: Path, destination: Path,
                    expected_sha256: str | None = None) -> int:
    archive_path = archive_path.absolute()
    destination = destination.absolute()
    if expected_sha256 is not None:
        if len(expected_sha256) != 64 or any(ch not in "0123456789abcdef" for ch in expected_sha256):
            raise CapsuleArchiveError("expected SHA-256 must be 64 lowercase hexadecimal characters")
        actual_digest = archive_sha256(archive_path)
        if actual_digest != expected_sha256:
            raise CapsuleArchiveError(f"archive SHA-256 mismatch: expected {expected_sha256}, got {actual_digest}")
    if destination.exists() or destination.is_symlink():
        raise CapsuleArchiveError(f"destination already exists; refusing to modify it: {destination}")
    members = preflight(archive_path)
    if not members:
        raise CapsuleArchiveError("archive is empty")
    destination.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=".rr001-capsule-stage-", dir=destination.parent))
    try:
        _extract_members(archive_path, stage, members)
        count = verify_capsule(stage)
        os.rename(stage, destination)
        return count
    except (CapsuleArchiveError, CapsuleVerificationError):
        raise
    except OSError as error:
        raise CapsuleArchiveError(f"cannot publish extracted capsule: {error}") from error
    finally:
        if stage.exists():
            shutil.rmtree(stage)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("destination", type=Path, help="must not already exist")
    parser.add_argument("--expected-sha256", help="digest obtained through an independent trusted channel")
    args = parser.parse_args()
    try:
        count = extract_capsule(args.archive, args.destination, args.expected_sha256)
    except (CapsuleArchiveError, CapsuleVerificationError, OSError) as error:
        print(f"capsule extraction error: {error}", file=sys.stderr)
        return 2
    print(f"verified and extracted {count} capsule files to {args.destination.absolute()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
