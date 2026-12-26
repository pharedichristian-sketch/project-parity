from __future__ import annotations

import hashlib
import io
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tests.test_capsule import write_capsule
from tools.extract_capsule import CapsuleArchiveError, extract_capsule


def write_tar(path: Path, entries: list[tuple[tarfile.TarInfo, bytes | None]]) -> None:
    with tarfile.open(path, "w:gz") as archive:
        for info, payload in entries:
            source = None if payload is None else io.BytesIO(payload)
            archive.addfile(info, source)


def regular(name: str, data: bytes = b"x") -> tuple[tarfile.TarInfo, bytes]:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mode = 0o644
    return info, data


class SafeCapsuleExtractionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="rr001-safe-extract-")
        self.root = Path(self.temporary.name)
        self.archive = self.root / "capsule.tar.gz"
        self.destination = self.root / "out"

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _valid_capsule_archive(self) -> None:
        source = self.root / "source"
        source.mkdir()
        write_capsule(source, {"README.txt": b"safe test capsule\n"})
        with tarfile.open(self.archive, "w:gz") as archive:
            for path in sorted(source.rglob("*")):
                archive.add(path, arcname=path.relative_to(source).as_posix(), recursive=False)

    def test_extracts_inventory_verified_capsule_and_checks_trusted_digest(self) -> None:
        self._valid_capsule_archive()
        digest = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        count = extract_capsule(self.archive, self.destination, digest)
        self.assertEqual(count, 1)
        self.assertTrue((self.destination / "README.txt").is_file())
        with self.assertRaisesRegex(CapsuleArchiveError, "already exists"):
            extract_capsule(self.archive, self.destination)

    def test_rejects_wrong_expected_digest_before_extraction(self) -> None:
        self._valid_capsule_archive()
        with self.assertRaisesRegex(CapsuleArchiveError, "SHA-256 mismatch"):
            extract_capsule(self.archive, self.destination, "00" * 32)
        self.assertFalse(self.destination.exists())

    def test_rejects_traversal_absolute_duplicate_and_path_collision(self) -> None:
        cases = [
            ([regular("../escape")], "non-canonical"),
            ([regular("/absolute")], "absolute"),
            ([regular("same"), regular("same")], "duplicate"),
            ([regular("node"), regular("node/child")], "collision"),
        ]
        for entries, message in cases:
            with self.subTest(message=message):
                write_tar(self.archive, entries)
                with self.assertRaisesRegex(CapsuleArchiveError, message):
                    extract_capsule(self.archive, self.destination)
                self.assertFalse(self.destination.exists())

    def test_rejects_symlink_hardlink_and_special_entries(self) -> None:
        symlink = tarfile.TarInfo("link")
        symlink.type = tarfile.SYMTYPE
        symlink.linkname = "target"
        hardlink = tarfile.TarInfo("hardlink")
        hardlink.type = tarfile.LNKTYPE
        hardlink.linkname = "target"
        fifo = tarfile.TarInfo("pipe")
        fifo.type = tarfile.FIFOTYPE
        for entry in (symlink, hardlink, fifo):
            with self.subTest(kind=entry.type):
                write_tar(self.archive, [(entry, None)])
                with self.assertRaisesRegex(CapsuleArchiveError, "links and special"):
                    extract_capsule(self.archive, self.destination)
                self.assertFalse(self.destination.exists())

    def test_rejects_truncated_archive_and_removes_staging_directory(self) -> None:
        write_tar(self.archive, [regular("payload", b"payload")])
        self.archive.write_bytes(self.archive.read_bytes()[:-128])
        with self.assertRaises(CapsuleArchiveError):
            extract_capsule(self.archive, self.destination)
        self.assertFalse(self.destination.exists())
        self.assertEqual(list(self.root.glob(".rr001-capsule-stage-*")), [])

    def test_enforces_member_size_limit(self) -> None:
        write_tar(self.archive, [regular("payload", b"12345")])
        with patch("tools.extract_capsule.MAX_MEMBER_BYTES", 4):
            with self.assertRaisesRegex(CapsuleArchiveError, "size limit"):
                extract_capsule(self.archive, self.destination)
        self.assertFalse(self.destination.exists())

    def test_existing_destination_is_preserved(self) -> None:
        self._valid_capsule_archive()
        self.destination.mkdir()
        sentinel = self.destination / "sentinel"
        sentinel.write_text("keep", encoding="utf-8")
        with self.assertRaisesRegex(CapsuleArchiveError, "already exists"):
            extract_capsule(self.archive, self.destination)
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "keep")


if __name__ == "__main__":
    unittest.main()
