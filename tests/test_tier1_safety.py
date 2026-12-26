from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from tools.tier1_resurrection import create_work_directory


class Tier1WorkDirectorySafetyTests(unittest.TestCase):
    def test_existing_directory_and_sentinel_are_left_untouched(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            existing = Path(directory) / "important"
            existing.mkdir()
            sentinel = existing / "keep.txt"
            sentinel.write_text("preserve", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "already exists"):
                create_work_directory(existing)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "preserve")

    def test_existing_file_is_refused_without_modification(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            existing = Path(directory) / "important-file"
            existing.write_text("preserve", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "already exists"):
                create_work_directory(existing)
            self.assertEqual(existing.read_text(encoding="utf-8"), "preserve")

    def test_symlink_work_directory_is_refused_without_following_or_deleting_target(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target"
            target.mkdir()
            sentinel = target / "keep.txt"
            sentinel.write_text("preserve", encoding="utf-8")
            alias = root / "alias"
            alias.symlink_to(target, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "already exists"):
                create_work_directory(alias)
            self.assertTrue(alias.is_symlink())
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "preserve")

    def test_new_work_directory_is_created_exclusively(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            requested = Path(directory) / "new-trial"
            self.assertEqual(create_work_directory(requested), requested)
            self.assertTrue(requested.is_dir())
            with self.assertRaisesRegex(ValueError, "already exists"):
                create_work_directory(requested)


if __name__ == "__main__":
    unittest.main()
