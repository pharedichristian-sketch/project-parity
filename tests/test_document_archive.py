from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from tools.build_sample_archive import (
    DOCUMENTS,
    ROOT,
    _payload_chunks,
    build_sample_archive,
    pack_documents,
    unpack_documents,
)


class DocumentArchiveTests(unittest.TestCase):
    def test_document_pack_round_trips_exact_allowlisted_sources(self) -> None:
        packed, entries = pack_documents(ROOT)
        recovered = unpack_documents(packed)
        self.assertEqual(tuple(recovered), DOCUMENTS)
        self.assertEqual([entry["path"] for entry in entries], list(DOCUMENTS))
        for relative in DOCUMENTS:
            self.assertEqual(recovered[relative], (ROOT / relative).read_bytes())

    def test_record_payloads_are_nonempty_and_form_complete_stripes(self) -> None:
        packed, _ = pack_documents(ROOT)
        chunks = _payload_chunks(packed)
        self.assertGreaterEqual(len(chunks), 10)
        self.assertEqual(len(chunks) % 10, 0)
        self.assertEqual(b"".join(chunks), packed)
        self.assertTrue(all(0 < len(chunk) <= 4096 for chunk in chunks))

    def test_generated_shard_sample_matches_checked_in_sample(self) -> None:
        checked_in = ROOT / "samples/project-parity-specs"
        with tempfile.TemporaryDirectory(prefix="rr001-doc-archive-test-") as temporary:
            generated = Path(temporary) / "sample"
            metadata = build_sample_archive(ROOT, generated)
            expected_files = {
                path.relative_to(generated).as_posix(): path.read_bytes()
                for path in generated.rglob("*")
                if path.is_file()
            }
            checked_files = {
                path.relative_to(checked_in).as_posix(): path.read_bytes()
                for path in checked_in.rglob("*")
                if path.is_file()
            }
        self.assertEqual(expected_files, checked_files)
        committed_metadata = json.loads((checked_in / "SAMPLE-MANIFEST.json").read_text())
        self.assertEqual(metadata, committed_metadata)
        self.assertEqual(metadata["record_count"] % 10, 0)
        self.assertEqual(metadata["stripe_count"], metadata["record_count"] // 10)
        self.assertIn("unsigned", metadata["authentication"])

    def test_unpacker_rejects_trailing_bytes(self) -> None:
        packed, _ = pack_documents(ROOT)
        with self.assertRaisesRegex(ValueError, "trailing bytes"):
            unpack_documents(packed + b"unexpected")


if __name__ == "__main__":
    unittest.main()
