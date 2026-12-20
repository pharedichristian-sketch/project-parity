"""Independent Python reference implementation tests."""

import unittest
from pathlib import Path

from tools.rr001_reference import (
    crc32c,
    encode_record,
    gf_inverse,
    gf_mul,
    verify_vector_file,
)


ROOT = Path(__file__).resolve().parents[1]


class ReferenceImplementationTests(unittest.TestCase):
    def test_complete_language_neutral_vector_set(self):
        verify_vector_file(ROOT / "vectors" / "rr001_v1.json")

    def test_crc32c_standard_check_value(self):
        self.assertEqual(crc32c(b"123456789"), 0xE3069283)

    def test_field_inverse_identity(self):
        for value in range(1, 256):
            self.assertEqual(gf_mul(value, gf_inverse(value)), 1)

    def test_record_bounds_are_enforced(self):
        archive_id = bytes(range(32))
        with self.assertRaises(ValueError):
            encode_record(archive_id, 0x1_0000_0000, b"x")
        with self.assertRaises(ValueError):
            encode_record(archive_id, 0, b"x" * 4097)
        with self.assertRaises(ValueError):
            encode_record(b"short", 0, b"x")


if __name__ == "__main__":
    unittest.main()
