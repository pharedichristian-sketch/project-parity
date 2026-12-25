"""Independent Python reference implementation tests."""

import unittest
from itertools import combinations
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.rr001_reference import (
    crc32c,
    decode_data,
    decode_validated_stripe,
    encode_parity,
    encode_record,
    gf_inverse,
    gf_mul,
    verify_vector_file,
)


class ReferenceImplementationTests(unittest.TestCase):
    def test_complete_language_neutral_vector_set(self):
        verify_vector_file(ROOT / "vectors" / "rr001_v1.json")

    def test_crc32c_standard_check_value(self):
        self.assertEqual(crc32c(b"123456789"), 0xE3069283)

    def test_field_inverse_identity(self):
        for value in range(1, 256):
            self.assertEqual(gf_mul(value, gf_inverse(value)), 1)

    def test_independent_decoder_recovers_four_erasures(self):
        data = [bytes((index + offset) & 0xFF for offset in range(64)) for index in range(10)]
        parity = encode_parity(data)
        shards = data + parity
        for erased in (1, 5, 10, 13):
            shards[erased] = None
        self.assertEqual(decode_data(shards), data)

    def test_all_1001_ten_shard_subsets_recover(self):
        data = [bytes((index * 17 + offset) & 0xFF for offset in range(8)) for index in range(10)]
        complete = data + encode_parity(data)
        for erased in combinations(range(14), 4):
            missing = set(erased)
            available = [
                None if index in missing else shard
                for index, shard in enumerate(complete)
            ]
            self.assertEqual(decode_data(available), data)

    def test_independent_decoder_rejects_inconsistent_and_insufficient_shards(self):
        data = [bytes((index + offset) & 0xFF for offset in range(16)) for index in range(10)]
        parity = encode_parity(data)
        bad_parity = bytearray(parity[0])
        bad_parity[0] ^= 1
        with self.assertRaises(ValueError):
            decode_data(data + [bytes(bad_parity)] + parity[1:])
        with self.assertRaises(ValueError):
            decode_data(data[:9] + [None] * 5)

    def test_validated_stripe_treats_crc_invalid_data_as_an_erasure(self):
        archive_id = bytes(range(32))
        data = [encode_record(archive_id, index, f"record-{index}".encode()) for index in range(10)]
        parity = encode_parity(data)
        damaged = bytearray(data[0])
        damaged[40] ^= 1

        recovered, invalid = decode_validated_stripe([bytes(damaged), *data[1:], *parity], archive_id, 0)

        self.assertEqual(recovered, data)
        self.assertEqual(invalid, (0,))

    def test_validated_stripe_treats_truncated_data_as_an_erasure(self):
        archive_id = bytes(range(32))
        data = [encode_record(archive_id, index, f"record-{index}".encode()) for index in range(10)]
        parity = encode_parity(data)

        recovered, invalid = decode_validated_stripe([data[0][:-1], *data[1:], *parity], archive_id, 0)

        self.assertEqual(recovered, data)
        self.assertEqual(invalid, (0,))

    def test_validated_stripe_rejects_corrupt_parity_and_valid_looking_conflicts(self):
        archive_id = bytes(range(32))
        data = [encode_record(archive_id, index, f"record-{index}".encode()) for index in range(10)]
        parity = encode_parity(data)
        corrupt_parity = bytearray(parity[0])
        corrupt_parity[0] ^= 1
        with self.assertRaisesRegex(ValueError, "inconsistent surviving parity"):
            decode_validated_stripe([*data, bytes(corrupt_parity), *parity[1:]], archive_id, 0)

        conflicting = encode_record(archive_id, 0, b"different but structurally valid")
        with self.assertRaises(ValueError):
            decode_validated_stripe([conflicting, *data[1:], *parity], archive_id, 0)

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
