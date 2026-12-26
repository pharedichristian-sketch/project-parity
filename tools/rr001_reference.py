"""Independent, standard-library RR-001 v1 reference implementation.

This module intentionally does not import or call the Rust implementation.
It consumes the language-neutral JSON vectors and independently computes
record, CRC, Merkle, Reed-Solomon, parity-commitment and manifest bytes.
"""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path
from typing import Any

RECORD_LEN = 4140
PAYLOAD_CAPACITY = 4096
DATA_SHARDS = 10
PARITY_SHARDS = 4
FIELD_POLYNOMIAL = 0x11D

DOMAIN_LEAF = b"PARITY_LEAF_V01\0"
DOMAIN_NODE = b"PARITY_NODE_V01\0"


def crc32c(data: bytes) -> int:
    """Return CRC-32C using the reflected Castagnoli polynomial."""
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0x82F63B78
            else:
                crc >>= 1
    return crc ^ 0xFFFFFFFF


def encode_record(archive_id: bytes, sequence: int, payload: bytes) -> bytes:
    """Encode one canonical 4,140-byte RR-001 v1 data record."""
    if len(archive_id) != 32:
        raise ValueError("archive_id must be 32 bytes")
    if not 0 <= sequence <= 0xFFFFFFFF:
        raise ValueError("sequence is outside the v1 u32 range")
    if len(payload) > PAYLOAD_CAPACITY:
        raise ValueError("payload exceeds the v1 capacity")
    prefix = archive_id + struct.pack(">II", sequence, len(payload))
    body = prefix + payload + bytes(PAYLOAD_CAPACITY - len(payload))
    checksum = crc32c(prefix + payload)
    return body + struct.pack(">I", checksum)


def _valid_data_record(record: bytes, archive_id: bytes, sequence: int) -> bool:
    """Return whether bytes form the exact expected canonical data record."""
    if len(record) != RECORD_LEN or len(archive_id) != 32:
        return False
    record_archive = record[:32]
    record_sequence, payload_length = struct.unpack(">II", record[32:40])
    if record_archive != archive_id or record_sequence != sequence:
        return False
    if payload_length > PAYLOAD_CAPACITY:
        return False
    padding_start = 40 + payload_length
    if any(record[padding_start:RECORD_LEN - 4]):
        return False
    stored_crc = struct.unpack(">I", record[-4:])[0]
    return stored_crc == crc32c(record[:padding_start])


def hash_leaf(archive_id: bytes, sequence: int, payload: bytes) -> bytes:
    """Hash one logical record payload using the RR-001 v1 leaf domain."""
    if len(payload) > PAYLOAD_CAPACITY:
        raise ValueError("payload exceeds the v1 capacity")
    preimage = (
        DOMAIN_LEAF
        + archive_id
        + struct.pack(">II", sequence, len(payload))
        + payload
    )
    return hashlib.sha256(preimage).digest()


def hash_node(left: bytes, right: bytes) -> bytes:
    """Hash an ordered pair of data Merkle children."""
    return hashlib.sha256(DOMAIN_NODE + left + right).digest()


def merkle_levels(leaves: list[bytes]) -> list[list[bytes]]:
    """Return every Merkle level, duplicating an odd final node."""
    if not leaves:
        raise ValueError("Merkle tree must contain at least one leaf")
    levels = [list(leaves)]
    while len(levels[-1]) > 1:
        current = levels[-1]
        next_level = []
        for index in range(0, len(current), 2):
            left = current[index]
            right = current[index + 1] if index + 1 < len(current) else left
            next_level.append(hash_node(left, right))
        levels.append(next_level)
    return levels


def merkle_root(leaves: list[bytes]) -> bytes:
    """Return the RR-001 v1 data Merkle root."""
    return merkle_levels(leaves)[-1][0]


def merkle_proof(leaves: list[bytes], leaf_index: int) -> list[bytes]:
    """Return the exact sibling list for one leaf."""
    if not 0 <= leaf_index < len(leaves):
        raise IndexError("leaf index outside tree")
    levels = merkle_levels(leaves)
    proof = []
    index = leaf_index
    for level in levels[:-1]:
        if index % 2 == 0:
            sibling = index + 1
            if sibling < len(level):
                proof.append(level[sibling])
        else:
            proof.append(level[index - 1])
        index //= 2
    return proof


def gf_mul(left: int, right: int) -> int:
    """Multiply two bytes in GF(256) with primitive polynomial 0x11D."""
    product = 0
    for _ in range(8):
        if right & 1:
            product ^= left
        carry = left & 0x80
        left = (left << 1) & 0xFF
        if carry:
            left ^= 0x1D
        right >>= 1
    return product


def gf_pow(value: int, exponent: int) -> int:
    result = 1
    while exponent:
        if exponent & 1:
            result = gf_mul(result, value)
        value = gf_mul(value, value)
        exponent >>= 1
    return result


def gf_inverse(value: int) -> int:
    if value == 0:
        raise ZeroDivisionError("zero has no multiplicative inverse")
    return gf_pow(value, 254)


def generator_matrix() -> list[list[int]]:
    """Return the four normative Cauchy parity rows."""
    return [
        [gf_inverse(data_index ^ (DATA_SHARDS + parity_index))
         for data_index in range(DATA_SHARDS)]
        for parity_index in range(PARITY_SHARDS)
    ]


def encode_parity(data_shards: list[bytes]) -> list[bytes]:
    """Encode four parity shards over complete serialized data records."""
    if len(data_shards) != DATA_SHARDS:
        raise ValueError("RS(14,10) requires exactly ten data shards")
    shard_len = len(data_shards[0])
    if any(len(shard) != shard_len for shard in data_shards):
        raise ValueError("all data shards must have equal length")
    matrix = generator_matrix()
    outputs = []
    for row in matrix:
        output = bytearray(shard_len)
        for coefficient, shard in zip(row, data_shards):
            if coefficient == 0:
                continue
            for offset, value in enumerate(shard):
                output[offset] ^= gf_mul(coefficient, value)
        outputs.append(bytes(output))
    return outputs



def generator_row(shard_index: int) -> list[int]:
    """Return one row of the systematic 14-by-10 generator matrix."""
    if not 0 <= shard_index < DATA_SHARDS + PARITY_SHARDS:
        raise ValueError("shard index outside RS(14,10)")
    if shard_index < DATA_SHARDS:
        return [1 if index == shard_index else 0 for index in range(DATA_SHARDS)]
    return generator_matrix()[shard_index - DATA_SHARDS]


def invert_matrix(matrix: list[list[int]]) -> list[list[int]]:
    """Invert a square matrix over GF(256) using Gauss-Jordan elimination."""
    size = len(matrix)
    if size == 0 or any(len(row) != size for row in matrix):
        raise ValueError("matrix must be non-empty and square")
    augmented = [
        list(row) + [1 if row_index == column else 0 for column in range(size)]
        for row_index, row in enumerate(matrix)
    ]
    for column in range(size):
        pivot = next(
            (row for row in range(column, size) if augmented[row][column] != 0),
            None,
        )
        if pivot is None:
            raise ValueError("singular generator submatrix")
        augmented[column], augmented[pivot] = augmented[pivot], augmented[column]
        scale = gf_inverse(augmented[column][column])
        augmented[column] = [gf_mul(value, scale) for value in augmented[column]]
        for row in range(size):
            if row == column:
                continue
            factor = augmented[row][column]
            if factor:
                augmented[row] = [
                    current ^ gf_mul(factor, pivot_value)
                    for current, pivot_value in zip(augmented[row], augmented[column])
                ]
    return [row[size:] for row in augmented]


def decode_data(shards: list[bytes | None]) -> list[bytes]:
    """Recover ten data shards from any ten or more of fourteen shards."""
    if len(shards) != DATA_SHARDS + PARITY_SHARDS:
        raise ValueError("RS(14,10) requires fourteen shard positions")
    selected_indices = [index for index, shard in enumerate(shards) if shard is not None][:10]
    if len(selected_indices) < DATA_SHARDS:
        raise ValueError("fewer than ten shards are available")
    selected_shards = [shards[index] for index in selected_indices]
    shard_len = len(selected_shards[0])
    if any(shard is None or len(shard) != shard_len for shard in selected_shards):
        raise ValueError("available shards must have equal lengths")

    inverse = invert_matrix([generator_row(index) for index in selected_indices])
    recovered = []
    for data_index in range(DATA_SHARDS):
        output = bytearray(shard_len)
        for row_index, shard in enumerate(selected_shards):
            coefficient = inverse[data_index][row_index]
            if coefficient:
                for offset, value in enumerate(shard):
                    output[offset] ^= gf_mul(coefficient, value)
        recovered.append(bytes(output))

    for data_index in range(DATA_SHARDS):
        if shards[data_index] is not None and recovered[data_index] != shards[data_index]:
            raise ValueError("inconsistent surviving data shard")
    expected_parity = encode_parity(recovered)
    for parity_index in range(PARITY_SHARDS):
        supplied = shards[DATA_SHARDS + parity_index]
        if supplied is not None and expected_parity[parity_index] != supplied:
            raise ValueError("inconsistent surviving parity shard")
    return recovered


def decode_validated_stripe(
    shards: list[bytes | None], archive_id: bytes, stripe_index: int
) -> tuple[list[bytes], tuple[int, ...]]:
    """Recover a stripe, treating invalid data records as erasures.

    Parity shards must have the fixed RR-001 length and are never discarded by
    this validation wrapper. Returns the ten validated records and the absolute
    sequence numbers of data positions treated as erasures.
    """
    if len(shards) != DATA_SHARDS + PARITY_SHARDS:
        raise ValueError("RS(14,10) requires fourteen shard positions")
    if len(archive_id) != 32 or stripe_index < 0:
        raise ValueError("invalid archive identity or stripe index")
    first_sequence = stripe_index * DATA_SHARDS
    if first_sequence + DATA_SHARDS - 1 > 0xFFFFFFFF:
        raise ValueError("stripe sequence exceeds the v1 range")

    usable = list(shards)
    invalid_sequences = []
    for index in range(DATA_SHARDS):
        record = usable[index]
        if record is not None and not _valid_data_record(
            record, archive_id, first_sequence + index
        ):
            invalid_sequences.append(first_sequence + index)
            usable[index] = None
    for parity in usable[DATA_SHARDS:]:
        if parity is not None and len(parity) != RECORD_LEN:
            raise ValueError("parity shards must be exactly 4,140 bytes")

    recovered = decode_data(usable)
    for index, record in enumerate(recovered):
        if not _valid_data_record(record, archive_id, first_sequence + index):
            raise ValueError("reconstructed data record failed validation")
    return recovered, tuple(invalid_sequences)


def parity_shard_hash(
    archive_id: bytes, stripe_index: int, parity_index: int, shard: bytes
) -> bytes:
    domain = bytes.fromhex("5041524954595f5041525f5631000000")
    preimage = (
        domain
        + archive_id
        + struct.pack(">QHI", stripe_index, parity_index, len(shard))
        + shard
    )
    return hashlib.sha256(preimage).digest()


def stripe_commitment(
    archive_id: bytes, stripe_index: int, parity_hashes: list[bytes]
) -> bytes:
    if len(parity_hashes) != PARITY_SHARDS:
        raise ValueError("stripe commitment requires four parity hashes")
    domain = bytes.fromhex("5041524954595f5354524950455f5631")
    descriptor = (
        archive_id
        + struct.pack(
            ">QHHIQ",
            stripe_index,
            DATA_SHARDS,
            PARITY_SHARDS,
            RECORD_LEN,
            DATA_SHARDS * RECORD_LEN,
        )
        + b"".join(parity_hashes)
    )
    return hashlib.sha256(domain + descriptor).digest()


def parity_leaf(stripe_index: int, commitment: bytes) -> bytes:
    domain = bytes.fromhex("5041524954595f534c4541465f563100")
    return hashlib.sha256(domain + struct.pack(">Q", stripe_index) + commitment).digest()


def parity_node(left: bytes, right: bytes) -> bytes:
    domain = bytes.fromhex("5041524954595f534e4f44455f563100")
    return hashlib.sha256(domain + left + right).digest()


def parity_root(leaves: list[bytes]) -> bytes:
    if not leaves:
        raise ValueError("parity tree must contain at least one stripe")
    current = list(leaves)
    while len(current) > 1:
        next_level = []
        for index in range(0, len(current), 2):
            left = current[index]
            right = current[index + 1] if index + 1 < len(current) else left
            next_level.append(parity_node(left, right))
        current = next_level
    return current[0]


def encode_manifest_header(
    archive_id: bytes,
    total_leaves: int,
    data_root: bytes,
    parity_root_hash: bytes,
) -> bytes:
    if not 0 < total_leaves <= (1 << 32) or total_leaves % DATA_SHARDS:
        raise ValueError("invalid v1 record count")
    stripe_count = total_leaves // DATA_SHARDS
    return (
        b"PARITY_MANIFEST1"
        + archive_id
        + struct.pack(">HQ", 1, total_leaves)
        + data_root
        + struct.pack(">HHHIQ", 1, DATA_SHARDS, PARITY_SHARDS, RECORD_LEN, stripe_count)
        + parity_root_hash
    )


def parse_manifest_header(header: bytes) -> dict[str, Any]:
    if len(header) != 140:
        raise ValueError("manifest header must be exactly 140 bytes")
    if header[:16] != b"PARITY_MANIFEST1":
        raise ValueError("manifest domain mismatch")
    version, total_leaves = struct.unpack(">HQ", header[48:58])
    profile, data_shards, parity_shards, shard_len, stripe_count = struct.unpack(
        ">HHHIQ", header[90:108]
    )
    if version != 1 or profile != 1:
        raise ValueError("unsupported manifest version or profile")
    if (data_shards, parity_shards, shard_len) != (10, 4, RECORD_LEN):
        raise ValueError("invalid fixed profile parameters")
    if not 0 < total_leaves <= (1 << 32) or total_leaves % 10:
        raise ValueError("invalid record count")
    if stripe_count != total_leaves // 10:
        raise ValueError("invalid stripe count")
    return {
        "archive_id": header[16:48],
        "total_leaves": total_leaves,
        "data_root": header[58:90],
        "parity_root": header[108:140],
        "stripe_count": stripe_count,
    }


def verify_vector_file(path: str | Path) -> None:
    """Independently recompute every published RR-001 v1 vector."""
    vector = json.loads(Path(path).read_text(encoding="utf-8"))
    if vector["format"] != "RR-001-v1-test-vectors":
        raise AssertionError("unexpected vector file format")

    case = vector["record_case"]
    archive_id = bytes.fromhex(case["archive_id_hex"])
    records = []
    leaves = []
    for expected in case["records"]:
        payload = expected["payload_ascii"].encode("ascii")
        record = encode_record(archive_id, expected["sequence"], payload)
        if len(record) != case["record_length"]:
            raise AssertionError("record length mismatch")
        if len(payload) != expected["payload_length"]:
            raise AssertionError("payload length mismatch")
        if record[-4:].hex() != expected["crc32c_hex"]:
            raise AssertionError("record CRC-32C mismatch")
        leaf = hash_leaf(archive_id, expected["sequence"], payload)
        if leaf.hex() != expected["leaf_hash_hex"]:
            raise AssertionError("data leaf hash mismatch")
        records.append(record)
        leaves.append(leaf)

    data_root = merkle_root(leaves)
    if data_root.hex() != case["data_merkle_root_hex"]:
        raise AssertionError("data Merkle root mismatch")
    for index, expected in enumerate(case["records"]):
        proof = merkle_proof(leaves, index)
        if [item.hex() for item in proof] != expected["inclusion_proof_siblings_hex"]:
            raise AssertionError("data inclusion proof mismatch")

    check = vector["crc32c_check"]
    if f"{crc32c(check['input_ascii'].encode('ascii')):08x}" != check["expected_hex"]:
        raise AssertionError("CRC-32C check vector mismatch")

    rs = vector["reed_solomon_case"]
    if (rs["k"], rs["m"], rs["parity_shard_length"]) != (10, 4, RECORD_LEN):
        raise AssertionError("RS profile mismatch")
    expected_matrix = [[int(value, 16) for value in row] for row in rs["generator_matrix_hex"]]
    if generator_matrix() != expected_matrix:
        raise AssertionError("Cauchy generator matrix mismatch")
    parity_shards = encode_parity(records)
    if [hashlib.sha256(shard).hexdigest() for shard in parity_shards] != rs["parity_shard_sha256_hex"]:
        raise AssertionError("raw parity shard hash mismatch")

    parity_case = vector["parity_commitment_case"]
    parity_hashes = [
        parity_shard_hash(archive_id, parity_case["stripe_index"], index, shard)
        for index, shard in enumerate(parity_shards)
    ]
    if [item.hex() for item in parity_hashes] != parity_case["parity_shard_hashes_hex"]:
        raise AssertionError("parity shard commitment mismatch")
    descriptor = (
        archive_id
        + struct.pack(">QHHIQ", 0, 10, 4, RECORD_LEN, 10 * RECORD_LEN)
    )
    if descriptor.hex() != parity_case["stripe_descriptor_hex"]:
        raise AssertionError("stripe descriptor mismatch")
    commitment = stripe_commitment(archive_id, 0, parity_hashes)
    if commitment.hex() != parity_case["stripe_commitment_hex"]:
        raise AssertionError("stripe commitment mismatch")
    leaf = parity_leaf(0, commitment)
    if leaf.hex() != parity_case["parity_leaf_hex"]:
        raise AssertionError("parity leaf mismatch")
    if parity_root([leaf]).hex() != parity_case["parity_root_hex"]:
        raise AssertionError("parity root mismatch")

    header_case = vector["manifest_header_case"]
    header = encode_manifest_header(archive_id, len(records), data_root, parity_root([leaf]))
    if len(header) != header_case["header_length"] or header.hex() != header_case["header_hex"]:
        raise AssertionError("manifest header mismatch")
    parsed = parse_manifest_header(header)
    if parsed["archive_id"] != archive_id or parsed["total_leaves"] != len(records):
        raise AssertionError("manifest parser result mismatch")
    if parsed["data_root"] != data_root or parsed["parity_root"] != parity_root([leaf]):
        raise AssertionError("manifest roots mismatch")
