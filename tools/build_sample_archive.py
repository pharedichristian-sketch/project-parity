#!/usr/bin/env python3
"""Build a deterministic, unsigned RR-001 archive of public Project Parity specs.

The generated sample stores only a manifest and deliberately damaged shards,
not a complete archive. Its documentation payload uses a small length-prefixed
container so recovered files can be compared byte-for-byte with the sources.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import struct
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.rr001_reference import (  # noqa: E402
    DATA_SHARDS,
    PARITY_SHARDS,
    PAYLOAD_CAPACITY,
    RECORD_LEN,
    crc32c,
    encode_manifest_header,
    encode_parity,
    encode_record,
    hash_leaf,
    merkle_root,
    parity_leaf,
    parity_root,
    parity_shard_hash,
    parse_manifest_header,
    stripe_commitment,
)

DOCUMENTS = (
    "spec/RR-001.md",
    "spec/offline-bundle.md",
    "spec/offline-recovery.md",
    "spec/survivor-kernel.md",
)
PACK_MAGIC = b"PROJECT-PARITY-DOCSET-V1\n"
ERASED_POSITIONS = (0, 1, DATA_SHARDS, DATA_SHARDS + PARITY_SHARDS - 1)


def pack_documents(root: Path) -> tuple[bytes, list[dict[str, Any]]]:
    """Pack allowlisted source files with stable names, lengths and digests."""
    output = bytearray(PACK_MAGIC)
    output.extend(struct.pack(">I", len(DOCUMENTS)))
    entries: list[dict[str, Any]] = []
    for relative in DOCUMENTS:
        path_bytes = relative.encode("utf-8")
        content = (root / relative).read_bytes()
        output.extend(struct.pack(">H", len(path_bytes)))
        output.extend(path_bytes)
        output.extend(struct.pack(">Q", len(content)))
        output.extend(hashlib.sha256(content).digest())
        output.extend(content)
        entries.append(
            {
                "path": relative,
                "bytes": len(content),
                "sha256": hashlib.sha256(content).hexdigest(),
            }
        )
    return bytes(output), entries


def unpack_documents(packed: bytes) -> dict[str, bytes]:
    """Decode and validate the deterministic document container."""
    if not packed.startswith(PACK_MAGIC):
        raise ValueError("document pack magic mismatch")
    offset = len(PACK_MAGIC)
    if len(packed) < offset + 4:
        raise ValueError("truncated document pack header")
    (file_count,) = struct.unpack_from(">I", packed, offset)
    offset += 4
    if file_count != len(DOCUMENTS):
        raise ValueError("unexpected document count")

    files: dict[str, bytes] = {}
    for _ in range(file_count):
        if len(packed) < offset + 2:
            raise ValueError("truncated document path length")
        (path_length,) = struct.unpack_from(">H", packed, offset)
        offset += 2
        if path_length == 0 or len(packed) < offset + path_length + 40:
            raise ValueError("truncated document entry")
        path = packed[offset : offset + path_length].decode("utf-8")
        offset += path_length
        (content_length,) = struct.unpack_from(">Q", packed, offset)
        offset += 8
        expected_digest = packed[offset : offset + 32]
        offset += 32
        end = offset + content_length
        if end > len(packed):
            raise ValueError(f"truncated document content: {path}")
        content = packed[offset:end]
        offset = end
        if path not in DOCUMENTS or path in files:
            raise ValueError(f"unexpected or duplicate document path: {path}")
        if hashlib.sha256(content).digest() != expected_digest:
            raise ValueError(f"document digest mismatch: {path}")
        files[path] = content
    if offset != len(packed) or tuple(files) != DOCUMENTS:
        raise ValueError("document pack has trailing bytes or noncanonical ordering")
    return files


def extract_document_pack(bundle: bytes) -> tuple[dict[str, Any], bytes]:
    """Read and CRC-check ordered record payloads from an RR-001 bundle.

    Call the Rust rr001-verify CLI first to validate Merkle and parity
    commitments. This helper validates the fixed bundle length, record identity,
    payload bounds, zero padding and CRC before exposing document bytes.
    """
    if len(bundle) < 140:
        raise ValueError("bundle is shorter than its manifest header")
    header = parse_manifest_header(bundle[:140])
    record_count = header["total_leaves"]
    stripe_count = header["stripe_count"]
    expected_length = 140 + record_count * RECORD_LEN + stripe_count * PARITY_SHARDS * RECORD_LEN
    if len(bundle) != expected_length:
        raise ValueError("bundle length does not match its manifest")

    payload = bytearray()
    records_offset = 140
    archive_id = header["archive_id"]
    for sequence in range(record_count):
        start = records_offset + sequence * RECORD_LEN
        record = bundle[start : start + RECORD_LEN]
        record_archive_id = record[:32]
        record_sequence, payload_length = struct.unpack_from(">II", record, 32)
        if record_archive_id != archive_id or record_sequence != sequence:
            raise ValueError("record identity or sequence mismatch")
        if payload_length > PAYLOAD_CAPACITY:
            raise ValueError("record payload exceeds fixed capacity")
        payload_end = 40 + payload_length
        if any(record[payload_end:40 + PAYLOAD_CAPACITY]):
            raise ValueError("record padding is nonzero")
        (stored_crc,) = struct.unpack_from(">I", record, 40 + PAYLOAD_CAPACITY)
        if crc32c(record[:payload_end]) != stored_crc:
            raise ValueError(f"record CRC mismatch at sequence {sequence}")
        payload.extend(record[40:payload_end])
    return header, bytes(payload)


def _payload_chunks(packed: bytes) -> list[bytes]:
    minimum = math.ceil(len(packed) / PAYLOAD_CAPACITY)
    count = max(DATA_SHARDS, math.ceil(minimum / DATA_SHARDS) * DATA_SHARDS)
    while count > len(packed):
        count += DATA_SHARDS
    quotient, remainder = divmod(len(packed), count)
    chunks: list[bytes] = []
    offset = 0
    for index in range(count):
        length = quotient + (1 if index < remainder else 0)
        chunks.append(packed[offset : offset + length])
        offset += length
    if offset != len(packed) or any(not chunk or len(chunk) > PAYLOAD_CAPACITY for chunk in chunks):
        raise ValueError("could not divide document pack into valid RR-001 records")
    return chunks


def build_sample_archive(root: Path, output: Path) -> dict[str, Any]:
    """Write one unsigned document archive and a 4-erasure-per-stripe shard set."""
    packed, documents = pack_documents(root)
    payloads = _payload_chunks(packed)
    archive_id = hashlib.sha256(b"PROJECT-PARITY-DOC-ARCHIVE-V1\0" + packed).digest()
    records = [encode_record(archive_id, sequence, payload) for sequence, payload in enumerate(payloads)]
    data_leaves = [hash_leaf(archive_id, sequence, payload) for sequence, payload in enumerate(payloads)]

    stripe_count = len(records) // DATA_SHARDS
    parity_by_stripe: list[list[bytes]] = []
    commitments: list[bytes] = []
    for stripe in range(stripe_count):
        data = records[stripe * DATA_SHARDS : (stripe + 1) * DATA_SHARDS]
        parity = encode_parity(data)
        parity_by_stripe.append(parity)
        parity_hashes = [
            parity_shard_hash(archive_id, stripe, index, shard)
            for index, shard in enumerate(parity)
        ]
        commitments.append(stripe_commitment(archive_id, stripe, parity_hashes))

    manifest = encode_manifest_header(
        archive_id,
        len(records),
        merkle_root(data_leaves),
        parity_root([parity_leaf(stripe, value) for stripe, value in enumerate(commitments)]),
    )
    complete_bundle = (
        manifest
        + b"".join(records)
        + b"".join(shard for stripe in parity_by_stripe for shard in stripe)
    )
    erased_by_stripe = {str(stripe): list(ERASED_POSITIONS) for stripe in range(stripe_count)}
    metadata = {
        "format": "RR-001-PROJECT-PARITY-DOC-ARCHIVE-V1",
        "payload_format": "PROJECT-PARITY-DOCSET-V1",
        "archive_id_hex": archive_id.hex(),
        "record_count": len(records),
        "stripe_count": stripe_count,
        "record_bytes": RECORD_LEN,
        "surviving_shards_per_stripe": DATA_SHARDS,
        "erased_positions_by_stripe": erased_by_stripe,
        "document_pack_bytes": len(packed),
        "document_pack_sha256": hashlib.sha256(packed).hexdigest(),
        "documents": documents,
        "expected_bundle_bytes": len(complete_bundle),
        "expected_bundle_sha256": hashlib.sha256(complete_bundle).hexdigest(),
        "authentication": "unsigned sample; commitments do not establish signer identity or authorization",
    }

    output.mkdir(parents=True, exist_ok=False)
    damaged = output / "damaged-shards"
    (damaged / "data").mkdir(parents=True)
    (damaged / "parity").mkdir()
    (damaged / "manifest.bin").write_bytes(manifest)
    erased = set(ERASED_POSITIONS)
    for sequence, record in enumerate(records):
        stripe = sequence // DATA_SHARDS
        position = sequence % DATA_SHARDS
        if position not in erased:
            (damaged / "data" / f"{sequence:08d}.bin").write_bytes(record)
    for stripe, parity in enumerate(parity_by_stripe):
        for index, shard in enumerate(parity):
            if DATA_SHARDS + index not in erased:
                (damaged / "parity" / f"{stripe:08d}-{index:02d}.bin").write_bytes(shard)

    (output / "SAMPLE-MANIFEST.json").write_text(
        json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (output / "README.md").write_text(
        "# Project Parity specification archive sample\n\n"
        "This sample carries a deterministic RR-001 archive of the four public normative/operational specifications listed in `SAMPLE-MANIFEST.json`. "
        "Only the manifest and surviving shards are stored: four shard positions are erased in every stripe.\n\n"
        "Recover and verify it from the repository or extracted capsule with:\n\n"
        "```sh\n"
        "./target/release/rr001-recover samples/project-parity-specs/damaged-shards recovered-docs.rr001\n"
        "./target/release/rr001-verify recovered-docs.rr001\n"
        "python3 tools/extract_sample_documents.py recovered-docs.rr001 output-docs/\n"
        "```\n\n"
        "The archive is intentionally unsigned. Its manifest commitments verify recovered bytes relative to the supplied manifest; they do not prove who authored or authorized the content. The recorded expected bundle hash is reproducibility metadata, not an independent trust anchor.\n",
        encoding="utf-8",
    )
    return metadata


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT, help="project tree containing the allowlisted specs")
    parser.add_argument("--output", type=Path, required=True, help="new output directory for the sample archive")
    args = parser.parse_args()
    metadata = build_sample_archive(args.root.resolve(), args.output.resolve())
    print(json.dumps({
        "sample_directory": str(args.output.resolve()),
        "record_count": metadata["record_count"],
        "stripe_count": metadata["stripe_count"],
        "expected_bundle_sha256": metadata["expected_bundle_sha256"],
        "document_pack_sha256": metadata["document_pack_sha256"],
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
