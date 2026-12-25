#!/usr/bin/env python3
"""Run a reproducible offline RR-001 multi-stripe resurrection trial.

This is a host-side test harness, not a Raspberry Pi measurement tool. It uses
only Python's standard library and the already-built release CLI binaries.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import resource
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.rr001_reference import (  # noqa: E402
    DATA_SHARDS,
    PARITY_SHARDS,
    RECORD_LEN,
    encode_manifest_header,
    encode_parity,
    encode_record,
    hash_leaf,
    merkle_root,
    parity_leaf,
    parity_root,
    parity_shard_hash,
    stripe_commitment,
)
from tools.build_sample_archive import extract_document_pack, unpack_documents  # noqa: E402


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def make_fixture(work: Path) -> tuple[Path, Path, dict[str, Any]]:
    """Write a deterministic, two-stripe RR-001 archive and complete shard set."""
    archive_id = hashlib.sha256(b"Project Parity Tier 1 fixture v1").digest()
    payloads = [
        (f"RR001-TIER1-FIXTURE record={sequence:02d} ".encode("ascii")
         + bytes((sequence * 29 + offset) & 0xFF for offset in range(192)))
        for sequence in range(2 * DATA_SHARDS)
    ]
    records = [encode_record(archive_id, sequence, payload)
               for sequence, payload in enumerate(payloads)]
    data_leaves = [hash_leaf(archive_id, sequence, payload)
                   for sequence, payload in enumerate(payloads)]
    commitments: list[bytes] = []
    parity_by_stripe: list[list[bytes]] = []
    for stripe in range(2):
        data = records[stripe * DATA_SHARDS:(stripe + 1) * DATA_SHARDS]
        parity = encode_parity(data)
        parity_by_stripe.append(parity)
        parity_hashes = [parity_shard_hash(archive_id, stripe, index, shard)
                         for index, shard in enumerate(parity)]
        commitments.append(stripe_commitment(archive_id, stripe, parity_hashes))

    manifest = encode_manifest_header(
        archive_id,
        len(records),
        merkle_root(data_leaves),
        parity_root([parity_leaf(stripe, commitment)
                     for stripe, commitment in enumerate(commitments)]),
    )
    expected = work / "expected.rr001"
    with expected.open("wb") as output:
        output.write(manifest)
        for record in records:
            output.write(record)
        for parity in parity_by_stripe:
            for shard in parity:
                output.write(shard)

    complete = work / "shards-complete"
    (complete / "data").mkdir(parents=True)
    (complete / "parity").mkdir()
    (complete / "manifest.bin").write_bytes(manifest)
    for sequence, record in enumerate(records):
        (complete / "data" / f"{sequence:08d}.bin").write_bytes(record)
    for stripe, parity in enumerate(parity_by_stripe):
        for index, shard in enumerate(parity):
            (complete / "parity" / f"{stripe:08d}-{index:02d}.bin").write_bytes(shard)

    damaged = work / "shards-damaged"
    shutil.copytree(complete, damaged)
    erased_positions = {0: [0, 1, 10, 13], 1: [2, 5, 11, 12]}
    for stripe, positions in erased_positions.items():
        for position in positions:
            if position < DATA_SHARDS:
                sequence = stripe * DATA_SHARDS + position
                (damaged / "data" / f"{sequence:08d}.bin").unlink()
            else:
                parity_index = position - DATA_SHARDS
                (damaged / "parity" / f"{stripe:08d}-{parity_index:02d}.bin").unlink()

    metadata = {
        "format": "RR-001-TIER1-FIXTURE-V1",
        "archive_id_hex": archive_id.hex(),
        "records": len(records),
        "stripes": 2,
        "record_bytes": RECORD_LEN,
        "shards_per_stripe": DATA_SHARDS + PARITY_SHARDS,
        "erasures_by_stripe": {str(key): value for key, value in erased_positions.items()},
        "expected_bundle_sha256": sha256(expected),
        "expected_bundle_bytes": expected.stat().st_size,
        "signature_note": (
            "A deterministic test-only ML-DSA key signs this manifest during the trial. "
            "It is not a production key and does not establish signer authorization."
        ),
    }
    return expected, damaged, metadata


def run(command: list[str], *, expect_success: bool) -> dict[str, Any]:
    started = time.perf_counter_ns()
    completed = subprocess.run(command, text=True, capture_output=True, check=False, cwd=ROOT)
    elapsed = time.perf_counter_ns() - started
    result = {
        "command": command,
        "exit_code": completed.returncode,
        "elapsed_ns": elapsed,
        "stdout": completed.stdout.strip(),
        "stderr": completed.stderr.strip(),
    }
    if (completed.returncode == 0) != expect_success:
        raise RuntimeError(
            f"unexpected exit status {completed.returncode} for {' '.join(command)}\n"
            f"stdout: {completed.stdout}\nstderr: {completed.stderr}"
        )
    return result


def create_work_directory(requested: Path) -> Path:
    """Create a new retained work directory without ever removing existing data."""
    work = Path(os.path.abspath(requested))
    if work.exists() or work.is_symlink():
        raise ValueError(f"work directory already exists; refusing to modify it: {work}")
    work.mkdir(parents=True, exist_ok=False)
    return work


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "reports" / "tier1-host-report.json")
    parser.add_argument("--work-dir", type=Path, help="retain fixture files here for inspection")
    args = parser.parse_args()

    recover_bin = ROOT / "target" / "release" / "rr001-recover"
    verify_bin = ROOT / "target" / "release" / "rr001-verify"
    if not recover_bin.is_file() or not verify_bin.is_file():
        raise SystemExit("release CLIs missing; run ./BUILD-OFFLINE.sh first")

    owned_temp: tempfile.TemporaryDirectory[str] | None = None
    if args.work_dir:
        try:
            work = create_work_directory(args.work_dir)
        except (OSError, ValueError) as error:
            raise SystemExit(f"cannot create trial work directory: {error}") from error
    else:
        owned_temp = tempfile.TemporaryDirectory(prefix="rr001-tier1-")
        work = Path(owned_temp.name)

    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    start = time.perf_counter_ns()
    expected, damaged, fixture = make_fixture(work)
    recovered = work / "recovered.rr001"
    recovery = run([str(recover_bin), str(damaged), str(recovered)], expect_success=True)
    envelope = work / "manifest.sig"
    public_key = work / "fixture-public-key.bin"
    signer_command = [
        "cargo", "run", "--offline", "--locked", "--example", "tier1_sign_fixture", "--",
        str(damaged / "manifest.bin"), str(envelope), str(public_key),
    ]
    fixture_signature = run(signer_command, expect_success=True)
    verification = run(
        [str(verify_bin), str(recovered), "--signature", str(envelope), "--public-key", str(public_key)],
        expect_success=True,
    )
    mutated_envelope = work / "manifest-mutated.sig"
    mutated = bytearray(envelope.read_bytes())
    mutated[200] ^= 0x01
    mutated_envelope.write_bytes(mutated)
    mutated_signature_rejected = run(
        [str(verify_bin), str(recovered), "--signature", str(mutated_envelope), "--public-key", str(public_key)],
        expect_success=False,
    )
    recovered_sha = sha256(recovered)
    byte_identical = recovered_sha == fixture["expected_bundle_sha256"]
    if not byte_identical:
        raise RuntimeError("recovered bundle differs from deterministic original")

    sample_directory = ROOT / "samples" / "project-parity-specs"
    sample_metadata = json.loads((sample_directory / "SAMPLE-MANIFEST.json").read_text())
    document_bundle = work / "recovered-project-parity-specs.rr001"
    document_recovery = run(
        [str(recover_bin), str(sample_directory / "damaged-shards"), str(document_bundle)],
        expect_success=True,
    )
    document_bundle_sha = sha256(document_bundle)
    if document_bundle_sha != sample_metadata["expected_bundle_sha256"]:
        raise RuntimeError("recovered document archive does not match its expected bundle digest")
    document_verification = run([str(verify_bin), str(document_bundle)], expect_success=True)
    extracted_documents_directory = work / "recovered-project-parity-specs"
    document_extraction = run(
        [
            sys.executable,
            str(ROOT / "tools" / "extract_sample_documents.py"),
            str(document_bundle),
            str(extracted_documents_directory),
        ],
        expect_success=True,
    )
    document_header, document_pack = extract_document_pack(document_bundle.read_bytes())
    recovered_documents = unpack_documents(document_pack)
    document_sources_match = all(
        recovered_documents[entry["path"]] == (ROOT / entry["path"]).read_bytes()
        and (extracted_documents_directory / entry["path"]).read_bytes()
        == (ROOT / entry["path"]).read_bytes()
        and hashlib.sha256(recovered_documents[entry["path"]]).hexdigest() == entry["sha256"]
        and len(recovered_documents[entry["path"]]) == entry["bytes"]
        for entry in sample_metadata["documents"]
    )
    if not document_sources_match:
        raise RuntimeError("recovered document archive differs from its allowlisted specification sources")
    if document_header["archive_id"].hex() != sample_metadata["archive_id_hex"]:
        raise RuntimeError("recovered document archive identifier mismatch")
    document_archive = {
        "recovery": document_recovery,
        "verification": document_verification,
        "document_extraction": document_extraction,
        "recovered_bundle_sha256": document_bundle_sha,
        "document_pack_sha256": hashlib.sha256(document_pack).hexdigest(),
        "documents_recovered_exactly": document_sources_match,
        "document_paths": [entry["path"] for entry in sample_metadata["documents"]],
        "record_count": sample_metadata["record_count"],
        "stripe_count": sample_metadata["stripe_count"],
        "erased_positions_by_stripe": sample_metadata["erased_positions_by_stripe"],
        "authentication_note": sample_metadata["authentication"],
    }

    insufficient = work / "shards-insufficient"
    shutil.copytree(damaged, insufficient)
    # Stripe 0 has exactly ten survivors. Remove one more existing shard.
    extra_data = insufficient / "data" / "00000004.bin"
    if not extra_data.exists():
        raise RuntimeError("fixture error: selected extra erasure is already absent")
    extra_data.unlink()
    insufficient_result = run(
        [str(recover_bin), str(insufficient), str(work / "must-not-exist.rr001")],
        expect_success=False,
    )

    invalid_data = work / "shards-invalid-data"
    shutil.copytree(damaged.parent / "shards-complete", invalid_data)
    invalid_data_path = invalid_data / "data" / "00000003.bin"
    invalid_record = bytearray(invalid_data_path.read_bytes())
    invalid_record[100] ^= 0x01
    invalid_data_path.write_bytes(invalid_record)
    invalid_data_output = work / "invalid-data-output.rr001"
    invalid_data_result = run(
        [str(recover_bin), str(invalid_data), str(invalid_data_output)],
        expect_success=True,
    )
    if "as erasure" not in invalid_data_result["stderr"]:
        raise RuntimeError("invalid data record was not reported as an erasure")
    if sha256(invalid_data_output) != sha256(expected):
        raise RuntimeError("invalid-data erasure recovery differs from the expected bundle")

    conflicting = work / "shards-conflicting"
    shutil.copytree(damaged.parent / "shards-complete", conflicting)
    conflict_path = conflicting / "data" / "00000003.bin"
    manifest = (conflicting / "manifest.bin").read_bytes()
    archive_id = manifest[16:48]
    conflict_path.write_bytes(
        encode_record(archive_id, 3, b"valid record inconsistent with supplied parity")
    )
    conflict_output = work / "conflict-output.rr001"
    conflict_result = run(
        [str(recover_bin), str(conflicting), str(conflict_output)],
        expect_success=False,
    )
    if conflict_output.exists():
        raise RuntimeError("valid-looking conflicting data unexpectedly published an output")

    signature_test = run(
        ["cargo", "test", "--offline", "--locked", "--lib",
         "signature_verify::tests::rejects_signature_mutation"],
        expect_success=True,
    )
    valid_signature_test = run(
        ["cargo", "test", "--offline", "--locked", "--lib",
         "signature_verify::tests::verifies_valid_detached_manifest_signature"],
        expect_success=True,
    )
    elapsed_total = time.perf_counter_ns() - start
    after = resource.getrusage(resource.RUSAGE_CHILDREN)

    machine_report = {
        "format": "RR-001-TIER1-TRIAL-REPORT-V1",
        "trial_scope": "offline host simulation; not Raspberry Pi hardware evidence",
        "provenance": {
            "git_commit": os.environ.get("RR001_GIT_COMMIT"),
            "capsule_sha256": os.environ.get("RR001_CAPSULE_SHA256"),
        },
        "host": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "python": platform.python_version(),
            "cpu_count": os.cpu_count(),
        },
        "fixture": fixture,
        "results": {
            "damaged_multistripe_recovery": recovery,
            "test_only_fixture_signature_creation": fixture_signature,
            "recovered_bundle_and_manifest_signature_verification": verification,
            "mutated_manifest_signature_rejected": mutated_signature_rejected,
            "recovered_bundle_sha256": recovered_sha,
            "byte_identical_to_original": byte_identical,
            "packaged_document_archive_recovery": document_archive,
            "insufficient_shards_rejected": insufficient_result,
            "invalid_data_shard_recovered_as_erasure": invalid_data_result,
            "valid_conflicting_shard_rejected": conflict_result,
            "invalid_signature_rejected_by_unit_test": signature_test,
            "valid_detached_signature_accepted_by_unit_test": valid_signature_test,
        },
        "measurements": {
            "host_trial_elapsed_ns": elapsed_total,
            "child_user_cpu_seconds_delta": max(0.0, after.ru_utime - before.ru_utime),
            "child_system_cpu_seconds_delta": max(0.0, after.ru_stime - before.ru_stime),
            "child_peak_rss_kib_cumulative": after.ru_maxrss,
            "note": "Host-only process measurements; not representative of Raspberry Pi hardware or a per-process peak-RAM measurement.",
        },
        "raspberry_pi_trial": {
            "status": "not_run",
            "measured_values": None,
            "reason": "No Raspberry Pi-class board was attached to this execution environment.",
        },
        "limitations": [
            "The signature is generated by an explicitly test-only example using a publicly known deterministic seed; it must never be used for production signing.",
            "The verifier checks the detached signature against the supplied public key but does not establish signer identity, authorization, revocation, or trusted time.",
            "No offline trust-bundle, rotation, revocation, or authorization decision is established by this trial.",
            "The packaged specification archive is unsigned; commitments do not establish authorship or signer authorization.",
            "No ARM stack, peak-RAM, or Raspberry Pi timing measurements were taken.",
        ],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(machine_report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({
        "report": str(args.output.resolve()),
        "fixture_sha256": fixture["expected_bundle_sha256"],
        "byte_identical_recovery": byte_identical,
        "packaged_document_archive_recovered": document_sources_match,
        "document_archive_sha256": document_bundle_sha,
        "insufficient_shards_rejected": insufficient_result["exit_code"] != 0,
        "invalid_data_shard_recovered_as_erasure": invalid_data_result["exit_code"] == 0,
        "valid_conflicting_shard_rejected": conflict_result["exit_code"] != 0,
        "raspberry_pi_trial": "not_run",
    }, indent=2))
    if owned_temp is not None:
        owned_temp.cleanup()
    elif args.work_dir:
        print(f"fixture artifacts retained at {work}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
