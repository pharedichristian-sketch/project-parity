#!/usr/bin/env python3
"""Compare signed RR-001 checkpoint evidence to a caller-pinned accepted head.

This additive profile does not change RR-001 v1. It proves only a relation to
the accepted checkpoint supplied independently by the operator; it does not
provide a hardware-backed rollback-resistant store or prove global latestness.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Callable

try:  # Support both `python -m tools.evaluate_checkpoint` and direct execution.
    from .evaluate_trust_bundle import (
        EvidenceError,
        PUBLIC_KEY_LEN,
        SIGNATURE_LEN,
        _hex,
        _object,
        _raw_verifier,
        _uint,
        read_bounded,
        read_exact,
        validate_manifest,
    )
except ImportError:  # pragma: no cover - exercised by the offline capsule CLI.
    from evaluate_trust_bundle import (
        EvidenceError,
        PUBLIC_KEY_LEN,
        SIGNATURE_LEN,
        _hex,
        _object,
        _raw_verifier,
        _uint,
        read_bounded,
        read_exact,
        validate_manifest,
    )

FORMAT = "RR001-CHECKPOINT-JSON-V1"
MAGIC = b"RR001_CHECKPOINT"  # Exactly 16 bytes.
CHECKPOINT_CONTEXT = b"RR001-CHECKPOINT-V1"
BODY_LEN = 122
CHECKPOINT_LEN = BODY_LEN + SIGNATURE_LEN
ZERO_DIGEST = bytes(32)


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise EvidenceError(f"duplicate JSON member: {key}")
        result[key] = value
    return result


def load_json(path: Path) -> dict[str, Any]:
    try:
        raw = read_bounded(path, 2_000_000, "checkpoint JSON")
        value = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_unique_object,
            parse_constant=lambda token: (_ for _ in ()).throw(
                EvidenceError(f"non-finite JSON number: {token}")),
        )
    except EvidenceError:
        raise
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise EvidenceError(f"cannot parse checkpoint JSON: {error}") from error
    if not isinstance(value, dict):
        raise EvidenceError("checkpoint must be a JSON object")
    return value


def parse_checkpoint(value: Any, name: str) -> dict[str, Any]:
    checkpoint = _object(value, {
        "format", "archive_id", "generation", "manifest_sha256",
        "previous_checkpoint_sha256", "signature",
    }, name)
    if checkpoint["format"] != FORMAT:
        raise EvidenceError(f"{name} has an unsupported format")
    result = dict(checkpoint)
    result["archive_id"] = _hex(result["archive_id"], f"{name}.archive_id", 32)
    result["generation"] = _uint(result["generation"], f"{name}.generation")
    if result["generation"] == 0:
        raise EvidenceError(f"{name}.generation must start at 1")
    result["manifest_sha256"] = _hex(result["manifest_sha256"], f"{name}.manifest_sha256", 32)
    result["previous_checkpoint_sha256"] = _hex(
        result["previous_checkpoint_sha256"], f"{name}.previous_checkpoint_sha256", 32)
    result["signature"] = _hex(result["signature"], f"{name}.signature", SIGNATURE_LEN)
    if result["generation"] == 1 and result["previous_checkpoint_sha256"] != ZERO_DIGEST:
        raise EvidenceError(f"{name} genesis checkpoint must have an all-zero predecessor digest")
    if result["generation"] > 1 and result["previous_checkpoint_sha256"] == ZERO_DIGEST:
        raise EvidenceError(f"{name} non-genesis checkpoint must name a predecessor")
    return result


def checkpoint_body(checkpoint: dict[str, Any]) -> bytes:
    return (MAGIC + (1).to_bytes(2, "big") + checkpoint["archive_id"]
            + checkpoint["generation"].to_bytes(8, "big")
            + checkpoint["manifest_sha256"] + checkpoint["previous_checkpoint_sha256"])


def signed_checkpoint_digest(checkpoint: dict[str, Any]) -> bytes:
    # Identity is the signed body digest, not signature bytes; re-signing an
    # unchanged body does not create a new history node.
    return hashlib.sha256(checkpoint_body(checkpoint)).digest()


def _check_manifest(manifest: bytes) -> tuple[bytes, bytes]:
    archive_id = validate_manifest(manifest)
    return archive_id, hashlib.sha256(manifest).digest()


def evaluate(candidate: dict[str, Any], accepted: dict[str, Any], manifest: bytes,
             anchor: bytes, verify: Callable[[bytes, bytes, bytes, bytes], bool]) -> dict[str, Any]:
    archive_id, manifest_digest = _check_manifest(manifest)
    if len(anchor) != PUBLIC_KEY_LEN:
        raise EvidenceError("checkpoint anchor must be exactly 1,952 bytes")

    # These are independent report dimensions: the candidate must bind to this
    # manifest; the accepted head must belong to the same archive identity.
    candidate_binding = ("valid" if candidate["archive_id"] == archive_id
                         and candidate["manifest_sha256"] == manifest_digest else "invalid")
    accepted_archive_binding = "valid" if accepted["archive_id"] == archive_id else "invalid"
    accepted_sig_valid = verify(anchor, checkpoint_body(accepted), CHECKPOINT_CONTEXT, accepted["signature"])
    candidate_sig_valid = verify(anchor, checkpoint_body(candidate), CHECKPOINT_CONTEXT, candidate["signature"])
    candidate_digest = signed_checkpoint_digest(candidate)
    accepted_digest = signed_checkpoint_digest(accepted)

    if not accepted_sig_valid or not candidate_sig_valid:
        decision, freshness, rollback, equivocation = "invalid", "unknown", "unknown", "unknown"
        relation = "checkpoint_signature_verification_failed"
    elif accepted_archive_binding != "valid":
        decision, freshness, rollback, equivocation = "invalid", "unknown", "unknown", "unknown"
        relation = "accepted_head_archive_identity_mismatch"
    elif candidate_binding != "valid":
        decision, freshness, rollback, equivocation = "invalid", "unknown", "unknown", "unknown"
        relation = "candidate_manifest_or_archive_identity_mismatch"
    elif candidate_digest == accepted_digest:
        decision, freshness, rollback, equivocation = "valid", "valid", "valid", "unknown"
        relation = "same_accepted_checkpoint"
    elif candidate["generation"] < accepted["generation"]:
        decision, freshness, rollback, equivocation = "invalid", "invalid", "invalid", "unknown"
        relation = "candidate_is_older_than_accepted_head"
    elif candidate["generation"] == accepted["generation"]:
        decision, freshness, rollback, equivocation = "invalid", "invalid", "unknown", "invalid"
        relation = "conflicting_authenticated_checkpoint_at_same_generation"
    elif (candidate["generation"] == accepted["generation"] + 1
          and candidate["previous_checkpoint_sha256"] == accepted_digest):
        decision, freshness, rollback, equivocation = "valid", "valid", "valid", "unknown"
        relation = "direct_authenticated_successor"
    else:
        decision, freshness, rollback, equivocation = "unknown", "unknown", "unknown", "unknown"
        relation = "missing_or_unproven_checkpoint_chain"

    return {
        "format": "RR001-CHECKPOINT-EVALUATION-REPORT-V1",
        "profile": FORMAT,
        "checkpoint_signature": "valid" if candidate_sig_valid and accepted_sig_valid else "invalid",
        "candidate_checkpoint_signature": "valid" if candidate_sig_valid else "invalid",
        "accepted_head_signature": "valid" if accepted_sig_valid else "invalid",
        "manifest_binding": candidate_binding,
        "accepted_head_archive_binding": accepted_archive_binding,
        "candidate_generation": candidate["generation"],
        "accepted_generation": accepted["generation"],
        "candidate_checkpoint_body_sha256": candidate_digest.hex(),
        "accepted_checkpoint_body_sha256": accepted_digest.hex(),
        "relation": relation,
        "freshness_relative_to_accepted_checkpoint": freshness,
        "rollback_relative_to_accepted_checkpoint": rollback,
        "equivocation": equivocation,
        "decision": decision,
        "limitations": [
            "freshness is relative only to the accepted checkpoint supplied independently by the operator",
            "a lone signed chain cannot prove no newer checkpoint or sibling fork exists; equivocation stays unknown unless a fork is observed",
            "the program does not provide rollback-resistant persistence; a local accepted-checkpoint file can be replaced or rolled back",
            "RR-001 v1 by itself continues to report freshness, rollback, and equivocation as unknown",
            "checkpoint signatures use the reference ML-DSA verifier and are not production assurance",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--candidate", required=True, type=Path, help="candidate checkpoint JSON")
    parser.add_argument("--accepted", required=True, type=Path, help="independently accepted checkpoint JSON")
    parser.add_argument("--anchor-public-key", required=True, type=Path, help="out-of-band checkpoint authority key")
    parser.add_argument("--verifier", type=Path, default=Path("target/release/rr001-mldsa-verify"))
    args = parser.parse_args()
    try:
        candidate = parse_checkpoint(load_json(args.candidate), "candidate")
        accepted = parse_checkpoint(load_json(args.accepted), "accepted")
        report = evaluate(candidate, accepted,
                          read_exact(args.manifest, 140, "manifest"),
                          read_exact(args.anchor_public_key, PUBLIC_KEY_LEN, "checkpoint anchor"),
                          _raw_verifier(args.verifier))
    except (EvidenceError, OSError) as error:
        print(f"checkpoint evaluation input error: {error}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return {"valid": 0, "invalid": 1, "unknown": 3}[report["decision"]]


if __name__ == "__main__":
    raise SystemExit(main())
