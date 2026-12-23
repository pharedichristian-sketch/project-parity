#!/usr/bin/env python3
"""Evaluate versioned offline RR-001 signer evidence.

The evidence is a strict JSON transport for separately domain-separated binary
signed statements. Anchor public keys are supplied out of band. This tool is
reference policy code: it does not acquire trusted time, install anchors, or
establish a real-world identity beyond an anchor-signed opaque identifier.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
FORMAT = "RR001-TRUST-EVIDENCE-JSON-V1"
AUTH_FORMAT = "RR001-AUTHORIZATION-V1"
REVOCATION_FORMAT = "RR001-REVOCATION-STATUS-V1"
TIMESTAMP_FORMAT = "RR001-TIMESTAMP-V1"
AUTH_CONTEXT = b"RR001-AUTH-V1"
REVOCATION_CONTEXT = b"RR001-REVOCATION-V1"
TIMESTAMP_CONTEXT = b"RR001-TIME-V1"
AUTH_DOMAIN = b"RR001-AUTH-MESSAGE-V1\x00"
REVOCATION_DOMAIN = b"RR001-REVOCATION-MESSAGE-V1\x00"
TIMESTAMP_DOMAIN = b"RR001-TIMESTAMP-MESSAGE-V1\x00"
MANIFEST_LEN = 140
PUBLIC_KEY_LEN = 1_952
SIGNATURE_LEN = 3_309
ENVELOPE_LEN = 3_408
U64_MAX = (1 << 64) - 1
SCOPE_RR001_MANIFEST_V1 = 1


class EvidenceError(ValueError):
    """Malformed or unsupported trust-evidence input."""


def _pairs_no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise EvidenceError(f"duplicate JSON member: {key}")
        result[key] = value
    return result


def read_bounded(path: Path, maximum: int, name: str) -> bytes:
    """Read at most maximum bytes, detecting oversized files without loading them whole."""
    with path.open("rb") as source:
        data = source.read(maximum + 1)
    if len(data) > maximum:
        raise EvidenceError(f"{name} exceeds {maximum:,} bytes")
    return data


def read_exact(path: Path, expected: int, name: str) -> bytes:
    data = read_bounded(path, expected, name)
    if len(data) != expected:
        raise EvidenceError(f"{name} must be exactly {expected:,} bytes")
    return data


def load_json(path: Path) -> dict[str, Any]:
    data = read_bounded(path, 2_000_000, "trust evidence JSON")
    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=_pairs_no_duplicates,
                           parse_constant=lambda value: (_ for _ in ()).throw(
                               EvidenceError(f"non-finite JSON number: {value}")))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise EvidenceError(f"malformed trust evidence JSON: {error}") from error
    if not isinstance(value, dict):
        raise EvidenceError("trust evidence root must be an object")
    return value


def _object(value: Any, required: set[str], name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise EvidenceError(f"{name} must be an object")
    keys = set(value)
    if keys != required:
        missing = sorted(required - keys)
        extra = sorted(keys - required)
        raise EvidenceError(f"{name} has wrong members (missing={missing}, extra={extra})")
    return value


def _uint(value: Any, name: str, *, maximum: int = U64_MAX) -> int:
    if type(value) is not int or value < 0 or value > maximum:
        raise EvidenceError(f"{name} must be an unsigned integer <= {maximum}")
    return value


def _hex(value: Any, name: str, size: int) -> bytes:
    if not isinstance(value, str) or len(value) != size * 2:
        raise EvidenceError(f"{name} must be exactly {size} lowercase hex bytes")
    if value.lower() != value:
        raise EvidenceError(f"{name} must use lowercase hex")
    try:
        decoded = bytes.fromhex(value)
    except ValueError as error:
        raise EvidenceError(f"{name} contains non-hexadecimal data") from error
    if len(decoded) != size:
        raise EvidenceError(f"{name} has the wrong decoded length")
    return decoded


def cose_key_thumbprint(public_key: bytes) -> bytes:
    if len(public_key) != PUBLIC_KEY_LEN:
        raise EvidenceError("signer public key must be exactly 1,952 bytes")
    # RFC 9679 deterministic CBOR COSE_Key: {1: 7, 3: -49, -1: h'<pubkey>'}.
    return hashlib.sha256(bytes.fromhex("a30107033830205907a0") + public_key).digest()


def parse_authorization(value: Any) -> dict[str, Any]:
    record = _object(value, {
        "format", "issuer_key_id", "signer_public_key", "signer_key_id",
        "signer_id", "scope_id", "not_before", "not_after", "signature",
    }, "authorization")
    if record["format"] != AUTH_FORMAT:
        raise EvidenceError("unsupported authorization format")
    record = dict(record)
    record["issuer_key_id"] = _hex(record["issuer_key_id"], "authorization.issuer_key_id", 32)
    record["signer_public_key"] = _hex(record["signer_public_key"], "authorization.signer_public_key", PUBLIC_KEY_LEN)
    record["signer_key_id"] = _hex(record["signer_key_id"], "authorization.signer_key_id", 32)
    record["signer_id"] = _hex(record["signer_id"], "authorization.signer_id", 32)
    record["scope_id"] = _uint(record["scope_id"], "authorization.scope_id", maximum=0xFFFFFFFF)
    record["not_before"] = _uint(record["not_before"], "authorization.not_before")
    record["not_after"] = _uint(record["not_after"], "authorization.not_after")
    record["signature"] = _hex(record["signature"], "authorization.signature", SIGNATURE_LEN)
    if record["not_before"] > record["not_after"]:
        raise EvidenceError("authorization validity interval is reversed")
    if record["signer_key_id"] != cose_key_thumbprint(record["signer_public_key"]):
        raise EvidenceError("authorization signer_key_id does not match the public key")
    return record


def authorization_message(record: dict[str, Any]) -> bytes:
    return (AUTH_DOMAIN + record["issuer_key_id"] + record["signer_public_key"]
            + record["signer_key_id"] + record["signer_id"]
            + struct.pack(">IQQ", record["scope_id"], record["not_before"], record["not_after"]))


def parse_revocations(value: Any) -> dict[str, Any]:
    record = _object(value, {
        "format", "issuer_key_id", "complete", "covered_from", "covered_through",
        "revocations", "signature",
    }, "revocation_status")
    if record["format"] != REVOCATION_FORMAT:
        raise EvidenceError("unsupported revocation status format")
    if record["complete"] is not True:
        raise EvidenceError("revocation status must explicitly assert complete=true")
    record = dict(record)
    record["issuer_key_id"] = _hex(record["issuer_key_id"], "revocation_status.issuer_key_id", 32)
    record["covered_from"] = _uint(record["covered_from"], "revocation_status.covered_from")
    record["covered_through"] = _uint(record["covered_through"], "revocation_status.covered_through")
    if record["covered_from"] > record["covered_through"]:
        raise EvidenceError("revocation status coverage interval is reversed")
    entries = record["revocations"]
    if not isinstance(entries, list) or len(entries) > 4096:
        raise EvidenceError("revocations must be an array of at most 4,096 entries")
    parsed: list[tuple[bytes, int | None]] = []
    previous: bytes | None = None
    for index, entry in enumerate(entries):
        entry = _object(entry, {"key_id", "effective_at"}, f"revocations[{index}]")
        key_id = _hex(entry["key_id"], f"revocations[{index}].key_id", 32)
        effective = entry["effective_at"]
        if effective is not None:
            effective = _uint(effective, f"revocations[{index}].effective_at", maximum=U64_MAX - 1)
        if previous is not None and key_id <= previous:
            raise EvidenceError("revocation entries must be unique and sorted by key_id")
        previous = key_id
        parsed.append((key_id, effective))
    record["revocations"] = parsed
    record["signature"] = _hex(record["signature"], "revocation_status.signature", SIGNATURE_LEN)
    return record


def revocation_message(record: dict[str, Any]) -> bytes:
    message = bytearray(REVOCATION_DOMAIN + record["issuer_key_id"]
                        + bytes((1,))  # Signed completeness assertion.
                        + struct.pack(">QQH", record["covered_from"], record["covered_through"],
                                      len(record["revocations"])))
    for key_id, effective_at in record["revocations"]:
        message.extend(key_id)
        message.extend(struct.pack(">Q", U64_MAX if effective_at is None else effective_at))
    return bytes(message)


def parse_timestamp(value: Any) -> dict[str, Any]:
    record = _object(value, {
        "format", "authority_key_id", "manifest_sha256", "envelope_sha256", "signing_time", "signature",
    }, "timestamp")
    if record["format"] != TIMESTAMP_FORMAT:
        raise EvidenceError("unsupported timestamp format")
    record = dict(record)
    record["authority_key_id"] = _hex(record["authority_key_id"], "timestamp.authority_key_id", 32)
    record["manifest_sha256"] = _hex(record["manifest_sha256"], "timestamp.manifest_sha256", 32)
    record["envelope_sha256"] = _hex(record["envelope_sha256"], "timestamp.envelope_sha256", 32)
    record["signing_time"] = _uint(record["signing_time"], "timestamp.signing_time")
    record["signature"] = _hex(record["signature"], "timestamp.signature", SIGNATURE_LEN)
    return record


def timestamp_message(record: dict[str, Any]) -> bytes:
    return (TIMESTAMP_DOMAIN + record["authority_key_id"] + record["manifest_sha256"]
            + record["envelope_sha256"] + struct.pack(">Q", record["signing_time"]))


def load_bundle(path: Path) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    bundle = _object(load_json(path), {"format", "authorization", "revocation_status", "timestamp"}, "trust bundle")
    if bundle["format"] != FORMAT:
        raise EvidenceError("unsupported trust bundle format")
    return (parse_authorization(bundle["authorization"]),
            parse_revocations(bundle["revocation_status"]),
            parse_timestamp(bundle["timestamp"]))


def build_cose_sig_structure(manifest: bytes, envelope: bytes) -> bytes:
    if len(manifest) != MANIFEST_LEN:
        raise EvidenceError("manifest header must be exactly 140 bytes")
    if len(envelope) != ENVELOPE_LEN:
        raise EvidenceError("signature envelope must be exactly 3,408 bytes")
    if envelope[:4] != bytes.fromhex("d284585a"):
        raise EvidenceError("invalid COSE_Sign1 outer structure")
    if envelope[4:11] != bytes.fromhex("a3013830037830"):
        raise EvidenceError("invalid protected-header structure")
    if envelope[11:59] != b"application/vnd.project-parity.rr001-manifest-v1":
        raise EvidenceError("invalid protected content type")
    if envelope[59:62] != bytes.fromhex("045820"):
        raise EvidenceError("invalid protected key identifier")
    if envelope[94:99] != bytes.fromhex("a0f6590ced"):
        raise EvidenceError("invalid detached COSE payload or signature length")
    return (bytes.fromhex("846a") + b"Signature1" + bytes.fromhex("585a")
            + envelope[4:94] + bytes.fromhex("40589c") + b"PARITY_SIGNED_M1" + manifest)


def validate_manifest(manifest: bytes) -> bytes:
    """Validate all RR-001 v1 manifest invariants; return its archive ID."""
    if len(manifest) != MANIFEST_LEN or manifest[:16] != b"PARITY_MANIFEST1":
        raise EvidenceError("input is not an RR-001 v1 140-byte manifest header")
    if int.from_bytes(manifest[48:50], "big") != 1:
        raise EvidenceError("unsupported RR-001 manifest version")
    total_leaves = int.from_bytes(manifest[50:58], "big")
    if total_leaves == 0 or total_leaves % 10 != 0 or total_leaves > (1 << 32):
        raise EvidenceError("RR-001 manifest has an invalid total_leaves value")
    if int.from_bytes(manifest[90:92], "big") != 1:
        raise EvidenceError("unsupported RR-001 manifest profile")
    if (int.from_bytes(manifest[92:94], "big") != 10
            or int.from_bytes(manifest[94:96], "big") != 4
            or int.from_bytes(manifest[96:100], "big") != 4_140):
        raise EvidenceError("RR-001 manifest profile parameters do not match v1")
    if int.from_bytes(manifest[100:108], "big") != total_leaves // 10:
        raise EvidenceError("RR-001 manifest stripe_count does not equal total_leaves / 10")
    return manifest[16:48]


def _raw_verifier(binary: Path) -> Callable[[bytes, bytes, bytes, bytes], bool]:
    binary = binary if binary.is_absolute() else (ROOT / binary).resolve()
    if not binary.is_file():
        raise EvidenceError(f"raw verifier executable not found: {binary}; build --bin rr001-mldsa-verify")

    def verify(public_key: bytes, message: bytes, context: bytes, signature: bytes) -> bool:
        with tempfile.TemporaryDirectory(prefix="rr001-raw-verify-") as directory:
            work = Path(directory)
            (work / "key").write_bytes(public_key)
            (work / "message").write_bytes(message)
            (work / "signature").write_bytes(signature)
            result = subprocess.run(
                [str(binary), str(work / "key"), str(work / "message"), context.hex(), str(work / "signature")],
                cwd=ROOT, check=False, capture_output=True, text=True,
            )
        if result.returncode == 0:
            return True
        if result.returncode == 1:
            return False
        raise EvidenceError(
            f"raw verifier operational/input failure (exit {result.returncode}): "
            f"{result.stderr.strip() or result.stdout.strip() or 'no diagnostic'}"
        )
    return verify


def evaluate(manifest: bytes, envelope: bytes,
             authorization: dict[str, Any], revocations: dict[str, Any], timestamp: dict[str, Any],
             authorization_anchor: bytes, revocation_anchor: bytes, time_anchor: bytes,
             verify: Callable[[bytes, bytes, bytes, bytes], bool]) -> dict[str, Any]:
    validate_manifest(manifest)
    if any(len(key) != PUBLIC_KEY_LEN for key in (authorization_anchor, revocation_anchor, time_anchor)):
        raise EvidenceError("each independently selected trust anchor must be exactly 1,952 bytes")
    transcript = build_cose_sig_structure(manifest, envelope)
    envelope_key_id = envelope[62:94]
    signer_key = authorization["signer_public_key"]
    signer_id = authorization["signer_key_id"]
    signature_math = ("valid" if envelope_key_id == signer_id and
                      verify(signer_key, transcript, b"", envelope[99:]) else "invalid")

    auth_anchor_id = cose_key_thumbprint(authorization_anchor)
    auth_anchor_ok = authorization["issuer_key_id"] == auth_anchor_id
    auth_signature_ok = auth_anchor_ok and verify(
        authorization_anchor, authorization_message(authorization), AUTH_CONTEXT, authorization["signature"])
    identity_binding = "valid" if auth_signature_ok else ("invalid" if auth_anchor_ok else "unknown")

    time_anchor_id = cose_key_thumbprint(time_anchor)
    timestamp_anchor_ok = timestamp["authority_key_id"] == time_anchor_id
    timestamp_signature_ok = timestamp_anchor_ok and verify(
        time_anchor, timestamp_message(timestamp), TIMESTAMP_CONTEXT, timestamp["signature"])
    digest_matches = (timestamp["manifest_sha256"] == hashlib.sha256(manifest).digest()
                      and timestamp["envelope_sha256"] == hashlib.sha256(envelope).digest())
    trusted_time = ("valid" if timestamp_signature_ok and digest_matches
                    else "invalid" if timestamp_anchor_ok else "unknown")
    signing_time = timestamp["signing_time"] if trusted_time == "valid" else None

    if not auth_signature_ok:
        authorization_scope = "invalid" if auth_anchor_ok else "unknown"
        key_validity = "unknown"
    elif signing_time is None:
        authorization_scope = "unknown"
        key_validity = "unknown"
    else:
        authorization_scope = ("valid" if authorization["scope_id"] == SCOPE_RR001_MANIFEST_V1
                               else "invalid")
        key_validity = ("valid" if authorization["not_before"] <= signing_time <= authorization["not_after"]
                        else "invalid")

    rev_anchor_id = cose_key_thumbprint(revocation_anchor)
    rev_anchor_ok = revocations["issuer_key_id"] == rev_anchor_id
    rev_signature_ok = rev_anchor_ok and verify(
        revocation_anchor, revocation_message(revocations), REVOCATION_CONTEXT, revocations["signature"])
    if not rev_anchor_ok:
        revocation_at_signing = "unknown"
    elif not rev_signature_ok:
        revocation_at_signing = "invalid"
    elif signing_time is None:
        revocation_at_signing = "unknown"
    elif not (revocations["covered_from"] <= signing_time <= revocations["covered_through"]):
        revocation_at_signing = "unknown"
    else:
        entry = next((item for item in revocations["revocations"] if item[0] == signer_id), None)
        if entry is None:
            revocation_at_signing = "valid"
        elif entry[1] is None:
            revocation_at_signing = "unknown"
        elif entry[1] <= signing_time:
            revocation_at_signing = "invalid"
        else:
            revocation_at_signing = "valid"

    required = [signature_math, identity_binding, authorization_scope, key_validity,
                revocation_at_signing, trusted_time]
    if "invalid" in required:
        authorized_at_attested_time = "invalid"
    elif all(value == "valid" for value in required):
        authorized_at_attested_time = "valid"
    else:
        authorized_at_attested_time = "unknown"
    return {
        "format": "RR001-TRUST-EVALUATION-REPORT-V1",
        "profile": FORMAT,
        "signer_id_hex": authorization["signer_id"].hex(),
        "signer_key_id_hex": signer_id.hex(),
        "signature_math": signature_math,
        "signer_id_binding_to_anchor": identity_binding,
        "authorization_scope_at_attested_time": authorization_scope,
        "key_validity_at_attested_time": key_validity,
        "revocation_status_at_attested_time": revocation_at_signing,
        "trusted_time_attestation": trusted_time,
        "attested_signing_time_unix": signing_time,
        "authorized_signer_at_attested_time": authorized_at_attested_time,
        "freshness": "unknown",
        "rollback": "unknown",
        "equivocation": "unknown",
        "limitations": [
            "signer_id is an opaque identifier asserted by the selected authorization anchor; no human identity canonicalization is defined",
            "time and revocation claims are only as trustworthy as the independently installed anchors and their key lifecycle",
            "the evaluator does not prove archive integrity; run rr001-verify separately",
            "RR-001 v1 still cannot establish freshness, rollback resistance, or absence of equivocation",
            "this reference verifier is not an independent audit, production provider approval, or FIPS 140 validation",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path, help="exact 140-byte RR-001 v1 manifest header")
    parser.add_argument("--signature", required=True, type=Path, help="exact detached COSE envelope")
    parser.add_argument("--trust-bundle", required=True, type=Path, help="RR001-TRUST-EVIDENCE-JSON-V1 sidecar")
    parser.add_argument("--authorization-anchor", required=True, type=Path, help="out-of-band raw ML-DSA-65 public key")
    parser.add_argument("--revocation-anchor", required=True, type=Path, help="out-of-band raw ML-DSA-65 public key")
    parser.add_argument("--time-anchor", required=True, type=Path, help="out-of-band raw ML-DSA-65 public key")
    parser.add_argument("--verifier", type=Path, default=Path("target/release/rr001-mldsa-verify"))
    args = parser.parse_args()
    try:
        authorization, revocations, timestamp = load_bundle(args.trust_bundle)
        report = evaluate(
            read_exact(args.manifest, MANIFEST_LEN, "manifest"),
            read_exact(args.signature, ENVELOPE_LEN, "signature envelope"),
            authorization, revocations, timestamp,
            read_exact(args.authorization_anchor, PUBLIC_KEY_LEN, "authorization anchor"),
            read_exact(args.revocation_anchor, PUBLIC_KEY_LEN, "revocation anchor"),
            read_exact(args.time_anchor, PUBLIC_KEY_LEN, "time anchor"), _raw_verifier(args.verifier),
        )
    except (EvidenceError, OSError, subprocess.SubprocessError) as error:
        print(f"trust evaluation input error: {error}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return {"valid": 0, "invalid": 1, "unknown": 3}[report["authorized_signer_at_attested_time"]]


if __name__ == "__main__":
    raise SystemExit(main())
