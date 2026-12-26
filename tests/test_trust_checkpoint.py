from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path

from tools.evaluate_checkpoint import (
    FORMAT as CHECKPOINT_FORMAT,
    ZERO_DIGEST,
    checkpoint_body,
    evaluate as evaluate_checkpoint,
    load_json as load_checkpoint_json,
    parse_checkpoint,
    signed_checkpoint_digest,
)
from tools.evaluate_trust_bundle import _raw_verifier, read_exact
from tools.evaluate_trust_bundle import (
    AUTH_FORMAT,
    FORMAT as TRUST_FORMAT,
    REVOCATION_FORMAT,
    TIMESTAMP_FORMAT,
    EvidenceError,
    authorization_message,
    cose_key_thumbprint,
    evaluate as evaluate_trust,
    load_json as load_trust_json,
    parse_authorization,
    parse_revocations,
    parse_timestamp,
    revocation_message,
    timestamp_message,
    validate_manifest,
)


PUBLIC_KEY = bytes(1_952)
KEY_ID = cose_key_thumbprint(PUBLIC_KEY)
SIGNATURE = bytes(3_309)
ANCHOR = PUBLIC_KEY


def fixture_manifest() -> bytes:
    manifest = bytearray(140)
    manifest[:16] = b"PARITY_MANIFEST1"
    manifest[16:48] = bytes.fromhex("11" * 32)
    manifest[48:50] = (1).to_bytes(2, "big")
    manifest[50:58] = (10).to_bytes(8, "big")
    manifest[90:92] = (1).to_bytes(2, "big")
    manifest[92:94] = (10).to_bytes(2, "big")
    manifest[94:96] = (4).to_bytes(2, "big")
    manifest[96:100] = (4_140).to_bytes(4, "big")
    manifest[100:108] = (1).to_bytes(8, "big")
    return bytes(manifest)


def fixture_envelope(key_id: bytes = KEY_ID) -> bytes:
    envelope = bytearray(3_408)
    envelope[:4] = bytes.fromhex("d284585a")
    envelope[4:11] = bytes.fromhex("a3013830037830")
    envelope[11:59] = b"application/vnd.project-parity.rr001-manifest-v1"
    envelope[59:62] = bytes.fromhex("045820")
    envelope[62:94] = key_id
    envelope[94:99] = bytes.fromhex("a0f6590ced")
    envelope[99:] = SIGNATURE
    return bytes(envelope)


def trust_fixture(*, scope_id: int = 1, revoked_at: int | None = None,
                  covered_from: int = 50, covered_through: int = 500,
                  signing_time: int = 200) -> tuple[bytes, bytes, dict, dict, dict]:
    manifest = fixture_manifest()
    envelope = fixture_envelope()
    auth = parse_authorization({
        "format": AUTH_FORMAT,
        "issuer_key_id": KEY_ID.hex(),
        "signer_public_key": PUBLIC_KEY.hex(),
        "signer_key_id": KEY_ID.hex(),
        "signer_id": "22" * 32,
        "scope_id": scope_id,
        "not_before": 100,
        "not_after": 300,
        "signature": SIGNATURE.hex(),
    })
    revocation_entries = [] if revoked_at is None else [{"key_id": KEY_ID.hex(), "effective_at": revoked_at}]
    revocations = parse_revocations({
        "format": REVOCATION_FORMAT,
        "issuer_key_id": KEY_ID.hex(),
        "complete": True,
        "covered_from": covered_from,
        "covered_through": covered_through,
        "revocations": revocation_entries,
        "signature": SIGNATURE.hex(),
    })
    timestamp = parse_timestamp({
        "format": TIMESTAMP_FORMAT,
        "authority_key_id": KEY_ID.hex(),
        "manifest_sha256": hashlib.sha256(manifest).hexdigest(),
        "envelope_sha256": hashlib.sha256(envelope).hexdigest(),
        "signing_time": signing_time,
        "signature": SIGNATURE.hex(),
    })
    return manifest, envelope, auth, revocations, timestamp


class TrustEvidenceTests(unittest.TestCase):
    def test_exact_file_reader_rejects_short_and_oversized_files(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "binary"
            for payload in (b"abc", b"abcde"):
                path.write_bytes(payload)
                with self.subTest(length=len(payload)), self.assertRaises(EvidenceError):
                    read_exact(path, 4, "test binary")

    def test_raw_verifier_distinguishes_invalid_signature_from_operational_error(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            verifier = root / "verifier"
            verifier.write_text(
                "#!/bin/sh\ncase \"$(cat \"$4\")\" in\n"
                "  invalid) exit 1 ;;\n  operational) echo verifier-error >&2; exit 2 ;;\n"
                "  *) exit 0 ;;\nesac\n",
                encoding="utf-8",
            )
            verifier.chmod(0o755)
            check = _raw_verifier(verifier)
            self.assertFalse(check(b"k", b"m", b"", b"invalid"))
            self.assertTrue(check(b"k", b"m", b"", b"valid"))
            with self.assertRaisesRegex(EvidenceError, "operational/input failure"):
                check(b"k", b"m", b"", b"operational")

    def test_domain_separated_signed_messages_match_exact_encodings(self) -> None:
        manifest, envelope, authorization, revocations, timestamp = trust_fixture()
        self.assertEqual(
            authorization_message(authorization),
            b"RR001-AUTH-MESSAGE-V1\x00" + authorization["issuer_key_id"]
            + authorization["signer_public_key"] + authorization["signer_key_id"]
            + authorization["signer_id"] + authorization["scope_id"].to_bytes(4, "big")
            + authorization["not_before"].to_bytes(8, "big")
            + authorization["not_after"].to_bytes(8, "big"),
        )
        self.assertEqual(
            revocation_message(revocations),
            b"RR001-REVOCATION-MESSAGE-V1\x00" + revocations["issuer_key_id"]
            + b"\x01" + revocations["covered_from"].to_bytes(8, "big")
            + revocations["covered_through"].to_bytes(8, "big") + b"\x00\x00",
        )
        self.assertEqual(
            timestamp_message(timestamp),
            b"RR001-TIMESTAMP-MESSAGE-V1\x00" + timestamp["authority_key_id"]
            + hashlib.sha256(manifest).digest() + hashlib.sha256(envelope).digest()
            + timestamp["signing_time"].to_bytes(8, "big"),
        )
        unknown_time = parse_revocations({
            "format": REVOCATION_FORMAT, "issuer_key_id": KEY_ID.hex(), "complete": True,
            "covered_from": 50, "covered_through": 500,
            "revocations": [{"key_id": KEY_ID.hex(), "effective_at": None}],
            "signature": SIGNATURE.hex(),
        })
        self.assertTrue(revocation_message(unknown_time).endswith(KEY_ID + bytes([255]) * 8))

    def test_manifest_requires_every_fixed_profile_field_and_valid_counts(self) -> None:
        manifest = fixture_manifest()
        self.assertEqual(validate_manifest(manifest), manifest[16:48])
        for offset, value, error in (
            (90, b"\x00\x02", "profile"),
            (92, b"\x00\x09", "parameters"),
            (96, b"\x00\x00\x10\x2b", "parameters"),
            (100, b"\x00\x00\x00\x00\x00\x00\x00\x02", "stripe_count"),
            (50, bytes(8), "total_leaves"),
        ):
            malformed = bytearray(manifest)
            size = len(value)
            malformed[offset:offset + size] = value
            with self.subTest(offset=offset), self.assertRaisesRegex(EvidenceError, error):
                validate_manifest(bytes(malformed))

    def test_json_loaders_reject_duplicate_members_and_nonfinite_values(self) -> None:
        for loader in (load_trust_json, load_checkpoint_json):
            for content in (b'{"x":1,"x":2}', b'{"x":NaN}'):
                with tempfile.TemporaryDirectory() as directory:
                    path = Path(directory) / "input.json"
                    path.write_bytes(content)
                    with self.subTest(loader=loader.__module__, content=content):
                        with self.assertRaises(EvidenceError):
                            loader(path)

    def test_complete_anchor_backed_evidence_evaluates_at_attested_time(self) -> None:
        manifest, envelope, auth, revocations, timestamp = trust_fixture()
        report = evaluate_trust(manifest, envelope, auth, revocations, timestamp,
                                ANCHOR, ANCHOR, ANCHOR, lambda *_: True)
        self.assertEqual(report["signature_math"], "valid")
        self.assertEqual(report["signer_id_binding_to_anchor"], "valid")
        self.assertEqual(report["authorization_scope_at_attested_time"], "valid")
        self.assertEqual(report["key_validity_at_attested_time"], "valid")
        self.assertEqual(report["revocation_status_at_attested_time"], "valid")
        self.assertEqual(report["trusted_time_attestation"], "valid")
        self.assertEqual(report["authorized_signer_at_attested_time"], "valid")
        self.assertEqual(report["freshness"], "unknown")

    def test_revocation_effective_before_signature_is_invalid(self) -> None:
        manifest, envelope, auth, revocations, timestamp = trust_fixture(revoked_at=190)
        report = evaluate_trust(manifest, envelope, auth, revocations, timestamp,
                                ANCHOR, ANCHOR, ANCHOR, lambda *_: True)
        self.assertEqual(report["revocation_status_at_attested_time"], "invalid")
        self.assertEqual(report["authorized_signer_at_attested_time"], "invalid")

    def test_validity_and_revocation_coverage_endpoints_are_inclusive(self) -> None:
        manifest, envelope, auth, revocations, timestamp = trust_fixture(
            covered_from=200, covered_through=200, signing_time=200)
        auth["not_before"] = 200
        auth["not_after"] = 200
        report = evaluate_trust(manifest, envelope, auth, revocations, timestamp,
                                ANCHOR, ANCHOR, ANCHOR, lambda *_: True)
        self.assertEqual(report["key_validity_at_attested_time"], "valid")
        self.assertEqual(report["revocation_status_at_attested_time"], "valid")

        manifest, envelope, auth, revocations, timestamp = trust_fixture(
            covered_from=200, covered_through=200, signing_time=200, revoked_at=200)
        auth["not_before"] = 200
        auth["not_after"] = 200
        report = evaluate_trust(manifest, envelope, auth, revocations, timestamp,
                                ANCHOR, ANCHOR, ANCHOR, lambda *_: True)
        self.assertEqual(report["revocation_status_at_attested_time"], "invalid")

    def test_unknown_compromise_time_remains_unknown(self) -> None:
        manifest, envelope, auth, revocations, timestamp = trust_fixture(revoked_at=None)
        revocations["revocations"] = [(KEY_ID, None)]
        report = evaluate_trust(manifest, envelope, auth, revocations, timestamp,
                                ANCHOR, ANCHOR, ANCHOR, lambda *_: True)
        self.assertEqual(report["revocation_status_at_attested_time"], "unknown")
        self.assertEqual(report["authorized_signer_at_attested_time"], "unknown")

    def test_missing_status_coverage_keeps_revocation_unknown(self) -> None:
        manifest, envelope, auth, revocations, timestamp = trust_fixture(covered_through=199)
        report = evaluate_trust(manifest, envelope, auth, revocations, timestamp,
                                ANCHOR, ANCHOR, ANCHOR, lambda *_: True)
        self.assertEqual(report["revocation_status_at_attested_time"], "unknown")
        self.assertEqual(report["authorized_signer_at_attested_time"], "unknown")

    def test_bad_scope_or_timestamp_digest_does_not_authorize(self) -> None:
        manifest, envelope, auth, revocations, timestamp = trust_fixture(scope_id=2)
        report = evaluate_trust(manifest, envelope, auth, revocations, timestamp,
                                ANCHOR, ANCHOR, ANCHOR, lambda *_: True)
        self.assertEqual(report["authorization_scope_at_attested_time"], "invalid")
        self.assertEqual(report["authorized_signer_at_attested_time"], "invalid")
        manifest, envelope, auth, revocations, timestamp = trust_fixture()
        timestamp["manifest_sha256"] = bytes(32)
        report = evaluate_trust(manifest, envelope, auth, revocations, timestamp,
                                ANCHOR, ANCHOR, ANCHOR, lambda *_: True)
        self.assertEqual(report["trusted_time_attestation"], "invalid")
        self.assertEqual(report["key_validity_at_attested_time"], "unknown")

    def test_untrusted_authority_is_unknown_and_bad_signature_is_invalid(self) -> None:
        manifest, envelope, auth, revocations, timestamp = trust_fixture()
        wrong_anchor = bytes([1]) * 1_952
        report = evaluate_trust(manifest, envelope, auth, revocations, timestamp,
                                wrong_anchor, ANCHOR, ANCHOR, lambda *_: True)
        self.assertEqual(report["signer_id_binding_to_anchor"], "unknown")
        self.assertEqual(report["authorized_signer_at_attested_time"], "unknown")
        report = evaluate_trust(manifest, envelope, auth, revocations, timestamp,
                                ANCHOR, ANCHOR, ANCHOR, lambda *_: False)
        self.assertEqual(report["signature_math"], "invalid")
        self.assertEqual(report["authorized_signer_at_attested_time"], "invalid")

    def test_rejects_bad_identifiers_and_unsorted_or_duplicate_revocations(self) -> None:
        with self.assertRaisesRegex(EvidenceError, "does not match"):
            parse_authorization({
                "format": AUTH_FORMAT, "issuer_key_id": KEY_ID.hex(),
                "signer_public_key": PUBLIC_KEY.hex(), "signer_key_id": "00" * 32,
                "signer_id": "22" * 32, "scope_id": 1, "not_before": 0,
                "not_after": 1, "signature": SIGNATURE.hex(),
            })
        base = {
            "format": REVOCATION_FORMAT, "issuer_key_id": KEY_ID.hex(), "complete": True,
            "covered_from": 0, "covered_through": 5, "signature": SIGNATURE.hex(),
        }
        base["revocations"] = [
            {"key_id": "22" * 32, "effective_at": 1},
            {"key_id": "22" * 32, "effective_at": 2},
        ]
        with self.assertRaisesRegex(EvidenceError, "unique and sorted"):
            parse_revocations(base)


class CheckpointTests(unittest.TestCase):
    def make_checkpoint(self, generation: int, manifest: bytes, previous: bytes,
                        archive_id: bytes | None = None) -> dict:
        return parse_checkpoint({
            "format": CHECKPOINT_FORMAT,
            "archive_id": (archive_id or manifest[16:48]).hex(),
            "generation": generation,
            "manifest_sha256": hashlib.sha256(manifest).hexdigest(),
            "previous_checkpoint_sha256": previous.hex(),
            "signature": SIGNATURE.hex(),
        }, "test")

    def test_accepts_exact_accepted_head(self) -> None:
        manifest = fixture_manifest()
        accepted = self.make_checkpoint(1, manifest, ZERO_DIGEST)
        report = evaluate_checkpoint(accepted, accepted, manifest, ANCHOR, lambda *_: True)
        self.assertEqual(report["decision"], "valid")
        self.assertEqual(report["freshness_relative_to_accepted_checkpoint"], "valid")
        self.assertEqual(report["equivocation"], "unknown")

    def test_checkpoint_body_has_exact_fixed_binary_layout(self) -> None:
        manifest = fixture_manifest()
        checkpoint = self.make_checkpoint(1, manifest, ZERO_DIGEST)
        body = checkpoint_body(checkpoint)
        expected = (b"RR001_CHECKPOINT" + (1).to_bytes(2, "big") + manifest[16:48]
                    + (1).to_bytes(8, "big") + hashlib.sha256(manifest).digest() + ZERO_DIGEST)
        self.assertEqual(len(body), 122)
        self.assertEqual(body, expected)

    def test_accepts_direct_successor_only_relative_to_pinned_head(self) -> None:
        manifest = fixture_manifest()
        accepted = self.make_checkpoint(1, manifest, ZERO_DIGEST)
        candidate = self.make_checkpoint(2, manifest, signed_checkpoint_digest(accepted))
        report = evaluate_checkpoint(candidate, accepted, manifest, ANCHOR, lambda *_: True)
        self.assertEqual(report["decision"], "valid")
        self.assertEqual(report["relation"], "direct_authenticated_successor")
        self.assertEqual(report["equivocation"], "unknown")

    def test_detects_rollback_and_same_generation_fork(self) -> None:
        manifest = fixture_manifest()
        old = self.make_checkpoint(1, manifest, ZERO_DIGEST)
        accepted = self.make_checkpoint(2, manifest, signed_checkpoint_digest(old))
        rollback = evaluate_checkpoint(old, accepted, manifest, ANCHOR, lambda *_: True)
        self.assertEqual(rollback["rollback_relative_to_accepted_checkpoint"], "invalid")
        fork = self.make_checkpoint(2, manifest, bytes.fromhex("33" * 32))
        report = evaluate_checkpoint(fork, accepted, manifest, ANCHOR, lambda *_: True)
        self.assertEqual(report["equivocation"], "invalid")
        self.assertEqual(report["decision"], "invalid")

    def test_missing_checkpoint_link_is_unknown_and_bad_signature_is_invalid(self) -> None:
        manifest = fixture_manifest()
        accepted = self.make_checkpoint(1, manifest, ZERO_DIGEST)
        missing_link = self.make_checkpoint(3, manifest, bytes.fromhex("44" * 32))
        report = evaluate_checkpoint(missing_link, accepted, manifest, ANCHOR, lambda *_: True)
        self.assertEqual(report["decision"], "unknown")
        self.assertEqual(report["freshness_relative_to_accepted_checkpoint"], "unknown")
        rejected = evaluate_checkpoint(accepted, accepted, manifest, ANCHOR, lambda *_: False)
        self.assertEqual(rejected["checkpoint_signature"], "invalid")
        self.assertEqual(rejected["decision"], "invalid")
        self.assertEqual(rejected["freshness_relative_to_accepted_checkpoint"], "unknown")
        self.assertIn("profile", rejected)
        self.assertIn("candidate_generation", rejected)
        self.assertIn("relation", rejected)

    def test_candidate_manifest_binding_is_separate_from_accepted_archive_binding(self) -> None:
        manifest = fixture_manifest()
        candidate = self.make_checkpoint(2, manifest, bytes.fromhex("55" * 32))
        accepted = self.make_checkpoint(1, manifest, ZERO_DIGEST, archive_id=bytes.fromhex("99" * 32))
        report = evaluate_checkpoint(candidate, accepted, manifest, ANCHOR, lambda *_: True)
        self.assertEqual(report["manifest_binding"], "valid")
        self.assertEqual(report["accepted_head_archive_binding"], "invalid")
        self.assertEqual(report["freshness_relative_to_accepted_checkpoint"], "unknown")
        self.assertEqual(report["decision"], "invalid")

    def test_candidate_and_accepted_signature_failures_are_reported_separately(self) -> None:
        manifest = fixture_manifest()
        accepted = self.make_checkpoint(1, manifest, ZERO_DIGEST)
        candidate = self.make_checkpoint(2, manifest, signed_checkpoint_digest(accepted))
        for rejected_body, expected_candidate, expected_accepted in (
            (checkpoint_body(candidate), "invalid", "valid"),
            (checkpoint_body(accepted), "valid", "invalid"),
        ):
            report = evaluate_checkpoint(
                candidate, accepted, manifest, ANCHOR,
                lambda _key, message, _context, _signature: message != rejected_body,
            )
            self.assertEqual(report["candidate_checkpoint_signature"], expected_candidate)
            self.assertEqual(report["accepted_head_signature"], expected_accepted)
            self.assertEqual(report["freshness_relative_to_accepted_checkpoint"], "unknown")
            self.assertEqual(report["decision"], "invalid")

    def test_genesis_and_strict_json_shape_are_enforced(self) -> None:
        manifest = fixture_manifest()
        with self.assertRaisesRegex(EvidenceError, "genesis checkpoint"):
            self.make_checkpoint(1, manifest, bytes.fromhex("01" * 32))
        with self.assertRaisesRegex(EvidenceError, "wrong members"):
            parse_checkpoint({"format": CHECKPOINT_FORMAT}, "candidate")


if __name__ == "__main__":
    unittest.main()
