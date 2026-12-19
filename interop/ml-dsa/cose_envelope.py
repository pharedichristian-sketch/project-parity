#!/usr/bin/env python3
"""Test-only tagged COSE_Sign envelope fixture and strict profile checks.

This is a structural CBOR test harness, not the production RR-001 parser.
"""
import hashlib
import pathlib
import sys

import cbor2

TAG_COSE_SIGN = 98
ML_DSA_65_SIGNATURE_BYTES = 3309


def reject(label: str, encoded: bytes, directory: pathlib.Path) -> None:
    try:
        validate(encoded, directory)
    except (ValueError, TypeError, cbor2.CBORDecodeError):
        return
    raise SystemExit(f"negative envelope case was accepted: {label}")


def validate(encoded: bytes, directory: pathlib.Path) -> None:
    try:
        item = cbor2.loads(encoded)
    except Exception as error:
        raise ValueError("invalid CBOR") from error

    if not isinstance(item, cbor2.CBORTag) or item.tag != TAG_COSE_SIGN:
        raise ValueError("expected COSE_Sign tag 98")
    value = item.value
    if not isinstance(value, list) or len(value) != 4:
        raise ValueError("expected four-element COSE_Sign array")

    body_protected, body_unprotected, payload, signatures = value
    if not isinstance(body_protected, bytes):
        raise ValueError("body protected must be a bstr")
    if body_protected != (directory / "body-protected.bin").read_bytes():
        raise ValueError("unexpected body protected bytes")
    if body_unprotected != {}:
        raise ValueError("body unprotected map must be empty")
    if payload is not None:
        raise ValueError("detached payload must be CBOR null")
    if not isinstance(signatures, list) or len(signatures) != 1:
        raise ValueError("this fixture requires exactly one signature")

    signature_entry = signatures[0]
    if not isinstance(signature_entry, list) or len(signature_entry) != 3:
        raise ValueError("COSE_Signature must be a three-element array")
    signer_protected, signer_unprotected, signature = signature_entry
    if not isinstance(signer_protected, bytes):
        raise ValueError("signer protected must be a bstr")
    if signer_unprotected != {}:
        raise ValueError("signer unprotected map must be empty")
    if not isinstance(signature, bytes) or len(signature) != ML_DSA_65_SIGNATURE_BYTES:
        raise ValueError("invalid ML-DSA-65 signature length")

    try:
        protected_map = cbor2.loads(signer_protected)
    except Exception as error:
        raise ValueError("invalid signer protected map") from error
    if not isinstance(protected_map, dict) or set(protected_map) != {1, 4}:
        raise ValueError("signer protected map must contain exactly alg and kid")
    if protected_map[1] != -49 or not isinstance(protected_map[4], bytes) or len(protected_map[4]) != 8:
        raise ValueError("invalid algorithm or kid")
    if cbor2.dumps(protected_map, canonical=True) != signer_protected:
        raise ValueError("signer protected map is not deterministic CBOR")

    public_der = (directory / "openssl-public.der").read_bytes()
    expected_kid = hashlib.sha256(public_der).digest()[:8]
    if protected_map[4] != expected_kid:
        raise ValueError("kid does not identify the fixture public key")

    if cbor2.dumps(item, canonical=True) != encoded:
        raise ValueError("outer envelope is not canonical CBOR or has trailing bytes")

    external_aad = (directory / "external-aad.bin").read_bytes()
    detached_payload = (directory / "manifest-header.bin").read_bytes()
    reconstructed = cbor2.dumps(
        ["Signature", body_protected, signer_protected, external_aad, detached_payload],
        canonical=True,
    )
    expected_structure = (directory / "python-sig-structure.bin").read_bytes()
    if reconstructed != expected_structure:
        raise ValueError("envelope fields do not reconstruct the signed Sig_structure")


def build_and_test(directory: pathlib.Path, signature_path: pathlib.Path, output_path: pathlib.Path) -> None:
    body_protected = (directory / "body-protected.bin").read_bytes()
    signer_protected = (directory / "signer-protected.bin").read_bytes()
    signature = signature_path.read_bytes()

    envelope = cbor2.CBORTag(
        TAG_COSE_SIGN,
        [body_protected, {}, None, [[signer_protected, {}, signature]]],
    )
    encoded = cbor2.dumps(envelope, canonical=True)
    validate(encoded, directory)
    output_path.write_bytes(encoded)

    # Mutate a fully signed, valid envelope to exercise strict structural rejection.
    original = cbor2.loads(encoded)
    body, body_unprotected, detached, signatures = original.value
    signer, signer_unprotected, sig = signatures[0]

    cases = [
        ("wrong tag", cbor2.CBORTag(99, original.value)),
        ("wrong outer array length", cbor2.CBORTag(TAG_COSE_SIGN, original.value[:3])),
        ("embedded payload", cbor2.CBORTag(TAG_COSE_SIGN, [body, {}, b"embedded", signatures])),
        ("non-empty body unprotected map", cbor2.CBORTag(TAG_COSE_SIGN, [body, {100: b"x"}, None, signatures])),
        ("non-empty signer unprotected map", cbor2.CBORTag(TAG_COSE_SIGN, [body, {}, None, [[signer, {100: b"x"}, sig]]])),
        ("empty signatures", cbor2.CBORTag(TAG_COSE_SIGN, [body, {}, None, []])),
        ("malformed signature entry", cbor2.CBORTag(TAG_COSE_SIGN, [body, {}, None, [[signer, sig]]])),
    ]
    for label, candidate in cases:
        reject(label, cbor2.dumps(candidate, canonical=True), directory)

    reject("trailing bytes", encoded + b"\x00", directory)

    # Same protected map semantics, deliberately non-canonical key order.
    protected_map = cbor2.loads(signer)
    noncanonical_signer = cbor2.dumps({4: protected_map[4], 1: protected_map[1]}, canonical=False)
    reject(
        "non-deterministic signer protected map",
        cbor2.dumps(cbor2.CBORTag(TAG_COSE_SIGN, [body, {}, None, [[noncanonical_signer, {}, sig]]]), canonical=True),
        directory,
    )

    print(f"PASS: constructed and validated detached tagged COSE_Sign envelope ({len(encoded)} bytes)")
    print(f"PASS: rejected {len(cases) + 2} malformed or non-profile envelope variants")


def main() -> None:
    if len(sys.argv) != 4:
        raise SystemExit("usage: cose_envelope.py DIRECTORY SIGNATURE OUTPUT")
    build_and_test(pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3]))


if __name__ == "__main__":
    main()
