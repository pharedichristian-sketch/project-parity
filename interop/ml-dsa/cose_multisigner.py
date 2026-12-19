#!/usr/bin/env python3
"""Two-signer detached COSE_Sign fixture; test-only, not production policy."""
import hashlib
import pathlib
import sys

import cbor2

TAG = 98
SIG_LEN = 3309


def protected_for(public_der: bytes) -> tuple[bytes, bytes]:
    kid = hashlib.sha256(public_der).digest()[:8]
    protected = cbor2.dumps({1: -49, 4: kid}, canonical=True)
    return kid, protected


def sig_structure(body: bytes, signer: bytes, aad: bytes, payload: bytes) -> bytes:
    return cbor2.dumps(["Signature", body, signer, aad, payload], canonical=True)


def prepare(root: pathlib.Path) -> None:
    body = (root / "body-protected.bin").read_bytes()
    aad = (root / "external-aad.bin").read_bytes()
    payload = (root / "manifest-header.bin").read_bytes()
    entries = []
    for source_index in range(2):
        public = (root / f"public-{source_index}.der").read_bytes()
        kid, protected = protected_for(public)
        entries.append((kid, source_index, protected))
    entries.sort(key=lambda item: item[0])
    if entries[0][0] == entries[1][0]:
        raise SystemExit("duplicate signer kid")
    order = []
    for output_index, (kid, source_index, protected) in enumerate(entries):
        order.append(str(source_index))
        (root / f"signer-{output_index}-protected.bin").write_bytes(protected)
        (root / f"signer-{output_index}-sig-structure.bin").write_bytes(
            sig_structure(body, protected, aad, payload)
        )
    (root / "signer-order.txt").write_text("\n".join(order) + "\n", encoding="ascii")


def build(root: pathlib.Path) -> None:
    body = (root / "body-protected.bin").read_bytes()
    signatures = []
    kids = []
    for index in range(2):
        protected = (root / f"signer-{index}-protected.bin").read_bytes()
        signature = (root / f"signer-{index}-signature.bin").read_bytes()
        if len(signature) != SIG_LEN:
            raise SystemExit(f"signer {index}: invalid ML-DSA-65 signature length")
        decoded = cbor2.loads(protected)
        if not isinstance(decoded, dict) or set(decoded) != {1, 4}:
            raise SystemExit("invalid signer protected map")
        kid = decoded[4]
        if decoded[1] != -49 or not isinstance(kid, bytes) or len(kid) != 8:
            raise SystemExit("invalid signer algorithm or kid")
        if cbor2.dumps(decoded, canonical=True) != protected:
            raise SystemExit("non-deterministic signer protected map")
        if kids and not kids[-1] < kid:
            raise SystemExit("signers must be uniquely sorted by unsigned kid bytes")
        kids.append(kid)
        signatures.append([protected, {}, signature])

    envelope = cbor2.dumps(cbor2.CBORTag(TAG, [body, {}, None, signatures]), canonical=True)
    (root / "two-signer-detached-cose-sign.cbor").write_bytes(envelope)
    validate(envelope, root)
    print(f"PASS: built two-signer detached COSE_Sign envelope ({len(envelope)} bytes)")


def validate(encoded: bytes, root: pathlib.Path) -> None:
    item = cbor2.loads(encoded)
    if not isinstance(item, cbor2.CBORTag) or item.tag != TAG:
        raise ValueError("wrong COSE tag")
    if cbor2.dumps(item, canonical=True) != encoded:
        raise ValueError("non-canonical envelope or trailing bytes")
    if not isinstance(item.value, list) or len(item.value) != 4:
        raise ValueError("wrong COSE_Sign array shape")
    body, unprotected, payload, signers = item.value
    if body != (root / "body-protected.bin").read_bytes() or unprotected != {} or payload is not None:
        raise ValueError("body headers or detached payload mismatch")
    if not isinstance(signers, list) or len(signers) != 2:
        raise ValueError("exactly two signatures required")
    kids = []
    for entry in signers:
        if not isinstance(entry, list) or len(entry) != 3:
            raise ValueError("invalid COSE_Signature shape")
        protected, signer_unprotected, signature = entry
        if signer_unprotected != {} or not isinstance(signature, bytes) or len(signature) != SIG_LEN:
            raise ValueError("invalid signer unprotected map or signature")
        fields = cbor2.loads(protected)
        if not isinstance(fields, dict) or set(fields) != {1, 4} or fields[1] != -49:
            raise ValueError("invalid protected fields")
        if not isinstance(fields[4], bytes) or len(fields[4]) != 8:
            raise ValueError("invalid kid")
        if cbor2.dumps(fields, canonical=True) != protected:
            raise ValueError("non-canonical protected map")
        kids.append(fields[4])
    if not kids[0] < kids[1]:
        raise ValueError("duplicate or unsorted signer kids")


def negative_tests(root: pathlib.Path) -> None:
    encoded = (root / "two-signer-detached-cose-sign.cbor").read_bytes()
    item = cbor2.loads(encoded)
    body, unprotected, payload, signers = item.value
    cases = []

    cases.append(("duplicate kid", cbor2.CBORTag(
        TAG, [body, unprotected, payload,
              [signers[0], [signers[1][0], {}, signers[1][2]]]]
    )))
    cases.append(("unsorted signers", cbor2.CBORTag(
        TAG, [body, unprotected, payload, list(reversed(signers))]
    )))
    cases.append(("embedded payload", cbor2.CBORTag(
        TAG, [body, unprotected, b"not detached", signers]
    )))
    cases.append(("non-empty signer unprotected", cbor2.CBORTag(
        TAG, [body, unprotected, payload,
              [[signers[0][0], {100: 1}, signers[0][2]], signers[1]]]
    )))
    cases.append(("one signature only", cbor2.CBORTag(
        TAG, [body, unprotected, payload, signers[:1]]
    )))

    for label, candidate in cases:
        try:
            validate(cbor2.dumps(candidate, canonical=True), root)
        except (ValueError, TypeError):
            continue
        raise SystemExit(f"negative two-signer envelope case was accepted: {label}")
    print(f"PASS: rejected {len(cases)} malformed two-signer envelope variants")


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit("usage: cose_multisigner.py prepare|build DIRECTORY")
    root = pathlib.Path(sys.argv[2])
    if sys.argv[1] == "prepare":
        prepare(root)
    elif sys.argv[1] == "build":
        build(root)
    else:
        raise SystemExit("expected prepare or build")


if __name__ == "__main__":
    main()
