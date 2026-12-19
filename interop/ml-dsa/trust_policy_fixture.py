#!/usr/bin/env python3
"""Independent deterministic-CBOR fixture for RR-001 trust-policy draft 0.1."""

import hashlib
import pathlib
import sys

import cbor2


DOMAIN_POLICY = b"PARITY_POLICY_V1"
assert len(DOMAIN_POLICY) == 16


def signer(fingerprint_byte: int, role: int) -> dict:
    fingerprint = bytes([fingerprint_byte]) * 32
    return {
        0: fingerprint,
        1: fingerprint[:16],
        2: [role],
        3: 1_760_000_000,
        4: None,
    }


def fixture() -> dict:
    return {
        0: "RR-001-TRUST-POLICY",
        1: 1,
        2: bytes([0x44]) * 32,
        3: 1,
        4: None,
        5: 1_760_000_000,
        6: 1_760_000_000,
        7: None,
        8: bytes([0x11]) * 32,
        9: [-49],
        10: 2,
        11: [signer(0x22, 1), signer(0x33, 2)],
        12: [1, 2],
        13: 1,
        14: 1,
    }


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: trust_policy_fixture.py DIRECTORY")
    directory = pathlib.Path(sys.argv[1])
    directory.mkdir(parents=True, exist_ok=True)

    body = cbor2.dumps(fixture(), canonical=True)
    decoded = cbor2.loads(body)
    if decoded != fixture():
        raise SystemExit("Python CBOR fixture did not round-trip")
    digest = hashlib.sha256(DOMAIN_POLICY + body).digest()

    (directory / "python-policy-body.bin").write_bytes(body)
    (directory / "python-policy-digest.bin").write_bytes(digest)
    print(f"Python canonical policy body: {len(body)} bytes")
    print(f"Policy digest: {digest.hex()}")


if __name__ == "__main__":
    main()
