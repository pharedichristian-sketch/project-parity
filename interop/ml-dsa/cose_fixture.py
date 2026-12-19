#!/usr/bin/env python3
"""Independent deterministic-CBOR fixture builder for RR-001 COSE Sig_structure tests."""
import hashlib
import pathlib
import sys

import cbor2


def write_fixture(directory: pathlib.Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    body_protected = cbor2.dumps(
        {3: "application/vnd.pharedi.rr001-manifest-header.v1"},
        canonical=True,
    )
    expected_body = bytes.fromhex(
        "a1037830"
        "6170706c69636174696f6e2f766e642e"
        "706861726564692e72723030312d6d616e"
        "69666573742d6865616465722e7631"
    )
    if body_protected != expected_body:
        raise SystemExit("Python CBOR body-protected encoding differs from fixed profile bytes")

    external_aad = b"PHAREDI-RR001-MANIFEST-HEADER-V1"
    if len(external_aad) != 32:
        raise SystemExit("external AAD must be exactly 32 bytes")

    manifest_header = b"".join(
        [
            b"PARITY_MAN_V1\0\0\0",
            bytes([0x11]) * 32,
            (1).to_bytes(2, "big"),
            (20).to_bytes(8, "big"),
            bytes([0x22]) * 32,
            (1).to_bytes(2, "big"),
            (10).to_bytes(2, "big"),
            (4).to_bytes(2, "big"),
            (4096).to_bytes(4, "big"),
            (2).to_bytes(8, "big"),
            bytes([0x33]) * 32,
        ]
    )
    if len(manifest_header) != 140:
        raise SystemExit(f"manifest header length is {len(manifest_header)}, expected 140")

    (directory / "body-protected.bin").write_bytes(body_protected)
    (directory / "external-aad.bin").write_bytes(external_aad)
    (directory / "manifest-header.bin").write_bytes(manifest_header)


def write_signer(public_key_path: pathlib.Path, directory: pathlib.Path) -> None:
    public_key_der = public_key_path.read_bytes()
    kid = hashlib.sha256(public_key_der).digest()[:8]
    signer_protected = cbor2.dumps({1: -49, 4: kid}, canonical=True)
    sig_structure = cbor2.dumps(
        [
            "Signature",
            (directory / "body-protected.bin").read_bytes(),
            signer_protected,
            (directory / "external-aad.bin").read_bytes(),
            (directory / "manifest-header.bin").read_bytes(),
        ],
        canonical=True,
    )
    (directory / "signer-protected.bin").write_bytes(signer_protected)
    (directory / "python-sig-structure.bin").write_bytes(sig_structure)


def main() -> None:
    if len(sys.argv) == 3 and sys.argv[1] == "init":
        write_fixture(pathlib.Path(sys.argv[2]))
    elif len(sys.argv) == 4 and sys.argv[1] == "signer":
        write_signer(pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3]))
    else:
        raise SystemExit("usage: cose_fixture.py init DIRECTORY | signer PUBLIC_KEY_DER DIRECTORY")


if __name__ == "__main__":
    main()
