"""Stage-A structural smoke test for RR-001 detached COSE_Sign.

This is parser/encoding coverage only. The one-byte signature is a placeholder,
not a valid signature and must never be used as a cryptographic test vector.
"""
from __future__ import annotations

import cbor2
from pycose.messages import SignMessage

BODY_PROTECTED = bytes.fromhex(
    "a1037830"
    "6170706c69636174696f6e2f766e642e"
    "706861726564692e72723030312d6d61"
    "6e69666573742d6865616465722e7631"
)
SIGNER_PROTECTED = bytes.fromhex("a2013830044401020304")
DETACHED_PAYLOAD = bytes(range(140))
PLACEHOLDER_SIGNATURE = b"\x00"


def encode_message(*, tag=98, payload=None, body_uhdr=None,
                   signer_uhdr=None, signatures=None):
    if signatures is None:
        signatures = [[SIGNER_PROTECTED, signer_uhdr or {}, PLACEHOLDER_SIGNATURE]]
    structure = [BODY_PROTECTED, body_uhdr or {}, payload, signatures]
    return cbor2.dumps(cbor2.CBORTag(tag, structure), canonical=True)


def decode(encoded: bytes) -> SignMessage:
    return SignMessage.decode(encoded, allow_unknown_attributes=True)


def require_profile(message: SignMessage, encoded: bytes) -> None:
    assert message.payload is None, "payload must be detached (CBOR null)"
    assert message.uhdr == {}, "body unprotected map must be empty"
    assert message.phdr_encoded == BODY_PROTECTED, "body protected bytes changed"
    assert len(message.signers) >= 1, "at least one signer is required"
    for signer in message.signers:
        assert signer.uhdr == {}, "signer unprotected map must be empty"
        assert signer.phdr_encoded == SIGNER_PROTECTED, "signer protected bytes changed"
    assert message.encode(tag=True) == encoded, (
        "PyCOSE round-trip changed the transmitted bytes; "
        "non-profile or non-deterministic encoding"
    )


def must_reject(label: str, encoded: bytes) -> None:
    try:
        message = decode(encoded)
        require_profile(message, encoded)
    except Exception:
        return
    raise AssertionError(f"negative structural case accepted: {label}")


def main() -> None:
    valid = encode_message()
    parsed = decode(valid)
    require_profile(parsed, valid)

    # The parser must not normalize away non-minimal outer CBOR encodings.
    nonminimal_tag = bytes.fromhex("d90062") + valid[2:]
    must_reject("non-minimal tag encoding", nonminimal_tag)

    # The detached payload slot must remain CBOR null.
    must_reject("embedded payload", encode_message(payload=DETACHED_PAYLOAD))

    # Unprotected header maps are prohibited by this candidate profile.
    must_reject("body unprotected header", encode_message(body_uhdr={100: b"x"}))
    must_reject("signer unprotected header", encode_message(signer_uhdr={100: b"x"}))

    # Empty signature arrays are structurally invalid for this profile.
    must_reject("empty signatures", encode_message(signatures=[]))

    # Wrong tag and trailing bytes must not be accepted as the same envelope.
    must_reject("wrong COSE tag", encode_message(tag=97))
    must_reject("trailing bytes", valid + b"\x00")

    print("PASS: PyCOSE detached COSE_Sign structural smoke tests")
    print("NOTE: placeholder signature was not cryptographically verified")


if __name__ == "__main__":
    main()
