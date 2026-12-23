#!/usr/bin/env python3
"""Cross-check pinned ML-DSA-65 verification vectors with PyCA cryptography.

This tool is a CI-only independent-provider check. It is not part of the
runtime recovery path and does not make a production assurance claim.
"""

from __future__ import annotations

import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / "vectors" / "upstream"


def verify(public_key: bytes, message: bytes, context: bytes, signature: bytes) -> bool:
    try:
        key = MLDSA65PublicKey.from_public_bytes(public_key)
        key.verify(signature, message, context)
        return True
    except (InvalidSignature, ValueError, UnsupportedAlgorithm):
        return False


def check_acvp() -> tuple[int, int]:
    prompt = json.loads((VECTORS / "acvp-mldsa-sigver-fips204-prompt.json").read_text())
    expected = json.loads((VECTORS / "acvp-mldsa-sigver-fips204-expectedResults.json").read_text())
    expected_groups = {group["tgId"]: group for group in expected["testGroups"]}
    tested = accepted = 0
    for group in prompt["testGroups"]:
        if (
            group.get("parameterSet") != "ML-DSA-65"
            or group.get("signatureInterface") != "external"
            or group.get("preHash") != "pure"
        ):
            continue
        result_group = expected_groups[group["tgId"]]
        if len(group["tests"]) != len(result_group["tests"]):
            raise AssertionError(f"ACVP group {group['tgId']} test-count mismatch")
        for test, result in zip(group["tests"], result_group["tests"]):
            if test["tcId"] != result["tcId"]:
                raise AssertionError(f"ACVP group {group['tgId']} test-id mismatch")
            actual = verify(
                bytes.fromhex(test["pk"]),
                bytes.fromhex(test["message"]),
                bytes.fromhex(test["context"]),
                bytes.fromhex(test["signature"]),
            )
            if actual is not result["testPassed"]:
                raise AssertionError(
                    f"PyCA disagrees with ACVP expected result at group {group['tgId']} tcId {test['tcId']}"
                )
            tested += 1
            accepted += int(actual)
    if tested != 15:
        raise AssertionError(f"expected 15 pure/external ML-DSA-65 ACVP tests, found {tested}")
    return tested, accepted


def check_wycheproof() -> tuple[int, int]:
    corpus = json.loads((VECTORS / "wycheproof-mldsa-65-verify.json").read_text())
    tested = accepted = 0
    for group_index, group in enumerate(corpus["testGroups"]):
        public_key = bytes.fromhex(group["publicKey"])
        for test in group["tests"]:
            context = bytes.fromhex(test.get("ctx", ""))
            actual = verify(
                public_key,
                bytes.fromhex(test["msg"]),
                context,
                bytes.fromhex(test["sig"]),
            )
            expected = test["result"] == "valid"
            if actual is not expected:
                raise AssertionError(
                    f"PyCA disagrees with Wycheproof at group {group_index} tcId {test['tcId']}"
                )
            tested += 1
            accepted += int(actual)
    if tested != corpus["numberOfTests"] or tested != 210:
        raise AssertionError(f"unexpected Wycheproof test count: {tested}")
    return tested, accepted


def main() -> None:
    import cryptography

    acvp_count, acvp_valid = check_acvp()
    wycheproof_count, wycheproof_valid = check_wycheproof()
    print(f"PyCA cryptography {cryptography.__version__}: ACVP {acvp_count} cases ({acvp_valid} valid)")
    print(
        f"PyCA cryptography {cryptography.__version__}: Wycheproof "
        f"{wycheproof_count} cases ({wycheproof_valid} valid)"
    )


if __name__ == "__main__":
    main()
