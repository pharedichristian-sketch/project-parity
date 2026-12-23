from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from tools.verify_capsule import CapsuleVerificationError, verify_capsule


PQC = {
    "signature_profile": "RR001-COSE-MLDSA65-1",
    "algorithm": "ML-DSA-65",
    "standard": "NIST FIPS 204 / RFC 9964",
    "implementation": "vendored RustCrypto ml-dsa 0.1.3",
    "status": "reference verification only; unaudited and not production assurance",
    "key_generation_included": False,
    "private_key_custody_included": False,
}


def write_capsule(root: Path, files: dict[str, bytes]) -> None:
    entries = []
    for name, payload in sorted(files.items()):
        destination = root.joinpath(*name.split("/"))
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(payload)
        entries.append({"path": name, "sha256": hashlib.sha256(payload).hexdigest(), "bytes": len(payload)})
    manifest = {
        "format": "RR-001-RECOVERY-CAPSULE-V1",
        "purpose": "test capsule",
        "requires_network": False,
        "requires_cloud_api": False,
        "pqc": PQC,
        "files": entries,
    }
    manifest_bytes = (json.dumps(manifest, indent=2) + "\n").encode()
    (root / "CAPSULE-MANIFEST.json").write_bytes(manifest_bytes)
    (root / "CAPSULE-MANIFEST.sha256").write_text(
        f"{hashlib.sha256(manifest_bytes).hexdigest()}  CAPSULE-MANIFEST.json\n", encoding="utf-8"
    )


def rewrite_manifest(root: Path, manifest_bytes: bytes) -> None:
    (root / "CAPSULE-MANIFEST.json").write_bytes(manifest_bytes)
    (root / "CAPSULE-MANIFEST.sha256").write_text(
        f"{hashlib.sha256(manifest_bytes).hexdigest()}  CAPSULE-MANIFEST.json\n", encoding="utf-8"
    )


class CapsuleVerifierTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="rr001-capsule-test-")
        self.root = Path(self.temporary.name) / "capsule"
        self.root.mkdir()
        write_capsule(self.root, {"README.txt": b"capsule test payload\n"})

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_accepts_exact_inventory(self) -> None:
        self.assertEqual(verify_capsule(self.root), 1)

    def test_rejects_unlisted_extra_file(self) -> None:
        (self.root / "extra.txt").write_text("not inventoried", encoding="utf-8")
        with self.assertRaisesRegex(CapsuleVerificationError, "unlisted capsule file"):
            verify_capsule(self.root)

    def test_rejects_symlink(self) -> None:
        target = self.root / "README.txt"
        (self.root / "alias.txt").symlink_to(target)
        with self.assertRaisesRegex(CapsuleVerificationError, "symlink"):
            verify_capsule(self.root)

    def test_rejects_traversal_inventory_path(self) -> None:
        manifest = json.loads((self.root / "CAPSULE-MANIFEST.json").read_text(encoding="utf-8"))
        manifest["files"][0]["path"] = "../outside.txt"
        rewrite_manifest(self.root, (json.dumps(manifest, indent=2) + "\n").encode())
        with self.assertRaisesRegex(CapsuleVerificationError, "non-canonical|absolute"):
            verify_capsule(self.root)

    def test_rejects_malformed_manifest_even_with_matching_sidecar(self) -> None:
        rewrite_manifest(self.root, b"{ definitely not JSON\n")
        with self.assertRaisesRegex(CapsuleVerificationError, "malformed JSON"):
            verify_capsule(self.root)

    def test_rejects_duplicate_manifest_keys(self) -> None:
        rewrite_manifest(self.root, b'{"format":"x","format":"y"}\n')
        with self.assertRaisesRegex(CapsuleVerificationError, "duplicate JSON"):
            verify_capsule(self.root)

    def test_rejects_bad_file_size_and_boolean_byte_count(self) -> None:
        manifest = json.loads((self.root / "CAPSULE-MANIFEST.json").read_text(encoding="utf-8"))
        manifest["files"][0]["bytes"] = True
        rewrite_manifest(self.root, (json.dumps(manifest, indent=2) + "\n").encode())
        with self.assertRaisesRegex(CapsuleVerificationError, "byte count"):
            verify_capsule(self.root)


if __name__ == "__main__":
    unittest.main()
