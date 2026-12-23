#!/usr/bin/env python3
"""Build a self-contained, offline RR-001 recovery capsule.

The capsule is a gzip-compressed tar archive containing the kernel source,
normative specifications, frozen vectors, independent reference code, pinned
Rust metadata, vendored Rust dependencies, an offline build script and a
cryptographic inventory of every included file.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import shutil
import stat
import subprocess
import tarfile
import tempfile
from pathlib import Path

REQUIRED_PATHS = (
    "Cargo.toml",
    "Cargo.lock",
    "README.md",
    "SECURITY.md",
    "CHANGELOG.md",
    "rust-toolchain.toml",
    "spec",
    "src",
    "examples",
    "tests",
    "reports/tier1-fixture-final/expected.rr001",
    "reports/tier1-fixture-final/fixture-public-key.bin",
    "reports/tier1-fixture-final/manifest.sig",
    "reports/tier1-fixture-final/shards-complete",
    "reports/tier1-fixture-final/shards-conflicting",
    "reports/tier1-fixture-final/shards-damaged",
    "samples/project-parity-specs",
    "tools/__init__.py",
    "tools/rr001_reference.py",
    "tools/build_sample_archive.py",
    "tools/extract_sample_documents.py",
    "tools/build_capsule.py",
    "tools/verify_capsule.py",
    "tools/extract_capsule.py",
    "tools/verify_mldsa_vectors_pyca.py",
    "tools/requirements-crypto-tests.txt",
    "tools/evaluate_trust_bundle.py",
    "tools/evaluate_checkpoint.py",
    "tools/tier1_resurrection.py",
    "tools/run_tier1_trial.sh",
    "vectors",
)

OFFLINE_BUILD = """#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$ROOT"

cargo test --offline --locked --all-targets
cargo fmt --all -- --check
cargo clippy --offline --locked --all-targets -- -D warnings
cargo build --offline --locked --release --bin rr001-verify --bin rr001-recover --bin rr001-mldsa-verify
python3 -m unittest discover -s tests -v
printf '%s\\n' 'RR-001 capsule build and verification succeeded.'
"""


class UnsafeCapsuleInput(ValueError):
    """Raised when a source tree contains a symlink or special filesystem entry."""


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def assert_safe_tree(path: Path) -> None:
    try:
        mode = path.lstat().st_mode
    except OSError as error:
        raise UnsafeCapsuleInput(f"cannot inspect capsule input {path}: {error}") from error
    if stat.S_ISLNK(mode):
        raise UnsafeCapsuleInput(f"symlink is not allowed in capsule input: {path}")
    if stat.S_ISREG(mode):
        return
    if not stat.S_ISDIR(mode):
        raise UnsafeCapsuleInput(f"special filesystem entry is not allowed in capsule input: {path}")
    try:
        with os.scandir(path) as entries:
            children = sorted((Path(entry.path) for entry in entries), key=lambda item: item.name)
    except OSError as error:
        raise UnsafeCapsuleInput(f"cannot inspect capsule input directory {path}: {error}") from error
    for child in children:
        assert_safe_tree(child)


def copy_required(root: Path, stage: Path) -> None:
    for relative in REQUIRED_PATHS:
        source = root / relative
        try:
            source.lstat()
        except OSError as error:
            raise UnsafeCapsuleInput(f"required capsule input is missing: {relative}") from error
        assert_safe_tree(source)
        destination = stage / relative
        if source.is_dir():
            shutil.copytree(
                source,
                destination,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
            )
        else:
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, destination)


def vendor_dependencies(root: Path, stage: Path) -> None:
    vendor = stage / "vendor"
    subprocess.run(["cargo", "vendor", "--locked", str(vendor)], cwd=root, check=True)
    cargo_config = stage / ".cargo" / "config.toml"
    cargo_config.parent.mkdir(parents=True, exist_ok=True)
    cargo_config.write_text(
        "[source.crates-io]\nreplace-with = 'vendored-sources'\n\n"
        "[source.vendored-sources]\ndirectory = 'vendor'\n",
        encoding="utf-8",
    )


def write_inventory(stage: Path) -> None:
    files = []
    for path in sorted(path for path in stage.rglob("*") if path.is_file()):
        relative = path.relative_to(stage).as_posix()
        if relative in {"CAPSULE-MANIFEST.json", "CAPSULE-MANIFEST.sha256"}:
            continue
        files.append({"path": relative, "sha256": sha256(path), "bytes": path.stat().st_size})
    manifest = {
        "format": "RR-001-RECOVERY-CAPSULE-V1",
        "purpose": "offline kernel rebuild, archive verification and shard recovery",
        "requires_network": False,
        "requires_cloud_api": False,
        "pqc": {
            "signature_profile": "RR001-COSE-MLDSA65-1",
            "algorithm": "ML-DSA-65",
            "standard": "NIST FIPS 204 / RFC 9964",
            "implementation": "vendored RustCrypto ml-dsa 0.1.3",
            "status": "reference verification only; unaudited and not production assurance",
            "key_generation_included": False,
            "private_key_custody_included": False,
        },
        "files": files,
    }
    manifest_path = stage / "CAPSULE-MANIFEST.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (stage / "CAPSULE-MANIFEST.sha256").write_text(
        f"{sha256(manifest_path)}  CAPSULE-MANIFEST.json\n", encoding="utf-8"
    )


def reproducible_tar(stage: Path, output: Path) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("wb") as raw_output:
        with gzip.GzipFile(
            filename="", mode="wb", compresslevel=9, fileobj=raw_output, mtime=0
        ) as compressed_output:
            with tarfile.open(fileobj=compressed_output, mode="w") as archive:
                for path in sorted(stage.rglob("*")):
                    relative = path.relative_to(stage).as_posix()
                    info = archive.gettarinfo(str(path), arcname=relative)
                    info.mtime = 0
                    info.uid = 0
                    info.gid = 0
                    info.uname = "root"
                    info.gname = "root"
                    if path.is_file():
                        with path.open("rb") as handle:
                            archive.addfile(info, handle)
                    else:
                        archive.addfile(info)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("dist/rr001-recovery-capsule.tar.gz"))
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    output = (root / args.output).resolve() if not args.output.is_absolute() else args.output
    with tempfile.TemporaryDirectory(prefix="rr001-capsule-") as temporary:
        stage = Path(temporary) / "capsule"
        stage.mkdir()
        try:
            copy_required(root, stage)
            vendor_dependencies(root, stage)
        except (UnsafeCapsuleInput, subprocess.CalledProcessError) as error:
            raise SystemExit(str(error)) from error
        build_script = stage / "BUILD-OFFLINE.sh"
        build_script.write_text(OFFLINE_BUILD, encoding="utf-8")
        build_script.chmod(0o755)
        assert_safe_tree(stage)
        write_inventory(stage)
        reproducible_tar(stage, output)
    print(f"wrote {output}")
    print(f"sha256 {sha256(output)}")


if __name__ == "__main__":
    main()
