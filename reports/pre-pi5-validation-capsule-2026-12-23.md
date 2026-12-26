# Pre-Raspberry Pi 5 capsule validation — 2026-12-23

The current PR capsule is checksum-valid, independently reproducible, safely extractable, and builds offline on the local AArch64 host. Two separate rebuilds produced the same bytes as the checked-in capsule. The full offline build and host Tier 1 runner exited successfully.

## Exact inputs and artifacts

- **Source commit:** `10ef3cedd19a4f82d7c2a7fac5b4cbf54eb17195`
- **Capsule:** `dist/rr001-recovery-capsule.tar.gz`
- **Capsule size:** 5,539,795 bytes
- **Capsule SHA-256:** `70e7f3cf8aaca3800aceaeb5c6118f457ffc3e010bade5f312e3359b3050f45f`
- **Sidecar:** `dist/rr001-recovery-capsule.tar.gz.sha256`; `sha256sum -c` returned `OK`.
- **Rebuild A and B:** each was 5,539,795 bytes and had the same SHA-256 as the checked-in capsule.
- **Safe extraction:** verified 1,600 inventory-listed files into a new directory.
- **Vendored dependencies:** 37 crate directories; the capsule’s Cargo source configuration points to `vendor/`.

The direct Rust dependencies are `sha2 = 0.10.9` and `ml-dsa = 0.1.3`; the development dependency is `serde_json = 1.0.157`. The locked transitive dependency sources are included in the capsule. No network or cloud API is required by the capsule build.

## Checks and outcomes

| Check | Command or evidence | Result |
|---|---|---|
| Checked-in digest | `sha256sum -c dist/rr001-recovery-capsule.tar.gz.sha256` | Pass; sidecar matched. |
| Independent reproducibility | `tools/build_capsule.py` produced rebuilds A and B in separate staging directories. | Pass; A, B and checked-in archive were byte-identical. |
| Safe extraction and inventory | `tools/extract_capsule.py` verified the caller-provided digest and capsule inventory. | Pass; 1,600 files extracted into a new destination. |
| Offline Rust tests | `cargo test --offline --locked --all-targets` | Pass; 67 library tests, two external ML-DSA vector tests, four CLI integration tests, plus zero-test binary/example targets. |
| Formatting and lint | `cargo fmt --all -- --check`; `cargo clippy --offline --locked --all-targets -- -D warnings` | Pass. |
| Release build | `cargo build --offline --locked --release --bin rr001-verify --bin rr001-recover --bin rr001-mldsa-verify` | Pass. |
| Python suite | `python3 -m unittest discover -s tests -v` | Pass; 53 tests. |
| Safe-extractor failure cases | Capsule test suite | Pass; rejected traversal, absolute, duplicate and colliding paths; links and special entries; oversized/truncated content; wrong expected digest; and malformed inventories. |
| Overwrite protection | Capsule and Tier 1 safety suites | Pass; existing destinations, sentinels, files and symlink targets remained untouched when extraction or work-directory creation was refused. |
| Host Tier 1 | `sh tools/run_tier1_trial.sh --work-dir /tmp/project-parity-validation-10ef3ce/tier1-work --output /tmp/project-parity-validation-10ef3ce/tier1-report.json` | Pass; byte-identical multi-stripe recovery, packaged document recovery, verification, insufficient/conflicting-shard rejection and signature cases. |

To reproduce extraction into a new location, run:

```sh
python3 tools/extract_capsule.py \
  dist/rr001-recovery-capsule.tar.gz \
  /tmp/rr001-capsule-extracted \
  --expected-sha256 70e7f3cf8aaca3800aceaeb5c6118f457ffc3e010bade5f312e3359b3050f45f
```

Then run `./BUILD-OFFLINE.sh` from the extracted capsule root. The extractor refuses an existing destination and stages extraction before publishing the verified result. It rejects links and special tar entries, non-canonical paths, duplicates, size-limit violations and inventory mismatches.

## Host build measurements

The native AArch64 host report records a 2.313761871-second Tier 1 trial, 1.914495 seconds of child user CPU and 0.144270 seconds of child system CPU. Cumulative child peak RSS was 258,328 KiB. This RSS value is not a per-process peak measurement.

The host report and complete validation log are retained as [raw host Tier 1 JSON](pre-pi5-validation-host-report-2026-12-23.json) and [offline validation log](pre-pi5-validation-offline-log-2026-12-23.txt). The raw Tier 1 JSON binds source commit `10ef3cedd19a4f82d7c2a7fac5b4cbf54eb17195` and capsule digest `70e7f3cf8aaca3800aceaeb5c6118f457ffc3e010bade5f312e3359b3050f45f`.

This result is local host evidence, not QEMU or Raspberry Pi evidence. The capsule’s internal inventory establishes consistency, while the SHA-256 identifies bytes; neither authenticates the publisher. No README, CHANGELOG, source, or normative specification change was needed for these capsule checks.
