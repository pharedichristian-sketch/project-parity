# Pre-Raspberry Pi 5 CLI regression report — 2026-12-23

The exact baseline PR source and capsule pass the 13-case host CLI matrix. Ordinary failure paths preserve inputs and existing output files. A SIGINT during a deliberately blocked recovery leaves two temporary files; this cleanup limitation is recorded without a code change.

## Provenance and execution

- **Source commit:** `10ef3cedd19a4f82d7c2a7fac5b4cbf54eb17195`
- **Capsule SHA-256:** `70e7f3cf8aaca3800aceaeb5c6118f457ffc3e010bade5f312e3359b3050f45f`
- **Fixture bundle SHA-256:** `88d1eefe51e8bc0133bc5f0417fc0f63a984c86e23eecdd579ae6c8eb00111bd`
- **Scope:** offline native AArch64 host CLI validation. This is not QEMU or Raspberry Pi evidence.
- **Matrix:** [raw regression-matrix JSON](pre-pi5-validation-regression-matrix-2026-12-23.json), SHA-256 `18f21f3e9be1e6ecde83c31167785d4e2c019fcf6ca79d4d714c6dfd2e938843`.
- **Harness invocation:** `python3 /tmp/project-parity-regression.py`, using release CLI binaries built from the extracted capsule. The JSON records each command, exit code, elapsed time, stdout and stderr.

The fixture has 20 records across two stripes, with 14 shards per stripe. Recovery removed four shards from each stripe: positions `[0, 1, 10, 13]` from stripe 0 and `[2, 5, 11, 12]` from stripe 1. The recovered 116,060-byte bundle matched the original byte-for-byte and passed verification.

## Case results

| Case | Result | Observed evidence |
|---|---|---|
| Normal verification | Pass, exit 0 | Verified 20 records, two stripes, 10 data shards and four parity shards. |
| Two-stripe recovery with four erasures in each stripe | Pass, exit 0 | Recovered bundle SHA-256 matched the expected bundle digest above. |
| Insufficient shards | Rejected, exit 1 | Stripe 0 reported nine surviving shards; ten are required. |
| Corrupted data | Rejected, exit 1 | Verifier reported a record CRC mismatch at index 0. |
| Corrupted parity fixture | Rejected, exit 1 | Verifier reported an archive-ID mismatch at record index 10. |
| Truncated bundle | Rejected, exit 1 | Actual length was 116,059 bytes; expected length was 116,060 bytes. |
| Invalid manifest | Rejected, exit 1 | Verifier reported `DomainMismatch`. |
| Invalid detached signature | Rejected, exit 1 | Bundle verification succeeded, then signature verification reported `SignatureInvalid`. |
| Valid detached signature | Pass, exit 0 | Test-only ML-DSA-65 signature verified against the supplied public key. The verifier states that signer trust and authorization are not established. |
| Existing output, successful recovery | Pass, exit 0 | Existing output was replaced; recovered digest matched the expected bundle and post-recovery verification passed. |
| Existing output, failed recovery | Rejected, exit 1 | Sentinel output remained unchanged, input-tree digest was identical before and after, and no temp file remained in the output directory. |
| Output path inside shard input | Rejected, exit 1 | The source shard remained unchanged. |
| SIGINT during blocked recovery | Interrupted, POSIX status `-2` (shell status 130) | Existing output stayed intact. Two temp files remained: `.rr001-58791-0-data.tmp` and `.rr001-58791-1-parity.tmp`. |

## Interruption limitation

The SIGINT fixture replaced one shard with a FIFO and sent the signal after both destination temp files appeared. The process terminated with the default SIGINT behavior before Rust destructors could remove those files. This test establishes output preservation under that interruption and exposes stale-temp cleanup as an open limitation. No signal-handler or recovery-algorithm change was made; normal error cleanup passed in the existing-output failure case.

The raw JSON contains the exact fixture paths and complete command output for review. No production key, signer authorization, QEMU result, or physical-board result is established by this matrix.
