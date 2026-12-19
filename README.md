# Project Parity

**Open, recoverable and verifiable knowledge preservation infrastructure.**

Project Parity is an independent initiative exploring durable, recoverable and verifiable preservation of essential human knowledge.

Its first engineering component is the **Rosetta Recovery Engine (RR-001)**.

## Core principles

1. Recoverability first.
2. Verifiability second.
3. Provenance third.
4. Longevity throughout.

## Repository status

The first implementation milestone is **Commit 001: the RR-001-M01 canonical-format and Merkle-verification core**.

Current contents:

- A `no_std` Rust library core.
- Domain-separated SHA-256 hashing for metadata, leaves and internal Merkle nodes.
- CRC-32C (Castagnoli) calculation and physical block-record validation, including strict length checks.
- Length-prefixed canonical metadata encoding for deriving a 32-byte Archive_ID.
- Merkle inclusion-proof verification with deterministic odd-width leaf duplication.
- Frozen three-leaf interoperability vectors and malformed-proof tests.
- CRC-32C standard check vector, block-record parsing, corruption detection and recomputed-CRC demonstration tests.
- GitHub Actions checks for formatting, Clippy, debug tests, no_std library compilation and release tests.

## Scope and limitations

This milestone now includes CRC-32C block-record triage. It does **not** yet implement Reed–Solomon recovery, manifest parsing, manifest signatures, storage drivers or archive migration.

The core delegates SHA-256 to an implementation supplied by the caller. RR-001-M01 conformance requires SHA-256.

Metadata inputs must already be NFC-normalized UTF-8, and timestamps must use the exact UTC form `YYYY-MM-DDTHH:MM:SSZ`. The current core validates UTF-8 and length bounds but does not perform Unicode normalization or timestamp/calendar validation. Those requirements must be enforced by a higher-level canonical metadata layer before independent interoperability can be claimed.

A Merkle proof establishes that a leaf matches a supplied expected root. It does not establish who created the archive or whether its contents are true. The expected root must be obtained from a separately trusted manifest or equivalent trust mechanism.

## Engineering discipline

No implementation is considered verified merely because it has been committed. Build and test claims must be supported by actual CI results.
