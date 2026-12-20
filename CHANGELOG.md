# Changelog

All notable project changes are recorded here.

## Unreleased

- Reset the implementation to begin a clean, lean rebuild.
- Preserved the README as the governing project statement.
- Added an initial security policy and documented the rebuild state honestly.

## Round 3 — language-neutral vectors

- Added `vectors/rr001_v1.json` with deterministic record inputs, per-record CRC-32C values, data-leaf hashes, inclusion proofs, the ten-leaf data Merkle root, the RS(14,10) generator matrix and parity-shard SHA-256 checks, parity commitment values, and the 140-byte manifest header.
- Confirmed the JSON parses and contains ten records, four parity-shard checks and a 140-byte header.
- The CRC-32C check input `123456789` is recorded with expected value `e3069283`.
- These vectors are conformance fixtures, not evidence that an RR-001 implementation has passed them. No implementation code or CI test result is claimed.

## Round 4 — Rust record foundation

- Added a minimal Rust 2024 crate pinned to Rust 1.100.1, with no runtime dependencies, no_std, and unsafe code forbidden.
- Implemented allocation-free CRC-32C using the specified reflected Castagnoli polynomial and check parameters.
- Implemented exact 4,140-byte record encoding and validation, including expected archive/sequence checks, payload bounds, zero-padding enforcement and CRC validation.
- Added unit tests for the CRC check value, empty input, valid empty/maximum/ordinary records, malformed lengths, identity/sequence mismatch, non-zero padding, CRC mismatch and oversized payloads.
- Tests are authored but not yet reported as passing; CI must execute them and its results must be inspected.
- Merkle, Reed–Solomon, manifest, archive-level verification and authenticated provenance remain unimplemented.
