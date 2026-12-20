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
