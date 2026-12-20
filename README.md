# Project Parity

**Open, recoverable and verifiable knowledge-preservation infrastructure.**

Project Parity is an independent initiative to preserve essential human knowledge in forms that can be inspected, recovered and reused long after the original creators, software and infrastructure are gone.

Its first engineering component is the **Rosetta Recovery Engine (RR-001)**.

## Core principles

1. Recoverability first.
2. Verifiability second.
3. Provenance third.
4. Longevity throughout.

## What RR-001 is intended to do

RR-001 defines a compact, language-independent archive format and recovery process. It is intended to:

- Encode records in a deterministic, documented byte format.
- Detect accidental record corruption.
- Recover missing or damaged data using Reed–Solomon erasure coding.
- Verify recovered content against cryptographic commitments.
- Authenticate archive manifests and provenance through a clearly defined trust policy.
- Support independent implementations and long-term cryptographic migration.
- Run with modest memory and compute resources, including Raspberry Pi-class and other onboard computers.

The protocol must not depend on a cloud service, a particular vendor, a single programming language, or the continued existence of this project.

## Design constraints

- Keep the core small, modular and auditable.
- Prefer fixed-size buffers and bounded resource use in the recovery path.
- Avoid unnecessary runtime dependencies and mandatory network access.
- Separate the normative wire specification from implementation notes.
- Keep test-only profiles clearly distinct from production profiles.
- Design post-quantum cryptographic protection into the trust architecture from the foundation. Do not claim PQC conformance until the algorithms, encodings, key lifecycle and verification paths are specified and implemented.
- Treat algorithm agility and migration as longevity requirements, not optional future decoration.

CRC-32C is for accidental-error detection; it is not cryptographic authentication. Reed–Solomon coding repairs erasures; it does not establish authenticity. Cryptographic commitments require a trusted root, and signatures require an explicit key and trust policy.

## Repository status

**Clean rebuild in progress.** The previous implementation was removed. The repository contains the README, initial security policy, changelog, normative RR-001 v1 specification and profile, language-neutral vectors, an independent standard-library Python reference implementation with erasure decoding, and a Rust no_std implementation of CRC-32C, canonical record encoding and validation, data Merkle operations, RS(14,10) parity encoding and erasure reconstruction, parity commitments and parity Merkle proofs, and fixed 140-byte manifest header parsing and encoding, and allocation-free full-archive verification against both manifest roots through both slice-based and sequential source APIs using fixed-memory streaming Merkle accumulators, with a regression-tested bound of 8,540 bytes for both Merkle frontiers plus the parity work buffer. Parser robustness tests exercise all single-bit mutations of a valid record and manifest. CI also cross-compiles the no_std library for the 32-bit ARM Cortex-M target thumbv7em-none-eabihf. Security architecture and trust-evidence records define the unsigned-manifest boundary, proposed ML-DSA-65 signing profile and long-term offline trust requirements; signatures and trust-bundle encoding are not implemented. Manifest authentication and trusted signer identity are not implemented yet.

The previous implementation's reported capabilities are historical and are not evidence of current functionality. They must be re-specified, independently checked and rebuilt only where they satisfy this project's requirements.

The rebuild will proceed in small, reviewable engineering rounds. After every round, the code, tests and measured resource use must be checked against this README. No capability will be claimed without executable evidence and inspected CI results.

## Planned repository layout

The intended structure is:

- `spec/RR-001.md`: normative v1 core format and recovery rules.
- `spec/profiles.md`: exact v1 profile parameters.
- `vectors/rr001_v1.json`: frozen, language-neutral RR-001 v1 record, CRC, Merkle, Reed–Solomon, parity-commitment and manifest-header vectors.
- `Cargo.toml` and `rust-toolchain.toml`: minimal Rust crate, no_std SHA-256 dependency and pinned compiler toolchain (Rust 1.100.1).
- `src/`: allocation-free Rust implementation components.
- `tests/`: integration and conformance tests that consume the frozen vectors.
- `fuzz/`: parser and format fuzz targets.
- `interop/`: independent-language and cryptographic interoperability checks.
- `docs/`: explanatory design notes; these do not override the normative specification.
- `.github/workflows/`: reproducible CI and interoperability checks.

The remaining layout is a plan, not a claim that these files or capabilities already exist. The project license remains undecided.

## Honest limits

At this rebuild baseline:

- The current implementation covers CRC-32C, individual record encoding/validation, data Merkle operations, RS(14,10) parity encoding and reconstruction from available shards, parity-shard and stripe commitments with a parity Merkle tree, and fixed 140-byte manifest header parsing and encoding. Manifest authentication and authenticated provenance are not implemented.
- No production PQC manifest-signing or key-management path exists.
- No production archive storage, migration or recovery deployment has been demonstrated.
- The pinned GitHub Actions workflow passed formatting, Clippy and all 50 Rust unit tests and all 7 independent Python reference tests on commit 09ad01b486f1b41b89fc2fcbaf39fcf1083fe3be. This is component-level evidence, not full RR-001 conformance. The same CI run also successfully cross-compiled the no_std library for thumbv7em-none-eabihf and enforced the fixed-state memory budget. Sequential archive verification is covered by CI. The Python reference implementation independently recomputes the frozen vectors in CI; broader independent implementation and deployment interoperability remain outstanding.
- No security audit or formal verification claim is made.

These limits will change only when the corresponding work is implemented and supported by evidence.

## Engineering discipline

The README is the project baseline. The normative specification will define exact bytes and required behaviour. Tests must prove implementation conformance to that specification. Design notes may explain decisions but cannot silently change them.

At the end of every engineering round, return here and ask: **Are we still building the system described above, and can we demonstrate what we claim?**
