# Project Parity

**Open, recoverable and verifiable knowledge preservation infrastructure.**

Project Parity is an independent initiative exploring durable, recoverable and verifiable preservation of essential human knowledge.

Its first engineering component is the **Rosetta Recovery Engine (RR-001)**.

## Repository status

**Clean rebuild in progress.** The previous implementation was intentionally removed. The repository currently retains this README as the governing project statement; no RR-001 implementation code is present yet.

The earlier implementation described below is historical context only. It must not be interpreted as code currently available in this repository, nor as evidence that the described capabilities have been rebuilt or verified.

The rebuild will proceed in small, reviewable rounds. After each round, implementation and tests will be checked against this README. Claims of functionality will be made only when supported by executable tests and inspected CI results.

## Core principles

1. Recoverability first.
2. Verifiability second.
3. Provenance third.
4. Longevity throughout.

## Repository status

The repository contains the first RR-001-M01 canonical-format and Merkle-verification core, plus an executable small-profile Reed–Solomon recovery prototype.

Current contents:

- A `no_std` Rust library core.
- Domain-separated SHA-256 hashing for metadata, leaves and internal Merkle nodes.
- CRC-32C (Castagnoli) calculation and physical block-record validation, including strict length checks.
- Length-prefixed canonical metadata encoding for deriving a 32-byte Archive_ID.
- Merkle inclusion-proof verification with deterministic odd-width leaf duplication.
- Frozen three-leaf interoperability vectors and malformed-proof tests.
- CRC-32C standard check vector, block-record parsing, corruption detection and recomputed-CRC demonstration tests.
- A fixed RS(14,10) prototype over GF(2^8), using a systematic Cauchy generator matrix.
- Domain-separated individual parity-shard and aggregate stripe commitments, with APIs to verify them against caller-supplied trusted commitments.
- A candidate fixed-length binary manifest header that binds archive identity, the data Merkle root, the RS(14,10) profile and a separate parity-commitment root.
- A domain-separated parity-commitment Merkle tree with position-bound stripe leaves and inclusion-proof verification.
- Authenticated RS(14,10) recovery that rejects parity shards whose individual commitments do not match and treats them as erasures.
- Transactional stripe recovery that verifies every recovered data record against a trusted archive Merkle root using per-leaf inclusion proofs.
- An allocation-free archive verification session that enforces ascending, gap-free stripe coverage and emits a success report only after every expected stripe is verified.
- Exhaustive recovery tests for every erasure pattern of up to four positions in the 14-shard prototype, plus deterministic parity-output vectors.
- GitHub Actions checks for formatting, Clippy, debug tests, no_std library compilation and release tests.
- An isolated COSE interoperability harness: Rust/Ciborium and Python/cbor2 independently encode the detached-signature structure; OpenSSL 3.5.10 and RustCrypto ML-DSA-65 cross-verify real ephemeral signatures; and the pinned Rust coset library independently parses, reconstructs and round-trips the tagged detached COSE_Sign envelope.

## Scope and limitations

The Reed–Solomon implementation is currently a **small RS(14,10) reference prototype**, not the production RS(140,100) profile. Its deterministic parity vectors were independently calculated in a separate Python implementation of the specified field arithmetic and matrix formula, but have not yet been checked against an established third-party Reed–Solomon implementation. Do not treat this as independent library interoperability certification.

The repository now implements small-profile RS(14,10) block-record triage, reconstruction, individual parity authentication, and a transactional verified-stripe API. The verified-stripe API checks all ten data records against a caller-supplied trusted archive Merkle root using one inclusion proof per record; it leaves the caller's shard buffer unchanged if any stage fails. The archive verification session now coordinates complete archives made of full ten-record stripes. It enforces stripe order and coverage and aggregates recovery results, while each stripe is authenticated against the same trusted root. The initial coordinator rejects empty archives, partial final stripes and leaf counts outside the u32 sequence space. It verifies stripe-commitment inclusion against a caller-supplied parity root, but does not authenticate or parse the manifest itself, persist output, or support arbitrary stripe profiles. The commitment encoding remains a candidate. The production RS(140,100) profile, partial-final-stripe semantics, frozen wire-standard commitment vectors, production COSE_Sign parsing/encoding, authenticated manifest trust policy, storage drivers and archive migration remain outstanding. The isolated test harness now cross-checks Rust/Ciborium and Python/cbor2 deterministic encoding, OpenSSL and RustCrypto ML-DSA-65 signatures in both directions, and independent parsing/reconstruction/round-trip with Rust coset. It also exercises two-signer ordering, signature verification and malformed-envelope rejection. These are CI-gated interoperability tests, not a production parser, trust evaluator, security audit or production cryptographic approval.

The core delegates SHA-256 to an implementation supplied by the caller. RR-001-M01 conformance requires SHA-256.

Metadata inputs must already be NFC-normalized UTF-8, and timestamps must use the exact UTC form `YYYY-MM-DDTHH:MM:SSZ`. The current core validates UTF-8 and length bounds but does not perform Unicode normalization or timestamp/calendar validation. Those requirements must be enforced by a higher-level canonical metadata layer before independent interoperability can be claimed.

A Merkle proof establishes that a leaf matches a supplied expected root. It does not establish who created the archive or whether its contents are true. The expected root must be obtained from a separately trusted manifest or equivalent trust mechanism.

## Engineering discipline

No implementation is considered verified merely because it has been committed. Build and test claims must be supported by actual CI results.
