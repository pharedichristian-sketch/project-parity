# Changelog

All notable project changes are recorded here.

## Unreleased

- Added `tools/extract_capsule.py` to preflight and safely extract capsule tar archives, verify their inventory before publication, and optionally check a digest obtained through an independent trusted channel. CI now uses the safe extractor instead of blind `tar` extraction.
- Changed the Tier 1 trial to refuse any pre-existing work directory or symlink instead of recursively deleting it; added sentinel-preservation regressions.
- Separated raw ML-DSA CLI invalid-signature status from malformed-key, file and runtime errors, and made the Python policy adapter propagate operational failures instead of reporting them as invalid evidence.
- Bounded manifest, envelope and anchor file reads; made checkpoint JSON nesting failures controlled errors; split candidate manifest binding from accepted-head archive binding and keep freshness `unknown` when a signature cannot authenticate the comparison.
- Added adversarial archive intake tests, checkpoint result-semantics tests, verifier exit-code integration coverage, inclusive validity/revocation boundary tests, and an offline operator runbook plus production-readiness gate matrix.
- Added a reusable raw-message ML-DSA-65 verification API and `rr001-mldsa-verify` CLI with explicit FIPS 204 context handling; the existing detached COSE profile remains unchanged.
- Added versioned `RR001-TRUST-EVIDENCE-JSON-V1` and `RR001-CHECKPOINT-JSON-V1` reference sidecar evaluators with exact domain-separated signed messages, independent out-of-band anchors, strict JSON/profile parsing, and explicit `valid`/`invalid`/`unknown` outcomes.
- Added manifest profile/count validation and operator-pinned checkpoint comparison. The checkpoint result is relative only to the supplied accepted head; local state is not anti-rollback storage, and global freshness/equivocation are not claimed.
- Added raw verification, trust-policy and checkpoint regression tests; the capsule now includes both evaluators and builds the verifier offline. CI's standard-library suite executes these tests.
- Added source-pinned NIST ACVP FIPS 204 and C2SP Wycheproof ML-DSA-65 verification corpora with SHA-256 provenance; Rust runs the selected 15 ACVP pure/external and all 210 Wycheproof cases.
- Added a CI-only cross-check of the same verification vectors using PyCA `cryptography` 51.0.1, with exact-version, transitive dependency, and wheel-hash locks; no third-party crypto dependency is added to runtime recovery.
- Specified conservative offline trust-anchor bootstrap and explicit `valid`/`invalid`/`unknown` outcomes. RR-001 v1 remains history/integrity-only, with freshness, rollback, and equivocation `unknown` absent separately accepted checkpoint evidence; production trust assurance is not claimed.
- Hardened capsule verification against malformed/duplicate-key manifests, traversal and non-portable paths, symlinks, special files, unlisted files/directories, and size/hash mismatches; added regression tests and safe-source checks in the builder.
- Pinned GitHub Actions to immutable commit SHAs and applied `--locked` to Cargo dependency-resolving CI, documentation, and capsule-vendoring commands.
- Added exact-pinned `serde_json` as a test-only dependency to execute the frozen cryptographic JSON corpora; regenerated the lockfile and recovery capsule after validation.
- Made the capsule's PQC contents explicit: `RR001-COSE-MLDSA65-1`, ML-DSA-65 verification, COSE key thumbprints, signature fixtures and vendored `ml-dsa` 0.1.3 source. Recorded that key generation, private-key custody and production assurance are not included.
- Made capsule archives byte-reproducible by normalizing gzip metadata, including the `tools` package marker and excluding Python bytecode caches; regenerated the checked-in capsule and checksum.
- Added CI coverage for the committed capsule inventory, reproducible capsule rebuilding, and the offline host Tier 1 recovery/signature trial. Uploaded trial reports include the exact Git commit and capsule hash; this remains host evidence, not a Raspberry Pi measurement.
- Rebuilt `dist/rr001-recovery-capsule.tar.gz` with the current kernel, specifications, pinned cryptographic vectors, independent reference implementation, vendored Rust dependencies, and offline build script; its strict inventory covers 1,589 files. The archive's current digest is recorded in its `.sha256` sidecar.
- Added `tools/build_capsule.py` and `tools/verify_capsule.py`. Two local rebuilds were byte-identical; the extracted capsule passed strict inventory verification, offline Rust format/test/lint/release builds, all 21 Python tests, and the host Tier 1 recovery/signature trial. This is not Raspberry Pi or QEMU evidence.
- Added `rr001-recover`, a non-destructive offline wrapper that reconstructs missing shard files when at least ten of fourteen stripe shards survive, regenerates parity, writes a new bundle and verifies it before reporting success.
- Added `spec/offline-recovery.md` with the shard-directory layout and fail-closed recovery rules.
- Added the first executable offline bundle profile and `rr001-verify` streaming verifier. It checks exact bundle length, reads one fixed-size shard at a time, never overwrites the source and has no network or cloud/API dependency.
- Added `spec/offline-bundle.md` defining the manifest, data-record and parity-shard layout consumed by the verifier.
- Reframed the project around an offline survivor kernel and self-contained recovery capsule.
- Added `spec/survivor-kernel.md` with the kernel boundary, hardware tiers, recovery-capsule contents and acceptance gates.
- Clarified that cloud APIs, networking, databases and server orchestration are outside the trusted recovery kernel.
- Added the missing Python package marker so the independent reference tests run directly as well as through unittest discovery.
- Corrected the crate's minimum Rust version to 1.87, matching the pinned ML-DSA dependency requirements.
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

## Round 5 — data Merkle implementation

- Added SHA-256 through the no_std-compatible RustCrypto sha2 crate, pinned to version 0.10.9.
- Implemented the RR-001 v1 data-leaf and ordered-node domain-separated hashes.
- Implemented allocation-free Merkle root reduction using caller-provided scratch storage and the specified odd-level duplicate rule.
- Implemented inclusion-proof verification with index-derived direction, odd-node handling, exact sibling consumption and root comparison.
- Added tests against the frozen ten-leaf vector set, including the first leaf hash, complete root and first/last proof paths, plus malformed proof and bounds cases.
- Tests are authored; no Merkle CI pass is claimed until the workflow result is inspected.
- Reed–Solomon, parity commitment tree and manifest implementation remain outstanding.

### Round 5 verification result

- GitHub Actions run `50598105052` completed successfully on commit `bc450c0568683a616351f3d1ee47ab74f1cc97a8`.
- Formatting and Clippy passed; all 17 unit tests passed, including the frozen ten-leaf Merkle root and first/last inclusion proofs.
- This verifies the current tested components only. It does not establish full RR-001 conformance, independent interoperability or security assurance.

## Round 6 — RS(14,10) parity encoder

- Implemented GF(256) multiplication and exponentiation using the v1 field polynomial 0x11D.
- Implemented the normative systematic Cauchy parity coefficients and RS(14,10) parity encoding over complete 4,140-byte records.
- Encoding uses caller-provided fixed-size parity buffers and includes record padding and CRC bytes as required by the specification.
- Added frozen generator-matrix and parity-shard SHA-256 test vectors.
- The encoder does not yet include erasure decoding, reconstruction, stripe validation or parity commitment verification.
- CI is running; no Round 6 test result is claimed until the relevant run completes.

### Round 6 verification result

- GitHub Actions run `50598311431` completed successfully on commit `98438c46f647e7e8f465deecf11db682b9c4e4a2`.
- Formatting and Clippy passed; all 20 unit tests passed, including exact Cauchy generator-matrix and four parity-shard SHA-256 frozen-vector checks.
- This verifies parity encoding against the supplied vectors only. No erasure decoder or recovery claim is made.

## Round 7 — RS erasure reconstruction

- Implemented GF(256) Gauss–Jordan inversion for the selected 10-by-10 generator submatrix.
- Implemented reconstruction of all ten data records from any ten or more supplied stripe shards.
- Added post-reconstruction consistency checks for every surviving data and parity shard; mismatches return a defined error.
- Added a test that checks invertibility for every erasure pattern of up to four shard positions, plus four-erasure reconstruction, insufficient-shard rejection and inconsistent-parity rejection.
- The archive Merkle root remains the final integrity gate. With exactly ten shards, corruption among those ten cannot be distinguished by erasure coding alone.
- CI is pending; no Round 7 test result is claimed until the relevant run completes.

### Round 7 verification result

- GitHub Actions run `50598587276` completed successfully on commit `0732f63a795f9f19b9e99ab0310203116b2285d4`.
- Formatting and Clippy passed; all 24 unit tests passed.
- The test suite checked invertibility for every erasure pattern of up to four shard positions, reconstructed a stripe with four erasures, rejected fewer than ten shards and rejected an inconsistent surviving parity shard.
- This does not replace archive-level CRC and Merkle verification after recovery.

## Round 8 — parity commitments

- Implemented domain-separated SHA-256 commitments for complete parity shards and exact v1 stripe descriptors.
- Implemented parity-tree leaf and internal-node hashing, allocation-free root reduction and inclusion-proof verification.
- Added frozen-vector tests for all four parity-shard commitments, stripe commitment, parity leaf and single-stripe root.
- Added odd-width parity-tree root and proof tests, plus invalid-index, empty-tree and proof-shape rejection.
- CI is pending; no Round 8 test result is claimed until the relevant run completes.

### Round 8 verification result

- GitHub Actions run `50598898408` completed successfully on commit `90557e738a84bc51b2de25a032dddf9f3138e9d3`.
- Formatting and Clippy passed; all 29 unit tests passed.
- Frozen vectors matched for all four parity-shard commitments, the stripe commitment, parity-tree leaf and root. Odd-width parity proofs also passed.
- This verifies parity commitment operations, not signer authenticity or full archive verification.

## Round 9 — manifest header parser and encoder

- Implemented exact 140-byte RR-001 v1 manifest header parsing and serialization.
- Enforced the v1 domain, version, profile identifier, RS(14,10) parameters, positive record count divisible by ten and exact stripe count.
- Exposed a validated header type with private fields and read-only accessors; construction rejects invalid record counts.
- Added a frozen 140-byte manifest vector round-trip test and malformed header rejection tests.
- The manifest remains an unsigned commitment descriptor. Signatures, signer trust, key lifecycle and authenticated provenance are not implemented.
- CI is pending; no Round 9 test result is claimed until the relevant run completes.

### Round 9 verification result

- GitHub Actions run `50599054498` completed successfully on commit `f5ba20d1184bea7244c88a1aad0ef14835b1001d`.
- Formatting and Clippy passed; all 34 unit tests passed.
- The frozen 140-byte manifest header parsed and re-encoded byte-for-byte. Invalid lengths, domains, versions, profiles, fixed parameters, record counts and stripe counts were rejected.
- This confirms the fixed header format only. It does not authenticate the header or establish signer identity.

## Round 10 — sequence-space boundary audit

- Audited the 32-bit record sequence field against the 64-bit manifest record count.
- Normatively bounded v1 archives to at most 2^32 records and required parsers to reject larger counts.
- Applied the same bound to manifest construction and parsing.
- Added boundary tests for the largest valid multiple-of-ten record count and an oversized divisible count.

### Round 10 verification result

- GitHub Actions run `50599268648` completed successfully on commit `8840a8ceed1c2a5ef7c36c19b2cbde45667e9469`.
- Formatting and Clippy passed; all 35 unit tests passed.
- The manifest constructor and parser accept the largest permitted multiple-of-ten count (4,294,967,290) and reject an oversized divisible count (4,294,967,300).
- The 32-bit sequence-space limit is now explicit in the normative specification and enforced in code.

## Round 11 — full archive verification

- Added a single-parity-shard encoder so archive verification can check parity with one caller-provided 4,140-byte scratch buffer instead of materializing a complete 57,960-byte stripe.
- Implemented full-archive verification against a parsed manifest: exact record count and sequence, record CRC and padding, data Merkle root, parity recomputation, parity-shard commitments, stripe commitments and parity Merkle root.
- The verifier uses caller-provided data-leaf, parity-leaf and parity-shard scratch buffers and performs no heap allocation.
- Added frozen complete-archive verification tests and rejection tests for invalid records, parity mismatch, count mismatch and wrong data root.
- The verifier proves consistency relative to the supplied manifest roots; it does not authenticate the manifest or signer.

### Round 11 verification result

- GitHub Actions run `50599611198` completed successfully on commit `d47efa83ea72a67b6b2c40e1c6042810a37bf3f0`.
- Formatting and Clippy passed; all 40 unit tests passed.
- The complete frozen archive verified against both manifest roots. Tests also rejected invalid record CRC, mismatched parity, incorrect counts and a modified data root.
- The verifier uses caller-provided scratch buffers and one parity-shard work buffer. Manifest authenticity remains outside the current implementation.

## Round 12 — fixed-memory streaming Merkle roots

- Added fixed 64-level streaming accumulators for data and parity Merkle trees.
- Verified streaming roots against in-place tree reduction for 1 through 31 leaves, including odd widths and duplicate-final-node behavior.
- Reworked full-archive verification to use O(log N) Merkle state and one caller-provided 4,140-byte parity scratch buffer instead of scratch arrays proportional to archive size.
- Removed archive-verifier dependence on per-record and per-stripe leaf scratch arrays.
- Added overflow and empty-tree tests for both accumulators.

### Round 12 verification result

- GitHub Actions run `50599975080` completed successfully on commit `5cc54a4b953e7eefd44af56641976d70a17b868a`.
- Formatting and Clippy passed; all 44 unit tests passed.
- Streaming data and parity accumulators matched in-place roots for leaf counts 1 through 31, including odd widths. Overflow and empty-tree cases were rejected.
- Full archive verification now uses fixed 64-level frontiers and one 4,140-byte parity scratch buffer rather than memory proportional to archive size.

## Round 13 — independent Python reference implementation

- Added a second, standard-library-only Python implementation independent of the Rust crate.
- Reimplemented record encoding, CRC-32C, data Merkle hashing and proofs, GF(256), RS(14,10) parity encoding, parity commitments and manifest header parsing/encoding.
- Added tests that independently recompute the complete language-neutral vector set, including all record CRCs and leaf proofs, the generator matrix, parity hashes, parity commitments and manifest bytes.
- Added a separate Python CI job using Python 3.12 and no third-party runtime packages.

### Round 13 verification result

- GitHub Actions run `50600248615` completed successfully.
- Rust formatting and Clippy passed; all 44 Rust unit tests passed.
- The independent Python job passed all 4 tests, including recomputation of every published vector in the JSON set.
- The Python implementation uses only the standard library and does not import the Rust crate.
- This is initial cross-language vector evidence. It is not yet a separately maintained third-party implementation or an independent security audit.

## Round 14 — independent erasure decoder

- Added a separate Python GF(256) matrix inversion and RS(14,10) erasure decoder.
- The decoder reconstructs data from any ten available shard positions and rejects inconsistent surviving shards when redundancy makes the inconsistency detectable.
- Added a recovery test with four missing shards, a rejection test for inconsistent/insufficient shards, and exhaustive recovery across all 1,001 possible four-erasure subsets using compact synthetic shards.

### Round 14 verification result

- GitHub Actions run `50600409580` completed successfully.
- Rust formatting and Clippy passed; all 44 Rust unit tests passed.
- All 7 Python reference tests passed, including exhaustive recovery for all 1,001 four-erasure subsets with compact shards.
- The independent Python decoder also rejected inconsistent surviving parity and fewer than ten available shards.

## Round 15 — PQC signature and trust architecture

- Added a security architecture record distinguishing CRC error detection, RS recovery, content integrity, signer authentication, key trust, trusted time and confidentiality.
- Selected ML-DSA-65 as the initial detached-manifest-signature candidate, based on NIST FIPS 204. Recorded its key/signature sizes, security category, randomness requirements and context constraints.
- Explicitly excluded ML-KEM from signature/authentication; ML-KEM-768 is conditional on a future confidentiality or key-establishment requirement.
- Defined the proposed signed message and context, while leaving the envelope and trust-bundle wire formats open until signer authorization, revocation, timestamp and key-lifecycle requirements are specified.
- Documented that the current SHA-256 v1 commitments do not receive an end-to-end ML-DSA-65 Category 3 claim.
- No signature implementation or authenticated-provenance capability is claimed.

## Round 16 — portable trust evidence model

- Defined the trust roles required for offline archival verification: signer, authorization authority, trust anchor, time authority, revocation authority and verifier.
- Specified the evidence a future trust bundle must preserve, including key authorization, scope, validity, rotation, revocation, timestamps, policy and status material.
- Defined separate verification outcomes for integrity, signature validity, key authorization, time evidence, historical key status and policy acceptance.
- Documented uncertainty when compromise time or independent timestamp evidence is unavailable.
- Specified key lifecycle, revocation and algorithm-migration requirements while deliberately leaving the wire format open until the complete model is agreed.
- No trust-bundle implementation or production trust claim is made.

## Round 17 — embedded no_std cross-compilation

- Added a pinned CI target build for `thumbv7em-none-eabihf`, a 32-bit ARM Cortex-M target.
- The gate compiles the library with its crate-level no_std configuration and no default runtime features.
- This checks that the current core does not accidentally depend on host-only std functionality or 64-bit-only usize assumptions.

### Round 17 verification result

- GitHub Actions run `50600724361` completed successfully on commit `a717cf76dbbf1c2c42bc77b33ef83addec742ea1`.
- Rust formatting, Clippy, all 44 Rust tests and all 7 Python reference tests passed.
- The no_std library cross-compiled successfully for `thumbv7em-none-eabihf`, a 32-bit ARM Cortex-M target.
- This establishes a successful cross-target build, not measured runtime performance or a production embedded deployment.

## Round 18 — verifier memory budget regression

- Added a regression test that measures the in-memory sizes of the two 64-level Merkle frontiers and the one 4,140-byte parity work buffer.
- Enforced a combined fixed-state budget of 8,540 bytes for those components, independent of archive length.
- The bound excludes small fixed stack locals and caller-owned archive references; it is not a complete process peak-memory measurement.

### Round 18 verification result

- GitHub Actions run `50600822743` completed successfully on commit `af09e6240295758007e2a2d5336807665c2327cb`.
- Formatting, Clippy, all 45 Rust tests, all 7 Python reference tests and the embedded ARM no_std cross-compile passed.
- The memory regression test confirmed both Merkle frontiers and the parity work buffer fit within the 8,540-byte combined budget on the CI host.
- This is a bound on those named state objects, not a full process or embedded-device peak-memory measurement.

## Round 19 — deterministic parser mutation testing

- Added a record robustness test that flips every bit in a valid 4,140-byte record and requires validation to reject each single-bit mutation.
- Added a manifest parser robustness test that exercises every single-bit mutation of the 140-byte frozen header and requires the parser to return safely without panicking.
- These deterministic mutation tests add no fuzzing dependency and keep the runtime small enough for ordinary CI.

### Round 19 verification result

- GitHub Actions run `50600945456` completed successfully on commit `6f5c399560254a524fd06b58b1c21304dd3a1689`.
- Formatting, Clippy, all 47 Rust tests, all 7 Python reference tests and the embedded ARM no_std cross-compile passed.
- Every single-bit mutation of a valid record was rejected. The manifest parser safely processed every single-bit mutation of the frozen header without panicking.

## Round 20 — sequential archive verification

- Added an ArchiveSource interface for reading data records and parity shards sequentially from files, removable media or other storage without binding the core to std I/O.
- Added incremental parity accumulation so four parity outputs can be built as each data record is read, without retaining ten complete data records.
- Implemented a one-pass streaming verifier that validates records, updates both Merkle frontiers, recomputes parity and checks stored parity commitments.
- The streaming verifier uses one data buffer, four expected-parity buffers and one supplied-parity buffer, plus the fixed Merkle frontiers.
- Added tests for successful sequential verification, source-error propagation and the bounded scratch footprint.

### Round 20 verification result

- GitHub Actions run `50601439557` completed successfully on commit `09ad01b486f1b41b89fc2fcbaf39fcf1083fe3be`.
- Formatting, Clippy, all 50 Rust tests, all 7 Python reference tests and the embedded ARM no_std cross-compile passed.
- Sequential source verification matched the slice-based verifier on the frozen archive and propagated source read failures.
- The streaming verifier reads each data record once, updates all four parity accumulators incrementally, and uses fixed buffers independent of archive length.

## Round 21 — detached COSE ML-DSA-65 envelope profile

- Froze a tagged, detached COSE_Sign1 envelope for RR-001 v1 manifests using the IETF-registered ML-DSA-65 COSE algorithm identifier (-49).
- Defined the exact 156-byte signed payload, deterministic CBOR protected map, empty unprotected map, detached payload representation, public-key thumbprint and strict verification procedure.
- Fixed the complete envelope size at 3,408 bytes, including the 3,309-byte ML-DSA-65 signature.
- Corrected an earlier design incompatibility: RFC 9964 requires the ML-DSA context parameter to be empty for registered COSE algorithms. RR-001 domain separation is carried in the signed payload instead.
- Clarified the distinction between FIPS 204's 4,032-byte expanded secret-key representation and RFC 9964's 32-byte COSE/JOSE seed representation.
- Linked the trust-evidence architecture to the now-defined envelope while keeping signer authorization, revocation, trusted time and portable trust-bundle encoding separate.
- This round freezes the envelope specification only. No ML-DSA signing or verification implementation is claimed.

## Round 22 — fixed-memory COSE envelope parser and encoder

- Added a no_std parser and encoder for the exact tagged RR-001 COSE_Sign1 / ML-DSA-65 envelope profile.
- Enforced the 3,408-byte total length, 90-byte deterministic protected map, exact content type, algorithm identifier -49, 32-byte key identifier, empty unprotected map, detached null payload and 3,309-byte signature field.
- The parser borrows key-id and signature bytes from the input and performs no heap allocation.
- Added tests for exact encode/parse round-trip, wrong lengths, every single-bit mutation of structural bytes, and the deliberate treatment of key-id/signature bytes as opaque until cryptographic verification.
- This implements envelope structure only. ML-DSA signing, signature verification, key-thumbprint calculation and signer trust are not implemented.

### Round 22 verification result

- GitHub Actions run `50791276399` completed successfully on commit `292bc8180404de471da20858dd60ae01ed8c8779`.
- Formatting, Clippy, all 54 Rust tests, all 7 Python reference tests and the embedded ARM no_std cross-compile passed.
- The four new envelope tests passed, including all single-bit mutations of structural bytes and exact 3,408-byte encode/parse round-trip.
- The parser treats the key identifier and signature as opaque fields; this is intentional and does not claim cryptographic signature verification.

## Round 23 — RFC 9679 COSE key thumbprints

- Implemented allocation-free SHA-256 COSE Key Thumbprint calculation for the exact ML-DSA-65 AKP public-key representation.
- The implementation hashes the deterministic CBOR map containing only kty=7, alg=-49 and the 1,952-byte public key, as required by RFC 9964 and RFC 9679.
- Added two frozen independent reference vectors: an all-zero public-key byte string and a deterministic patterned public-key byte string.
- Clarified that thumbprint calculation identifies a key but does not validate ML-DSA key encoding or establish identity/authorization.

### Round 23 verification result

- GitHub Actions run `50791562985` completed successfully on commit `8aed34632f36e9baed257c641dba97c8101e2872`.
- Formatting, Clippy, all 55 Rust tests, all 7 independent Python reference tests and the embedded ARM no_std cross-compile passed.
- Both frozen COSE Key Thumbprint vectors matched the independent Python SHA-256 reference calculations.
- The thumbprint function uses incremental hashing over the deterministic CBOR key representation and does not allocate or construct a 1,962-byte temporary buffer.

## Round 24 — ML-DSA-65 detached signature verification

- Added the pinned RustCrypto `ml-dsa` 0.1.3 implementation with default features disabled and its `no_std` build path retained.
- Implemented verification of the exact COSE `Signature1` CBOR structure, including the 90-byte protected header, empty external_aad, 156-byte domain-separated manifest payload and empty ML-DSA context required by RFC 9964.
- The verifier checks the manifest header, fixed envelope structure, 1,952-byte public key, RFC 9679 key thumbprint, 3,309-byte signature encoding and cryptographic signature result.
- Added deterministic test-only signing fixtures and negative tests for modified manifests, wrong keys, mutated signatures, malformed signature encodings and invalid input lengths.
- The RustCrypto maintainers explicitly state that the implementation has not been independently audited. It is used as a reference verifier only; no production cryptographic assurance, FIPS 140 validation, signing service or key custody is claimed.

### Round 24 verification result

- GitHub Actions run `50792246238` completed successfully on commit `8b48d8d2f877ecc9914c12dfbf896153a0a7344a`.
- Formatting, Clippy, all 62 Rust tests, all 7 independent Python reference tests and the embedded ARM no_std cross-compile passed.
- The ML-DSA verifier successfully verified a deterministic test signature and rejected modified manifest bytes, a mismatched public key, a changed signature and malformed signature encoding.
- The embedded ARM job proves compilation only; runtime stack use, performance and target-specific cryptographic assurance have not yet been measured.

## Round 25 — ML-DSA malformed-hint regression and dependency review

- Added a regression test that mutates a valid ML-DSA-65 signature to contain a repeated hint index within one polynomial and requires strict signature decoding to reject it.
- The test covers the same invalid encoding class as C2SP Wycheproof ML-DSA-65 verification test case 19; it is a local mutation test, not a vendored copy of the upstream vector.
- Added a dependency review recording the exact RustCrypto `ml-dsa` 0.1.3 pin, no_std selection rationale, explicit unaudited status, and upstream advisories for repeated hint indices and a timing side-channel.
- Confirmed the pinned release is later than the prerelease versions identified as affected by those advisories; this does not establish absence of other vulnerabilities.
- Defined NIST ACVP, Wycheproof, independent implementation, target-memory and external audit gates before production consideration.

### Round 25 verification result

- GitHub Actions run `50792721843` completed successfully on commit `cca1fdbce4d3f0cc85d8e454a89a5b4a498f437d`.
- Formatting, Clippy, all 63 Rust tests, all 7 independent Python reference tests and the embedded ARM no_std cross-compile passed.
- The repeated-hint regression test passed: a valid generated signature was mutated to repeat a hint index within one polynomial, and the ML-DSA signature decoder rejected the malformed encoding.
- This local regression test covers the same invalid condition as Wycheproof ML-DSA-65 verification test case 19, but the full Wycheproof and NIST ACVP vector suites have not yet been integrated.
