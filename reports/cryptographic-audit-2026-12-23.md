# RR-001 cryptographic review

At baseline `acb44d9`, the internal source-level review found no demonstrated defect in the fixed COSE parser or ML-DSA-65 verification path. Later changes added separate trust-evidence and checkpoint sidecar profiles. Those evaluators reduce format gaps, but they do not close production trust, provider, operator, or anti-rollback gates.

**Review status:** Internal source-level review by Manus AI. It is not an external cryptographic audit, formal proof, FIPS 140 validation, or machine-code timing assessment. The implementation remains reference-only.

## Review scope

The envelope parser accepts one exact 3,408-byte tagged COSE_Sign1 encoding. It checks fixed structural bytes and rejects alternate lengths, headers, encodings, and trailing data. The verifier uses ML-DSA-65, checks the 1,952-byte public key and 3,309-byte signature lengths, recomputes the COSE key thumbprint, and verifies the protected header and exact manifest payload. The profile’s algorithm `-49` is the registered COSE algorithm for ML-DSA-65. [3]

The signed input follows COSE `Signature1`: protected-header bytes, empty external AAD, and detached payload. A valid signature does not establish signer identity or authorization. [2]

The repeated-hint negative test mutates a valid ML-DSA-65 signature. Its expected rejection matches FIPS 204’s `HintBitUnpack` rule that indices within each polynomial must be strictly increasing. [1] The COSE thumbprint hashes the required key parameters encoded as deterministic CBOR. A thumbprint identifies a key; it does not prove authorization. [4]

The transcript test now compares a 263-byte message against a frozen SHA-256 oracle computed independently from the RR-001 wire-format bytes with Python’s standard library. The expected digest is `fe104c2e2d1dd46bf9db3aa0a31d4ee0e3c8384344e2b2dc6404e523a69e0cc4`. This is a test change, not a change to cryptographic behavior.

## Findings and production gates

| Priority | Finding | Required work and exit condition |
|---|---|---|
| P1 — authenticated provenance | The versioned trust and checkpoint evaluators use caller-selected anchors. `signer_id` remains an opaque asserted identifier. The profiles do not define identity canonicalization, general delegation, anchor lifecycle, or a production trust service. | Independently review encodings and evaluators. Define identity and delegation policy, durable anchor distribution and lifecycle, and production time/revocation processes. |
| P1 — production cryptography | Pinned ACVP and Wycheproof verification cases run in Rust and are independently cross-checked with pinned PyCA/OpenSSL in CI. This is vector evidence, not a provider assessment or review of every malformed input class. | Keep vector checks in CI. Select and review the production provider; assess target timing and memory, key generation and signing if used, secure entropy, and custody. |
| P1 — dependency assurance | RustCrypto `ml-dsa 0.1.3` documents that it has not received an independent audit. The repository makes no production-provider or FIPS 140 claim. | Keep the verifier reference-only until an accountable owner selects an assured provider and an independent reviewer assesses the implementation and deployment. [8] |
| P2 — freshness policy | `RR001-CHECKPOINT-JSON-V1` compares a candidate only with an independently supplied accepted head. RR-001 v1 leaves freshness, rollback, and equivocation `unknown` by default. | Preserve the accepted head independently. Production currentness requires rollback-resistant storage and reviewed successor/fork handling. |
| P2 — capsule integrity | The current capsule is `dist/rr001-recovery-capsule.tar.gz`, SHA-256 `c3b51f4ca545c64ff314ab0d7bca3a18aa6f1af28874ad89e3dcf35fe7f8002b`. The prior review-fix capsule `1f688a27…` and pre-review baseline capsule `70e7f3cf…` are historical; the baseline digest remains the provenance for the earlier QEMU result. | Use the current capsule digest and matching validation record in [`tier1-evidence-provenance.md`](tier1-evidence-provenance.md). Do not carry an old digest forward as current evidence. |

## Validation records are snapshot-specific

This report previously combined notes from different source trees. The records below remain separate. Test counts or QEMU results from one row do not transfer to another.

| Snapshot | Source and capsule identity | Recorded result |
|---|---|---|
| Initial transcript-oracle review | Exact source commit was not recorded in the original note. | `cargo fmt`, Rust tests (64 library and 3 integration), Clippy, and 11 Python tests were reported as passing. This is historical review evidence. |
| Follow-up validation based on `6a4c826d8b116b0b09ebb80c90ab30ba08d99fd6` | The notes did not bind the complete run to an exact capsule digest. | 67 Rust unit tests, two vector integration suites, three recovery CLI tests, 37 Python tests, embedded check, offline capsule build, and host trial were reported as passing. Keep this separate from the current PR run. |
| PR implementation snapshot validated in run `51353508553` | PR head at that run: `53e5c71bedd755c1db8063d30c9aa85ddfb59697`; capsule SHA-256 `70e7f3cf8aaca3800aceaeb5c6118f457ffc3e010bade5f312e3359b3050f45f`. | GitHub Actions run [51353508553](https://github.com/pharedichristian-sketch/project-parity/actions/runs/51353508553) passed all four jobs. Local validation reported 67 Rust unit tests, two vector integration suites, four CLI integration tests, and 53 Python tests, plus format, Clippy, release builds, and embedded `no_std` check. The host Tier 1 run is not QEMU or Raspberry Pi evidence. |
| USB-compatible no-clobber publication follow-up | Implementation commit `f02dfbdd5e2f69171f8bcb739291d0458ee926b1`; capsule SHA-256 `c3b51f4ca545c64ff314ab0d7bca3a18aa6f1af28874ad89e3dcf35fe7f8002b`. | Two independent capsule builds matched. The capsule passed checksum, safe extraction/inventory verification (1,600 entries), offline build and 56 Python tests; Rust tests (67 library, 1 recovery-publisher unit, 2 vector suites, 10 CLI tests), Clippy, and host Tier 1 recovery passed. The new fallback is unit-tested with `Unsupported` and `PermissionDenied` hard-link failures and checks create-new/no-clobber output behavior. All four GitHub Actions checks passed on this exact implementation commit in [run 51913893806](https://github.com/pharedichristian-sketch/project-parity/actions/runs/51913893806). No FAT/exFAT volume, QEMU, or physical board was tested. |

The historical and failed QEMU attempts are listed separately in [`tier1-evidence-provenance.md`](tier1-evidence-provenance.md). None establishes QEMU success for the current PR capsule.

## Advisory check

The RustCrypto repeated-hint advisory covers versions `>= 0.0.4` and `< 0.1.0-rc.4`; `0.1.0-rc.4` fixed it. The pinned stable `ml-dsa 0.1.3` is outside that range, and the repository includes a targeted regression test. This is not a vulnerability finding against the current pin. [5] [6]

The RustCrypto timing advisory covers versions earlier than `0.1.0-rc.2` and identifies `0.1.0-rc.3` and later as patched. The pinned `0.1.3` is outside that range. The advisory concerns signing-side decomposition; Project Parity provides reference verification, not production signing. This check does not establish that the crate has no other defects. [7]

## References

[1]: https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.204.pdf "NIST FIPS 204, Module-Lattice-Based Digital Signature Standard"
[2]: https://www.rfc-editor.org/rfc/rfc9052.html "RFC 9052, CBOR Object Signing and Encryption Structures and Process"
[3]: https://www.rfc-editor.org/rfc/rfc9964.html "RFC 9964, ML-DSA for JOSE and COSE"
[4]: https://www.rfc-editor.org/rfc/rfc9679.html "RFC 9679, COSE Key Thumbprint"
[5]: https://github.com/RustCrypto/signatures/security/advisories/GHSA-5x2r-hc65-25f9 "RustCrypto advisory GHSA-5x2r-hc65-25f9"
[6]: https://www.cve.org/CVERecord?id=CVE-2026-24850 "CVE-2026-24850 record"
[7]: https://github.com/RustCrypto/signatures/security/advisories/GHSA-hcp2-x6j4-29j7 "RustCrypto advisory GHSA-hcp2-x6j4-29j7"
[8]: https://docs.rs/ml-dsa/0.1.3/ml_dsa/ "RustCrypto ml-dsa 0.1.3 documentation"
