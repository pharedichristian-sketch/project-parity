# RR-001 cryptographic audit

At baseline `acb44d9`, the source-level review found no demonstrated cryptographic defect in the fixed COSE parser or ML-DSA-65 verification path. The main blocker to making offline signer-provenance claims is the unfinished trust-evidence profile. The implementation also needs independent conformance and interoperability evidence before production consideration.

**Review status:** Internal source-level audit by Manus AI. This is not a third-party cryptographic audit, a formal proof, a FIPS 140 validation, or a machine-code timing assessment. The implementation remains reference-only, as the repository states.

## What the review verified

The envelope parser accepts one exact 3,408-byte tagged COSE_Sign1 encoding. It checks fixed structural bytes and rejects alternate lengths, headers, encodings, and trailing data. The verifier uses ML-DSA-65 only, checks the 1,952-byte public key and 3,309-byte signature lengths, recomputes the COSE key thumbprint, and verifies the protected-header bytes and exact manifest payload. The local profile’s algorithm `-49` is the registered COSE algorithm for ML-DSA-65. [3]

The signed input matches COSE’s `Signature1` structure: the protected-header byte string, empty external AAD, and detached payload are encoded into the transcript before signature verification. COSE also requires the application to establish that the key belongs to the claimed signer and that the signer is authorized. A successful signature check alone does not establish either fact. [2]

The implementation’s repeated-hint negative test mutates a valid ML-DSA-65 signature and expects its decoder to reject the malformed encoding. This matches FIPS 204’s `HintBitUnpack` rule that indices within each polynomial must be strictly increasing. [1] The reviewer also checked the COSE thumbprint construction. It hashes the required key parameters encoded as deterministic CBOR, as specified by RFC 9679. A thumbprint is a key identifier, not an authorization proof. [4]

The test fixture previously used the same transcript builder for signing and verification. To close that narrow self-consistency gap, this PR adds a frozen SHA-256 oracle for a 263-byte transcript, independently computed from the RR-001 wire-format bytes using Python’s standard library. The expected digest is `fe104c2e2d1dd46bf9db3aa0a31d4ee0e3c8384344e2b2dc6404e523a69e0cc4`. This changes tests only; it does not change cryptographic behavior.

After that change, `cargo fmt --all -- --check`, `cargo +1.100.1 test --locked --all-targets`, `cargo +1.100.1 clippy --locked --all-targets -- -D warnings`, and `python3 -m unittest discover -s tests -v` passed. Rust reported 64 library tests and 3 integration tests passed; Python reported 11 tests passed.

## Findings and remaining work

| Priority | Finding | Required work and exit condition |
|---|---|---|
| P1 — before authenticated-provenance claims | The verifier can establish that a supplied key verifies a signature, but the project has no frozen, deployable offline trust-bundle format or trust-anchor bootstrap process. Identity, signing scope, delegation, revocation, and timestamp formats remain open. | Specify and version the trust bundle and verifier policy. Define independent trust-anchor acquisition, signer identity and authority scope, key lifecycle, historical revocation/compromise evaluation, timestamp evidence, and explicit `unknown` outcomes. Test decisions offline using preserved evidence. |
| P1 — before production crypto use | Project tests do not yet establish ML-DSA conformance or interoperability against an independent implementation. Current valid-signature tests create and verify the signature with the same dependency. | Add source-pinned NIST ACVP and C2SP Wycheproof ML-DSA-65 vectors, including invalid and malformed cases. Cross-check them and fixed signature vectors with an independent implementation in CI. Record vector provenance and file digests. |
| P1 — before production crypto use | RustCrypto `ml-dsa 0.1.3` documents that it has never been independently audited. The repository makes no production-provider or FIPS 140 claim. | Select and review the eventual production provider, assess target-specific timing and memory behavior, define secure entropy and key custody, and commission independent implementation review. Keep the present verifier labeled reference-only until these gates pass. [8] |
| P2 — if freshness or a single current history is required | The signed manifest does not define a monotonic generation, rollback rule, or equivocation/fork policy. A valid signature cannot tell an offline verifier that an archive is the newest state. | Either document historical/integrity-only semantics or define a signed sequence/checkpoint and offline-preserved transparency evidence with rollback and fork handling. |
| P2 — capsule/build integrity | The capsule verifier checks inventoried files but currently accepts additional unlisted files. Normal CI and `cargo vendor` also omit `--locked`, and workflow actions use mutable major-version tags. These are build and inventory hardening gaps, not demonstrated ML-DSA defects. | Reject unlisted files, symlinks, and paths escaping the capsule root, with a regression test. Enforce the committed lockfile in every dependency-resolution path and pin workflow actions to verified commit SHAs. |

The first three items are production gates. The capsule and CI hardening items should be tracked separately from cryptographic correctness. These priorities preserve Project Parity’s stated order: recoverability first, verifiability second, provenance third, with longevity throughout.

## Advisory check

The RustCrypto repeated-hint advisory covers versions `>= 0.0.4` and `< 0.1.0-rc.4`; `0.1.0-rc.4` fixed it. The repository pins stable `ml-dsa 0.1.3`, which is outside that range. The repository also contains a targeted repeated-hint regression test. This advisory is not a vulnerability finding against the current pin. [5] [6]

The RustCrypto timing advisory covers versions earlier than `0.1.0-rc.2` and identifies `0.1.0-rc.3` and later as patched. The pinned `0.1.3` is outside that range. The advisory concerns signing-side decomposition; Project Parity uses this dependency for reference verification and does not provide production signing. This check does not establish that the crate has no other defects. [7]

## References

[1]: https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.204.pdf "NIST FIPS 204, Module-Lattice-Based Digital Signature Standard"
[2]: https://www.rfc-editor.org/rfc/rfc9052.html "RFC 9052, CBOR Object Signing and Encryption Structures and Process"
[3]: https://www.rfc-editor.org/rfc/rfc9964.html "RFC 9964, ML-DSA for JOSE and COSE"
[4]: https://www.rfc-editor.org/rfc/rfc9679.html "RFC 9679, COSE Key Thumbprint"
[5]: https://github.com/RustCrypto/signatures/security/advisories/GHSA-5x2r-hc65-25f9 "RustCrypto advisory GHSA-5x2r-hc65-25f9"
[6]: https://www.cve.org/CVERecord?id=CVE-2026-24850 "CVE-2026-24850 record"
[7]: https://github.com/RustCrypto/signatures/security/advisories/GHSA-hcp2-x6j4-29j7 "RustCrypto advisory GHSA-hcp2-x6j4-29j7"
[8]: https://docs.rs/ml-dsa/0.1.3/ml_dsa/ "RustCrypto ml-dsa 0.1.3 documentation"
