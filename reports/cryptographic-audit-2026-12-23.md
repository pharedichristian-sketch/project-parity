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
| P1 — before authenticated-provenance claims | A conservative offline bootstrap and explicit `unknown` decision semantics are now documented, but there is still no frozen trust-bundle encoding or implemented trust evaluator. Identity, signing scope, delegation, revocation, timestamp, and anchor lifecycle formats remain open. | Freeze and implement an interoperable offline evidence format and decision policy; test trust decisions with independently bootstrapped anchors, preserved authorization/status/time evidence, and explicit unknown handling. Until then, no authenticated-provenance claim. |
| P1 — before production crypto use | Source-pinned ACVP and Wycheproof verification cases are now executed by Rust and independently cross-checked using pinned PyCA/OpenSSL in CI. This is vector conformance evidence, not an audit or production-provider validation; it does not cover signing operations or all malformed classes. | Keep vector checks in CI; add production-provider key-generation/signature-generation validation as applicable, target-specific timing/memory review, independent cryptographic review, and operational key-custody assessment. |
| P1 — before production crypto use | RustCrypto `ml-dsa 0.1.3` documents that it has never been independently audited. The repository makes no production-provider or FIPS 140 claim. | Select and review the eventual production provider, assess target-specific timing and memory behavior, define secure entropy and key custody, and commission independent implementation review. Keep the present verifier labeled reference-only until these gates pass. [8] |
| P2 — freshness policy | `spec/freshness-policy.md` now specifies RR-001 v1 history/integrity-only semantics and reports freshness, rollback, and equivocation as `unknown` absent an authenticated checkpoint. V1 itself still has no monotonic generation or checkpoint implementation. | No v1 currentness claim. A future checkpoint-capable profile requires a separate versioned format, anti-rollback storage, successor/fork handling, and offline-preserved evidence. |
| P2 — capsule/build integrity | The verifier and builder now reject malformed manifests, duplicate keys, traversal/non-portable paths, symlinks, special files, and unlisted files/directories, with regression tests. Cargo dependency resolution is locked and GitHub Actions are pinned to verified commit SHAs. | Local non-QEMU gates passed; the 1,589-file capsule rebuilt byte-identically twice, its inventory verified, and its extracted offline build and host Tier 1 trial passed. Capsule SHA-256: `ef1c64ee3790237a38091f305cf4843a9630202ed869d4f8b347b58e8f1ec783`. CI is configured to rerun on the pushed PR commit. |

The first three items are production gates. The capsule and CI hardening items should be tracked separately from cryptographic correctness. These priorities preserve Project Parity’s stated order: recoverability first, verifiability second, provenance third, with longevity throughout.

## Follow-up implementation status

The follow-up branch adds NIST ACVP FIPS 204 sample inputs and expected results plus C2SP Wycheproof ML-DSA-65 vectors at pinned upstream commits. Rust integration tests execute the 15 ML-DSA-65 pure/external ACVP cases and all 210 Wycheproof cases. A separate CI-only PyCA `cryptography` 51.0.1 job checks the same selected NIST cases and all Wycheproof cases; exact Python wheel hashes are recorded. The corpus file digests and licensing/provenance notes are in `vectors/upstream/README.md`.

The trust documents now define independent offline anchor bootstrap and `valid`/`invalid`/`unknown` outcomes, while explicitly leaving the bundle encoding and evaluator unimplemented. The freshness policy states that RR-001 v1 cannot prove currentness and defaults freshness, rollback, and equivocation to `unknown`. Capsule inventory/path checks, symlink/special-file rejection, `--locked` Cargo commands, and immutable Action pins are implemented in this branch. Local validation passed: formatting; 64 Rust unit tests, both vector integration tests, and 3 CLI integration tests; Clippy with warnings denied; embedded `thumbv7em-none-eabihf` no_std compilation; all 21 Python tests; the independent PyCA check (15 ACVP and 210 Wycheproof cases); and two byte-identical capsule builds followed by strict inventory verification and the extracted offline host Tier 1 trial. The Tier 1 recovery was byte-identical, recovered the checked-in sample documents exactly, and rejected insufficient/conflicting shards and a mutated signature. This is host-only evidence, not Raspberry Pi evidence. The checked-in capsule SHA-256 is `ef1c64ee3790237a38091f305cf4843a9630202ed869d4f8b347b58e8f1ec783`. QEMU remains deliberately unrun and reserved as the final validation step.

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
