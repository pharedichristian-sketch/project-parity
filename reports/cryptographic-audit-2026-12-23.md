# RR-001 cryptographic audit

At baseline `acb44d9`, the source-level review found no demonstrated cryptographic defect in the fixed COSE parser or ML-DSA-65 verification path. The follow-up now implements narrow, separately versioned trust-evidence and checkpoint sidecar profiles. Those reference evaluators reduce format gaps but do not close production trust, provider, operator, or anti-rollback gates.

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
| P1 — before authenticated-provenance claims | `RR001-TRUST-EVIDENCE-JSON-V1` and `RR001-CHECKPOINT-JSON-V1` now define narrow, versioned reference sidecars and evaluators. The trust profile uses three caller-selected anchors and makes `signer_id` an opaque asserted identifier. It does not define identity canonicalization, general delegation, anchor lifecycle, or a production trust service. | Independently review the encodings and evaluator; define identity and delegation policy, durable anchor distribution/lifecycle, and production time/revocation authority processes. Do not make authenticated-provenance production claims until those gates pass. |
| P1 — before production crypto use | Source-pinned ACVP and Wycheproof verification cases are now executed by Rust and independently cross-checked using pinned PyCA/OpenSSL in CI. This is vector conformance evidence, not an audit or production-provider validation; it does not cover signing operations or all malformed classes. | Keep vector checks in CI; add production-provider key-generation/signature-generation validation as applicable, target-specific timing/memory review, independent cryptographic review, and operational key-custody assessment. |
| P1 — before production crypto use | RustCrypto `ml-dsa 0.1.3` documents that it has never been independently audited. The repository makes no production-provider or FIPS 140 claim. | Select and review the eventual production provider, assess target-specific timing and memory behavior, define secure entropy and key custody, and commission independent implementation review. Keep the present verifier labeled reference-only until these gates pass. [8] |
| P2 — freshness policy | `RR001-CHECKPOINT-JSON-V1` now compares a candidate with an independently supplied accepted checkpoint. Results are relative only to that head. RR-001 v1 still reports freshness, rollback, and equivocation as `unknown` by default. | Preserve the accepted head independently. Production currentness needs rollback-resistant storage and reviewed successor/fork handling. No global latestness or absence-of-fork claim is made by the reference evaluator. |
| P2 — capsule/build integrity | The capsule verifier and builder reject malformed inventories, duplicate keys, traversal/non-portable paths, symlinks, special files, and unlisted files/directories. The new trust/checkpoint tools and raw verifier are now included in the reproducible offline capsule. | Local non-QEMU gates passed; two capsule builds were byte-identical, strict inventory verification passed, and the extracted offline build and host Tier 1 trial passed. Capsule SHA-256: `43a356ee5944564428db2890754da325c53e22496d08577451190009120e170a`. PR CI must rerun after push. |

The first three items are production gates. The capsule and CI hardening items should be tracked separately from cryptographic correctness. These priorities preserve Project Parity’s stated order: recoverability first, verifiability second, provenance third, with longevity throughout.

## Follow-up implementation status

The follow-up branch adds NIST ACVP FIPS 204 sample inputs and expected results plus C2SP Wycheproof ML-DSA-65 vectors at pinned upstream commits. Rust integration tests execute the 15 ML-DSA-65 pure/external ACVP cases and all 210 Wycheproof cases. CI's PyCA `cryptography` 51.0.1 job independently checks the same selected cases; exact wheel hashes are recorded. The local AArch64 sandbox could not run that x86_64-only wheel lock. A hash-verified install rejected the available AArch64 wheel, so the lock was not bypassed. The corpus file digests and provenance notes are in `vectors/upstream/README.md`.

The new trust profile signs authorization, complete revocation-status, and timestamp statements under separate domain strings and contexts. Its anchors are caller-supplied and out of band. Missing authority, historical coverage, or known compromise time remains `unknown`. The raw verifier API accepts explicit ML-DSA context bytes. The checkpoint sidecar signs a fixed 122-byte body and compares a candidate only against an operator-supplied accepted head. RR-001 v1 still defaults freshness, rollback, and equivocation to `unknown`. A local accepted-head file is not rollback-resistant storage.

On the working tree based on `6a4c826d8b116b0b09ebb80c90ab30ba08d99fd6`, validation passed: Rust formatting; 67 Rust unit tests, both vector integration suites, and 3 recovery CLI integration tests; Clippy with warnings denied; embedded `thumbv7em-none-eabihf` no_std compilation; and 37 standard-library Python tests. The new tests check valid context-bound verification, exact profile message encodings, strict duplicate/non-finite JSON rejection, complete manifest invariants, unknown results, rollback and observed same-generation forks. The capsule rebuilt byte-identically twice. Its strict inventory passed, as did the extracted offline build and host Tier 1 trial. Recovery was byte-identical, the sample documents were recovered, and insufficient/conflicting shards were rejected. This is host-only evidence, not Raspberry Pi evidence.

The fresh QEMU trial is still running as PID 36837 under its two-hour watchdog. It was launched against the earlier commit and capsule `ef1c64ee3790237a38091f305cf4843a9630202ed869d4f8b347b58e8f1ec783`, before these trust/checkpoint edits. As of the latest check it had run for about 1 hour 39 minutes at about 331% CPU; both serial logs and the host log were empty, with no guest report or completion marker. It has not been stopped. It does not validate the current working tree or rebuilt capsule and is not a per-change gate.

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
