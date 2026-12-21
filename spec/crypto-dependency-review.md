# ML-DSA implementation dependency review

**Status:** Engineering dependency review — not a cryptographic audit.

**Reviewed version:** RustCrypto `ml-dsa` 0.1.3

**Use in Project Parity:** Reference ML-DSA-65 verification only.

## 1. Selection rationale

The current reference verifier uses the RustCrypto `ml-dsa` crate because it:

- Implements the FIPS 204 ML-DSA algorithm family.
- Provides an allocation-free `no_std` configuration suitable for the current crate architecture.
- Exposes pure ML-DSA verification with an explicit context parameter.
- Supports the ML-DSA-65 public-key and signature encodings required by the frozen COSE profile.

The dependency is pinned exactly to 0.1.3 in `Cargo.toml`, with default features disabled and the `zeroize` feature enabled.

## 2. Audit and security status

The upstream crate documentation explicitly states that the implementation has never been independently audited. Project Parity therefore treats it as a reference implementation for protocol development and interoperability testing only.

The project makes no claim that this dependency is production-approved, FIPS 140 validated, independently audited or free of implementation defects. Successful unit tests and FIPS 204 test-vector results do not replace a cryptographic audit.

## 3. Known upstream security advisories reviewed

### Repeated ML-DSA hint indices

GitHub advisory `GHSA-5x2r-hc65-25f9`, CVE-2026-24850, describes acceptance of duplicate hint indices in affected prerelease versions. The affected versions were up to `0.1.0-rc.3`; the advisory identifies `0.1.0-rc.4` and later as patched.

The pinned `0.1.3` release is later than that patched prerelease boundary. Project Parity also includes a local regression test that starts from a valid ML-DSA-65 signature, duplicates a hint index within one polynomial and requires the signature decoder to reject it.

The local regression test exercises the same invalid encoding class as C2SP Wycheproof ML-DSA-65 verification test case 19. It is not a copy of the complete upstream Wycheproof vector.

### Timing side-channel in decomposition

GitHub advisory `GHSA-hcp2-x6j4-29j7` describes a timing side-channel in affected versions earlier than `0.1.0-rc.3`; the advisory identifies `0.1.0-rc.3` and later as patched. The pinned `0.1.3` release is later than that patched prerelease boundary.

These version comparisons address only the cited advisories. They do not establish that the selected release has no other vulnerabilities.

## 4. Required validation before production consideration

Before any production use, the project must:

1. Run the applicable NIST ACVP FIPS 204 key-generation, signature-generation and signature-verification vectors, including negative and malformed cases.
2. Run the applicable C2SP Wycheproof ML-DSA verification vectors, including repeated-hint and malformed-key cases.
3. Cross-check valid and invalid cases against at least one independent implementation.
4. Review constant-time and memory behavior for the actual target architecture and compiler.
5. Commission an independent cryptographic implementation review.
6. Define secure key generation, entropy, storage, access control, rotation, revocation, compromise response and destruction.
7. Evaluate whether a separately validated cryptographic module is required by the deployment environment.

A production signing service is not provided by the current code. The signing key in tests is deterministic test material only.

## 5. Maintenance policy

- Keep the dependency version exact-pinned.
- Review upstream release notes and security advisories before every update.
- Do not automatically accept a new release solely because it is newer.
- Re-run all project tests, NIST vectors, Wycheproof vectors and independent interoperability checks after an update.
- If a critical or high-severity issue affects the pinned version, suspend claims that depend on that verifier until a reviewed fix is adopted.

## 6. Sources

- [RustCrypto ML-DSA crate documentation](https://docs.rs/ml-dsa/0.1.3/ml_dsa/)
- [RustCrypto security advisory: repeated hint indices, GHSA-5x2r-hc65-25f9](https://github.com/RustCrypto/signatures/security/advisories/GHSA-5x2r-hc65-25f9)
- [RustCrypto security advisory: timing side-channel, GHSA-hcp2-x6j4-29j7](https://github.com/RustCrypto/signatures/security/advisories/GHSA-hcp2-x6j4-29j7)
- [C2SP Wycheproof ML-DSA-65 verification vectors](https://github.com/C2SP/wycheproof/blob/main/testvectors_v1/mldsa_65_verify_test.json)
- [NIST ACVP ML-DSA test-vector specification](https://pages.nist.gov/ACVP/draft-celi-acvp-ml-dsa.html)
- [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)
