# RR-001 security and signature architecture

**Status:** Architecture decision record — not a normative wire-format specification.

**Purpose:** Define the security boundary between archive integrity, signer authentication, key trust, confidentiality and post-quantum migration before implementing signatures.

## 1. Current security boundary

RR-001 v1 currently provides:

- CRC-32C for accidental record-corruption detection.
- Reed–Solomon RS(14,10) for known-erasure recovery.
- SHA-256 data and parity Merkle commitments for integrity relative to manifest roots.
- A fixed 140-byte manifest header that carries those roots.

The v1 manifest is **unsigned**. A matching Merkle root proves that content matches the supplied commitment; it does not prove who created the archive, who authorized the signer, when the archive existed, whether its knowledge is true, or whether it is current.

No current RR-001 release claims authenticated provenance, confidentiality, FIPS 140 validation, or end-to-end post-quantum security.

## 2. Separate security functions

These functions MUST remain distinct:

| Function | Purpose | Candidate or current mechanism |
|---|---|---|
| Accidental-error detection | Detect damaged record bytes | CRC-32C |
| Erasure recovery | Reconstruct missing known shards | RS(14,10) |
| Content integrity | Match archive bytes to committed roots | SHA-256 in v1 |
| Signer authentication | Verify a signer authorized a manifest | ML-DSA-65 signature mathematics plus separate trust evidence |
| Key trust | Bind a public key to an organization/person and authority | Offline trust-anchor policy |
| Time evidence | Establish that a signature existed by a trusted time | Independent timestamp evidence |
| Freshness | Establish that an archive is the accepted current history | Not provided by v1; see `freshness-policy.md` |
| Confidentiality | Protect private archive contents or transport sessions | Not required for public archives; KEM plus symmetric authenticated encryption if later required |

A KEM is not a signature algorithm. ML-KEM MUST NOT be used to authenticate a manifest.

## 3. Initial post-quantum signature candidate

The initial candidate for a detached manifest signature is **ML-DSA-65**, as specified by NIST FIPS 204.

FIPS 204 assigns ML-DSA-65 security strength Category 3 and specifies these encoded sizes:

- Public key: 1,952 bytes.
- Private key: 4,032 bytes.
- Signature: 3,309 bytes.

A conforming verifier MUST reject public keys and signatures whose lengths do not match the selected parameter set. FIPS 204 specifies a 4,032-byte expanded private-key representation; RFC 9964 uses a 32-byte seed representation for COSE/JOSE keys and derives the expanded private key from that seed. FIPS 204 also requires at least 192-bit security strength from the approved random bit generator used for ML-DSA-65 key generation. Signing MUST follow the randomness requirements of FIPS 204. A signing key pair MUST be dedicated to its signature purpose and MUST NOT be reused for unrelated cryptographic purposes.

Normative source: [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), especially Sections 3.5–3.6, 4, 5.1–5.3 and Table 2. The FIPS 204 publication page maintains errata; implementations MUST track the current publication and applicable errata.

## 4. Manifest-signing operation

The normative detached envelope is defined by [`signature-envelope.md`](signature-envelope.md), profile `RR001-COSE-MLDSA65-1`.

The profile uses the registered COSE ML-DSA-65 algorithm identifier -49 from IETF RFC 9964. RFC 9964 requires an empty ML-DSA context parameter for its registered COSE algorithms. RR-001 domain separation is carried in the signed payload as defined by the envelope specification.

The envelope is a tagged, detached COSE_Sign1 object with a deterministic CBOR protected header, a SHA-256 COSE Key Thumbprint identifier, and exactly one ML-DSA-65 signature. Its exact encoding and verification procedure are normative in `signature-envelope.md`.

## 5. Detached envelope and offline trust evidence

A detached signature is preferred so the 140-byte manifest format remains stable and multiple signature algorithms can be added without changing archive data format. The envelope carries a key identifier and signature but does not embed or authenticate the public key.

A public key supplied by an archive or envelope is not self-authenticating. It does not establish that the key belongs to a claimed person or organization. Conservative offline bootstrap and separate `valid`/`invalid`/`unknown` outcomes are documented in [`trust-evidence.md`](trust-evidence.md). The additive `RR001-TRUST-EVIDENCE-JSON-V1` reference profile checks a narrow authorization, revocation-status, and timestamp evidence set against independently supplied anchors; it does not provide a general identity, delegation, key lifecycle, or production trust system. RR-001 v1 has no monotonic generation or trusted checkpoint and therefore does not claim freshness; see [`freshness-policy.md`](freshness-policy.md). The separate checkpoint profile is only a comparison relative to an operator-pinned accepted head.

## 6. ML-KEM is conditional, not part of signing

NIST FIPS 203 specifies ML-KEM for establishing a shared secret over a public channel. ML-KEM-768 is a candidate only if RR-001 later requires encryption or secure key establishment.

A public archive that needs integrity and signer authentication does not need ML-KEM merely to sign or verify a manifest. If confidentiality is introduced, the protocol must separately specify the KEM, key derivation, symmetric authenticated-encryption algorithm, nonce rules, key rotation and recovery consequences. ML-KEM alone does not encrypt an archive.

Normative sources: [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) and [NIST SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final).

## 7. Hash-suite boundary and migration

RR-001 v1 uses SHA-256 for its data and parity commitment trees. This architecture does not claim that the complete v1 integrity system meets ML-DSA-65 Category 3 strength against quantum attacks.

The signature algorithm and the archive hash suite are separate protocol choices. A future stronger hash suite must receive a distinct, explicit profile/version with its own domain separators, vector set, interoperability tests and migration rules. Implementations MUST NOT silently reinterpret v1 SHA-256 commitments as a different hash algorithm.

The signature profile must not claim a stronger end-to-end security level than the weakest relevant primitive, trust assumption or operational control.

## 8. Implementation gates

Before authenticated provenance or production crypto use, the project must:

1. Independently review the implemented offline evidence encodings and decision logic; define identity canonicalization, general delegation, anchor distribution/lifecycle, and operational verifier policy.
2. Define and implement production key rotation, compromise handling, trusted-time and revocation authority lifecycle, rollback-resistant checkpoint storage, and robust fork/equivocation handling.
3. Select and review the eventual ML-DSA-65 production provider; assess target-specific timing and memory behavior.
4. Define secure key generation, entropy, custody, backup, rotation, and destruction.
5. Commission an independent cryptographic implementation review.
6. State clearly whether any cryptographic module is FIPS 140 validated; algorithm conformance alone is not module validation.

Source-pinned NIST ACVP and C2SP Wycheproof ML-DSA-65 verification vectors are now exercised by Rust tests and independently cross-checked in CI with pinned PyCA/OpenSSL. This improves conformance evidence but does not close the production gates above. See `crypto-dependency-review.md`.

## 9. Current reference implementation boundary

The repository includes an allocation-free, `no_std` ML-DSA-65 verification path using RustCrypto `ml-dsa` version 0.1.3. It verifies the exact detached COSE `Signature1` structure defined in `signature-envelope.md`, including the empty ML-DSA context parameter, exact protected-header bytes and RFC 9679 key thumbprint. A separate raw-message verification entry point and thin offline CLI accept an explicit ML-DSA context for the versioned trust/checkpoint evidence messages; they do not change or relax the COSE profile.

The upstream RustCrypto crate explicitly states that it has never been independently audited. Project Parity uses it as a reference implementation for protocol development and interoperability testing only. It is not approved as a production cryptographic provider. The repository does not claim FIPS 140 validation, independent cryptographic audit, hardware key custody or production signing capability.

The deterministic test signing key exists only inside unit tests to generate reproducible verification fixtures. It is not a key-generation or operational signing facility. A production deployment requires a separately reviewed implementation or cryptographic module, secure entropy, controlled key custody and the full signer trust-evidence process.
