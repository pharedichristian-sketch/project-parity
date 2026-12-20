# RR-001 security and signature architecture

**Status:** Architecture decision record — not a normative wire-format specification.

**Purpose:** Define the security boundary between archive integrity, signer authentication, key trust, confidentiality and post-quantum migration before implementing signatures.

## 1. Current security boundary

RR-001 v1 currently provides:

- CRC-32C for accidental record-corruption detection.
- Reed–Solomon RS(14,10) for known-erasure recovery.
- SHA-256 data and parity Merkle commitments for integrity relative to manifest roots.
- A fixed 140-byte manifest header that carries those roots.

The v1 manifest is **unsigned**. A matching Merkle root proves that content matches the supplied commitment; it does not prove who created the archive, who authorized the signer, when the archive existed, or whether its knowledge is true.

No current RR-001 release claims authenticated provenance, confidentiality, FIPS 140 validation, or end-to-end post-quantum security.

## 2. Separate security functions

These functions MUST remain distinct:

| Function | Purpose | Candidate or current mechanism |
|---|---|---|
| Accidental-error detection | Detect damaged record bytes | CRC-32C |
| Erasure recovery | Reconstruct missing known shards | RS(14,10) |
| Content integrity | Match archive bytes to committed roots | SHA-256 in v1 |
| Signer authentication | Verify a signer authorized a manifest | ML-DSA-65 candidate |
| Key trust | Bind a public key to an organization/person and authority | Separate trust evidence |
| Time evidence | Establish that a signature existed by a trusted time | Trusted timestamp evidence |
| Confidentiality | Protect private archive contents or transport sessions | Not required for public archives; KEM plus symmetric authenticated encryption if later required |

A KEM is not a signature algorithm. ML-KEM MUST NOT be used to authenticate a manifest.

## 3. Initial post-quantum signature candidate

The initial candidate for a detached manifest signature is **ML-DSA-65**, as specified by NIST FIPS 204.

FIPS 204 assigns ML-DSA-65 security strength Category 3 and specifies these encoded sizes:

- Public key: 1,952 bytes.
- Private key: 4,032 bytes.
- Signature: 3,309 bytes.

A conforming verifier MUST reject public keys and signatures whose lengths do not match the selected parameter set. FIPS 204 also requires at least 192-bit security strength from the approved random bit generator used for ML-DSA-65 key generation. Its default hedged signing procedure uses fresh 32-byte randomness. A signing key pair MUST be dedicated to its signature purpose and MUST NOT be reused for unrelated cryptographic purposes.

Normative source: [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), especially Sections 3.5–3.6, 4, 5.1–5.3 and Table 2. The FIPS 204 publication page maintains errata; implementations MUST track the current publication and applicable errata.

## 4. Proposed manifest-signing operation

The manifest header is only 140 bytes. The preferred initial operation is therefore pure ML-DSA-65 over a small domain-separated message, rather than pre-hashing a large archive and using HashML-DSA.

Proposed signing context:

- ASCII bytes: `RR001-MANIFEST-V1`
- Length: 17 bytes, within the FIPS 204 context limit.

Proposed signed message:

- 16-byte domain separator: ASCII `PARITY_SIGNED_M1`
- Followed by the exact 140 serialized manifest-header bytes.

The signer signs those exact 156 bytes with ML-DSA-65 using the stated context. The verifier reconstructs the same message and context and verifies the signature.

No parser may normalize, reserialize, reorder or otherwise change the manifest bytes before signature verification. The exact byte string is the signed object.

This operation is a design candidate only. Its envelope encoding and identifiers are not frozen by this document.

## 5. Detached envelope and trust evidence

A detached signature is preferred so the 140-byte manifest format remains stable and multiple signature algorithms can be added without changing the archive data format.

The eventual signature envelope must identify at least:

- Envelope version.
- Signature algorithm and parameter set.
- Signer key identifier.
- Public-key encoding or a resolvable key reference.
- Signature bytes.

A public key included in an envelope is not self-authenticating. It does not establish that the key belongs to a claimed person or organization.

A separate, portable trust bundle must preserve enough evidence for future offline verification:

- The public-key authorization chain or explicit trust anchor.
- The signer identity and scope of authority.
- Key validity interval and purpose restrictions.
- Key rotation and successor-key relationships.
- Revocation or compromise status evidence, including its effective time.
- Trusted timestamp evidence for the signed manifest.
- The trust policy and its version used to make the verification decision.

The trust-bundle format, timestamp authority model, revocation model, signer identity model and exact signature-envelope bytes remain open design decisions. They MUST be specified before a production signature profile is declared complete.

## 6. ML-KEM is conditional, not part of signing

NIST FIPS 203 specifies ML-KEM for establishing a shared secret over a public channel. ML-KEM-768 is a candidate only if RR-001 later requires encryption or secure key establishment.

A public archive that needs integrity and signer authentication does not need ML-KEM merely to sign or verify a manifest. If confidentiality is introduced, the protocol must separately specify the KEM, key derivation, symmetric authenticated-encryption algorithm, nonce rules, key rotation and recovery consequences. ML-KEM alone does not encrypt an archive.

Normative sources: [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) and [NIST SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final).

## 7. Hash-suite boundary and migration

RR-001 v1 uses SHA-256 for its data and parity commitment trees. This architecture does not claim that the complete v1 integrity system meets ML-DSA-65 Category 3 strength against quantum attacks.

The signature algorithm and the archive hash suite are separate protocol choices. A future stronger hash suite must receive a distinct, explicit profile/version with its own domain separators, vector set, interoperability tests and migration rules. Implementations MUST NOT silently reinterpret v1 SHA-256 commitments as a different hash algorithm.

The signature profile must not claim a stronger end-to-end security level than the weakest relevant primitive, trust assumption or operational control.

## 8. Implementation gates

Before enabling production signatures, the project must:

1. Freeze the signature-envelope and trust-bundle formats.
2. Define key authorization, rotation, compromise, revocation and timestamp evidence.
3. Select an ML-DSA-65 implementation and document its provenance, maintenance status, constant-time properties and applicable validation status.
4. Test against official FIPS 204 known-answer and validation vectors.
5. Enforce exact key and signature lengths, context length and algorithm identifiers.
6. Define secure key generation, custody, backup, rotation and destruction.
7. Define how historical verification survives algorithm deprecation and trust-service disappearance.
8. Add an independent implementation and cross-language signature vectors.
9. State clearly whether any cryptographic module is FIPS 140 validated; algorithm conformance alone is not module validation.

Until these gates are met, RR-001 remains an integrity-and-recovery format with an unsigned manifest. No signature or PQC capability is claimed as implemented.
