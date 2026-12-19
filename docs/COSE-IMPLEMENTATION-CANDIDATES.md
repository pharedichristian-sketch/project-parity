# RR-001 COSE and ML-DSA Implementation Candidate Assessment

**Status:** research assessment; no dependency or algorithm selected.  
**Date:** 2026-12-19  
**Purpose:** identify a defensible independent test path for the detached COSE_Sign manifest-authentication profile.

## 1. Executive finding

A practical interoperability experiment can be built from two separate layers:

1. COSE message handling: Rust `coset` and Python `PyCOSE` are candidate independent implementations of COSE_Sign and detached payload handling.
2. ML-DSA primitive verification: OpenSSL 3.5 and RustCrypto `ml-dsa` are candidate independent cryptographic implementations. A third independent verifier, `mldsa-py`, may be useful for verification-only cross-checks.

This is a candidate test matrix, not a production dependency decision. None of these findings alone establishes production suitability, independent audit status, or FIPS 140-3 validation for a deployment.

## 2. COSE implementation candidates

### 2.1 Rust: `coset`

The current docs.rs release surfaced during research is `coset 0.4.2`. It exposes:
- `CoseSign` and `CoseSignature` structures;
- parsing and serialization through `CborSerializable`;
- detached payload representation (`payload: Option<Vec<u8>>`);
- `CoseSign::tbs_detached_data`;
- `CoseSign::verify_detached_signature`; and
- `CoseSignBuilder::add_detached_signature`.

The detached-signature builder accepts a callback over the serialized to-be-signed bytes, allowing the cryptographic provider to remain separate from the COSE data model.

The crate is built on Ciborium. The project must not assume that its normal serializer enforces every RR-001 deterministic-encoding rule. The interoperability harness must compare actual emitted bytes, preserve received protected-header byte strings, and reject non-profile encodings itself where required.

The crate supports no_std when its std feature is disabled, but uses alloc. This is not a zero-allocation implementation and must be measured against the archive reader's memory budget.

Candidate role: primary Rust COSE structure and Sig_structure implementation for the experiment.

### 2.2 Python: `PyCOSE`

The current documentation surfaced during research describes `SignMessage` for multi-signature COSE_Sign messages. It supports attached or detached payloads; detached content is supplied separately through the detached-payload argument during signing and verification.

Candidate role: independent COSE parser/encoder and detached-payload cross-check. The harness must determine whether its algorithm registry can cleanly accommodate the registered ML-DSA COSE algorithm identifiers without changing or weakening the profile. If it cannot, use it for structural parsing and use an independently implemented Sig_structure/crypto adapter for the ML-DSA verification test. Do not silently substitute a different COSE message type.

### 2.3 Candidate selection boundary

Use `coset` and `PyCOSE` for the first structural interoperability experiment. This is a test-tool selection only. Neither library is approved as the production RR-001 parser at this stage.

A parser/encoder pair is not accepted merely because both can serialize a COSE object. The harness must prove:
- exact COSE_Sign tag and array shape;
- detached payload represented as CBOR null;
- exact protected-header byte-string preservation;
- exact Sig_structure bytes;
- strict RR-001 deterministic encoding checks; and
- rejection of malformed and oversized objects.

## 3. ML-DSA implementation candidates

### 3.1 OpenSSL 3.5

OpenSSL 3.5.10 is the current 3.5 LTS patch release identified during this assessment. Its documentation describes ML-DSA-44, ML-DSA-65 and ML-DSA-87 key and signature operations in its default and FIPS providers. The CI experiment should pin the OpenSSL source release and verify its published checksum rather than relying on the runner's system OpenSSL. Its documented ML-DSA signature context-string parameter defaults to empty, matching the empty ML-DSA context requirement in the COSE registration.

Important distinction: the presence of an algorithm in an OpenSSL FIPS provider does not by itself establish that a particular installation, build, operating mode or use case is covered by a validated FIPS 140-3 module. Any compliance claim requires checking the exact validated module, certificate, security policy, configuration and operational environment.

Candidate role: independent ML-DSA key/signature implementation for cross-verification, and a possible reference for interoperability vectors.

### 3.2 RustCrypto `ml-dsa`

The RustCrypto crate implements FIPS 204 ML-DSA-44, -65 and -87 in pure Rust. Its own documentation explicitly says the implementation has not been independently audited.

Candidate role: Rust implementation under evaluation, not a production endorsement. Before adoption, assess audit status, side-channel posture, key handling and zeroization, dependencies, no_std/alloc requirements, target memory, performance, test vectors and maintenance.

### 3.3 `mldsa-py` verification-only candidate

The surfaced project describes a pure-Python ML-DSA verifier with no signing/key-generation functionality, specifically noting that Python cannot safely handle secret material in constant time.

Candidate role: optional third-party verification-only cross-check using public keys, signatures and public test messages. Do not use it to generate or protect production signing keys.

## 4. Proposed staged test architecture

### Stage A — structural COSE tests (no cryptography)

1. Generate a fresh, ephemeral ML-DSA test key pair inside the CI job using the pinned OpenSSL build. Do not commit private keys, seeds or generated signature blobs.
2. Construct the complete COSE_Sign object using a real signature over the exact deterministic Sig_structure bytes.
3. Parse the same signed envelope with `coset` and `PyCOSE`.
4. Re-encode with each implementation and compare against the RR-001 deterministic profile.
5. Confirm both expose the same exact body-protected and signer-protected bytes.
6. Verify the real signature independently and reject the malformed cases listed in `COSE-INTEROPERABILITY-TESTS.md`.

No dummy, placeholder, zero-filled or fabricated signature values are permitted anywhere in the repository or CI fixtures. A COSE envelope test must contain a signature produced by a real implementation from a generated test key. The key and signature remain ephemeral CI artifacts unless a separately reviewed, provenance-documented test vector is intentionally published.

### Stage B — Sig_structure agreement

For one and then two signers, independently obtain the bytes-to-be-signed from both COSE implementations. Compare those bytes against an independently generated RFC 9052 Sig_structure vector.

The context must be exactly `Signature`, not `Signature1`. The external AAD must be the fixed RR-001 32-byte value. The detached payload must be the exact 140-byte manifest header.

Any disagreement blocks cryptographic integration. Do not work around it by signing the output of whichever implementation happens to be convenient.

### Stage C — ML-DSA primitive cross-verification

Generate fresh, non-production test keys inside CI for each run. Never commit private keys or seeds. If a stable public test vector is later published, include complete implementation provenance and independently validate it before committing.

- OpenSSL signs; RustCrypto verifies.
- RustCrypto signs; OpenSSL verifies.
- Where practical, `mldsa-py` independently verifies both signatures.
- Test the exact message bytes equal to the agreed Sig_structure.
- Use the empty ML-DSA context string required by the COSE algorithm registration.
- Mutate the message, context, public key and signature independently; each invalid case must fail.

For deterministic reproducibility, record the seed/test-key provenance and implementation versions. Test keys and seeds must never be production secrets.

### Stage D — complete COSE_Sign interoperability

1. Build the detached COSE_Sign envelope in implementation A and verify it in implementation B.
2. Reverse the direction.
3. Repeat with two independent signer entries.
4. Confirm that each signature is over the same detached manifest header and fixed external AAD, with the correct per-signer protected header.
5. Confirm that trust policy is evaluated separately; two valid signatures do not automatically satisfy a threshold or signer-role policy.

### Stage E — constrained target assessment

Only after correctness:
- measure peak stack and heap use;
- measure public-key and signature buffering;
- measure verification latency on intended low-resource targets;
- test bounded parsing before allocation;
- test no_std compatibility separately from allocation-free operation; and
- record compiler, target, feature flags and dependency lockfile.

## 5. Algorithm identifier and context constraints

RFC 9964 registers the COSE identifiers:
- ML-DSA-44: `-48`
- ML-DSA-65: `-49`
- ML-DSA-87: `-50`

The COSE registration requires the ML-DSA context string to be empty. This is distinct from the COSE external_aad: external_aad is part of the COSE Sig_structure message, while the ML-DSA context string is the separate algorithm-level context parameter. Do not conflate them.

The first structural test fixture may use `-49` to exercise the protected algorithm field, but this does not select ML-DSA-65 for the final profile.

## 6. Risks and explicit non-decisions

- No production COSE dependency selected.
- No production ML-DSA library selected.
- No parameter set selected.
- No claim of FIPS 140-3 validation made.
- No claim of independent security audit made for RustCrypto `ml-dsa`.
- No claim that serializer defaults meet RR-001 deterministic encoding.
- No dummy, placeholder, zero-filled or fabricated signature values are allowed in repository files or CI fixtures.
- No trust threshold, signer role or key lifecycle policy is defined here.

## 7. Acceptance gate

The candidate stack may advance to a prototype only after:
1. both COSE implementations agree on exact Sig_structure bytes;
2. both independent ML-DSA implementations cross-verify signatures over those exact bytes;
3. all structural and cryptographic negative tests fail closed;
4. deterministic envelope checks pass independently of library defaults; and
5. resource use is measured on the intended constrained target.

Production selection additionally requires security review, dependency review, key-management design, long-term maintenance assessment and independent cryptographic review appropriate to the deployment risk.

## 8. Research references

- `coset` 0.4.2 API documentation: `CoseSign`, detached signature methods and builder.
- PyCOSE 0.9 `SignMessage` documentation: multi-signature COSE_Sign and detached payload handling.
- OpenSSL 3.5 `EVP_PKEY-ML-DSA` and `EVP_SIGNATURE-ML-DSA` documentation.
- RustCrypto `ml-dsa` documentation and its explicit unaudited warning.
- FiloSottile `mldsa-py` project documentation for verification-only ML-DSA.
- RFC 9052, RFC 8949 and RFC 9964.

This document records a reproducible research plan, not a completed interoperability result.
