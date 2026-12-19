# RR-001 COSE Interoperability Test Specification (Draft)

**Status:** engineering test plan; not a frozen wire-profile amendment.  
**Scope:** deterministic CBOR structure, detached-payload handling, COSE Sig_structure construction, parser rejection behavior, and cross-implementation signature verification.

This document does not select a signature library or claim a cryptographic signature test vector. Signature vectors MUST come from a named, independently validated implementation and fixed test key material. Never substitute fabricated signature bytes.

## 1. Normative source boundary

The profile uses the COSE_Sign structure and its detached-payload form. For each COSE_Signature, the verifier constructs the COSE Sig_structure with context `"Signature"`, the exact received body-protected byte string, the exact received signer-protected byte string, the application external_aad, and the detached payload bytes. The resulting Sig_structure is encoded using deterministic CBOR before the signature operation.

RR-001 additionally proposes deterministic encoding for the transmitted outer envelope and for protected-header maps before they are wrapped as byte strings. This is a stricter RR-001 profile rule, not a universal requirement imposed on all COSE messages by RFC 9052.

References:
- RFC 9052, Sections 4.1, 4.3, 4.4 and 9.
- RFC 8949, Section 4.2.1.
- RFC 9964 for the registered ML-DSA COSE algorithms.

## 2. Fixed candidate values

### 2.1 Body protected map

The map contains exactly one entry: COSE content-type header parameter label 3, with the text value:

`application/vnd.pharedi.rr001-manifest-header.v1`

UTF-8 length: 48 bytes.

Deterministic CBOR encoding of the protected map:

```text
a1 03 78 30
61 70 70 6c 69 63 61 74 69 6f 6e 2f 76 6e 64 2e
70 68 61 72 65 64 69 2e 72 72 30 30 31 2d 6d 61
6e 69 66 65 73 74 2d 68 65 61 64 65 72 2e 76 31
```

The COSE body-protected field contains these bytes as a byte string, not as a nested map.

### 2.2 Signer protected map structural fixture

For a structural-only fixture, use algorithm identifier -49 (ML-DSA-65) and key identifier bytes `01 02 03 04`.

The deterministic CBOR encoding of the protected map is:

```text
a2 01 38 30 04 44 01 02 03 04
```

Interpretation:
- `a2`: map of two pairs
- `01 38 30`: algorithm label 1, integer -49
- `04 44 01 02 03 04`: key identifier label 4, four-byte bstr

This is a structural test fixture only. It contains no signature and does not imply that ML-DSA-65 has been selected for RR-001.

### 2.3 External AAD

Exact ASCII bytes:

`PHAREDI-RR001-MANIFEST-HEADER-V1`

Length: 32 bytes.

Hex:

```text
50 48 41 52 45 44 49 2d 52 52 30 30 31 2d 4d 41
4e 49 46 45 53 54 2d 48 45 41 44 45 52 2d 56 31
```

These bytes are supplied as the external_aad bstr when constructing every signature's Sig_structure. They are not placed in an unprotected header.

### 2.4 Detached payload

The payload is exactly the 140-byte output of `encode_manifest_header_v1`. The transmitted COSE_Sign payload field is CBOR null. The verifier MUST use the exact detached bytes supplied by the caller and MUST NOT parse and re-encode the header before signature verification.

## 3. Sig_structure construction fixture

For every signature entry, construct the following CBOR data item:

```cddl
rr001-sig-structure = [
  "Signature",
  body_protected : bstr,
  sign_protected : bstr,
  external_aad   : bstr,
  payload        : bstr
]
```

The first item is exactly the text string `Signature`, not `Signature1`. The second and third items are the exact protected-header byte strings carried in the COSE object. The fourth is the 32-byte external AAD above. The fifth is the exact 140-byte detached manifest header.

Encode this array using RFC 8949 Core Deterministic Encoding Requirements. Sign or verify those encoded bytes. Do not sign the outer COSE envelope, a JSON representation, a parsed manifest structure, or a re-serialized header.

A complete cryptographic vector MUST publish:
1. the 140-byte manifest header in hex;
2. body-protected bytes in hex;
3. signer-protected bytes in hex;
4. external_aad in hex;
5. the complete deterministic CBOR Sig_structure in hex;
6. public key bytes and their algorithm-specific encoding;
7. signature bytes;
8. implementation name, exact version, configuration and test-key provenance; and
9. expected verification result.

## 4. Envelope structural conformance cases

The parser test suite MUST cover the following.

### Positive structural cases

- One signature entry, detached payload, exact protected maps and empty unprotected maps.
- Two signature entries with distinct key identifiers, sorted by unsigned lexicographic byte ordering of kid.
- Exact tag 98 and exact four-element COSE_Sign array.
- Empty unprotected maps at both body and signer levels.
- Exact 140-byte detached payload supplied externally.

### Negative structural cases

- Wrong or absent tag.
- Wrong array length or empty signatures array.
- Embedded payload instead of CBOR null.
- Non-empty body or signer unprotected map.
- Missing, duplicated or unknown body content-type parameter.
- Missing or duplicated signer algorithm parameter.
- Missing, empty or duplicated signer kid.
- Unknown or disallowed algorithm identifier.
- Critical-header parameter present when no critical parameters are defined.
- Non-deterministic outer CBOR encoding, including non-minimal integer/length forms.
- Non-deterministic protected-map encoding.
- Duplicate CBOR map keys.
- Indefinite-length items.
- Trailing bytes after the outer object.
- Oversized envelope, protected header, kid, signature or signature count.
- Signature byte-string length inconsistent with the selected algorithm.
- Signatures not sorted by kid.
- Duplicate kid values even if the signature bytes differ.

The parser MUST reject invalid input before unbounded allocation or expensive cryptographic operations. Limits must be selected from measured target constraints and the selected algorithm's standardized sizes; do not freeze arbitrary limits in this draft.

## 5. Detached-signature cryptographic negative cases

Once a real signature fixture exists, each independent implementation MUST demonstrate:

- Original header + original external AAD: verification succeeds.
- One-bit mutation in the detached header: verification fails.
- One-bit mutation in external AAD: verification fails.
- Different body-protected bytes: verification fails.
- Different signer-protected bytes: verification fails.
- Substitution of `Signature1` for `Signature` in the constructed Sig_structure: verification fails.
- Truncated or extended signature: verification fails.
- Public key from a different test identity: verification fails.
- Same signature evaluated against a different manifest version/content type: verification fails.

A valid cryptographic signature is not itself a trust decision. Tests for trusted signer identity, signer role, thresholds, delegation and revocation belong to the separate trust-policy evaluator.

## 6. Two-implementation interoperability gate

Before the envelope profile is frozen:

1. Implementation A produces the complete vector and verifies its own output.
2. Implementation B independently parses the envelope and verifies A's signature using the exact detached payload.
3. Implementation B produces a signature over the same fixed payload and context.
4. Implementation A verifies B's signature.
5. Both implementations produce byte-identical body-protected and signer-protected encodings and byte-identical deterministic Sig_structure encodings for the same inputs.
6. Both reject the negative cases in Sections 4 and 5.

The implementations should not share the same COSE encoder/parser implementation. Record versions, build features, platform, and test-vector provenance. A single implementation passing self-tests is not interoperability evidence.

## 7. Decision log

Not frozen:
- signature algorithm and parameter set;
- Rust COSE/CBOR implementation;
- key representation and key distribution format;
- envelope and protected-header maximum sizes;
- maximum signature count and kid length;
- trust-policy and evidence format;
- production signing-key custody and rotation procedures.

No production signature code or cryptographic dependency should be added until these items have been reviewed and the independent test-vector path is established.
