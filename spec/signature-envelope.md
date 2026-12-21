# RR-001 detached manifest signature envelope — version 1

**Status:** Normative signature-profile specification.

**Profile identifier:** `RR001-COSE-MLDSA65-1`

**Applies to:** The exact 140-byte RR-001 v1 manifest header.

**Normative dependencies:** NIST FIPS 204; IETF RFC 9052, RFC 8949, RFC 9964 and RFC 9679.

This specification defines one detached, post-quantum signature envelope for an RR-001 v1 manifest. It does not modify the 140-byte manifest header, record format, parity format or Merkle commitments. It defines cryptographic signature verification only. Signer identity, authority, revocation and trusted time remain governed by the separate trust-evidence profile.

The key words MUST, MUST NOT, REQUIRED, SHOULD and MAY are to be interpreted as normative requirements.

## 1. Algorithm selection

Version 1 uses pure ML-DSA-65 as specified by NIST FIPS 204 and its COSE algorithm registration in RFC 9964.

| Parameter | Required value |
|---|---:|
| COSE algorithm identifier | -49 |
| Algorithm name | ML-DSA-65 |
| Public key length | 1,952 bytes |
| Signature length | 3,309 bytes |
| ML-DSA context parameter | Empty byte string |
| HashML-DSA | Not used |
| COSE message structure | Tagged COSE_Sign1 |
| COSE tag | 18 |
| CBOR encoding | Deterministic encoding, RFC 8949 §4.2.1 |

A verifier MUST reject any other algorithm identifier, parameter set, public-key length or signature length under this profile. Version 1 has no algorithm negotiation and no classical fallback.

RFC 9964 requires the ML-DSA context parameter to be the empty string for its registered COSE algorithms. Implementations MUST NOT substitute an application-specific non-empty ML-DSA context. Domain separation for RR-001 is provided by the signed payload defined below.

FIPS 204 describes a 4,032-byte expanded ML-DSA-65 private key. RFC 9964's COSE/JOSE key representation uses the 32-byte seed form, from which the expanded private key is derived. An implementation MAY keep the expanded key only within a protected cryptographic module, but MUST preserve the RFC 9964 public-key and signature encodings. Private key material MUST NOT appear in the signature envelope or public trust bundle.

## 2. Signed payload

The signed payload is exactly 156 bytes:

`ASCII("PARITY_SIGNED_M1") || manifest_header`

Where:

- `ASCII("PARITY_SIGNED_M1")` is exactly 16 bytes.
- `manifest_header` is the exact 140-byte RR-001 v1 manifest header as stored.

The manifest bytes MUST be copied exactly. A signer or verifier MUST NOT parse and reserialize, normalize, reorder, or otherwise modify the 140-byte header before signing or verification.

The COSE external_aad value is the empty byte string.

The COSE Sig_structure is the RFC 9052 `Signature1` structure constructed from:

1. Context string `Signature1`.
2. The exact serialized protected-header byte string from Section 3.
3. Empty external_aad.
4. The 156-byte signed payload above.

The resulting Sig_structure is passed to pure ML-DSA-65 using the empty ML-DSA context parameter required by RFC 9964. No separate pre-hash or HashML-DSA operation is used.

## 3. Envelope structure

The envelope is one CBOR tag 18 containing one COSE_Sign1 array:

`18([ protected, unprotected, payload, signature ])`

The array MUST contain exactly four elements:

1. **protected:** A CBOR byte string containing the deterministic CBOR encoding of the exact protected map defined below.
2. **unprotected:** An empty CBOR map.
3. **payload:** CBOR null, indicating detached content.
4. **signature:** A 3,309-byte CBOR byte string containing the ML-DSA-65 signature.

The protected map MUST contain exactly these three entries:

| Integer label | Name | Required value |
|---:|---|---|
| 1 | alg | Integer -49 (ML-DSA-65) |
| 3 | content type | Text string `application/vnd.project-parity.rr001-manifest-v1` |
| 4 | kid | 32-byte COSE Key Thumbprint |

No additional protected or unprotected parameters are permitted in version 1. A decoder MUST reject duplicate map keys, non-deterministic CBOR encodings, indefinite-length items, non-minimal integer or length encodings, incorrect element types, trailing bytes, and any deviation from the exact structure above.

The envelope MUST use deterministic CBOR encoding as defined by RFC 8949 §4.2.1. It MUST be carried as a complete, tagged COSE_Sign1 object. Untagged COSE_Sign1 objects are not accepted by this profile.

Given the fixed protected map, 32-byte key identifier and 3,309-byte signature, the complete tagged envelope is exactly **3,408 bytes**. A parser MUST reject any other envelope length.

## 4. COSE public key and key identifier

The public key is represented as a COSE_Key using the Algorithm Key Pair (AKP) key type defined by RFC 9964.

The public COSE_Key contains exactly the required key parameters:

| Integer label | Name | Required value |
|---:|---|---|
| 1 | kty | Integer 7 (AKP) |
| 3 | alg | Integer -49 (ML-DSA-65) |
| -1 | pub | 1,952-byte ML-DSA-65 public-key byte string |

The public COSE_Key MUST NOT contain the private-key parameter (label -2). Additional application metadata may be carried by a trust bundle, but MUST NOT be included in the thumbprint input.

The `kid` value in the protected header MUST equal the 32-byte SHA-256 COSE Key Thumbprint of this public key, computed as specified by RFC 9679:

1. Construct the COSE_Key containing only labels 1, 3 and -1 with the values above.
2. Deterministically encode that map according to RFC 8949 §4.2.1.
3. Compute SHA-256 over the resulting encoded bytes.

The thumbprint is a key identifier for selection and matching. It is not proof of identity, authorization or trust. A verifier MUST obtain the public key and its authorization evidence from a separately trusted source. A key supplied only by the envelope or archive MUST NOT be trusted.

## 5. Signing procedure

A conforming signer MUST:

1. Obtain an authorized ML-DSA-65 private key under the applicable key-custody policy.
2. Validate that the associated public key is exactly 1,952 bytes and calculate its RFC 9679 COSE Key Thumbprint.
3. Construct the exact 156-byte signed payload from Section 2.
4. Construct the protected map and deterministic protected-header byte string from Section 3.
5. Construct the RFC 9052 Sig_structure with empty external_aad.
6. Sign the Sig_structure using pure ML-DSA-65 with an empty ML-DSA context parameter and the approved randomness requirements of FIPS 204.
7. Construct the exact tagged COSE_Sign1 envelope.
8. Verify the completed envelope locally before release.

A signer MUST NOT sign an unvalidated or internally inconsistent manifest. It SHOULD verify the archive against both manifest roots before authorizing the manifest signature.

## 6. Verification procedure

A conforming verifier MUST perform these checks in order:

1. Check the exact 3,408-byte envelope length and parse one complete tagged CBOR object with no trailing bytes.
2. Enforce deterministic CBOR and the exact tag, array length, element types, protected map, empty unprotected map and detached null payload.
3. Require protected algorithm identifier -49 and the exact content-type string.
4. Require a 32-byte `kid` and a 3,309-byte signature.
5. Obtain the candidate public key from the selected trust bundle or other independently trusted key source.
6. Validate the public key's AKP parameters and exact 1,952-byte length.
7. Recompute the RFC 9679 COSE Key Thumbprint and require an exact match with `kid`.
8. Reconstruct the exact 156-byte signed payload from the supplied 140-byte manifest header.
9. Reconstruct the RFC 9052 Sig_structure using the exact protected-header bytes and empty external_aad.
10. Verify the signature using pure ML-DSA-65 with the empty ML-DSA context parameter.

A verifier MUST reject any failed check. It MUST NOT guess an algorithm, infer a missing key, accept an alternate context, or silently repair a malformed envelope.

Successful cryptographic verification means only that the matching private key signed the exact manifest payload. It does not, by itself, establish who controlled that key, whether the key was authorized, whether it was valid at a claimed historical time, or whether the archive content is true. Those are separate trust and provenance decisions.

## 7. Multiple signatures and migration

One envelope carries exactly one signature from one key. A deployment requiring multiple independent signers MUST carry multiple complete envelopes, each independently signing the same exact manifest payload.

A verifier's policy determines how many authorized signatures are required and which signer roles must be represented. The envelope itself MUST NOT imply that one signature is sufficient for every deployment.

Future signature algorithms or parameter sets require a new, explicitly versioned profile and algorithm identifier. Implementations MUST NOT reinterpret this profile or accept a different algorithm under profile identifier `RR001-COSE-MLDSA65-1`.

Detached envelopes permit new signatures to be added without rewriting the archive or its 140-byte manifest header. Long-term verification still requires preservation and renewal of the associated trust, revocation and timestamp evidence.

## 8. Security limits

- ML-DSA-65 provides a post-quantum signature algorithm under the FIPS 204 security model; it does not make the v1 SHA-256 archive commitments post-quantum.
- SHA-256 in the COSE Key Thumbprint is used only for key identification, not signer authorization or archive integrity.
- A valid signature does not authenticate a self-supplied public key.
- A signature does not prove a trusted creation time without independent timestamp evidence.
- A signature does not provide confidentiality.
- Algorithm conformance does not establish FIPS 140 validation of the cryptographic module.
- Implementations remain subject to key-custody, randomness, side-channel, implementation and operational risks.

## 9. Normative references

- NIST FIPS 204, *Module-Lattice-Based Digital Signature Standard*.
- IETF RFC 9052, *CBOR Object Signing and Encryption (COSE): Structures and Process*.
- IETF RFC 8949, *Concise Binary Object Representation (CBOR)*, Section 4.2.1.
- IETF RFC 9964, *ML-DSA for JSON Object Signing and Encryption (JOSE) and CBOR Object Signing and Encryption (COSE)*.
- IETF RFC 9679, *CBOR Object Signing and Encryption (COSE) Key Thumbprint*.
