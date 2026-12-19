# RR-001 COSE Sig_structure and ML-DSA Interoperability Harness

This directory contains isolated, test-only interoperability tools. They are not part of the RR-001 production library and do not select a production cryptographic dependency.

## What the CI job tests

The workflow pins and builds OpenSSL 3.5.10 and uses two independent deterministic-CBOR encoders:

- Rust: Ciborium 0.2.2.
- Python: cbor2 5.6.5 with canonical encoding enabled.

For the same detached manifest-header inputs, the two encoders must produce byte-identical COSE_Sign Sig_structure encodings. The test uses the exact context string `Signature`, the body-protected byte string, signer-protected byte string, 32-byte external AAD and exact 140-byte manifest-header payload.

The signer protected map contains the registered ML-DSA-65 algorithm identifier (-49) and an eight-byte test kid derived from SHA-256 of the actual ephemeral SubjectPublicKeyInfo DER. The test kid is not a production identity or trust policy.

The workflow then performs two cross-verification directions:

1. OpenSSL generates an ephemeral ML-DSA-65 key and signs the agreed Sig_structure; RustCrypto verifies.
2. RustCrypto generates a separate ephemeral key, constructs and signs the same Sig_structure profile; OpenSSL verifies.

Both implementations must reject a mutated Sig_structure payload and a mutated signature.

## What this does not yet prove

This now includes a test-only complete detached COSE_Sign envelope fixture: Python/cbor2 emits tag 98 and the four-element COSE_Sign array with a null payload, and validates the signed envelope's protected headers, empty unprotected maps, signature size, canonical CBOR representation and reconstructed Sig_structure. It rejects malformed variants including wrong tags, wrong array shape, embedded payloads, non-empty unprotected maps, empty/malformed signature entries, trailing bytes and non-deterministic protected-map encoding. This is a strict structural test harness, not yet a production parser or a cross-test against an independent COSE-specific library.

The Rust and Python code independently encode the Sig_structure data item, but the protected-header byte strings are passed in as exact inputs. The Python fixture independently creates the protected maps and checks the body-protected encoding against the fixed profile bytes. The coset parser/round-trip gate is now executable. A second independent COSE-specific implementation (for example, PyCOSE) and a two-signer envelope test remain later gates.

## Key handling

- Keys are generated during the CI run using the implementation under test.
- Private key material is not written by the RustCrypto harness.
- The OpenSSL private key exists only in the ephemeral GitHub Actions runner workspace.
- No private keys, seeds or generated signatures are committed to the repository.
- RustCrypto uses its `SigningKey` deterministic FIPS 204 `Signer` API; each test key is freshly generated from the runner's operating-system CSPRNG. OpenSSL uses its provider's signing behavior. This test checks signature interoperability, not equivalence of signing-randomness modes.

## Dependency and security boundary

RustCrypto `ml-dsa` is pinned to version `0.1.3` for this experiment. Its upstream documentation states that it has not been independently audited. This harness is evidence of cross-implementation compatibility only; it is not a security audit, production approval, or FIPS 140-3 validation claim.

OpenSSL is built from the official `openssl-3.5.10` release archive and checked against the release SHA-256 digest in the workflow. Ciborium and cbor2 are test-only CBOR encoders; neither is selected as the production RR-001 parser.

## Running in CI

The workflow is `.github/workflows/mldsa-interop.yml`. It runs on changes to this directory or its workflow file, and can also be started manually through GitHub Actions.


## Independent COSE library gate

The harness pins `coset = 0.4.2` and uses `CoseSign::from_tagged_slice` to parse the actual tagged envelope. It checks that the payload is detached, the body and signer unprotected maps are empty, protected-header byte strings are preserved exactly, and the signature is 3309 bytes for this ML-DSA-65 fixture. It then calls coset's detached `tbs_detached_data` method and compares the resulting bytes with the independently generated Python/Rust Sig_structure. Finally, `to_tagged_vec` must reproduce the exact original envelope bytes. This is a parser/serializer interoperability test, not a production trust decision or parser approval.


## Two-signer COSE_Sign gate

The CI workflow now generates two independent ephemeral OpenSSL ML-DSA-65 key pairs, derives each test kid from its actual public-key DER, sorts signers by unsigned lexicographic kid order, and creates a distinct deterministic detached Sig_structure for each signer. OpenSSL signs and verifies each entry. The resulting two-signature tagged COSE_Sign envelope is checked for detached payload, exact two-entry shape, empty unprotected maps, canonical protected maps, unique sorted kids and the expected signature length.

The pinned Rust `coset` parser independently parses the two-signer envelope, checks both protected byte strings, reconstructs each signer's detached Sig_structure and requires byte-identical tagged-envelope round-trip. This is still a test-only interoperability gate: it does not define signer trust, authorization, threshold policy, key revocation or production identity.
