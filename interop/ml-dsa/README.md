# RR-001 ML-DSA Primitive Interoperability Harness

This directory contains an isolated, test-only interoperability program. It is not part of the RR-001 production library and does not select a production cryptographic dependency.

## What the CI job proves

The workflow pins and builds OpenSSL 3.5.10, then performs two independent cross-verification directions using ML-DSA-65:

1. OpenSSL generates an ephemeral key pair and signs the test message; RustCrypto verifies the signature.
2. RustCrypto generates a separate ephemeral key pair and signs the same test message; OpenSSL verifies the signature.
3. Both implementations reject a mutated message and a mutated signature.

The test message is a primitive-level input. This workflow does not yet claim COSE envelope interoperability or agreement on RR-001 Sig_structure bytes. Those are subsequent gates.

## Key handling

- Keys are generated during the CI run using the implementation under test.
- Private key material is not written by the RustCrypto harness.
- The OpenSSL private key exists only in the ephemeral GitHub Actions runner workspace.
- No private keys, seeds or generated signatures are committed to the repository.
- RustCrypto uses its `SigningKey` deterministic FIPS 204 `Signer` API; each test key is freshly generated from the runner's operating-system CSPRNG. OpenSSL uses its provider's signing behavior. This test checks signature interoperability, not equivalence of signing-randomness modes.

## Dependency and security boundary

RustCrypto `ml-dsa` is pinned to version `0.1.3` for this experiment. Its upstream documentation states that it has not been independently audited. This harness is evidence of cross-implementation compatibility only; it is not a security audit, production approval, or FIPS 140-3 validation claim.

OpenSSL is built from the official `openssl-3.5.10` release archive and checked against the release SHA-256 digest in the workflow.

## Running in CI

The workflow is `.github/workflows/mldsa-interop.yml`. It runs on changes to this directory or its workflow file, and can also be started manually through GitHub Actions.
