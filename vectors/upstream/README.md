# Pinned ML-DSA-65 verification corpus provenance

These files are frozen test inputs, not a signature-profile change and not proof of production security. The project stores the upstream bytes unchanged and verifies their local SHA-256 digests in `tests/test_mldsa_vector_files.py`.

## NIST ACVP FIPS 204 sample vectors

Source repository: [usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server), pinned commit `3adf0837732eab0f801b387692b2db2166687208`.

Source directory: `gen-val/json-files/ML-DSA-sigVer-FIPS204/`.

- `acvp-mldsa-sigver-fips204-prompt.json` — SHA-256 `c079f98addbde09bb8a577fa37683fa592a32e82ea116f1de21c91eda8c8c9bb`.
- `acvp-mldsa-sigver-fips204-expectedResults.json` — SHA-256 `09404115e6ae01df4d7da39d26923f5e7d0f4f4aa8337968e06151ec322e4013`.

The pinned NIST files contain 180 cases across parameter sets and interfaces. RR-001 tests the 15 ML-DSA-65, external, pure (`preHash=pure`) verification cases; that is the profile used by the detached COSE envelope. The corpus includes positive and negative verification outcomes. Internal-interface and pre-hash groups are preserved for provenance but are outside this profile's test selection.

The upstream sample is from the NIST ACVP-Server repository. No root `LICENSE` file was present at the pinned commit when checked. This repository preserves NIST attribution and source commit; it does not assert a separate license grant beyond the applicable U.S. government/NIST material terms. Consult the upstream source and NIST terms for redistribution questions.

## C2SP Wycheproof ML-DSA-65 verification vectors

Source repository: [C2SP/wycheproof](https://github.com/C2SP/wycheproof), pinned commit `cb2308fa39a7451e03405ef4796d62dc9924d82d`.

Source path: `testvectors_v1/mldsa_65_verify_test.json`.

- `wycheproof-mldsa-65-verify.json` — SHA-256 `1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034`.
- `LICENSE-WYCHEPROOF.txt` is the Apache License 2.0 text from the same pinned commit — SHA-256 `58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd`.

The corpus declares 210 cases: 79 expected valid and 131 expected invalid, including malformed key/signature lengths, context handling, modified signatures, hint encodings, boundary cases, and zero-key cases. Rust and the independent PyCA job check all cases and compare the result against the corpus classification.

## Independent implementation and limitations

The independent CI cross-check uses PyCA `cryptography==51.0.1` and its ML-DSA-65 verifier backed by the OpenSSL version bundled in the selected wheel. Its Python distribution and transitive wheel dependencies are exact-pinned and SHA-256 locked in `tools/requirements-crypto-tests.txt`. This dependency is CI-only; the recovery capsule build and runtime verifier do not import or require it.

Agreement on these verification vectors is useful conformance/interoperability evidence for the tested input classes. It is not a third-party audit, formal proof, FIPS 140 validation, side-channel assessment, target-memory measurement, production-provider approval, key-generation test, or trust-bundle/freshness implementation. ACVP SigVer and Wycheproof verification data do not test all malformed-length classes, zeroization, signing entropy, or operational key custody.
