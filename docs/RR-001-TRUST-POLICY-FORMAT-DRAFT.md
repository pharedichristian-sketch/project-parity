# RR-001 Trust Policy Format — Draft 0.1

**Status:** proposed deterministic encoding; not frozen.  
**Applies to:** RR-001 manifest signer authorization.  
**Does not modify:** RR-001-M01 block records, Merkle tree, RS(14,10) profile, parity commitments or the existing 140-byte manifest header.

## 1. Purpose and security boundary

This document specifies a candidate byte-level representation for a trust policy. It is deliberately separate from the signed archive manifest.

The trust policy answers: which cryptographic keys may authorize a particular archive, what signer threshold is required, which roles must be represented, and what evidence is required before a verifier may accept the archive.

A policy cannot establish its own trust. Its signature must validate against a policy-authority trust anchor configured independently of the policy and archive. A manifest cannot choose an arbitrary policy authority or introduce its own trust anchor.

This is a draft profile, not production-ready trust infrastructure. The policy-authority bootstrap, revocation evidence format and trusted-time evidence format still require separate specifications.

## 2. Encoding

The policy body is a deterministic CBOR map under RFC 8949 deterministic-encoding rules.

The profile MUST:
- use definite-length maps, arrays, byte strings and text strings only;
- use the shortest valid CBOR integer and length encodings;
- use unsigned integers for nonnegative numeric fields;
- use negative integers only where a COSE algorithm identifier requires them;
- use ascending integer map keys;
- reject duplicate map keys;
- reject unknown map keys in version 1;
- reject CBOR tags, floating-point values, indefinite-length items and trailing bytes;
- use ASCII-only text for profile labels; and
- re-encode the parsed object and require byte-for-byte equality with the received body.

No Unicode text is needed in this policy profile. Human-readable names and descriptions belong in separately handled, non-authoritative metadata.

## 3. Policy body map

The top-level map has exactly these integer keys:

| Key | Field | CBOR type | Rule |
|---:|---|---|---|
| 0 | profile | text | Exact value `RR-001-TRUST-POLICY` |
| 1 | schema_version | uint | Exact value 1 |
| 2 | policy_id | bstr(32) | Random stable identifier; unchanged across versions |
| 3 | policy_version | uint | Starts at 1; strictly increases |
| 4 | predecessor_digest | bstr(32) or null | Null only for version 1; otherwise digest of immediately preceding policy body |
| 5 | issued_at | uint | Claimed Unix time in seconds; not trusted time evidence |
| 6 | effective_from | uint | Claimed Unix time in seconds |
| 7 | effective_until | uint or null | Exclusive upper bound; null means no scheduled expiry |
| 8 | archive_id | bstr(32) | Exact Archive_ID to which this policy applies |
| 9 | allowed_cose_algorithms | array of int | Sorted ascending, unique; version 1 permits only `-49` (ML-DSA-65) |
| 10 | threshold | uint | Minimum number of distinct authorized signer keys; at least 1 |
| 11 | signer_records | array | Non-empty; sorted by full key fingerprint, strictly ascending |
| 12 | required_roles | array of uint | Sorted ascending, unique; opaque policy-local role identifiers; empty means no role quorum |
| 13 | revocation_mode | uint | Exact value 1: authenticated revocation evidence required |
| 14 | time_evidence_mode | uint | Exact value 1: trusted signing-time evidence required |

All required keys MUST be present. A null value is permitted only where explicitly stated. Implementations MUST reject missing fields, extra fields, wrong types and out-of-range values.

The policy is scoped to one exact Archive_ID because the current RR-001 manifest header does not carry a separately authenticated archive namespace or archive-class field. Broader namespace policies require a future manifest-profile change; they must not be inferred from uncommitted descriptive metadata.

## 4. Signer record

Each item in `signer_records` is a map with exactly these integer keys:

| Key | Field | CBOR type | Rule |
|---:|---|---|---|
| 0 | key_fingerprint | bstr(32) | Domain-separated SHA-256 fingerprint defined below |
| 1 | kid | bstr(16) | Exactly the first 16 bytes of key_fingerprint |
| 2 | roles | array of uint | Sorted ascending, unique; opaque policy-local role identifiers; empty if key has no role |
| 3 | valid_from | uint | Claimed Unix time in seconds |
| 4 | valid_until | uint or null | Exclusive upper bound; null means no scheduled expiry |

Signer records MUST be sorted by the raw 32-byte fingerprint in strictly ascending lexicographic order. Duplicate fingerprints are invalid. Duplicate 16-byte kids are invalid. The threshold MUST NOT exceed the number of signer records.

The public key itself is carried in the verification evidence package, not duplicated in every policy record. The verifier MUST resolve the fingerprint to exactly one public key and validate its encoding and algorithm before signature verification.

### 4.1 Public-key fingerprint and kid

For this draft, the public key input is the DER SubjectPublicKeyInfo (SPKI) encoding for ML-DSA-65.

The fingerprint is:

`SHA-256(DOMAIN_KEY || DER_SPKI)`

where `DOMAIN_KEY` is exactly these 16 bytes:

`50 41 52 49 54 59 5f 4b 45 59 5f 56 31 00 00 00`

ASCII: `PARITY_KEY_V1\0\0\0`.

The COSE `kid` is the first 16 bytes of the 32-byte fingerprint. It is a lookup hint only. Authorization MUST compare the full fingerprint. A collision in the 16-byte kid namespace MUST be rejected, not resolved by choosing one key.

This rule is a draft profile decision. If the public-key encoding or algorithm changes, a new profile/version must define the fingerprint input explicitly.

**Compatibility note:** the current COSE manifest interoperability harness still uses its earlier eight-byte, non-domain-separated test `kid`. That harness is a test fixture, not this trust-policy profile. Its successful interoperability run does not establish conformance to the 16-byte domain-separated key identifier defined here. A dedicated policy-profile fixture and cross-implementation tests must be added before this draft can be declared implemented.

## 5. Threshold and role semantics

A signature counts only if:
1. the COSE envelope and protected headers pass the selected profile;
2. the signature verifies over the exact detached Sig_structure;
3. the signer key resolves unambiguously;
4. the full key fingerprint occurs in this policy;
5. the signature algorithm is allowed;
6. the key is valid for the trusted signing time; and
7. the key is not disqualified by authenticated revocation/compromise evidence under the applicable policy.

A signer counts at most once. Multiple signature entries, multiple kids resolving to the same fingerprint, or multiple role labels do not increase the distinct-key count.

The threshold is met only when at least `threshold` distinct authorized fingerprints count.

If `required_roles` is non-empty, every required role must be assigned to a different counted signer whose signer record contains that role. One key MUST NOT satisfy two required roles in the same evaluation. The verifier must establish a valid one-to-one assignment; it must not greedily assume that the first matching signer is the only possible assignment.

Both the distinct-key threshold and every required role must be satisfied. Duplicate role values or a required role absent from all signer records make the policy invalid. Role identifiers are opaque within this policy; their organizational meaning must be established by the independently trusted governance process. A verifier must not infer real-world independence merely from different numeric role identifiers.

## 6. Time semantics

The values `issued_at`, `effective_from`, `effective_until`, `valid_from` and `valid_until` are policy claims. They are not independent proof of time.

Because `time_evidence_mode` is fixed to 1, an ACCEPT decision requires trusted signing-time evidence from a separately specified and authenticated time-evidence mechanism. A signer-supplied timestamp or verifier-local clock alone is insufficient.

If trusted time evidence is absent, invalid or cannot be related to the exact signed envelope, the historical authorization result is INDETERMINATE. Implementations MUST NOT silently substitute current time.

The detailed timestamp-token or transparency-witness format, trust anchors, accuracy bounds and archival retention rules are outside this draft and must be specified before implementation.

## 7. Revocation semantics

Because `revocation_mode` is fixed to 1, an ACCEPT decision requires authenticated revocation/status evidence applicable to the relevant signing time and evaluation policy.

A missing status service response is not equivalent to “not revoked”. Missing, stale or unauthenticated evidence produces INDETERMINATE when it prevents the required historical decision.

Retirement, loss of authorization, suspected compromise and confirmed compromise are distinct events. The revocation evidence specification must define their effective-time semantics and how later compromise evidence affects earlier signatures. This draft does not collapse them into a boolean.

The revocation snapshot format, authentication chain, freshness rules and offline archival representation remain separate work items.

## 8. Policy digest and version chain

The policy body digest is:

`SHA-256(DOMAIN_POLICY || canonical_policy_body)`

where `DOMAIN_POLICY` is the 16-byte ASCII string `PARITY_POLICY_V1`.

The digest covers the exact canonical CBOR policy body, including all map fields. The predecessor digest in version N+1 MUST equal the policy body digest of version N. Policy versions for the same policy_id MUST be contiguous and strictly increasing; forks or missing predecessor links are rejected unless an independently authenticated governance procedure explicitly resolves them.

The digest is an identifier/integrity commitment, not a signature and not a trust anchor.

## 9. Policy authentication and trust bootstrap

A policy body must be carried in a detached COSE_Sign envelope using the RR-001 COSE profile with a policy-specific content type:

`application/vnd.pharedi.rr001-trust-policy.v1`

The external AAD is the exact byte string:

`PHAREDI-RR001-TRUST-POLICY-V1`

The policy envelope MUST be verified against a policy-authority key or authority set already trusted by the verifier through an independent trust-bootstrap mechanism. The policy body MUST NOT be permitted to nominate the authority key that authenticates itself.

The policy-authority signature profile and bootstrap mechanism are not yet frozen. Reusing ML-DSA-65 is a candidate, not an assertion that the manifest-signing authority and policy-governance authority should be the same entity.

## 10. Verifier outcomes

A verifier returns exactly one overall outcome:

- **ACCEPT** — canonical policy and envelope are valid; policy authority is trusted; manifest signatures verify; signer identities resolve; authorization, scope, distinct-key threshold and role quorum pass; and required trusted-time and revocation evidence is valid.
- **REJECT** — a definitive violation exists, such as malformed/non-canonical encoding, invalid signature, unauthorized signer, duplicate fingerprint, insufficient authorized signatures, invalid policy chain or proven disqualifying revocation.
- **INDETERMINATE** — required evidence is missing, unavailable, stale, ambiguous or insufficient to establish a historical fact.

The verifier should additionally return per-signer and per-evidence diagnostics. A single boolean is insufficient for archival auditability.

## 11. Mandatory validation rules

A conforming parser/evaluator must reject:
- non-canonical CBOR or trailing bytes;
- unknown or duplicate map keys;
- wrong profile or schema version;
- incorrect fixed-length byte strings;
- policy_id length other than 32;
- invalid version/predecessor relationships;
- invalid or unsorted algorithm arrays;
- any algorithm other than -49 in this draft;
- threshold zero or greater than signer-record count;
- empty signer_records;
- unsorted or duplicate fingerprints;
- kid values not equal to the first 16 fingerprint bytes;
- duplicate kids;
- unsorted or duplicate role arrays;
- required roles not covered by any signer record;
- effective/validity intervals where upper bound is not greater than lower bound;
- revocation_mode or time_evidence_mode other than 1; and
- policy scope whose archive_id does not exactly match the manifest Archive_ID.

## 12. Test vectors and implementation gate

Before production code, create independently generated fixtures for:
1. canonical policy body and exact CBOR bytes;
2. policy digest;
3. public-key fingerprint and 16-byte kid;
4. policy version-1 genesis and version-2 predecessor chain;
5. threshold success and failure;
6. role quorum success, failure and non-greedy assignment;
7. duplicate key aliases and duplicate kids;
8. expired/not-yet-valid key intervals with trusted time;
9. missing, invalid and authenticated revocation evidence;
10. missing and invalid trusted-time evidence;
11. ACCEPT, REJECT and INDETERMINATE outcomes.

At least two independent encoders must produce byte-identical policy bodies and digests. Negative fixtures must demonstrate rejection of non-canonical CBOR and ambiguous identity resolution.

No production trust-evaluator API should be added until these fixtures and the policy-authority bootstrap, trusted-time and revocation evidence specifications are reviewed.

### 12.1 Initial deterministic-encoding fixture

The repository contains a deliberately narrow cross-encoder fixture for the version-1 policy shape. `interop/ml-dsa/trust_policy_fixture.py` uses Python `cbor2` deterministic encoding; the isolated Rust harness uses `ciborium`. During CI, OpenSSL generates two fresh ephemeral ML-DSA-65 key pairs. Both encoders read only the resulting DER SubjectPublicKeyInfo public keys and independently derive each full fingerprint as `SHA-256(PARITY_KEY_V1\\0\\0\\0 || DER_SPKI)`; the 16-byte `kid` is the first 16 bytes of that fingerprint. Private keys remain in the ephemeral runner workspace and are not read by either policy encoder.

The policy and archive fixture identifiers are stable SHA-256 digests of explicit test-fixture labels. CI requires byte-for-byte equality of both the encoded policy body and:

`SHA-256(PARITY_POLICY_V1 || canonical_policy_body)`

This is an encoder-agreement test only. It does not implement or validate a production policy parser, policy signature, authority bootstrap, trusted time, revocation, threshold evaluation, role matching, or ACCEPT/REJECT/INDETERMINATE decisions. The ephemeral signer records exercise the actual SPKI fingerprint and `kid` derivation rules, but do not establish real-world signer identity or authorization.

## 13. Explicitly unresolved

- Policy-authority bootstrap and governance quorum.
- Exact COSE policy-envelope profile, including whether policy updates require one authority or a threshold.
- Trusted timestamp or transparency-witness format and its root lifecycle.
- Revocation snapshot format, freshness and offline archival package.
- Compromise retroactivity and evidence precedence.
- Whether later profiles need namespace-wide policy scope.
- Policy renewal and algorithm migration procedure.

These are open specification tasks, not implementation placeholders. The current draft intentionally refuses to claim ACCEPT where required evidence cannot be independently established.
