# RR-001 Manifest Trust Policy — Design Draft

**Status:** design draft; not a frozen wire-format specification.  
**Scope:** separate cryptographic signature verification from signer identity, authorization, threshold evaluation, time evidence and revocation.  
**Normative boundary:** this document does not change RR-001-M01 block, Merkle, parity or 140-byte manifest-header encodings.

## 1. Security objective

A valid signature proves that a holder of the corresponding private key produced a signature over the exact signed bytes, subject to the security of the algorithm and implementation. It does not, by itself, prove who controlled the key, whether that key was authorized to sign this archive, whether a required quorum was met, or whether the key was trusted at a relevant historical time.

RR-001 therefore treats manifest trust evaluation as a distinct layer above COSE parsing and signature verification.

The verifier MUST report these questions separately:

1. **Message validity:** Is the envelope structurally valid under the selected RR-001 profile?
2. **Cryptographic validity:** Does each signature verify over the exact deterministic COSE Sig_structure?
3. **Key identification:** Does each signer key identifier resolve unambiguously to a cryptographic public key record?
4. **Authorization:** Was that key authorized for this archive class, action and scope under the applicable policy?
5. **Threshold:** Do the distinct authorized signers and required roles satisfy the policy?
6. **Time and revocation:** What evidence supports the key and authorization status at signing time, and what later revocation information applies?
7. **Decision provenance:** Which policy and evidence snapshots produced the final decision?

A positive result at one layer MUST NOT silently imply a positive result at another.

## 2. Immutable archive statement versus mutable trust state

The signed manifest statement is immutable. It commits to archive identity, content root, parity commitments and the protocol/profile fields already defined by the manifest format.

Trust policy is evaluated separately. Policies, key status, delegation, revocation and transparency evidence can change over time. They MUST NOT be silently rewritten into an old signed manifest.

A verification result MUST identify:
- the exact manifest-header bytes or their cryptographic digest;
- the exact COSE envelope bytes or their digest;
- the trust-policy identifier and version;
- the trust-store / revocation snapshot identifiers;
- the verification software/profile version; and
- the evaluation time and time-source classification.

A policy update MUST NOT change the meaning of an earlier evidence record. A verifier may re-evaluate an old archive under a newer policy, but it must label that as a new evaluation and retain the earlier result where required.

## 3. Key identity

### 3.1 Key identifier is a lookup hint, not identity proof

The COSE `kid` is an identifier used to locate a candidate key record. It is not, on its own, proof of identity or authority.

The trust store MUST resolve a `kid` to exactly one key record within the declared namespace and policy version. Zero matches is unknown; more than one match is ambiguous. Both cases fail authorization.

The test harness currently derives an eight-byte `kid` from SHA-256 of DER SubjectPublicKeyInfo. This is test-only. It MUST NOT be treated as the final production key-ID rule. Eight bytes can collide and are not a sufficient long-term identity binding without a defined namespace and collision handling.

### 3.2 Production key record fields

A future canonical key record should include, at minimum:
- stable key-record identifier;
- full public key in a specified algorithm-specific encoding;
- cryptographic fingerprint over a specified canonical public-key encoding;
- COSE algorithm identifier and parameter set;
- key usage / purpose;
- issuer or authority that enrolled the key;
- validity interval, if applicable;
- authorization scope and role references;
- lifecycle state and state-transition evidence; and
- links to prior, successor, revoked or compromised key records where relevant.

Human-readable owner names are descriptive metadata, not cryptographic identity.

### 3.3 Duplicate signer prevention

A threshold counts distinct cryptographic keys, not signature entries. Two entries resolving to the same public-key fingerprint MUST count once at most. Repeated `kid` values MUST be rejected by the current two-signer envelope profile; the trust evaluator MUST additionally detect aliases where different `kid` values resolve to the same public key.

## 4. Authorization policy model

A policy should be an independently authenticated, versioned object. A policy record should define:

- `policy_id` and monotonically increasing `policy_version`;
- policy issuer / governance authority;
- effective interval and supersession relationship;
- archive classes, namespaces or scopes to which it applies;
- permitted signature algorithms and key purposes;
- authorized key fingerprints or role/authority references;
- required signer roles, if any;
- threshold rules;
- delegation rules, if any;
- revocation and compromise semantics;
- acceptable time-evidence classes; and
- canonical policy encoding and cryptographic digest.

The policy MUST be authenticated by a separately established policy-authority trust mechanism. A manifest MUST NOT be allowed to select an arbitrary policy and thereby authorize its own signers.

### 4.1 Threshold semantics

A plain M-of-N threshold is insufficient if the policy requires independent organizational roles. The policy model should support both:

- **Distinct-key threshold:** at least M distinct authorized key fingerprints verify.
- **Role quorum:** required roles are represented by distinct authorized signers according to explicit role constraints.

A signer may satisfy more than one role only if the policy explicitly permits it. One key MUST NOT be counted multiple times merely because it has multiple labels.

Threshold evaluation occurs only after successful signature verification and key authorization. Invalid, unknown, revoked or out-of-scope signers do not count.

No default threshold is selected in this draft. One signature, two signatures, M-of-N, or role quorum must be an explicit policy choice, not an implicit property of COSE_Sign.

## 5. Time evidence and historical validity

A timestamp written by a signer or taken from the verifier's local clock is not independent proof of when a signature was created.

For a long-lived archive, the system needs a defined time-evidence model. Candidate evidence includes:
- a trusted timestamp authority token over the signature or envelope digest;
- an independently witnessed transparency-log inclusion with authenticated time metadata; or
- a combination of independent witnesses and archival receipts.

The exact evidence format, trust roots, clock accuracy, maximum delay and failure policy remain undecided.

The evaluator MUST distinguish:
- **claimed signing time** — an untrusted or signer-supplied value;
- **witnessed time** — time asserted by an identified external witness;
- **trusted time** — time accepted under the active time-evidence policy; and
- **evaluation time** — when this verification decision was made.

If no trusted signing-time evidence exists, the evaluator MUST NOT claim that a key was authorized at the actual signing time. It may report current authorization or an indeterminate historical status.

## 6. Revocation and compromise

Revocation is not a single boolean. The policy must distinguish at least:
- administrative retirement / routine rotation;
- loss of authorization;
- suspected compromise;
- confirmed compromise;
- key invalidation due to cryptographic or implementation failure; and
- unknown or unavailable status evidence.

A later revocation does not automatically answer whether an earlier signature remains acceptable. The decision depends on revocation reason, effective time, trusted time evidence, policy version and available evidence.

The evaluator should produce explicit states such as:
- `not_listed`;
- `active`;
- `retired`;
- `revoked_effective_at_known_time`;
- `compromised_effective_at_known_time`;
- `status_unknown`; and
- `status_evidence_unavailable`.

For a confirmed compromise, policy may invalidate signatures from a known compromise interval or require independent pre-compromise timestamp evidence. The exact semantics must be specified per policy. A verifier MUST NOT infer a safe signing time from a key's current status.

Revocation evidence itself must be authenticated, versioned, retained and independently recoverable. A missing revocation service response is not equivalent to “not revoked”.

## 7. Delegation

Delegation should be excluded from the first production trust-policy profile unless a concrete use case requires it. If later introduced, a delegation statement must be signed by an authorized delegator and must constrain:
- delegate key fingerprint;
- permitted action and archive scope;
- permitted algorithm;
- validity interval;
- delegation depth;
- whether further delegation is allowed; and
- revocation / termination behavior.

Delegation chains must be bounded and cycle-checked. A delegate cannot grant authority exceeding the delegator's own scope. The policy must say whether a delegated signature counts toward a role or threshold.

## 8. Verification evidence and decision output

The evaluator should return structured evidence rather than a single boolean. A future API can use an output shape conceptually equivalent to:

- envelope: valid / invalid;
- each signature: valid / invalid, algorithm, kid, resolved fingerprint;
- key identity: resolved / unknown / ambiguous;
- authorization: authorized / unauthorized / indeterminate;
- scope: in-scope / out-of-scope;
- time evidence: trusted / witnessed / claimed-only / absent / invalid;
- revocation: status and evidence snapshot;
- threshold: required / achieved;
- roles: required / satisfied;
- policy: identifier, version and digest;
- final decision: accepted / rejected / indeterminate.

This is a conceptual field inventory, not a frozen serialization or Rust API. Do not encode it as a placeholder struct until field semantics and canonical serialization are decided.

The final decision must be one of:
- **ACCEPT:** all mandatory cryptographic, identity, authorization, scope, time and threshold requirements are satisfied.
- **REJECT:** a mandatory requirement is definitively violated.
- **INDETERMINATE:** required evidence is missing, unavailable, ambiguous or insufficient to reach either conclusion.

An unavailable revocation snapshot or missing trusted time evidence should normally produce INDETERMINATE where the policy requires that evidence, not a permissive ACCEPT.

## 9. Historical verification

RR-001's archival purpose requires verification to remain possible after the original organization, service or online trust endpoint disappears.

A long-term evidence package should therefore be capable of carrying:
- the signed manifest and exact COSE envelope;
- public keys and key fingerprints;
- authenticated policy versions;
- delegation statements, if any;
- revocation snapshots and their authentication chains;
- trusted timestamp / transparency evidence;
- algorithm and encoding identifiers;
- verification software and dependency provenance; and
- renewal or migration attestations when cryptographic algorithms become weak.

This package must not rely solely on a live online endpoint. External services can improve evidence freshness, but the archive must preserve the evidence needed for later offline evaluation.

Historical verification and current authorization are different queries. The interface should expose both explicitly.

## 10. Failure handling and security invariants

The evaluator MUST:
1. reject malformed COSE before trust evaluation;
2. verify signatures over the exact protected bytes and detached payload;
3. resolve each key identifier unambiguously;
4. compare full key fingerprints, not only short `kid` values;
5. count distinct keys only;
6. enforce scope and role constraints;
7. apply the selected policy version and authenticated status evidence;
8. distinguish missing evidence from negative evidence;
9. fail closed when required evidence is invalid;
10. return INDETERMINATE rather than inventing historical facts; and
11. preserve enough decision evidence to reproduce the evaluation.

No signature count, key label or signer-supplied timestamp may override these invariants.

## 11. Proposed implementation sequence

1. Freeze terminology and decision-state semantics.
2. Specify canonical policy encoding and policy authentication.
3. Specify full public-key fingerprint and production `kid` mapping.
4. Specify distinct-key threshold and role-quorum semantics.
5. Specify authenticated revocation snapshots and compromise-time handling.
6. Specify trusted time evidence and offline archival packaging.
7. Build pure, deterministic policy-evaluation tests using synthetic public metadata (no private-key fixtures).
8. Only then add a production trust-evaluator API.

The COSE/ML-DSA interoperability harness remains a separate cryptographic gate. It proves neither authorization nor policy correctness.

## 12. Open decisions (intentionally not selected)

- Policy serialization: deterministic CBOR or another canonical format.
- Policy-authority signature algorithm and trust bootstrap.
- Full key fingerprint encoding and production `kid` length.
- Whether first profile is single-authority, M-of-N or role quorum.
- Role vocabulary and authority separation requirements.
- Trusted timestamp / transparency evidence format.
- Revocation snapshot format, cadence and offline freshness rules.
- Exact historical compromise semantics.
- Delegation support and depth.
- Evidence retention and cryptographic renewal rules.

These are explicit design decisions, not implementation placeholders. No production trust-policy code should be added until the decisions are resolved and the policy encoding is testable.
