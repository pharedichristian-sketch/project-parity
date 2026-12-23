# RR-001 trust evidence and long-term signer authority

**Status:** Conservative offline trust policy. An additive, versioned reference encoding and evaluator are specified in [`trust-evidence-profile.md`](trust-evidence-profile.md); they do not make the trust system production-ready.

**Depends on:** `security-and-signatures.md`, `signature-envelope.md`, and `freshness-policy.md`.

## 1. A signature is not a trust decision

A valid ML-DSA signature proves that the corresponding private key signed the exact message, subject to the algorithm and implementation assumptions. It does not by itself prove:

- The real-world identity controlling the key.
- That the identity was authorized to publish this archive.
- That the signer had authority over the archive subject or scope.
- That the key was valid and uncompromised at the relevant time.
- That the signature existed before a later key compromise.
- That the archive's claims are true or that it is the newest state.

A public key carried inside an archive is data, not a trust anchor. A verifier MUST NOT trust a key solely because the archive contains it or because it verifies its own signature.

## 2. Trust roles

The trust model distinguishes:

1. **Archive signer** — the entity that signs a manifest.
2. **Key authorization authority** — an entity trusted to bind signer identity, public key, and signing scope.
3. **Trust anchor** — a root public key or policy installed or explicitly selected by the verifier independently of the archive.
4. **Time authority** — an independently trusted service or process that attests that a signature or manifest digest existed by a stated time.
5. **Revocation authority** — an authority that publishes key revocation or compromise status and its effective time.
6. **Verifier** — the implementation and operator making a decision under a named policy.

One organization may perform more than one role, but the trust policy must disclose that concentration. A signer must not be able to manufacture its own trust by placing self-issued evidence in the archive.

## 3. Conservative offline bootstrap

An offline verifier begins with a locally selected trust policy and one or more trust-anchor identifiers obtained independently of the archive under evaluation. The initial anchor selection is an operator decision; it is not inferred from a self-signed object, embedded key, archive URL, filename, or signature success.

A deployment SHOULD preserve the selected policy and anchor fingerprints in at least two independently stored copies. It SHOULD record how the operator authenticated the original anchor selection, who approved it, its intended scope, and the date of that decision. These records make the bootstrap decision reviewable; a date written by the signer is not trusted time evidence.

Evidence supplied with an archive may help reconstruct the authorization chain, but it remains untrusted input until it validates to an independently selected anchor under the verifier's policy. If the anchor, policy, chain, or required status evidence is missing or cannot be checked offline, the relevant result is `unknown`.

An offline procedure must not depend on DNS, a live certificate server, an online revocation responder, or the continued existence of the original organization. If the applicable offline evidence is absent or stale, the verifier reports uncertainty rather than silently using a live service or assuming good status.

## 4. Portable evidence contents

A portable evidence set should preserve enough material for a later verifier to reconstruct the complete decision, including:

- The detached signature envelope, exact manifest bytes, and candidate public key.
- A stable signer identifier and key identifier.
- The authorization record binding the key to signer identity, role, archive class, and scope.
- The authorization chain to an independently bootstrapped trust anchor.
- Key validity bounds, purpose restrictions, and algorithm policy.
- Key rotation and successor-key evidence.
- Revocation or compromise records, including publication time, effective time, and whether compromise time is known.
- An independent timestamp token over an explicitly identified envelope or manifest digest, if trusted-time claims are required.
- The trust policy version, anchor fingerprints, issuer material, status evidence, and any externally preserved checkpoint or transparency evidence used in the decision.

Private signing keys MUST NOT be embedded in an archive or portable trust evidence. The separate `RR001-TRUST-EVIDENCE-JSON-V1` reference profile freezes a narrow JSON transport, signed authorization/revocation/timestamp messages, and evaluator result semantics. It deliberately does not define human-identity canonicalization, general delegation, key issuance, anchor distribution, transparency, or a deployable operational trust service. See [`trust-evidence-profile.md`](trust-evidence-profile.md) for exact bytes and limits.

## 5. Required result vocabulary

Trust evaluation MUST report separate dimensions rather than one unqualified `trusted` flag. Each dimension uses `valid`, `invalid`, or `unknown`:

| Dimension | `valid` means | Missing/insufficient evidence |
|---|---|---|
| Archive integrity | RR-001 records, parity, and commitments pass | `unknown` or `invalid` according to the integrity check |
| Signature mathematics | The exact envelope verifies under the candidate key | `unknown` if not evaluated; `invalid` on a failed check |
| Signer identity | The key is bound to the named identity under the selected policy | `unknown` |
| Authorization scope | The signer is authorized for this archive class and action | `unknown` |
| Key validity at signing | Validity bounds are checked against independently trusted time | `unknown` |
| Revocation/compromise status | Preserved authoritative evidence covers the relevant time and policy | `unknown` |
| Trusted time | Independent time evidence validates over the required digest | `unknown` |
| Policy acceptance | Algorithm, key, context, authority, and evidence satisfy the named policy | `unknown` |
| Freshness/rollback/equivocation | A separately defined authenticated checkpoint/history policy resolves the question | `unknown` for RR-001 v1 |

An implementation MUST NOT turn `unknown` into `valid`. If a required dimension is `unknown`, the aggregate outcome for that trust-dependent action is **not established**. A deployment may still permit non-destructive inspection or recovery based on valid integrity results; it must not label that action authenticated provenance.

## 6. RR-001 v1 default outcomes

The detached signature profile defines only signature mathematics. Its optional command that verifies against a supplied public key does not implement anchor bootstrap, signer identity, authorization scope, historical revocation, trusted time, or freshness. The separate reference evaluator can check the specific evidence described by `RR001-TRUST-EVIDENCE-JSON-V1` when the operator independently supplies the three trust anchors. It is not an archive-integrity verifier; run `rr001-verify` separately.

Unless independent evidence is supplied and evaluated under an explicit policy, a verifier should report:

- `signature_math=valid` or `invalid` only after checking the exact bytes; otherwise `unknown`.
- `signer_identity=unknown` and `authorization_scope=unknown`.
- `key_validity_at_signing=unknown`, `revocation_status=unknown`, and `trusted_time=unknown`.
- `freshness=unknown`, `rollback=unknown`, and `equivocation=unknown` under the RR-001 v1 profile.

A signer-provided creation time is an assertion, not independent evidence. If a key is later reported compromised and the compromise time is unknown, historical validity remains indeterminate even when the mathematical signature verifies.

## 7. Key lifecycle

### Key creation and authorization

- Key generation must use the approved randomness and algorithm requirements of the selected signature standard.
- The authorization authority must verify signer identity and requested scope before issuing an authorization record.
- Signing keys must be purpose-specific.
- Private keys must not be embedded in an archive or trust bundle.

### Rotation

- A successor key receives a new key identifier and authorization record.
- Rotation evidence identifies predecessor and successor keys, effective transition time, and approving authority.
- Cross-signing by the predecessor may help continuity but is insufficient if the predecessor is compromised or its authority is disputed.
- Historical public keys and evidence needed to validate their authority must be retained.

### Revocation and compromise

- Revocation evidence identifies the affected key and distinguishes publication time from effective time.
- It states whether revocation is prospective, retrospective, or due to compromise with unknown compromise time.
- A verifier must neither infer every earlier signature invalid merely because a key was later retired, nor assume earlier signatures valid after a compromise report.
- The trust policy defines how trusted timestamps and revocation effective times are evaluated together.

### Destruction and recovery

- Private signing keys must have documented backup, access control, recovery, and destruction procedures.
- Loss of a private key must not prevent verification of already signed archives.
- Recovery of a private key must not silently create a new signer identity or authority.

## 8. Time evidence and long-term migration

Time evidence is separate from archive timestamp fields. A timestamp token supports only a time-bound statement about the exact object digest it covers; it does not prove that archive content is true or current.

A future timestamp profile must define the digest, trust chain, time scale, token policy, authority revocation evidence, and renewal process. Long-lived evidence may need renewal before algorithms or trust services become unacceptable. New signatures should be detached; existing manifest bytes must not be rewritten. A migration record must identify preserved old evidence and the new policy relied upon.

## 9. Decisions still required before a deployable trust profile

Before declaring authenticated provenance production-ready, the project still needs independent implementation review; identity canonicalization; a general authorization/delegation and key-rotation model; authenticated, durable trust-anchor distribution and lifecycle; production timestamp and revocation authorities and their historical compromise policies; transparency and anti-rollback storage; independent interoperability vectors; and a reviewed operational verifier/provider. The reference profile checks only its stated narrow records under caller-selected anchors and deliberately reports uncertainty where evidence is absent or insufficient. It is not a claim that those deployment requirements have been met.
