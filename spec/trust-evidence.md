# RR-001 trust evidence and long-term signer authority

**Status:** Trust-model design record — not a normative wire-format specification.

**Depends on:** `spec/security-and-signatures.md` and `spec/signature-envelope.md`.

## 1. Trust is not self-contained in a signature

A valid ML-DSA signature proves that the corresponding private key signed the exact message, subject to the algorithm and implementation assumptions. It does not, by itself, prove:

- The real-world identity controlling the key.
- That the identity was authorized to publish this archive.
- That the signer had authority over the archive subject or scope.
- That the key was valid and uncompromised at the relevant time.
- That the signature existed before a later key compromise.
- That the archive's claims are true.

A public key carried inside an archive is data, not a trust anchor. A verifier MUST NOT trust a key solely because the archive contains it or because it verifies its own signature.

## 2. Trust roles

The trust model distinguishes:

1. **Archive signer** — the entity that signs a manifest.
2. **Key authorization authority** — an entity trusted to bind signer identity, public key and signing scope.
3. **Trust anchor** — a root public key or policy installed or explicitly selected by the verifier independently of the archive.
4. **Time authority** — an independently trusted service or process that attests that a signature digest existed by a stated time.
5. **Revocation authority** — an authority that publishes key revocation or compromise status and its effective time.
6. **Verifier** — the implementation and operator making a trust decision under a named policy.

One organization may perform more than one role, but the trust policy must make that concentration explicit. A signer must not be able to manufacture its own trust merely by placing self-issued evidence in the archive.

## 3. Portable trust evidence bundle

A future trust bundle should carry enough evidence to allow an offline verifier to reconstruct the authorization decision. At minimum it must be able to preserve:

- The signer public key and algorithm identifier.
- A stable signer identifier and key identifier.
- The authorization record binding that key to the signer identity.
- The signer role, permitted archive classes and scope of authority.
- The authorization chain to a trust anchor.
- Key validity start and end times.
- Key purpose restrictions and algorithm policy.
- Key rotation and successor-key evidence.
- Revocation or compromise records, including publication time and effective time.
- A trusted timestamp token or equivalent independent time evidence over the signature envelope digest.
- Relevant issuer certificates, status responses and policy versions needed for offline evaluation.

The trust bundle must not assume that DNS, a live certificate service, an online revocation server or the original signing organization will still exist.

Trust anchors remain a verifier-side decision. An archive may carry a suggested trust-anchor identifier, but the verifier must compare it with independently configured or independently acquired trust.

## 4. Historical verification semantics

Verification must produce separate results rather than one unqualified valid/invalid flag:

| Result | Meaning |
|---|---|
| Integrity valid | Records, parity and roots match the manifest |
| Signature valid | The signature verifies for the exact manifest bytes |
| Key authorized | The key is bound to an identity and signing scope trusted by the verifier |
| Time evidence valid | Independent evidence supports the claimed signing-time boundary |
| Historical key status valid | Available evidence supports that the key was not revoked or compromised at the relevant time |
| Policy acceptable | The algorithm, key, context and authority satisfy the selected policy |

A verifier may report some results as valid and others as unknown or unavailable. Missing trust evidence MUST NOT be silently converted into a trusted result.

If no independent timestamp evidence exists, the verifier can report that a signature verifies under a public key, but cannot reliably establish when the signature was created.

If a key is later reported compromised and the compromise time is unknown, historical validity may be indeterminate even when a signature and timestamp are available. The verifier must preserve that uncertainty.

## 5. Key lifecycle

### Key creation and authorization

- Key generation must use the approved randomness and algorithm requirements of the selected signature standard.
- The authorization authority must verify the signer identity and the requested authority scope before issuing a key authorization record.
- Signing keys must be purpose-specific.
- Private keys must not be embedded in the archive or trust bundle.

### Rotation

- A successor key receives a new key identifier and authorization record.
- Rotation evidence must identify the predecessor and successor keys, the effective transition time and the authority approving the transition.
- Cross-signing by the predecessor may help continuity but is not sufficient if the predecessor is compromised or its authority is disputed.
- Historical public keys and the evidence needed to validate their authority must be retained.

### Revocation and compromise

- Revocation evidence must identify the affected key and distinguish publication time from effective time.
- It must state whether revocation is prospective, retrospective or due to compromise with an unknown compromise time.
- A verifier must not infer that every earlier signature is invalid merely because a key was later retired; nor may it assume earlier signatures are valid after a compromise report.
- The trust policy must define how trusted timestamps and revocation effective times are evaluated together.

### Destruction and recovery

- Private signing keys must have documented backup, access control, recovery and destruction procedures.
- Loss of a private key must not prevent verification of already signed archives.
- Recovery of a private key must not silently create a new signer identity or authority.

## 6. Time evidence

Time evidence is separate from the archive's own timestamp fields. A signer-provided creation time is an assertion, not independent proof.

The eventual profile must select a timestamp evidence format and specify:

- The exact object digest being timestamped.
- The timestamp authority trust chain.
- The time scale and encoding.
- Token validation and policy identifiers.
- Certificate and revocation evidence for the timestamp authority.
- Long-term renewal or archival timestamp procedures.

A timestamp token does not prove that archive content is true; it supports only a time-bound statement about the signed object.

## 7. Long-term trust migration

A long-lived archive must preserve evidence needed to verify signatures after algorithms and trust services change.

- New signatures should be added as detached evidence; existing manifest bytes must not be rewritten.
- Algorithm identifiers and policy versions must be explicit.
- A new signature does not automatically repair a signature that was invalid when created.
- If a hash suite or manifest format changes, the new manifest must explicitly reference the previous manifest and preserve a verifiable migration chain.
- Timestamp and trust evidence may need periodic renewal under newer algorithms before old algorithms become unacceptable.
- A migration record must state which old evidence it preserves and which new trust policy it relies on.

## 8. Open decisions before wire-format freeze

The following are deliberately not frozen here:

- Trust-bundle binary encoding.
- Signer identity namespace and canonicalization.
- Authorization and delegation record format.
- Trust-anchor distribution and bootstrap process.
- Timestamp token profile and provider model.
- Revocation/status format and historical compromise policy.
- Whether a transparency log is required or optional.
- Trust-bundle binary encoding and multi-issuer authorization rules.

These decisions must be made together because each affects offline verification and long-term trust. No partial trust-bundle format should be presented as production-ready until the complete verification path is specified and independently tested.
