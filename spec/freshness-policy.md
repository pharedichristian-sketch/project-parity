# RR-001 v1 freshness, rollback, and equivocation policy

**Status:** Conservative interpretation policy for RR-001 v1. It does not change the wire format and does not define a checkpoint encoding.

## 1. Scope and safe default

RR-001 v1 is an archive integrity and recovery format. It has no authenticated monotonic generation number, predecessor-manifest link, trusted timestamp, transparency-log inclusion proof, or verifier-maintained checkpoint format. Consequently, a verifier can establish that an archive is internally consistent with its supplied manifest and can separately check a detached signature, but it cannot establish that the archive is the newest state.

The default v1 result for freshness, rollback, and equivocation is **`unknown`**. A valid signature, a signer-provided date, a file modification time, a higher-looking filename, or a copy found on one medium MUST NOT be treated as proof of freshness or non-rollback.

This is a history/integrity-only policy. It does not mean that a specific archive is stale or forked; it means v1 evidence is insufficient to decide.

## 2. Separate result dimensions

A verifier or operator report SHOULD keep these fields separate:

| Field | Values | v1 default and meaning |
|---|---|---|
| `archive_integrity` | `valid`, `invalid`, `unknown` | Result of RR-001 record, parity, and commitment checks. |
| `signature_math` | `valid`, `invalid`, `unknown` | Whether a supplied key verifies the exact detached signature. This alone does not authenticate the key. |
| `signer_authorization` | `valid`, `invalid`, `unknown` | Whether independently bootstrapped evidence authorizes that key and archive scope. |
| `trusted_time` | `valid`, `invalid`, `unknown` | Whether independent time evidence covers the exact signature or manifest digest. |
| `key_status_at_time` | `valid`, `invalid`, `unknown` | Whether preserved revocation/compromise evidence supports the key at the trusted time. |
| `freshness` | `valid`, `invalid`, `unknown` | Whether trusted monotonic evidence establishes the accepted current state. RR-001 v1: `unknown`. |
| `rollback` | `valid`, `invalid`, `unknown` | Whether evidence establishes the archive is not older than the accepted checkpoint. RR-001 v1: `unknown`. |
| `equivocation` | `valid`, `invalid`, `unknown` | Whether evidence establishes that conflicting states were or were not published. RR-001 v1: `unknown`. |

`valid` must mean that the named check was actually performed against the stated policy and evidence. Missing, unavailable, stale, self-asserted, or unauthenticated evidence yields `unknown`, not `valid`. `invalid` is reserved for a failed check supported by the relevant validation rule; it must not be substituted for mere absence of evidence.

## 3. What an offline v1 verifier may claim

A verifier may report `archive_integrity=valid` if all applicable RR-001 v1 integrity checks pass. It may report `signature_math=valid` if the exact envelope verifies under the supplied public key and selected implementation. The report must still show signer authorization, trusted time, key status, freshness, rollback, and equivocation as `unknown` unless independent evidence and an applicable policy actually resolve them.

A signature over an old manifest remains a valid signature over those bytes. V1 contains no rule by which a later valid signature invalidates an older one, and no rule by which a larger external sequence or later filesystem timestamp establishes the current state.

A conflicting archive may be detected as different bytes or a different manifest digest. Without an authenticated publication history or a trusted checkpoint, the verifier cannot determine whether that difference is an authorized successor, a stale copy, or an equivocation. The outcome remains `unknown`.

## 4. Checkpoint and freshness requirements for a future profile

A future freshness-capable profile must be separately versioned and must define, at minimum:

- A stable archive identity, a monotonically increasing generation, and an exact manifest digest.
- A predecessor/checkpoint relation that prevents silent replacement or sequence reuse.
- The signature and authority rules for checkpoint updates.
- How a verifier obtains its initial checkpoint independently of the archive being evaluated.
- How the checkpoint is stored or replicated so an attacker cannot silently roll the verifier's own state back.
- How two valid conflicting successors are detected, reported, and resolved without silently selecting one.
- How checkpoint evidence remains verifiable offline after the publisher, log, or network disappears.

RR-001 v1 does not implement or imply any of these mechanisms. An operator may preserve a separately authenticated external checkpoint as additional evidence, but that is an external policy and must be described explicitly; it does not upgrade v1 into a freshness protocol.

## 5. Decision policy

For archival recovery, `archive_integrity=valid` can support byte recovery even when provenance and freshness are unknown, provided the operator understands the limitation. For an action that requires a current, authorized, non-revoked publication, any required field equal to `unknown` MUST be treated as **not established** and MUST fail closed for that action. The archive itself remains available for non-destructive inspection and recovery.

See [`trust-evidence.md`](trust-evidence.md) for offline trust-anchor bootstrap and signer-evidence semantics.
