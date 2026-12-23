# Security policy

## Scope

Project Parity is being rebuilt as a recoverable and verifiable knowledge-preservation system. This policy applies to the repository and its implementations.

## Initial threat model

The design must account for:

- Accidental corruption, truncation, loss and reordering of stored records.
- Missing storage units and damaged data/parity shards.
- Malformed or adversarially crafted records, manifests and proofs.
- Substitution or modification of archive content and metadata.
- Compromised, lost, expired or superseded signing keys.
- Long-term cryptographic algorithm and implementation obsolescence.

The design does not claim to prevent physical destruction of all copies, guarantee the truth of archived content, or make insecure hardware trustworthy.

## Security boundaries

- CRC-32C is an error-detection aid, not an authentication mechanism.
- Reed–Solomon coding provides erasure recovery, not authenticity.
- Hash commitments verify content against a trusted root; they do not identify the creator.
- Signatures authenticate statements under a defined key and trust policy; they do not prove that the signed information is true.
- Post-quantum algorithms must be selected and implemented against applicable standards. A label or isolated test harness is not production assurance.
- The recovery kernel is deliberately offline and has no cloud/API dependency. Outer restoration tooling is outside the kernel security boundary.

## Reporting a vulnerability

Please do not publish exploitable details in a public issue. Until a dedicated private reporting channel is established, contact the repository maintainer through GitHub's private vulnerability reporting facility if it is enabled. If it is not enabled, request a private contact route without including exploit details.

Reports should include the affected revision, component, reproduction steps, impact assessment and any proposed mitigation. Do not include real private keys or sensitive archive contents.

## Current assurance

The repository contains an allocation-free Rust reference kernel and an independent standard-library Python reference implementation. Host CI and safe capsule-intake tests do not establish target-device behavior or publisher identity. The RustCrypto ML-DSA verifier remains unaudited reference code; no production cryptographic assurance, formal verification, side-channel assurance or complete embedded deployment claim is made. This policy is a threat model and disclosure policy, not a completed security assessment.

The current open gates, accountable parties and evidence required for production consideration are tracked in [`reports/production-readiness-gates.md`](reports/production-readiness-gates.md). External cryptographic review, deployment-specific key/trust operations, rollback-resistant storage and target-hardware evidence require an accountable organization and cannot be closed by repository tests alone.
