# Project Parity production-readiness gates

**Status at commit `62cbc4e`:** software and CI baseline complete for that revision; production deployment is not approved. This matrix separates work that can be implemented in the repository from evidence that requires a selected deployment, accountable operators, or independent reviewers. A gate changes to complete only when its named evidence is attached to the project record.

| Gate | Current status | Accountable party | Required evidence to close |
|---|---|---|---|
| RR-001 parser, recovery, evaluator and capsule regression suite | Passed on `62cbc4e`; new hardening changes require a fresh CI run | Project maintainers | Passing CI run for the exact release commit and capsule digest |
| Capsule archive safe intake | Implemented in the current hardening work; pending CI | Project maintainers | Adversarial tar tests and CI extraction of checked-in and rebuilt capsules |
| Offline operator procedure | Runbook added; rehearsal still required | Recovery operator and project maintainers | Signed rehearsal record showing source preservation, independent output verification and retained evidence |
| Independent cryptographic/protocol review | Open | Project maintainers to select an independent specialist | Written review scoped to protocol, implementation, dependency, parser and deployment assumptions; findings tracked to closure or accepted risk |
| Production cryptographic provider | Open; current RustCrypto implementation is reference-only and unaudited | Deployment owner and security reviewer | Provider choice, assurance basis, dependency/upgrade policy, platform support and any required certification evidence |
| Signer identity, trust anchors and key lifecycle | Open; current identifiers and anchors are caller-supplied | Organization operating the archive | Approved identity/delegation policy, authenticated anchor distribution, key custody, rotation, revocation, compromise response and evidence-retention procedures |
| Trusted time and historical revocation | Open; evaluator only verifies caller-selected signed statements | Trust/time authority operator | Authority process, clock controls, historical coverage policy, compromise handling and independent review |
| Rollback-resistant checkpoint state | Open; evaluator compares only with an operator-supplied accepted head | Deployment/platform owner | Selected protected storage mechanism, bootstrap/update/recovery process, rollback and fork threat model, and adversarial platform tests |
| Current-capsule QEMU trial | Open; prior attempt timed out on older capsule with empty serial logs and no guest report | Project maintainers and target-platform owner | Reproducible trial against the release capsule with commit/hash provenance, guest completion report, captured serial logs and explained timeout/boot behavior |
| Raspberry Pi or selected target measurements | Deferred/not run | Deployment operator | Exact board/firmware/boot configuration, RAM/stack/storage/runtime measurements, repeatable recovery and report tied to the release capsule |
| Production release authorization and provenance | Open; checksum alone is not publisher authentication | Project maintainers and release approver | Versioned release process, independent rebuild evidence, authenticated signing/attestation of release digests, and approval record |

## Decision rule

A release candidate may be called production-ready only after the deployment owner has selected the target and trust model, all applicable open gates have evidence, and an accountable approver records acceptance. A passing host CI run or a source-level internal audit does not close independent review, key custody, platform storage, or target-hardware gates.
