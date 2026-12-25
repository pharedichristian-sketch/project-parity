# Project Parity

**A small, offline, recoverable archive and rebuild kernel for long-lived digital systems.**

Project Parity develops **RR-001**, a deterministic archive and recovery protocol intended to remain usable when the original developers, cloud services, package registries and network infrastructure are gone.

The design target is an independently replicated **recovery capsule** that a survivor can inspect, compile and run on a Raspberry Pi-class or equivalent small Linux board. The protocol is not tied to GitHub, a cloud provider, an API, a database or a single vendor.

## Founder and guiding priorities

Project Parity was founded by **Basie Pharedi**. Our priorities are ordered: **Recoverability first. Verifiability second. Provenance third. Longevity throughout.**

Recoverability means reconstructing declared erasures when enough independent archive material survives. Verifiability means checking the recovered bytes against the protocol and its commitments. Provenance means making signer authority and trust limits explicit. Longevity means keeping the specifications, tools and recovery path usable offline over time.

## Mission

RR-001 is intended to:

- detect damaged or missing archive records;
- reconstruct declared erasures with Reed–Solomon coding;
- verify recovered content against cryptographic commitments;
- authenticate manifests with the defined post-quantum signature profile;
- operate offline with bounded memory;
- remain implementable from a precise specification and frozen vectors;
- provide the foundation for rebuilding damaged services without making service orchestration part of the trusted kernel.

The protocol cannot recover information when every copy is destroyed, prove that archived knowledge is true, or make insecure hardware trustworthy. Those limits are part of the design, not omissions.

## The survivor kernel

The kernel is the smallest trusted component. It contains deterministic parsing, CRC-32C, SHA-256 commitments, Merkle verification, RS(14,10) recovery, manifest validation, sequential archive verification and the RR-001 ML-DSA-65 verification profile.

It contains no cloud API client, networking requirement, telemetry, database, service discovery, package manager, dynamic plugin system or server-specific restoration logic. All I/O is supplied by the caller through buffers or streams.

The formal boundary and hardware contract are in [`spec/survivor-kernel.md`](spec/survivor-kernel.md).

## Recovery capsule

A recovery capsule carries the material needed for offline resurrection:

- the archive and manifest;
- public verification material and explicit trust evidence;
- the normative specifications;
- the Rust kernel source and pinned dependency information;
- an independent reference implementation;
- frozen test vectors;
- reproducible build instructions;
- hashes for every component;
- non-destructive verification and recovery instructions.

The capsule must be replicated on independent media. A single copy is not a preservation strategy.

This repository includes a complete generated capsule at `dist/rr001-recovery-capsule.tar.gz`. It contains the current source, specifications, vectors, independent reference implementation, pinned dependency lockfile, vendored Rust dependencies, an offline build script and cryptographic file inventory. It also carries `samples/project-parity-specs/`, a deterministic RR-001 archive of four public specifications stored as a manifest and deliberately damaged shard set; its trial must recover those document bytes. The sample is unsigned and does not provide signer provenance or a trust anchor. Regenerate the capsule after source changes with:

```text
python3 tools/build_capsule.py --output dist/rr001-recovery-capsule.tar.gz
```

Before extracting an archive, use `python3 tools/extract_capsule.py <archive.tar.gz> <new-directory> --expected-sha256 <trusted-digest>` with the intake and inventory scripts preserved separately from the archive. The extractor uses only the Python standard library, rejects unsafe tar entries and size excesses, verifies the internal capsule inventory, and refuses an existing destination. An expected digest authenticates the archive only when obtained through an independent trusted channel; the inventory and a colocated checksum do not establish publisher identity. The capsule's `BUILD-OFFLINE.sh` runs the Rust and Python test gates with Cargo offline and locked.

PQC is part of the capsule and protocol boundary. It includes the normative `RR001-COSE-MLDSA65-1` detached-signature profile, ML-DSA-65 verification code, COSE key-thumbprint logic, signature fixtures and the vendored `ml-dsa` 0.1.3 source. This is post-quantum signature verification, not key generation or private-key custody. The current RustCrypto implementation is explicitly reference-only and unaudited; the capsule makes no production cryptographic, FIPS 140 or side-channel assurance claim.

The first operational bundle profile is documented in [`spec/offline-bundle.md`](spec/offline-bundle.md). It places the fixed manifest, ordered data records and ordered parity shards in one file that can be copied to removable media and verified without a network.

The recovery profile is documented in [`spec/offline-recovery.md`](spec/offline-recovery.md). It accepts a directory of surviving shard files, treats missing or invalid data records as reported erasures, fails closed on malformed or inconsistent parity, reconstructs each stripe when at least ten valid shard positions survive, and writes a new bundle without modifying the source directory. Existing outputs are preserved unless `--force` is explicitly supplied.

The step-by-step preservation, intake, recovery and evidence-retention procedure is in the [offline operator runbook](spec/operator-runbook.md). Current production blockers and the evidence needed to close them are tracked in the [production-readiness gate matrix](reports/production-readiness-gates.md).

The trust policy and bootstrap limits are in [`spec/trust-evidence.md`](spec/trust-evidence.md). The additive [`RR001-TRUST-EVIDENCE-JSON-V1` and `RR001-CHECKPOINT-JSON-V1` reference profiles](spec/trust-evidence-profile.md) evaluate caller-supplied trust evidence and compare signed checkpoints to an independently accepted head. These sidecars do not change RR-001 v1: v1 remains history/integrity-only, with freshness, rollback, and equivocation `unknown` by default. A local checkpoint is not rollback-resistant storage, and absence of an observed fork does not prove no fork exists. The exact pinned NIST ACVP and C2SP Wycheproof vectors are in `vectors/upstream/`, with source commits and SHA-256 provenance recorded alongside them.

## Current implementation

The Rust crate is `no_std`, forbids unsafe code and uses caller-provided storage in the recovery path. It currently includes:

- exact 4,140-byte record encoding and validation;
- CRC-32C with the Castagnoli check value;
- SHA-256 data and parity Merkle commitments;
- systematic RS(14,10) parity encoding and reconstruction;
- fixed 140-byte manifest parsing and encoding;
- slice-based and sequential full-archive verification;
- detached COSE/ML-DSA-65 envelope parsing and verification;
- raw ML-DSA-65 verification with an explicit context for domain-separated sidecar evidence;
- strict offline trust-evidence and operator-pinned checkpoint evaluators outside the no_std recovery kernel;
- RFC 9679 COSE key-thumbprint calculation;
- an independent standard-library Python implementation and language-neutral archive vectors;
- source-pinned NIST ACVP and C2SP ML-DSA-65 verification tests, plus a CI-only independent PyCA cross-check.

The current ML-DSA implementation is RustCrypto `ml-dsa` 0.1.3. It is pinned for protocol development and reference verification only. It has not received the independent audit or production cryptographic assurance required for a final deployment claim. See [`spec/crypto-dependency-review.md`](spec/crypto-dependency-review.md).

Successful compilation for a Cortex-M target is a portability check. It is not evidence of a complete embedded deployment, measured peak memory, side-channel resistance or production security.

## Offline commands

The repository has no runtime network dependency. From a checkout with the pinned Rust toolchain:

```text
cargo test --locked --all-targets
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
python3 -m unittest discover -s tests -v
cargo run --locked --release --bin rr001-verify -- path/to/archive.rr001
cargo run --locked --release --bin rr001-verify -- path/to/archive.rr001 --signature manifest.cose --public-key signer.pub
cargo run --locked --release --bin rr001-recover -- shard-directory recovered.rr001
cargo run --locked --release --bin rr001-mldsa-verify -- root.pub statement.bin <context-hex> statement.sig
python3 tools/evaluate_trust_bundle.py --manifest manifest.bin --signature manifest.cose --trust-bundle trust-evidence.json --authorization-anchor authorization-root.pub --revocation-anchor revocation-root.pub --time-anchor time-root.pub
python3 tools/evaluate_checkpoint.py --manifest manifest.bin --candidate candidate.json --accepted accepted.json --anchor-public-key checkpoint-root.pub
```

The optional `rr001-verify` signature arguments verify the detached ML-DSA-65 signature over the bundle manifest against the supplied public key. By themselves they do not establish key identity or authorization. The raw verifier checks only a message and explicit context; the trust evaluator separately checks the documented evidence against anchors supplied out of band. The trust report distinguishes `valid`, `invalid`, and `unknown`; exit codes are 0, 1, and 3 respectively (input/runtime errors return 2). Freshness, rollback and equivocation remain `unknown` in the trust-evidence profile. Checkpoint results are relative only to the accepted head supplied by the operator and provide no anti-rollback persistence or global latestness. Run `rr001-verify` separately to check archive integrity. The Python reference and capsule checks use only the standard library. `rr001-verify` and `rr001-recover` are thin offline `std` wrappers around the no_std kernel: they never use a network, verify exact bundle structure, preserve the source, and fail closed on malformed or inconsistent content. The Rust library remains the recovery kernel; server restoration tools remain separate consumers to keep the trusted core small. CI's independent PyCA vector cross-check is test-only and is not required for recovery.

## Tier 1 offline resurrection trial

The capsule includes both a deterministic two-stripe synthetic fixture and the damaged-shard public-spec archive. After extracting the capsule on the target machine, run:

```text
python3 tools/verify_capsule.py .
sh tools/run_tier1_trial.sh --work-dir tier1-artifacts --output tier1-report.json
```

The trial performs the full offline build gates, creates a reproducible 20-record synthetic archive for negative and signature tests, and recovers the packaged public-spec archive from surviving shards. It verifies the recovered bundle and compares the extracted specification bytes with their allowlisted sources. The synthetic fixture demonstrates recovery of a CRC-invalid data record as a reported erasure, rejection of a structurally valid but conflicting data record, rejection of insufficient shards, and rejection of a mutated detached signature. Its valid test-only signature uses a known deterministic key; that key is public and MUST NOT be used for production signing. The public-spec archive is unsigned: successful recovery and commitment verification do not establish who authored or authorized its contents. The report marks Raspberry Pi measurements as `not_run` unless the script is actually run on such hardware; sandbox/host timings are not Pi evidence. The report also states that supplying a public key is not an offline trust or signer-authorization policy.

## Guarantees and non-guarantees

RR-001 can provide declared accidental-error detection, erasure recovery and commitment verification when enough independent archive material survives. Reed–Solomon does not authenticate data, and a matching unsigned manifest does not establish provenance. A valid PQC signature still requires an explicit trust policy and preserved trust evidence. RR-001 v1 does not identify the newest archive state; freshness, rollback, and equivocation remain unknown without a future checkpoint-capable profile.

The protocol defines hardware tiers instead of promising recovery on arbitrary hardware:

- **Tier 1:** Raspberry Pi-class or equivalent Linux board; full reference recovery.
- **Tier 2:** constrained 32-bit target; streaming verification and profile-specific recovery subject to published limits.
- **Tier 3:** inspection-only verifier.

Each implementation must publish tested RAM, stack, storage, CPU, archive-size and runtime limits.

## Repository map

- `spec/RR-001.md` — normative v1 archive and recovery format.
- `spec/survivor-kernel.md` — offline kernel, recovery capsule and hardware contract.
- `spec/offline-bundle.md` — first single-file bundle layout and verifier profile.
- `spec/offline-recovery.md` — shard-directory recovery profile and failure rules.
- `spec/operator-runbook.md` — safe capsule intake, source-preserving recovery and operator evidence.
- `spec/signature-envelope.md` — detached COSE/ML-DSA-65 profile.
- `spec/security-and-signatures.md` — security boundary and PQC architecture.
- `spec/trust-evidence.md` — conservative offline trust bootstrap and unknown outcomes.
- `spec/trust-evidence-profile.md` — exact additive trust-evidence and checkpoint sidecar profiles and limitations.
- `spec/freshness-policy.md` — v1 history-only freshness, rollback, and equivocation semantics.
- `spec/crypto-dependency-review.md` — current ML-DSA assurance limits.
- `src/` — allocation-free Rust kernel components.
- `src/bin/rr001-verify.rs` — offline, non-destructive streaming verifier wrapper.
- `src/bin/rr001-recover.rs` — offline shard reconstruction wrapper writing a new bundle.
- `src/bin/rr001-mldsa-verify.rs` — raw, context-explicit ML-DSA-65 sidecar verifier.
- `tools/rr001_reference.py` — independent standard-library reference implementation.
- `tools/build_capsule.py` — deterministic capsule builder with vendored dependencies.
- `tools/verify_capsule.py` — offline capsule inventory verifier.
- `tools/extract_capsule.py` — preflighted archive intake and inventory-verified extraction.
- `tools/evaluate_trust_bundle.py` and `tools/evaluate_checkpoint.py` — standard-library offline policy evaluators.
- `tools/tier1_resurrection.py` — reproducible multi-stripe recovery, signature and failure trial.
- `examples/tier1_sign_fixture.rs` — public deterministic signer, test fixtures only; never for production.
- `dist/rr001-recovery-capsule.tar.gz` — generated, hash-inventoried recovery capsule.
- `tests/` — Rust and Python conformance tests.
- `vectors/` — language-neutral and source-pinned cryptographic vectors with provenance.

## Development rule

No capability is claimed without executable evidence. Every protocol change must update the normative specification, vectors, independent implementation and tests together.

The project question is:

> Can a survivor, offline and with modest hardware, inspect the capsule, rebuild the kernel, recover the archive and know exactly what remains unverified?
