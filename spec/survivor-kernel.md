# RR-001 survivor kernel contract

**Status:** Architecture and implementation contract. It does not change the RR-001 v1 wire format.

## Purpose

RR-001 is intended to remain usable when the original project, cloud services, package registries, network access and operating infrastructure are unavailable. The survivor kernel is the smallest trusted component required to inspect, authenticate, reconstruct and verify an RR-001 archive on modest hardware.

The kernel is a recovery engine, not a cloud service, API client, database, server framework or orchestration platform.

## Required properties

A survivor-kernel implementation MUST:

- run completely offline;
- read and write through caller-provided byte streams or buffers;
- avoid DNS, HTTP, cloud APIs, telemetry and mandatory network access;
- use deterministic parsing and checked arithmetic;
- reject malformed input without panicking or invoking undefined behavior;
- support bounded-memory sequential verification;
- validate record CRCs and archive commitments;
- reconstruct only declared erasures and fail closed on inconsistent surviving shards;
- expose the RR-001 profile and algorithm identifiers explicitly;
- keep signature verification separate from archive reconstruction while supporting the normative PQC profile;
- be reproducible from the source, specification and vectors carried by a recovery capsule.

A kernel MUST NOT silently claim that a matching unsigned manifest proves signer identity or provenance.

## Kernel boundary

The kernel includes:

1. canonical RR-001 record parsing and encoding;
2. CRC-32C validation;
3. SHA-256 commitment and Merkle operations required by RR-001 v1;
4. RS(14,10) encoding and erasure reconstruction;
5. fixed-manifest parsing and validation;
6. sequential archive verification using caller-owned storage;
7. the RR-001 detached ML-DSA-65 verification profile, subject to the implementation assurance limits in `spec/crypto-dependency-review.md`.

The kernel excludes:

- networking and cloud APIs;
- service discovery, authentication to external services or telemetry;
- databases and dynamic plugin loading;
- key generation and private-key custody;
- server-specific package installation;
- policy engines that can be replaced without changing the wire format;
- automatic destructive repair of a live system.

A command-line program, recovery script or server-restoration orchestrator MAY use the kernel, but those are replaceable outer layers and are not part of the trusted wire protocol.

## Recovery capsule

A recovery capsule is a self-describing, independently replicated bundle containing:

- the RR-001 version and selected profile identifiers;
- the archive manifest, commitment roots and signature envelope where applicable;
- the public verification keys and trust-anchor identifiers required by the selected trust policy;
- an exact copy of the normative specifications;
- the Rust source for the kernel and its pinned dependency source or verified dependency digests;
- an independent reference implementation or conformance checker;
- frozen test vectors and expected results;
- reproducible build instructions for the supported hardware tier;
- a recovery report format and a non-destructive verification mode;
- hashes covering every capsule component.

The capsule MUST NOT require an internet connection to explain, compile, inspect or verify itself. It MAY contain instructions for obtaining additional material, but such material MUST NOT be required for baseline recovery.

A capsule is not a trust anchor merely because it contains a public key. Trust anchors and authorization evidence MUST be explicitly identified and preserved according to the applicable trust policy.

## Hardware tiers

The protocol defines a capability floor rather than promising recovery on arbitrary hardware:

- **Tier 1:** Raspberry Pi-class or equivalent Linux board. Full reference recovery and verification.
- **Tier 2:** constrained 32-bit target. Streaming verification and profile-specific reconstruction with declared RAM and stack limits.
- **Tier 3:** inspection-only implementation. Manifest, record and signature checks without full archive reconstruction.

Each implementation MUST publish its tested CPU architecture, RAM, storage, stack usage, profile, archive-size limits and measured runtime. “Works on any tiny board” is not a testable guarantee and MUST NOT be used as a conformance claim.

The first supported deployment target is Tier 1. Cortex-M cross-compilation is a portability gate, not evidence of a complete embedded deployment.

## Security model

CRC-32C detects accidental record damage. Reed–Solomon repairs declared erasures. Hash commitments detect disagreement with a trusted root. PQC signatures authenticate a manifest under a defined trust policy. None of these mechanisms can recover information when all copies are destroyed, prove that archived knowledge is true, or make compromised hardware trustworthy.

A verifier MUST distinguish at least:

- valid and complete;
- valid after erasure recovery;
- structurally invalid;
- insufficient surviving shards;
- inconsistent surviving shards;
- commitment mismatch;
- signature invalid;
- signature valid but trust unresolved.

## Acceptance gates

Before claiming survivor-kernel readiness, the repository MUST provide:

1. one offline end-to-end recovery demonstration;
2. reproducible Rust build and test commands;
3. independent vector verification without third-party Python packages;
4. a documented Tier 1 memory and runtime measurement;
5. corruption, truncation, erasure and conflicting-shard tests;
6. a non-destructive recovery mode that never overwrites source data;
7. a recovery capsule example that can be copied to removable media;
8. explicit assurance status for every cryptographic dependency.

This contract is deliberately smaller than a complete server-rebuild system. Server restoration, service-specific configuration and network reactivation are separate capsule consumers built on the kernel.
