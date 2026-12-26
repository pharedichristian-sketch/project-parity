# RR-001 additive offline trust-evidence and checkpoint profiles

**Status:** Implemented, versioned reference profiles. These profiles are additive sidecars and do not change the RR-001 v1 archive, manifest, detached COSE envelope, or its default claims. The implementation uses the reference-only RustCrypto ML-DSA-65 verifier; it is not production assurance.

**Tools:** `tools/evaluate_trust_bundle.py`, `tools/evaluate_checkpoint.py`, and `rr001-mldsa-verify`.

## 1. Shared rules

The evaluator accepts the exact 140-byte RR-001 v1 manifest and checks every v1 parser invariant: `PARITY_MANIFEST1`, version 1, positive `total_leaves` divisible by ten and no greater than 2^32, profile 1, RS(14,10), 4,140-byte shards, and `stripe_count = total_leaves / 10`. It checks the exact detached signature-envelope shape where that envelope is required. The input still must be passed separately to `rr001-verify` for archive-integrity verification; this trust evidence is not a substitute for that check.

Each evidence signature is raw ML-DSA-65 over the exact binary message defined below, with the named FIPS 204 context. The 1,952-byte raw public key is supplied separately by the caller. The anchor key and the process by which it was selected must be independent of the bundle or checkpoint under evaluation. JSON objects reject duplicate members, non-finite numbers, wrong field sets, malformed hex, and unsupported formats. Hex fields are lowercase, exact-length hexadecimal strings. Timestamps are unsigned Unix/POSIX seconds; validity and coverage interval endpoints are inclusive.

The `rr001-mldsa-verify` executable checks only the supplied message, context, public key and signature. It does not resolve identity, install trust anchors, select policy, or interpret evidence. Its exit code is 0 for a valid signature, 1 for an invalid or malformed signature encoding, and 2 for malformed key/context input or file/runtime errors. The Python evaluators treat exit 1 as invalid evidence and propagate other nonzero results as an evaluation error. Evaluator reports use `valid`, `invalid`, or `unknown`; `unknown` is not success for any action that requires the corresponding claim. Evaluator exit codes are 0 for `valid`, 1 for `invalid`, 2 for malformed input or execution errors, and 3 for `unknown`; JSON reports are printed for all three decision results.

## 2. `RR001-TRUST-EVIDENCE-JSON-V1`

The strict JSON root contains exactly `format`, `authorization`, `revocation_status`, and `timestamp`; `format` is `RR001-TRUST-EVIDENCE-JSON-V1`. Each of the following records contains exactly the named fields. Key identifiers and signer identifiers are 32-byte lowercase-hex values. Public keys are 1,952 bytes; signatures are 3,309 bytes.

### 2.1 Authorization record

Fields: `format`, `issuer_key_id`, `signer_public_key`, `signer_key_id`, `signer_id`, `scope_id`, `not_before`, `not_after`, `signature`. The format is `RR001-AUTHORIZATION-V1`. `signer_key_id` MUST equal the RFC 9679 COSE key thumbprint of `signer_public_key`. `not_before` MUST be no greater than `not_after`. Scope identifier 1 means “RR-001 v1 manifest signing”; other values are not accepted as that scope.

The signed message is the following exact concatenation, with no length prefixes beyond those shown:

```text
ASCII("RR001-AUTH-MESSAGE-V1") || 0x00
|| issuer_key_id[32]
|| signer_public_key[1952]
|| signer_key_id[32]
|| signer_id[32]
|| scope_id[4, unsigned big-endian]
|| not_before[8, unsigned big-endian]
|| not_after[8, unsigned big-endian]
```

The ML-DSA-65 context is ASCII `RR001-AUTH-V1`. `issuer_key_id` must equal the RFC 9679 thumbprint of the independently supplied authorization anchor. `signer_id` is an opaque authority-asserted identifier: no human identity canonicalization, lookup or proof is provided.

### 2.2 Revocation-status record

Fields: `format`, `issuer_key_id`, `complete`, `covered_from`, `covered_through`, `revocations`, `signature`. The format is `RR001-REVOCATION-STATUS-V1`; `complete` MUST be Boolean `true`. Coverage is a closed interval. `revocations` is an array of at most 4,096 entries, strictly sorted by unique `key_id`; each entry contains exactly `key_id` (32 bytes) and `effective_at` (an unsigned Unix/POSIX second or JSON `null`). `null` means the compromise/effective time is unknown, not “never revoked.”

The signed message is:

```text
ASCII("RR001-REVOCATION-MESSAGE-V1") || 0x00
|| issuer_key_id[32]
|| 0x01                         ; signed complete=true assertion
|| covered_from[8, unsigned big-endian]
|| covered_through[8, unsigned big-endian]
|| entry_count[2, unsigned big-endian]
|| for each entry in strictly increasing key_id order:
     key_id[32] || effective_at[8, unsigned big-endian]
```

A JSON `null` effective time is encoded as `2^64 - 1` (eight `0xff` bytes). The ML-DSA-65 context is ASCII `RR001-REVOCATION-V1`. `issuer_key_id` must match the independently supplied revocation anchor. A missing key entry is treated as not revoked only when the authenticated complete-status interval covers the attested signing time. Out-of-coverage or unknown compromise time yields `unknown`.

### 2.3 Timestamp record

Fields: `format`, `authority_key_id`, `manifest_sha256`, `envelope_sha256`, `signing_time`, `signature`. The format is `RR001-TIMESTAMP-V1`. The signed message is:

```text
ASCII("RR001-TIMESTAMP-MESSAGE-V1") || 0x00
|| authority_key_id[32]
|| SHA-256(exact 140-byte manifest)[32]
|| SHA-256(exact 3,408-byte detached envelope)[32]
|| signing_time[8, unsigned big-endian]
```

The ML-DSA-65 context is ASCII `RR001-TIME-V1`. The identifier must match the independently supplied time anchor, and both digests must match the exact inputs. This establishes only an anchor-attested time statement under the caller-selected policy; it does not establish that the clock, time source, anchor, or authority lifecycle is objectively correct.

### 2.4 Evaluation semantics

The tool reports signature mathematics, signer-key binding, authorization scope at attested time, key validity, revocation coverage, timestamp validity, and the aggregate `authorized_signer_at_attested_time` separately. Missing/untrusted roots or insufficient historical coverage remain `unknown`. A verified statement that contradicts a required condition is `invalid`. The bundle tool always reports `freshness`, `rollback`, and `equivocation` as `unknown`: timestamp and authorization evidence do not establish a latest state.

The tool does not issue evidence, create or manage keys, prove human identity, validate the archive contents, make policy decisions about recovery, or provide audit/FIPS/production assurance. It does not include trust anchors in the JSON bundle. The caller must preserve and authenticate anchor selection independently.

## 3. `RR001-CHECKPOINT-JSON-V1`

A checkpoint JSON object contains exactly `format`, `archive_id`, `generation`, `manifest_sha256`, `previous_checkpoint_sha256`, and `signature`. `format` is `RR001-CHECKPOINT-JSON-V1`. The 32-byte `archive_id` must match bytes 16–47 of the exact RR-001 manifest. `generation` starts at 1. `manifest_sha256` is SHA-256 of the exact 140-byte manifest. `previous_checkpoint_sha256` is a 32-byte digest of the predecessor checkpoint body; generation 1 requires all zeroes, and later generations require a nonzero digest.

The signature is raw ML-DSA-65 using context ASCII `RR001-CHECKPOINT-V1` over the fixed 122-byte body:

| Offset | Length | Encoding |
|---:|---:|---|
| 0 | 16 | ASCII `RR001_CHECKPOINT` |
| 16 | 2 | version 1, unsigned big-endian |
| 18 | 32 | archive identifier |
| 50 | 8 | generation, unsigned big-endian |
| 58 | 32 | exact manifest SHA-256 |
| 90 | 32 | predecessor checkpoint-body SHA-256 |

Checkpoint identity/digest is SHA-256 of this 122-byte body; signature bytes are excluded, so re-signing an unchanged body does not create a distinct history node. The signature is 3,309 bytes and the checkpoint authority's 1,952-byte public key is provided out of band.

### 3.1 Comparison to an accepted head

The evaluator checks both candidate and accepted checkpoint signatures against the caller-supplied anchor. The accepted checkpoint must already have been accepted through an independent process and supplied separately from the candidate archive.

- Same signed body as the accepted checkpoint: `valid` relative to that accepted head.
- Lower candidate generation: `invalid` as rollback relative to the accepted head.
- Different authenticated checkpoint body at the same generation: `invalid`, with an observed same-generation conflict reported as equivocation.
- Exactly the next generation with predecessor digest equal to the accepted body digest: `valid` as a direct authenticated successor relative to that head.
- A larger generation with a missing or unproven chain link: `unknown`.
- A candidate archive ID or manifest digest mismatch, or an invalid signature: overall `invalid`.

The report's `manifest_binding` describes only the candidate checkpoint's binding to the supplied manifest. `accepted_head_archive_binding` separately reports whether the accepted checkpoint belongs to that archive. `candidate_checkpoint_signature` and `accepted_head_signature` identify which signature verified. The combined `checkpoint_signature` is `valid` only when both pass. If either signature fails, the overall decision is `invalid`, but freshness, rollback and equivocation remain `unknown` because the comparison is not authenticated. Binding failures also leave relative freshness and rollback `unknown`; the report does not mislabel a candidate binding as a freshness result.

A single signed checkpoint or chain cannot prove that no newer checkpoint or sibling branch exists. Absent an observed conflict, `equivocation` remains `unknown`. This tool does not store the accepted head in rollback-resistant hardware or other durable trust state. A local accepted-head file can be replaced or rolled back, and freshness is only relative to the independently accepted head the operator actually supplies. It does not establish globally latestness or upgrade RR-001 v1's default freshness/rollback/equivocation results.

## 4. Verification commands

Build all required binaries offline from a capsule using `BUILD-OFFLINE.sh`, or build the raw verifier in a connected checkout with the pinned dependencies already available:

```text
cargo build --locked --release --bin rr001-mldsa-verify
python3 tools/evaluate_trust_bundle.py --manifest manifest.bin --signature manifest.cose --trust-bundle trust-evidence.json --authorization-anchor authorization-root.pub --revocation-anchor revocation-root.pub --time-anchor time-root.pub --verifier target/release/rr001-mldsa-verify
python3 tools/evaluate_checkpoint.py --manifest manifest.bin --candidate candidate-checkpoint.json --accepted accepted-checkpoint.json --anchor-public-key checkpoint-root.pub --verifier target/release/rr001-mldsa-verify
```

Run `rr001-verify` separately against the archive bundle. Keep the manifest and signature bytes used by the evidence tools identical to the ones independently selected for archive verification. The implementation is intended to make offline decisions auditable and deterministic, not to claim a deployable root-management, anti-rollback, time-service, or production cryptography system.
