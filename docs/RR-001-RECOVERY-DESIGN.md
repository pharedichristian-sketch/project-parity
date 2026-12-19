# RR-001 Recovery Layer Design (Engineering Draft)

Status: design baseline for implementation; not yet a frozen interoperability specification.

## 1. Scope

The recovery layer reconstructs missing or rejected data shards within a stripe.
It does not decide whether a shard is authentic. CRC-32C is used for accidental
corruption triage; the reconstructed archive is subsequently checked against
the independently trusted RR-001 Merkle root.

## 2. Terminology

- Data shard: a fixed-length byte sequence containing archive data.
- Parity shard: a Reed-Solomon redundancy shard.
- Stripe: an ordered group of k data shards and m parity shards.
- Erasure: a shard explicitly marked unavailable or rejected before decoding.
- Codeword: all k+m shards satisfying the selected Reed-Solomon code.

## 3. Initial profile

The initial target profile is RS(140,100):

- k = 100 data shards.
- m = 40 parity shards.
- n = 140 total shards.
- All shards in a stripe have exactly the same byte length.
- The code is systematic: the first 100 shards are the original data shards.
- The remaining 40 shards are parity.
- The decoder accepts a stripe only when at least 100 valid shard positions
  remain and the erasure pattern is within the code's capability.

For an MDS Reed-Solomon code, any 100 of the 140 shard positions are sufficient
to reconstruct the stripe. This means any 40 known erasures can be recovered.
It does not mean any arbitrary 40% of physical-media damage can be recovered:
physical placement and interleaving determine how damage maps to shard loss.

## 4. Shard and stripe layout

Each shard is a fixed-length byte array. A stripe descriptor must bind:

- Archive_ID (32 bytes)
- stripe index (u64 big-endian)
- data shard count k (u16 big-endian)
- parity shard count m (u16 big-endian)
- shard byte length (u32 big-endian)
- original unpadded data byte count for the stripe (u64 big-endian)

The descriptor encoding and its cryptographic commitment must be finalized
before independent implementations claim wire compatibility.

The last data shard may contain zero padding. The original unpadded length is
mandatory so padding is never exposed as archive content after reconstruction.

Shard identity is positional within the stripe. Implementations must not infer
shard positions from arrival order.

## 5. Encode and decode behavior

Encoding:
1. Split the archive stream into data shards of the configured fixed size.
2. Pad only the final data shard/stripe with zero bytes as needed.
3. Generate parity using the specified systematic RS generator matrix.
4. Persist the shard position and stripe descriptor with every shard.

Decoding:
1. Validate record structure and CRC-32C.
2. Mark missing or CRC-rejected shards as erasures.
3. Reject duplicate positions, inconsistent lengths, or mismatched descriptors.
4. Require at least k available shards.
5. Reconstruct erased shards.
6. Re-encode the recovered stripe and compare all supplied surviving shards
   against the regenerated codeword. A mismatch is a hard failure.
7. Reassemble data shards in positional order and remove only the declared
   final padding.
8. Verify reconstructed archive leaves and the complete Merkle root against
   the trusted manifest. Only then accept the recovered archive.

## 6. Corruption and adversarial cases

CRC-32C is unkeyed. An attacker can modify a shard and recompute its CRC.
Such a shard may pass CRC triage while being inconsistent with the original
codeword. Reed-Solomon consistency checks can detect many such cases, but a
decoder must not treat codeword consistency as cryptographic authenticity.
The trusted Merkle root remains the final content-integrity gate.

The first implementation will support known erasures, not general unknown-error
correction. Unknown errors require a separately specified error/erasure decoding
policy and must not be silently treated as erasures.

## 7. Required test matrix

For a small test profile (10 data + 4 parity):
- Encode a deterministic payload and verify systematic data shards.
- Recover every single-shard erasure position.
- Recover every possible erasure pattern of one through four missing positions
  in the 14-shard prototype (1,470 patterns), including parity-only and mixed
  data/parity losses.
- Reject five erasures.
- Reject inconsistent shard lengths and duplicate positions.
- Reject a corrupted shard whose CRC fails after triage.
- Demonstrate that a modified shard with recomputed CRC is not thereby trusted.
- Verify reconstructed payload against an independently held expected digest
  or Merkle root.

For the production target (100+40), add randomized/property tests and benchmark
encoding, decoding, memory use, and recovery latency.

## 8. Resource constraints

Recovery should operate stripe-by-stripe. Peak working memory should be bounded
by the configured stripe size and implementation buffers, not total archive
size. Measure this property in CI benchmarks or a reproducible benchmark
harness before making memory-efficiency claims.

## 9. Reference coding profile (prototype decision)

The first executable reference profile, RS(14,10), uses:

- GF(2^8) with polynomial 0x11D (x^8 + x^4 + x^3 + x^2 + 1).
- Byte values 0..255 represent polynomial coefficients in the usual
  low-degree-bit convention; field addition is bitwise XOR.
- A systematic Cauchy generator matrix G = [I; C], with
  C[p][d] = inverse(d XOR (10+p)), for p=0..3 and d=0..9.
- The data coordinates 0..9 and parity coordinates 10..13 are disjoint,
  giving the Cauchy matrix its MDS property.

This is a prototype profile, not yet a frozen RR-001 interoperability profile.
The production RS(140,100) profile must define its own exact matrix dimensions
and vectors.

### 9.1 Deterministic RS(14,10) reference vector

The 10 data shards are each 32 bytes. For data shard index d (0..9) and byte
index b (0..31), the input byte is:

`(d * 29 + b * 17 + 3) mod 256`.

The four expected parity shards, in parity-index order 0..3, are:

- P0: `49e105fb4002d549f9d1b8f426b8e98a7946f09fd2bab45ef089fd5ba37d8050`
- P1: `be39330c7ce5420a179743e3c31c64a5e639bde462453bf7ddbe778ddf6de65f`
- P2: `12287c78654cdb4a0d387ccc6667207e356d4e6bbb03b155271843078834d4bd`
- P3: `1ae290dfc8cc7f09914234c223ae1ef5ec3a5ed57ff86d7e69cfd638c291e4f0`

These values are currently checked by the Rust test suite. They were calculated
in a separate Python implementation of the same field arithmetic and matrix
formula. This is useful cross-language checking, but it is not yet a comparison
against an established third-party Reed-Solomon library; independent
interoperability validation remains open.

## 10. Remaining interoperability decisions

Before freezing the production profile, specify:
- Exact shard descriptor byte encoding and commitment.
- Maximum shard byte length and stripe count limits.
- Empty archive and final partial stripe behavior.
- Whether parity shards receive their own Merkle commitments or are covered
  through a separate stripe-level integrity structure.
- How manifests bind stripe layout and coding parameters.

## 11. Executable RS(14,10) block-record pipeline

The Rust prototype now includes `recover_block_record_stripe_10_4`. In this
prototype, each of the ten systematic data shards contains one complete,
fixed-length physical block record, including its CRC-32C. The four parity
shards are raw Reed-Solomon parity bytes over those complete record byte
strings; they are not parsed as block records.

The helper performs the following operations:

1. For each supplied data position, validate record length, CRC-32C, Archive_ID
   and expected sequence number. Missing or rejected data records become
   erasures.
2. Use the caller-supplied availability flags for the four parity positions.
3. Recover the stripe, rejecting more than four total erasures or an
   inconsistent surviving codeword.
4. Validate all ten reconstructed data records again, including Archive_ID
   and sequence bindings.

The helper reports the number of data records and parity shards reconstructed.
It does not verify parity authenticity independently; parity commitments or
trusted storage metadata remain an open design requirement. It also does not
calculate or accept a Merkle root. The caller must verify the recovered archive
against the trusted RR-001 Merkle root before accepting it.

The integration tests cover CRC-detected damage, missing data and parity
shards, excessive erasures, metadata mismatch, and a changed record whose CRC
has been recomputed. These tests establish the behavior of the small
RS(14,10) pipeline only, not the production RS(140,100) profile.


## 12. Parity integrity commitment (implemented candidate)

The prototype now includes a domain-separated cryptographic commitment for
parity shards. This is an integrity mechanism only when the resulting
commitment is obtained from a trusted manifest or other trusted channel.

### 12.1 Canonical parity-shard hash

For each parity shard, calculate:

`SHA256(DOMAIN_PARITY || Archive_ID || Stripe_Index || Parity_Index || Shard_Length || Shard_Bytes)`

Fields are encoded as follows:

- `DOMAIN_PARITY`: 16 bytes, ASCII `PARITY_PAR_V1` followed by three NUL bytes.
- `Archive_ID`: 32 bytes.
- `Stripe_Index`: u64 big-endian.
- `Parity_Index`: u16 big-endian, zero-based within the parity region.
- `Shard_Length`: u32 big-endian.
- `Shard_Bytes`: exactly the declared number of bytes.

### 12.2 Canonical stripe commitment

The stripe commitment is:

`SHA256(DOMAIN_STRIPE || Descriptor || Parity_Hash_0 || ... || Parity_Hash_(m-1))`

where `DOMAIN_STRIPE` is the exact 16-byte ASCII string
`PARITY_STRIPE_V1`, and Descriptor is the concatenation:

- Archive_ID (32 bytes)
- Stripe_Index (u64 big-endian)
- Data_Shard_Count k (u16 big-endian)
- Parity_Shard_Count m (u16 big-endian)
- Shard_Length (u32 big-endian)
- Original_Data_Bytes (u64 big-endian)

Parity hashes are included in ascending parity-index order. The implementation rejects zero data/parity counts, zero shard length, zero
original data bytes, an original-data byte count larger than
k × Shard_Length, a parity count that does not match the supplied hash inputs,
and shard lengths that differ from the descriptor. A shorter final stripe is
represented by Original_Data_Bytes less than k × Shard_Length; unused data
capacity is outside the original payload and must be handled consistently by
the recovery layer.

The descriptor and parity hashes are therefore bound to the commitment. A
parity shard copied from another archive, stripe or parity position hashes
differently. Reordering parity shards also changes the stripe commitment.

### 12.3 Trust boundary and limitations

The commitment does not authenticate itself. If an attacker can replace both
parity bytes and the stripe commitment in an untrusted manifest, the attacker
can create a new internally consistent pair. The stripe commitment must itself
be bound by a trusted manifest signature, a separately trusted manifest hash,
or another defined trust mechanism.

The core exposes `verify_stripe_commitment`, which recomputes the aggregate
commitment and compares it with an expected 32-byte value supplied by the
caller. It also exposes `verify_parity_shard`, which verifies one parity shard
independently against its own expected 32-byte commitment. Independent
per-shard commitments are necessary when some parity shards are missing:
the aggregate commitment cannot be recomputed from an incomplete parity set.

The `recover_authenticated_block_record_stripe_10_4` helper now verifies each
available parity shard against its individual expected commitment before
recovery. A commitment mismatch marks that parity shard unavailable, so the
Reed–Solomon decoder treats it as an erasure. Malformed commitment inputs are
reported as errors. The helper reports how many present parity shards were
rejected. The expected per-shard commitments must come from a trusted manifest
or equivalent trusted channel; these APIs do not parse manifests, verify
signatures, or establish the trustworthiness of the expected values.

After successful reconstruction, the caller must still verify the recovered
archive against the trusted RR-001 Merkle root. Authenticated parity protects
the parity input; it does not establish the authenticity of the original data.
The encoding remains a candidate pending broader review and independent
interoperability checks; it must not yet be treated as a released wire
standard.

A deterministic reference vector is frozen in
`tests/parity_commitment.rs`. It was independently calculated with Python's
standard SHA-256 implementation from the field encodings above; this is an
independent implementation cross-check, not third-party Reed–Solomon
interoperability evidence.

Tests cover deterministic output, parity-byte mutation, parity reordering,
descriptor mutation, parity-count mismatch, shard-length mismatch, and
invalid stripe capacity.


### 12.4 Authenticated recovery integration

The authenticated recovery helper takes the same fixed RS(14,10) block-record
stripe, the caller's availability flags, the expected Archive_ID and first
sequence number, a stripe index, and four trusted individual parity
commitments. It performs these steps:

1. For each parity position marked present, calculate the parity-shard hash
   using the expected Archive_ID, stripe index and parity position.
2. Compare that hash with the corresponding trusted expected commitment.
3. Mark a mismatching parity shard unavailable and count it as rejected.
4. Pass the adjusted availability map to the existing block-record triage and
   Reed–Solomon recovery helper.
5. Return both the ordinary recovery report and the number of parity shards
   rejected by commitment verification.

This design allows valid surviving parity shards to remain usable even when
another parity shard is damaged or maliciously modified. The recovery budget
still applies to the combined number of missing or rejected data and parity
shards: more than four erasures in RS(14,10) is rejected.

The new integration tests cover one tampered parity shard being rejected and
reconstructed, and recovery failing when rejected parity plus missing data
exceed the four-erasure budget. These are executable tests of the prototype,
not a production-profile assurance claim.


### 12.5 Merkle-verified stripe recovery

The new `recover_verified_block_record_stripe_10_4` API connects the
authenticated parity recovery path to the RR-001-M01 Merkle proof verifier.
It accepts:

- the RS(14,10) stripe buffers and availability flags;
- expected Archive_ID, first sequence number and stripe index;
- four trusted individual parity-shard commitments;
- total archive leaf count and the trusted Merkle root; and
- one Merkle sibling-hash proof for each of the ten data records.

For each recovered data record, the API first validates its physical
block-record structure and CRC-32C, then verifies the record's payload against
the trusted root. The global leaf index is the record's sequence number;
sibling ordering and odd-width duplication are derived by the existing
`verify_proof` implementation. Proofs contain only sibling hashes, and
malformed or overlong proofs are rejected.

The operation is transactional. It works on a fixed-size candidate copy of
the stripe and copies the candidate back to the caller's buffer only after
parity authentication, erasure recovery, record validation and all ten
Merkle proofs succeed. On any error, the caller's original shard buffer
remains unchanged. This has a bounded stack-memory cost proportional to
fourteen shard lengths, which must be included in target-device memory
budgets.

A successful result establishes that every data record in this stripe is
included in the supplied trusted archive root. It does not by itself prove
that the caller has processed every stripe in the archive, that stripe ranges
are complete and non-overlapping, or that the expected root and parity
commitments are authentic. Those conditions depend on a trusted manifest and
archive-level orchestration, which remain future work. In particular, the
manifest trust mechanism must bind Archive_ID, total leaf count, Merkle root,
stripe layout and parity commitments together.

Tests exercise successful recovery of a CRC-damaged data record with three
unavailable parity shards, and rejection of a CRC-valid forged record whose
proof does not match the trusted root. The rejection test also confirms the
transactional no-mutation guarantee. These tests cover the small RS(14,10)
profile only.


### 12.6 Archive verification session

The `ArchiveVerificationSession` coordinator adds archive-wide coverage
checks around the verified-stripe API. It is allocation-free and retains only
the trusted archive identifiers, expected leaf/stripe counts, the next
required stripe index and aggregate counters.

The first profile deliberately accepts only non-empty archives whose leaf
count is an exact multiple of ten. It also enforces the RR-001-M01 u32 leaf
sequence space, so the maximum representable leaf count is 2^32. Partial final
stripes are rejected explicitly; no padding or synthetic-record convention is
implied by this API.

For each call to `verify_next_stripe`, the coordinator:

1. Requires the supplied stripe index to equal the next expected index.
2. Derives the first global sequence number from that index rather than
   trusting a caller-supplied sequence.
3. Authenticates the available parity shards against the trusted per-shard
   commitments.
4. Reconstructs and validates the ten block records.
5. Verifies all ten leaf inclusion proofs against the session's same trusted
   Archive_ID, leaf count and Merkle root.
6. Advances its coverage cursor and counters only after the stripe succeeds.

The session therefore prevents skipped, duplicated or out-of-order stripes
within one verification run. `finish` returns an archive verification report
only when every expected stripe has been accepted. A failed stripe does not
advance the cursor; the verified-stripe recovery API also leaves that stripe's
input buffers unchanged on failure.

This is archive-level coverage orchestration, not yet a complete archive
container or durable recovery workflow. It relies on the caller to obtain
the Archive_ID, leaf count, Merkle root and per-stripe parity commitments from
a trusted source, to preserve the returned/recovered shard data, and to
supply the correct inclusion proofs. It does not parse or authenticate a
manifest, write recovered records to durable storage, or support partial
final stripes. The fixed-size verified-stripe candidate copy also consumes
stack space proportional to fourteen shard lengths; deployments must budget
and measure that memory.

The new archive integration tests cover two-stripe success, damaged data
recovery, rejection of a tampered parity shard, out-of-order stripe rejection,
incomplete coverage, and unsupported archive shapes. This remains the
RS(14,10) prototype profile, not a production deployment claim.

## 13. Candidate trusted-manifest header (not yet frozen)

The prototype now has a fixed-size `ManifestHeaderV1` and
`encode_manifest_header_v1` implementation. The encoded header is exactly
140 bytes and uses big-endian integers. Its layout is:

| Field | Width |
|---|---:|
| `DOMAIN_MANIFEST` (`PARITY_MAN_V1` plus three NUL bytes) | 16 bytes |
| Archive_ID | 32 bytes |
| Manifest format version (currently `1`) | u16 |
| Total leaf count | u64 |
| Archive Merkle root | 32 bytes |
| Coding profile identifier (`1` = RS(14,10) prototype) | u16 |
| Data shard count (`10`) | u16 |
| Parity shard count (`4`) | u16 |
| Shard length | u32 |
| Stripe count | u64 |
| Parity-commitment tree root | 32 bytes |

The encoder rejects empty archives, leaf counts outside the RR-001-M01 u32
sequence space, leaf counts not divisible by ten, unsupported profile IDs,
incorrect shard dimensions, zero shard length and inconsistent stripe counts.
This deliberately matches the current archive coordinator rather than
claiming support for the intended production RS(140,100) profile.

The header binds two distinct integrity structures:

1. The archive Merkle root commits to the ordered data leaves.
2. The parity-commitment root is intended to commit to the ordered per-stripe
   commitments. Each per-stripe commitment already binds its descriptor and
   all parity-shard hashes in parity-index order.

**Important unresolved specification work:** the exact Merkle leaf encoding
for stripe commitments, internal-node domain separator, odd-node rule, proof
format, and empty-tree behavior for the parity-commitment tree have not yet
been frozen or implemented. Until those rules exist, the
`parity_commitment_root` field is only a 32-byte value carried by the header;
the header encoder does not validate or authenticate it.

The header is canonical bytes, not a complete manifest. Signature material,
signer identity, key identifiers, trust-policy identifiers, validity or
revocation metadata, and algorithm-agility information must live in a
separately specified detached authentication envelope. A signature must
cover the exact 140 header bytes (and, once defined, any additional manifest
sections or roots). Do not sign a parsed-and-reserialized representation
unless the serialization is byte-for-byte canonical.

No signature algorithm has been selected or implemented here. The project
must use an established cryptographic implementation and a reviewed trust
policy; it must not create a home-grown signature scheme. A valid signature
would authenticate the header under a trusted key, not prove that the archive
is truthful, complete in a historical sense, or authored honestly.

A deterministic SHA-256 reference hash for the 140-byte header is checked in
`tests/manifest_header.rs`. It is a serialization regression vector, not a
signature test or evidence that the manifest trust system is complete.

## 14. Parity-commitment Merkle tree (implemented candidate)

The parity-commitment tree provides a bounded-size root for the ordered list
of stripe commitments. Its root is intended to be stored in
`ManifestHeaderV1.parity_commitment_root`. This tree is separate from the
archive-content Merkle tree: it commits to recovery metadata, not payload
leaves.

### 14.1 Stripe commitment leaf

For stripe index `i` and its 32-byte stripe commitment `C_i`, calculate:

`SHA256(DOMAIN_PARITY_TREE_LEAF || i_u64_be || C_i)`

`DOMAIN_PARITY_TREE_LEAF` is the exact 16-byte string
`PARITY_SLEAF_V1` followed by one NUL byte. Including the stripe index binds
each commitment to its position and prevents moving a valid commitment to a
different stripe.

### 14.2 Internal node and tree shape

For left and right child hashes:

`SHA256(DOMAIN_PARITY_TREE_NODE || left || right)`

`DOMAIN_PARITY_TREE_NODE` is the exact 16-byte string
`PARITY_SNODE_V1` followed by one NUL byte.

Leaves are ordered by ascending stripe index starting at zero. At each level,
if the number of nodes is odd, the final node is duplicated to form a pair.
The process continues until one 32-byte root remains. The tree contains one
leaf for every stripe; an empty parity tree is invalid because v1 manifests
reject empty archives.

### 14.3 Inclusion proofs

A proof contains only 32-byte sibling hashes. It carries no direction bits.
The verifier derives sibling order and odd-node duplication from the stripe
index and current tree width. It rejects an empty tree, out-of-range stripe
index, missing or extra proof hashes, and root mismatch. The proof must be
verified against the parity-commitment root obtained from the trusted
manifest header.

The implementation exposes `hash_stripe_commitment_leaf`,
`hash_parity_tree_node`, and `verify_stripe_commitment_proof`. The tests cover
all leaves in a five-stripe odd-width tree, wrong stripe positions, modified
commitments, malformed proof lengths and invalid indices. A deterministic
five-leaf root vector is pinned in `tests/parity_merkle.rs` and was independently
calculated using Python's standard SHA-256 implementation.

### 14.4 Trust boundary and integration status

This is a candidate tree construction with executable proof verification.
It does not yet build a complete manifest from archive inputs, persist stripe
commitment tables, or connect the parity-tree proof to
`ArchiveVerificationSession`. The current session still accepts individual
parity-shard commitments supplied by its caller. Before calling the complete
archive workflow manifest-authenticated, the session must require a stripe
commitment plus its inclusion proof and verify that proof against the
header's parity root before using the individual parity commitments.

The tree root itself is not authenticated by this module. It becomes trusted
only when the exact manifest header containing it is authenticated by the
separate manifest trust mechanism. The data Merkle root and parity metadata
root remain distinct commitments with distinct meanings.

## 15. Parity-tree proof integrated into archive verification

`ArchiveVerificationSession` now receives the trusted parity-commitment root
at construction. Before attempting recovery for the next expected stripe,
`verify_next_stripe` requires the stripe's 32-byte aggregate commitment and
its parity-tree inclusion proof. The verifier derives the expected stripe
position from the session cursor and verifies the proof against the
session-held parity root.

Only after this proof succeeds does the session pass the individual
per-parity-shard commitments to the authenticated recovery pipeline. That
pipeline checks each available parity shard against its expected commitment
before Reed–Solomon decoding. The resulting data records are then verified
against the separate archive-content Merkle root.

The archive integration test now builds a two-leaf parity tree for its two
stripes, verifies both inclusion proofs, and demonstrates that a forged
stripe-tree sibling is rejected before recovery. A failed parity-tree proof
does not mutate the caller's shard buffer and does not advance the archive
coverage cursor.

This closes the previous gap between the parity-tree proof API and the
archive coordinator. It does not authenticate the two roots themselves:
both roots, the Archive_ID, leaf count and coding profile still depend on the
exact manifest header being authenticated by a future detached trust
envelope. The coordinator recomputes the aggregate stripe commitment from the supplied
ordered individual parity hashes and the canonical stripe descriptor, then
compares it with the proved stripe commitment. Thus an unrelated commitment
array is rejected before recovery. The helper uses the fixed RS(14,10)
dimensions and the compile-time shard length to reconstruct the descriptor.


## 16. Manifest header decoder and detached-authentication boundary

The candidate fixed-size header now has both an encoder and a strict decoder:
`encode_manifest_header_v1` and `decode_manifest_header_v1`.

The decoder accepts exactly 140 bytes. It rejects a wrong domain separator,
truncated input, trailing bytes, an unsupported manifest format version, and
any header fields that fail the same profile and archive-shape invariants
enforced by the encoder. The decoder reuses the encoder's validation rules
after parsing, so the two paths share one definition of valid v1 header
parameters. The byte representation remains fixed-width and big-endian;
there are no optional fields, alternate integer encodings or ignored
extensions in this header.

The manifest tests cover encode/decode round-trip identity, exact length,
domain separation, version rejection, unsupported profile rejection and
inconsistent archive dimensions. These tests establish serialization
behavior only. They do not authenticate a manifest or establish trust in
any public key.

### 16.1 What must be authenticated

At minimum, a detached authentication envelope must cryptographically bind
the exact 140 header bytes. A verifier must not parse a header, normalize it,
and then verify a signature over a newly serialized representation unless
the specification proves that the resulting bytes are identical. The
simplest initial rule is to sign the exact canonical header byte string.

The envelope and the trust policy are separate objects:

- The envelope identifies the signature suite, signer key identifier and
  signature value, and may carry a bounded set of additional signatures.
- A trust policy determines which public keys are trusted, which roles they
  hold, whether one or multiple signatures are required, and how delegation,
  rotation and revocation are evaluated.
- A key identifier is only a lookup hint. It is not proof that the key is
  trusted. Trust must terminate in an independently provisioned trust anchor
  or a documented out-of-band verification process.

### 16.2 Required security properties before implementation

1. **Established cryptography only.** Use a maintained, independently
   reviewed implementation of a standardized signature algorithm. Do not
   implement signature primitives or key parsing by hand.
2. **Algorithm agility without silent substitution.** The suite identifier
   must be explicit and allowlisted by verifier policy. Unknown or
   disallowed suites fail closed. A future verifier may support multiple
   suites, but must never silently downgrade to a weaker one.
3. **Threshold and role policy.** The format should permit multiple
   independent signatures, while the verifier policy defines whether one,
   several, or a threshold of authorized roles is required. Merely including
   several signatures must not imply a threshold.
4. **Key lifecycle.** Define offline trust anchors, delegated signing keys,
   rotation, expiry, compromise handling and revocation evidence. A
   timestamp written by the archive creator is not trusted time.
5. **Long-term verification.** Preserve the public keys, policy history,
   certificate/delegation chain and revocation evidence required to
   interpret a signature decades later. Record algorithm identifiers and
   signature creation context, and define a migration/renewal process before
   an algorithm becomes unsafe.
6. **Post-quantum transition.** Evaluate standardized post-quantum signature
   suites and hybrid transition strategies as part of the algorithm policy.
   Do not hard-code a single post-quantum choice into the 140-byte content
   header; suite and policy evolution belongs in the detached envelope and
   verifier trust policy.
7. **Resource bounds.** Bound envelope length, signature count, key material
   size and nested delegation depth before parsing untrusted input.

A valid signature authenticates the signed header under the verifier's
trust policy. It does not prove that the archive's statements are true, that
the signer was honest, or that the archive is historically complete.
Content integrity, signer identity, signer authority and factual truth are
separate claims and must remain separate in both the implementation and
documentation.

No signature suite, envelope wire format or trust-policy format is frozen
by this section. The next implementation step is to compare established
signature libraries and their `no_std`/allocation requirements, then write
a threat model and envelope interoperability vectors before adding signing
or verification code.


## 17. Preliminary Rust signature-library assessment (research only)

A first library scan was performed on 2026-12-19. This is a shortlist for
controlled evaluation, not a cryptographic selection or an endorsement for
production use.

### 17.1 Post-quantum candidate: RustCrypto `ml-dsa`

The RustCrypto `ml-dsa` crate describes a pure-Rust implementation of
FIPS 204 and supports ML-DSA-44, ML-DSA-65 and ML-DSA-87. Its source is
`#![no_std]`, and its public API implements the common signer/verifier
traits. The crate documentation identifies ML-DSA-65 as its recommended
balance of security and performance. However, the same documentation
explicitly warns that the implementation has **never been independently
audited**. It must therefore remain an evaluation candidate, not be treated
as production-approved merely because it implements a standardized
algorithm.

The crate's own size tests report ML-DSA-65 encoded sizes of 1,952 bytes
for a public key, 4,032 bytes for a signing key representation and 3,309
bytes for a signature. Those values materially affect detached-envelope
size, QR/optical-media density and constrained recovery readers. The
signing-key representation is not a recommendation to store private signing
keys in an archive; archives should normally preserve public verification
material and the trust evidence required to interpret signatures.

References:
- https://docs.rs/ml-dsa/latest/ml_dsa/
- https://docs.rs/ml-dsa/latest/src/ml_dsa/lib.rs.html

### 17.2 Classical interoperability candidate: Ed25519

The `ed25519-compact` crate documents a `no_std`-friendly implementation
with an incremental signing and verification API. Incremental verification
is useful when the signed byte sequence grows beyond a small in-memory
buffer. Ed25519 is a classical signature scheme, not a post-quantum
signature scheme, so it cannot be the sole long-term signature assumption
for an archive explicitly designed to survive future cryptographic change.

RustCrypto also provides a provider-neutral signature trait ecosystem and
lists Ed25519 and post-quantum signature crates in separate packages. This
abstraction may help keep the manifest verifier independent of one
implementation, but the project must still pin exact algorithm identifiers,
encoding rules and conformance vectors in its own envelope specification.

References:
- https://docs.rs/ed25519-compact/latest/ed25519_compact/
- https://github.com/RustCrypto/signatures

### 17.3 Decision

No dependency is added to `Cargo.toml` at this stage. Before choosing a
provider, run a reproducible evaluation covering:

- exact `no_std` build with the intended feature set and target triples;
- whether verification requires `alloc`, and measured stack/heap use;
- standardized known-answer tests and malformed-key/signature rejection;
- independent audit status, maintenance activity and vulnerability response;
- deterministic signature encoding and strict parser behavior;
- public-key and signature sizes in the actual envelope;
- streaming verification of the exact canonical header bytes;
- independent implementation interoperability;
- support for future suite migration without changing the content-header
  format.

The near-term engineering objective is to define a provider-neutral
verification interface and envelope threat model. Do not embed a concrete
signature suite in the archive core until this evaluation is complete.


## 18. Detached manifest authentication: COSE profile investigation

### 18.1 Design direction

The preferred direction for the first interoperable envelope is to profile an
existing signed-message standard rather than invent a new signature container.
COSE is the leading candidate because RFC 9052 already defines detached
payload signing and both single-signer and multi-signer structures. RFC 9964
now registers ML-DSA algorithms for COSE, which gives the project a
standardized post-quantum algorithm integration path without inventing
algorithm identifiers or signature encodings.

This is a design direction for evaluation, not a frozen RR-001 wire
specification. The project must still evaluate parser footprint, deterministic
CBOR requirements, no_std support, implementation maturity and long-term
interoperability before adoption.

### 18.2 Candidate restricted profile

If COSE is adopted, the initial envelope should be a restricted COSE_Sign
object with detached content:

- The detached payload is the exact 140 bytes emitted by
  encode_manifest_header_v1. No parse-and-reserialize step is permitted
  between reading those bytes and signature verification.
- The COSE_Sign payload field is detached (CBOR null). The verifier supplies
  the exact header bytes as the detached payload.
- The external_aad value is a fixed, versioned RR-001 context byte string,
  distinct from every other use of COSE in the ecosystem. Its exact bytes
  must be specified as a constant and covered by conformance vectors before
  implementation.
- The body protected header carries a fixed content-type identifier for an
  RR-001 manifest header. Each COSE_Signature protected header carries the
  algorithm identifier and signer key identifier (kid).
- Unprotected header maps are empty in the initial restricted profile.
  Security-relevant parameters must not be accepted from unprotected fields.
- One or more signatures may be present. Signatures are independent
  endorsements of the same exact header bytes; their presence does not
  establish a threshold or satisfy any role policy by itself.
- The trust-policy evaluator, not the envelope parser, decides which signer
  keys are trusted and whether a required threshold or role combination has
  been met.

COSE_Sign is preferred over COSE_Sign1 for this candidate because the
protocol may need multiple independent endorsements (for example, archive
producer, preservation institution and independent auditor). A deployment
that requires only one signer may still carry one COSE_Signature in the
same structure; it must not silently reinterpret a COSE_Sign object as
COSE_Sign1.

### 18.3 Canonical and defensive parsing requirements

The RR-001 profile must require deterministic CBOR encoding and strict
validation. At minimum, the parser must:

1. Reject indefinite-length items, non-minimal integer encodings, duplicate
   map keys, unexpected tags, trailing bytes and unsupported structure
   variants.
2. Require the exact expected COSE_Sign array shape and detached-payload
   marker; reject an embedded payload in this profile.
3. Require exactly one protected algorithm identifier and one protected
   signer key identifier per signature.
4. Reject duplicate signer key identifiers within one envelope unless a
   future profile explicitly defines a safe multi-key identity model.
5. Reject unknown critical parameters, unknown algorithms and algorithms
   not explicitly allowed by the active verifier policy.
6. Apply hard limits to envelope byte length, signature count, protected
   header size, key-identifier length and signature byte length before
   allocation or cryptographic verification.
7. Verify every signature over the same detached header bytes and fixed
   external context. A verifier must not accept a valid signature over a
   different content type, context, header version or payload.
8. Treat kid only as a lookup hint. A matching key identifier does not
   confer trust or authority.

Initial resource limits should be selected from measured target-device
constraints and standardized signature sizes, not guessed and then frozen.
The parser must be able to reject oversized input before allocating memory.
A no-allocation or bounded-allocation parsing path is preferred.

### 18.4 Algorithm and transition policy

The COSE algorithm identifier is part of the signed protected data. The
verifier must enforce an explicit allowlist and fail closed on unknown or
disallowed algorithms. There is no fallback from a failed post-quantum
signature to a classical signature unless a separately versioned policy
explicitly requires and evaluates both.

RFC 9964 defines COSE identifiers for ML-DSA-44, ML-DSA-65 and ML-DSA-87.
This makes ML-DSA a concrete standards-based candidate, but does not settle
which parameter set RR-001 should require. The project must compare security
policy, verification cost, memory use, public-key and signature sizes,
implementation audit status and independent interoperability. Hybrid
signatures may be considered as a transition policy, but the exact meaning
of hybrid acceptance (both required, either accepted, or role-separated
endorsements) must be explicit; it must never be inferred from the mere
presence of two signatures.

### 18.5 Trust policy remains external

The envelope carries cryptographic assertions. A separate trust-policy
document or trust-store configuration defines:

- trusted root keys and how they are provisioned offline;
- authorized signer roles and scope;
- required signature threshold and independence rules;
- delegation, key rotation, expiry and revocation;
- compromise response and historical validation rules; and
- the evidence required to establish when a key was trusted.

A signed creation timestamp is not trusted time. Long-term validation
requires preserving relevant policy versions, public keys, delegation
statements and revocation evidence alongside the archive or in a separately
preserved trust-evidence package.

### 18.6 Decision status and next validation work

No COSE dependency, signature suite, envelope encoding or trust-policy
format is added by this section. The proposal is to reuse COSE's established
structures and restrict them for RR-001, rather than create a proprietary
signature envelope.

Before implementation, produce:
- a precise CDDL/schema profile and byte-level external_aad constant;
- deterministic-CBOR and malformed-input test vectors;
- positive and negative detached-signature vectors for at least two
  independent implementations;
- a parser resource-limit and no_std/alloc assessment;
- ML-DSA verification measurements on the intended constrained target; and
- a threat-model review covering key substitution, duplicate signers,
  downgrade, context confusion, replay and trust-policy rollback.

The signature envelope authenticates the manifest header under a trust
policy. It does not establish the factual truth of archive content, and it
does not replace the archive Merkle proofs or parity recovery checks.


### 18.7 Candidate wire schema and serialization clarification

The following is the current restricted-profile CDDL candidate. It is
illustrative until the RR-001 profile version, content-type value, external
context bytes and resource limits are frozen:

```cddl
rr001-manifest-auth = #6.98([
  body_protected   : bstr,
  body_unprotected : {},
  payload          : null,
  signatures       : [+ rr001-signature]
])

rr001-signature = [
  sign_protected   : bstr,
  sign_unprotected : {},
  signature        : bstr
]
```

The body protected byte string is the deterministic CBOR encoding of exactly
this map:

```cddl
rr001-body-protected = {
  3 : "application/vnd.pharedi.rr001-manifest-header.v1"
}
```

Each signer's protected byte string is the deterministic CBOR encoding of
exactly this map:

```cddl
rr001-signer-protected = {
  1 : int,   ; COSE algorithm identifier
  4 : bstr   ; signer key identifier (kid)
}
```

For the initial restricted profile, both unprotected maps MUST be empty.
The body protected map MUST contain only the content-type parameter shown
above. Each signer protected map MUST contain exactly one algorithm
identifier and one non-empty kid. No critical-header parameter is currently
defined; therefore a critical parameter is rejected rather than ignored.
The signature is an opaque byte string whose exact length is checked against
the selected algorithm before verification.

The outer object MUST use COSE_Sign tag 98. The payload MUST be CBOR null,
which indicates detached content. The detached payload supplied to every
signature verification is exactly the 140-byte canonical manifest header.
No header parsing, normalization or re-serialization occurs before
verification.

The application external_aad is proposed as the exact ASCII byte string:

`PHAREDI-RR001-MANIFEST-HEADER-V1`

These bytes are included as the external_aad field when constructing each
COSE Sig_structure. The literal is a candidate constant, not yet frozen.
It must be versioned if the signed object or semantics change.

For deterministic envelope production, the RR-001 profile proposes RFC 8949
Core Deterministic Encoding Requirements for the outer CBOR object and for
the two protected-header maps before they are wrapped in byte strings.
Signature entries are ordered by the unsigned lexicographic byte ordering
of kid; duplicate kid values are rejected. This ordering makes the envelope
reproducible and prevents ambiguous duplicate signer entries. The profile
must still preserve the exact protected-header byte strings received when
constructing the COSE Sig_structure.

**Important standards clarification:** RFC 9052 requires deterministic CBOR
encoding when constructing the Sig_structure that is independently created
by signer and verifier. It does not, by itself, require every transmitted
COSE message or every protected-header map to use deterministic encoding.
The stricter deterministic-envelope rule above is an RR-001 interoperability
constraint proposed on top of COSE, not a claim about a universal COSE
requirement. RFC 9052 also defines detached COSE_Sign payloads as a null
payload field with the application supplying the payload separately. The
profile must follow the exact COSE Sig_structure construction rules, not
invent a parallel signature preimage.

This schema deliberately does not include signer roles, trust thresholds,
certificate chains, validity periods or revocation state. Those belong to
the separately versioned trust-policy and evidence model. A kid is a
bounded opaque lookup identifier; trust decisions must be made using the
resolved key and applicable policy, not the kid string alone.

### 18.8 Current standards references

- RFC 9052, Sections 3, 4.1, 4.3, 4.4 and 9: COSE header buckets,
  multi-signer COSE_Sign, detached payloads, Sig_structure construction
  and deterministic encoding of the signature structure.
- RFC 8949, Section 4.2.1: Core Deterministic Encoding Requirements.
- RFC 9964: standardized COSE algorithm identifiers for ML-DSA-44
  (-48), ML-DSA-65 (-49) and ML-DSA-87 (-50), including exact public-key
  and signature sizes and the requirement to use an empty ML-DSA context
  string in these COSE registrations.

RFC 9964 makes ML-DSA available in the COSE ecosystem; it does not select
an RR-001 parameter set or approve any particular Rust implementation.
