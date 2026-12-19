use crate::{CommitmentError, Digest, DigestState, FormatError};

/// 16-byte domain separator: "PARITY_META_V01\\0".
pub const DOMAIN_META: [u8; 16] = *b"PARITY_META_V01\0";
/// 16-byte domain separator: "PARITY_LEAF_V01\\0".
pub const DOMAIN_LEAF: [u8; 16] = *b"PARITY_LEAF_V01\0";
/// 16-byte domain separator: "PARITY_NODE_V01\\0".
pub const DOMAIN_NODE: [u8; 16] = *b"PARITY_NODE_V01\0";

/// Metadata fields used to derive the 32-byte Archive_ID.
///
/// Fields are encoded in this fixed order: creator, timestamp, title,
/// description. Each field is UTF-8 preceded by a u32 big-endian byte length.
///
/// The caller MUST supply NFC-normalized UTF-8. The timestamp field MUST use
/// the profile's exact UTC form YYYY-MM-DDTHH:MM:SSZ. This initial core
/// validates UTF-8 and field lengths, but does not implement Unicode
/// normalization or calendar parsing.
#[derive(Debug, Clone, Copy)]
pub struct CanonicalMetadata<'a> {
    pub creator: &'a [u8],
    pub timestamp: &'a [u8],
    pub title: &'a [u8],
    pub description: &'a [u8],
}

fn checked_len(field: &[u8]) -> Result<[u8; 4], FormatError> {
    let length = u32::try_from(field.len()).map_err(|_| FormatError::LengthOverflow)?;
    Ok(length.to_be_bytes())
}

fn validate_utf8(field: &[u8]) -> Result<(), FormatError> {
    core::str::from_utf8(field)
        .map(|_| ())
        .map_err(|_| FormatError::InvalidUtf8)
}

/// Derive Archive_ID as SHA-256(domain || length-prefixed metadata fields).
pub fn hash_archive_id<D: Digest>(
    metadata: &CanonicalMetadata<'_>,
) -> Result<[u8; 32], FormatError> {
    let fields = [
        metadata.creator,
        metadata.timestamp,
        metadata.title,
        metadata.description,
    ];
    let mut state = D::new();
    state.update(&DOMAIN_META);
    for field in fields {
        validate_utf8(field)?;
        state.update(&checked_len(field)?);
        state.update(field);
    }
    Ok(state.finalize())
}

/// Hash one canonical leaf: domain || Archive_ID || sequence || length || payload.
pub fn hash_leaf<D: Digest>(
    archive_id: &[u8; 32],
    sequence: u32,
    payload: &[u8],
) -> Result<[u8; 32], FormatError> {
    let payload_len = checked_len(payload)?;
    let mut state = D::new();
    state.update(&DOMAIN_LEAF);
    state.update(archive_id);
    state.update(&sequence.to_be_bytes());
    state.update(&payload_len);
    state.update(payload);
    Ok(state.finalize())
}

/// Hash one internal node: domain || left child || right child.
pub fn hash_node<D: Digest>(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut state = D::new();
    state.update(&DOMAIN_NODE);
    state.update(left);
    state.update(right);
    state.finalize()
}

/// Domain separator for one parity shard commitment (16 bytes).
pub const DOMAIN_PARITY: [u8; 16] = *b"PARITY_PAR_V1\0\0\0";
/// Domain separator for a stripe descriptor and its ordered parity commitments.
pub const DOMAIN_STRIPE: [u8; 16] = *b"PARITY_STRIPE_V1";

/// Canonical fields bound by a stripe commitment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StripeDescriptor {
    pub archive_id: [u8; 32],
    pub stripe_index: u64,
    pub data_shards: u16,
    pub parity_shards: u16,
    pub shard_len: u32,
    pub original_data_bytes: u64,
}

/// Hash a parity shard with its archive, stripe and positional identity.
pub fn hash_parity_shard<D: Digest>(
    archive_id: &[u8; 32],
    stripe_index: u64,
    parity_index: u16,
    shard: &[u8],
) -> Result<[u8; 32], FormatError> {
    let shard_len = checked_len(shard)?;
    let mut state = D::new();
    state.update(&DOMAIN_PARITY);
    state.update(archive_id);
    state.update(&stripe_index.to_be_bytes());
    state.update(&parity_index.to_be_bytes());
    state.update(&shard_len);
    state.update(shard);
    Ok(state.finalize())
}

/// Commit to a canonical stripe descriptor and all parity shards in order.
///
/// The number and length of supplied parity shards must exactly match the
/// descriptor. This commitment authenticates parity bytes relative to a
/// separately trusted commitment value; it does not itself establish trust
/// in the party or manifest that supplied that value.
pub fn hash_stripe_commitment<D: Digest>(
    descriptor: &StripeDescriptor,
    parity: &[&[u8]],
) -> Result<[u8; 32], FormatError> {
    let stripe_capacity = u64::from(descriptor.data_shards) * u64::from(descriptor.shard_len);
    if descriptor.data_shards == 0
        || descriptor.parity_shards == 0
        || descriptor.shard_len == 0
        || descriptor.original_data_bytes == 0
        || descriptor.original_data_bytes > stripe_capacity
        || parity.len() != descriptor.parity_shards as usize
    {
        return Err(FormatError::InvalidStripeParameters);
    }

    let mut state = D::new();
    state.update(&DOMAIN_STRIPE);
    state.update(&descriptor.archive_id);
    state.update(&descriptor.stripe_index.to_be_bytes());
    state.update(&descriptor.data_shards.to_be_bytes());
    state.update(&descriptor.parity_shards.to_be_bytes());
    state.update(&descriptor.shard_len.to_be_bytes());
    state.update(&descriptor.original_data_bytes.to_be_bytes());

    for (index, shard) in parity.iter().enumerate() {
        if shard.len() != descriptor.shard_len as usize {
            return Err(FormatError::InvalidShardLength);
        }
        let index = u16::try_from(index).map_err(|_| FormatError::InvalidStripeParameters)?;
        let commitment = hash_parity_shard::<D>(
            &descriptor.archive_id,
            descriptor.stripe_index,
            index,
            shard,
        )?;
        state.update(&commitment);
    }

    Ok(state.finalize())
}

/// Verify one parity shard against its independently stored trusted commitment.
///
/// Per-shard commitments permit surviving parity shards to be authenticated
/// independently when other parity shards are missing or unavailable.
pub fn verify_parity_shard<D: Digest>(
    archive_id: &[u8; 32],
    stripe_index: u64,
    parity_index: u16,
    shard: &[u8],
    expected: &[u8; 32],
) -> Result<(), CommitmentError> {
    let actual = hash_parity_shard::<D>(archive_id, stripe_index, parity_index, shard)?;
    if &actual == expected {
        Ok(())
    } else {
        Err(CommitmentError::Mismatch)
    }
}

/// Verify parity shards against a commitment obtained from a trusted source.
///
/// This authenticates the supplied parity bytes only relative to the
/// externally trusted expected commitment. It does not establish trust in
/// the source of that commitment.
pub fn verify_stripe_commitment<D: Digest>(
    descriptor: &StripeDescriptor,
    parity: &[&[u8]],
    expected: &[u8; 32],
) -> Result<(), CommitmentError> {
    let actual = hash_stripe_commitment::<D>(descriptor, parity)?;
    if &actual == expected {
        Ok(())
    } else {
        Err(CommitmentError::Mismatch)
    }
}

/// Domain separator for the candidate RR-001 manifest header encoding.
pub const DOMAIN_MANIFEST: [u8; 16] = *b"PARITY_MAN_V1\0\0\0";

/// Canonical byte length of the fixed RR-001 manifest header v1.
pub const MANIFEST_HEADER_V1_LEN: usize = 140;

/// Initial coding-profile identifier for the executable RS(14,10) prototype.
pub const PROFILE_RS_14_10_V1: u16 = 1;

/// Fixed-field manifest header. This is a candidate binary header, not a
/// complete manifest and not an authenticated signature envelope.
///
/// The header binds the archive content root and the root of a separate
/// Merkle tree whose leaves are per-stripe commitments. Each stripe
/// commitment, in turn, binds its descriptor and ordered parity-shard hashes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManifestHeaderV1 {
    pub archive_id: [u8; 32],
    pub total_leaves: u64,
    pub merkle_root: [u8; 32],
    pub profile_id: u16,
    pub data_shards: u16,
    pub parity_shards: u16,
    pub shard_len: u32,
    pub stripe_count: u64,
    pub parity_commitment_root: [u8; 32],
}

/// Encode the fixed manifest header in its sole canonical byte representation.
///
/// Layout (all integers big-endian):
/// DOMAIN_MANIFEST (16) || Archive_ID (32) || format_version (u16=1) ||
/// total_leaves (u64) || Merkle_Root (32) || profile_id (u16) ||
/// data_shards (u16) || parity_shards (u16) || shard_len (u32) ||
/// stripe_count (u64) || parity_commitment_root (32).
///
/// The v1 header deliberately supports only non-empty complete RS(14,10)
/// stripes. Signature and key-policy data belong in a detached envelope.
pub fn encode_manifest_header_v1(
    header: &ManifestHeaderV1,
) -> Result<[u8; MANIFEST_HEADER_V1_LEN], FormatError> {
    if header.total_leaves == 0
        || header.total_leaves > u64::from(u32::MAX) + 1
        || !header.total_leaves.is_multiple_of(10)
        || header.profile_id != PROFILE_RS_14_10_V1
        || header.data_shards != 10
        || header.parity_shards != 4
        || header.shard_len == 0
        || header.stripe_count != header.total_leaves / 10
    {
        return Err(FormatError::InvalidManifestHeader);
    }

    let mut output = [0u8; MANIFEST_HEADER_V1_LEN];
    let mut offset = 0usize;

    macro_rules! append {
        ($bytes:expr) => {{
            let bytes: &[u8] = $bytes;
            output[offset..offset + bytes.len()].copy_from_slice(bytes);
            offset += bytes.len();
        }};
    }

    append!(&DOMAIN_MANIFEST);
    append!(&header.archive_id);
    append!(&1u16.to_be_bytes());
    append!(&header.total_leaves.to_be_bytes());
    append!(&header.merkle_root);
    append!(&header.profile_id.to_be_bytes());
    append!(&header.data_shards.to_be_bytes());
    append!(&header.parity_shards.to_be_bytes());
    append!(&header.shard_len.to_be_bytes());
    append!(&header.stripe_count.to_be_bytes());
    append!(&header.parity_commitment_root);

    debug_assert_eq!(offset, MANIFEST_HEADER_V1_LEN);
    Ok(output)
}

/// Recompute a stripe commitment from its ordered individual parity hashes.
///
/// This is used when the parity hashes are obtained from a manifest index:
/// it proves that the individual values supplied for shard authentication are
/// exactly the values covered by the aggregate stripe commitment.
pub fn hash_stripe_commitment_from_parity_hashes<D: Digest>(
    descriptor: &StripeDescriptor,
    parity_hashes: &[[u8; 32]],
) -> Result<[u8; 32], FormatError> {
    let stripe_capacity = u64::from(descriptor.data_shards) * u64::from(descriptor.shard_len);
    if descriptor.data_shards == 0
        || descriptor.parity_shards == 0
        || descriptor.shard_len == 0
        || descriptor.original_data_bytes == 0
        || descriptor.original_data_bytes > stripe_capacity
        || parity_hashes.len() != descriptor.parity_shards as usize
    {
        return Err(FormatError::InvalidStripeParameters);
    }

    let mut state = D::new();
    state.update(&DOMAIN_STRIPE);
    state.update(&descriptor.archive_id);
    state.update(&descriptor.stripe_index.to_be_bytes());
    state.update(&descriptor.data_shards.to_be_bytes());
    state.update(&descriptor.parity_shards.to_be_bytes());
    state.update(&descriptor.shard_len.to_be_bytes());
    state.update(&descriptor.original_data_bytes.to_be_bytes());
    for parity_hash in parity_hashes {
        state.update(parity_hash);
    }
    Ok(state.finalize())
}


/// Decode a manifest header v1, rejecting non-canonical or unsupported bytes.
///
/// The decoder requires the exact fixed length, domain separator and format
/// version. It then validates every profile and archive-shape invariant using
/// the same rules as the encoder. No trailing bytes or alternate encodings
/// are accepted.
pub fn decode_manifest_header_v1(
    bytes: &[u8],
) -> Result<ManifestHeaderV1, FormatError> {
    if bytes.len() != MANIFEST_HEADER_V1_LEN
        || bytes.get(..16) != Some(DOMAIN_MANIFEST.as_slice())
    {
        return Err(FormatError::InvalidManifestHeader);
    }

    let mut offset = 16usize;

    fn take<const N: usize>(bytes: &[u8], offset: &mut usize) -> Result<[u8; N], FormatError> {
        let end = offset
            .checked_add(N)
            .ok_or(FormatError::InvalidManifestHeader)?;
        let slice = bytes
            .get(*offset..end)
            .ok_or(FormatError::InvalidManifestHeader)?;
        let mut value = [0u8; N];
        value.copy_from_slice(slice);
        *offset = end;
        Ok(value)
    }

    let archive_id = take::<32>(bytes, &mut offset)?;
    let format_version = u16::from_be_bytes(take::<2>(bytes, &mut offset)?);
    if format_version != 1 {
        return Err(FormatError::InvalidManifestHeader);
    }
    let total_leaves = u64::from_be_bytes(take::<8>(bytes, &mut offset)?);
    let merkle_root = take::<32>(bytes, &mut offset)?;
    let profile_id = u16::from_be_bytes(take::<2>(bytes, &mut offset)?);
    let data_shards = u16::from_be_bytes(take::<2>(bytes, &mut offset)?);
    let parity_shards = u16::from_be_bytes(take::<2>(bytes, &mut offset)?);
    let shard_len = u32::from_be_bytes(take::<4>(bytes, &mut offset)?);
    let stripe_count = u64::from_be_bytes(take::<8>(bytes, &mut offset)?);
    let parity_commitment_root = take::<32>(bytes, &mut offset)?;

    if offset != MANIFEST_HEADER_V1_LEN {
        return Err(FormatError::InvalidManifestHeader);
    }

    let header = ManifestHeaderV1 {
        archive_id,
        total_leaves,
        merkle_root,
        profile_id,
        data_shards,
        parity_shards,
        shard_len,
        stripe_count,
        parity_commitment_root,
    };

    // Reuse the encoder as the single source of truth for profile invariants.
    encode_manifest_header_v1(&header)?;
    Ok(header)
}
