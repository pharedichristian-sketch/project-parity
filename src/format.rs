use crate::{Digest, DigestState, FormatError};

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
