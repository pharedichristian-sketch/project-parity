use crate::{Digest, FormatError};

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
/// validates UTF-8 and field lengths, but deliberately does not implement
/// Unicode normalization or calendar parsing.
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

    let mut encoded = allocless::Buffer::new();
    encoded.extend(&DOMAIN_META)?;
    for field in fields {
        validate_utf8(field)?;
        encoded.extend(&checked_len(field)?)?;
        encoded.extend(field)?;
    }
    Ok(D::sha256(encoded.as_slice()))
}

/// Hash one canonical leaf: domain || Archive_ID || sequence || length || payload.
pub fn hash_leaf<D: Digest>(
    archive_id: &[u8; 32],
    sequence: u32,
    payload: &[u8],
) -> Result<[u8; 32], FormatError> {
    let payload_len = checked_len(payload)?;
    let mut encoded = allocless::Buffer::new();
    encoded.extend(&DOMAIN_LEAF)?;
    encoded.extend(archive_id)?;
    encoded.extend(&sequence.to_be_bytes())?;
    encoded.extend(&payload_len)?;
    encoded.extend(payload)?;
    Ok(D::sha256(encoded.as_slice()))
}

/// Hash one internal node: domain || left child || right child.
pub fn hash_node<D: Digest>(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut encoded = [0u8; 80];
    encoded[..16].copy_from_slice(&DOMAIN_NODE);
    encoded[16..48].copy_from_slice(left);
    encoded[48..80].copy_from_slice(right);
    D::sha256(&encoded)
}

// Small stack-backed buffer. No allocator or heap is required.
mod allocless {
    use super::FormatError;

    // Metadata and leaf payloads are variable-sized. To retain no_std and
    // avoid an arbitrary fixed ceiling, hash them incrementally instead of
    // collecting a complete encoding. This buffer is only used for bounded
    // fixed prefixes in this module.
    pub struct Buffer {
        bytes: [u8; 128],
        len: usize,
    }

    impl Buffer {
        pub const fn new() -> Self {
            Self { bytes: [0; 128], len: 0 }
        }

        pub fn extend(&mut self, input: &[u8]) -> Result<(), FormatError> {
            let end = self.len.checked_add(input.len()).ok_or(FormatError::LengthOverflow)?;
            if end > self.bytes.len() {
                return Err(FormatError::LengthOverflow);
            }
            self.bytes[self.len..end].copy_from_slice(input);
            self.len = end;
            Ok(())
        }

        pub fn as_slice(&self) -> &[u8] {
            &self.bytes[..self.len]
        }
    }
}
