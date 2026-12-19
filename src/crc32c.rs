//! CRC-32C triage for RR-001 physical block records.
//!
//! A physical block record is:
//! Archive_ID (32 bytes) || Sequence (u32 BE) || Length (u32 BE)
//! || Payload (Length bytes) || CRC-32C (u32 BE).
//!
//! The CRC covers every byte before the stored CRC. CRC-32C detects accidental
//! corruption; it is not an authenticity mechanism.

/// Reflected Castagnoli polynomial (normal form 0x1EDC6F41).
const REFLECTED_POLYNOMIAL: u32 = 0x82F6_3B78;

/// Compute CRC-32C (Castagnoli): init/final XOR 0xFFFF_FFFF,
/// reflected input/output. The check value for "123456789" is E3069283.
pub fn crc32c(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (REFLECTED_POLYNOMIAL & mask);
        }
    }
    !crc
}

/// A validated, borrowed view of one physical block record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockRecordView<'a> {
    pub archive_id: &'a [u8; 32],
    pub sequence: u32,
    pub payload: &'a [u8],
    pub stored_crc32c: u32,
}

/// Structural or checksum failure in a physical block record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockRecordError {
    /// Fewer than 40 header bytes plus the 4-byte CRC are present.
    TooShort,
    /// The encoded payload length does not match the physical record length.
    LengthMismatch,
    /// The stored CRC does not match the calculated CRC-32C.
    ChecksumMismatch { expected: u32, actual: u32 },
}

/// Validate and parse a physical block record without allocating.
///
/// The encoded length must exactly match the payload bytes present. Trailing
/// bytes and truncated payloads are rejected rather than silently ignored.
pub fn validate_block_record(
    bytes: &[u8],
) -> Result<BlockRecordView<'_>, BlockRecordError> {
    const HEADER_LEN: usize = 40;
    const CRC_LEN: usize = 4;
    if bytes.len() < HEADER_LEN + CRC_LEN {
        return Err(BlockRecordError::TooShort);
    }

    let encoded_len = u32::from_be_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]) as usize;
    let expected_total = HEADER_LEN
        .checked_add(encoded_len)
        .and_then(|n| n.checked_add(CRC_LEN))
        .ok_or(BlockRecordError::LengthMismatch)?;
    if bytes.len() != expected_total {
        return Err(BlockRecordError::LengthMismatch);
    }

    let crc_offset = bytes.len() - CRC_LEN;
    let stored_crc = u32::from_be_bytes([
        bytes[crc_offset],
        bytes[crc_offset + 1],
        bytes[crc_offset + 2],
        bytes[crc_offset + 3],
    ]);
    let calculated_crc = crc32c(&bytes[..crc_offset]);
    if stored_crc != calculated_crc {
        return Err(BlockRecordError::ChecksumMismatch {
            expected: calculated_crc,
            actual: stored_crc,
        });
    }

    let archive_id: &[u8; 32] = bytes[..32]
        .try_into()
        .map_err(|_| BlockRecordError::TooShort)?;
    let sequence = u32::from_be_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
    Ok(BlockRecordView {
        archive_id,
        sequence,
        payload: &bytes[HEADER_LEN..crc_offset],
        stored_crc32c: stored_crc,
    })
}
