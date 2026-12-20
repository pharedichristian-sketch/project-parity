//! Canonical RR-001 v1 data-record encoding and validation.

use crate::crc32c::crc32c;
use crate::{CRC_OFFSET, MAX_PAYLOAD_LEN, PAYLOAD_OFFSET, RECORD_LEN};

/// A structural or conformance failure while encoding or validating a record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecordError {
    /// The serialized record is not exactly 4,140 bytes.
    IncorrectRecordLength,
    /// The payload exceeds the 4,096-byte v1 capacity.
    PayloadTooLarge,
    /// The stored payload length exceeds the v1 capacity.
    InvalidPayloadLength,
    /// One or more bytes after the payload are not zero.
    NonZeroPadding,
    /// The stored CRC-32C does not match the specified input bytes.
    CrcMismatch,
    /// The archive identifier differs from the expected identifier.
    ArchiveIdMismatch,
    /// The sequence number differs from the expected sequence.
    SequenceMismatch,
}

/// A validated, borrowed view of one canonical RR-001 v1 data record.
#[derive(Clone, Copy, Debug)]
pub struct ValidatedRecord<'a> {
    bytes: &'a [u8],
    payload_len: usize,
}

impl<'a> ValidatedRecord<'a> {
    /// Return the 32-byte archive identifier.
    pub fn archive_id(&self) -> &'a [u8] {
        &self.bytes[..32]
    }

    /// Return the zero-based record sequence.
    pub fn sequence(&self) -> u32 {
        u32::from_be_bytes([
            self.bytes[32],
            self.bytes[33],
            self.bytes[34],
            self.bytes[35],
        ])
    }

    /// Return the payload, excluding canonical zero padding.
    pub fn payload(&self) -> &'a [u8] {
        &self.bytes[PAYLOAD_OFFSET..PAYLOAD_OFFSET + self.payload_len]
    }

    /// Return the complete validated serialized record.
    pub fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }
}

/// Encode one payload into the exact 4,140-byte RR-001 v1 record format.
///
/// The returned record has zero-filled unused payload capacity and a
/// big-endian CRC-32C over the 40-byte prefix and payload bytes.
pub fn encode_record(
    archive_id: &[u8; 32],
    sequence: u32,
    payload: &[u8],
) -> Result<[u8; RECORD_LEN], RecordError> {
    if payload.len() > MAX_PAYLOAD_LEN {
        return Err(RecordError::PayloadTooLarge);
    }
    let payload_len = u32::try_from(payload.len()).map_err(|_| RecordError::PayloadTooLarge)?;
    let mut record = [0u8; RECORD_LEN];
    record[..32].copy_from_slice(archive_id);
    record[32..36].copy_from_slice(&sequence.to_be_bytes());
    record[36..40].copy_from_slice(&payload_len.to_be_bytes());
    record[PAYLOAD_OFFSET..PAYLOAD_OFFSET + payload.len()].copy_from_slice(payload);
    let crc_end = PAYLOAD_OFFSET + payload.len();
    let checksum = crc32c(&record[..crc_end]);
    record[CRC_OFFSET..RECORD_LEN].copy_from_slice(&checksum.to_be_bytes());
    Ok(record)
}

/// Validate exact record length, expected identity and sequence, zero padding,
/// and CRC-32C before returning a borrowed record view.
///
/// This function does not allocate, normalize input, or attempt recovery.
pub fn validate_record<'a>(
    bytes: &'a [u8],
    expected_archive_id: &[u8; 32],
    expected_sequence: u32,
) -> Result<ValidatedRecord<'a>, RecordError> {
    if bytes.len() != RECORD_LEN {
        return Err(RecordError::IncorrectRecordLength);
    }
    if &bytes[..32] != expected_archive_id {
        return Err(RecordError::ArchiveIdMismatch);
    }
    let sequence = u32::from_be_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
    if sequence != expected_sequence {
        return Err(RecordError::SequenceMismatch);
    }
    let payload_len = usize::try_from(u32::from_be_bytes([
        bytes[36], bytes[37], bytes[38], bytes[39],
    ]))
    .map_err(|_| RecordError::InvalidPayloadLength)?;
    if payload_len > MAX_PAYLOAD_LEN {
        return Err(RecordError::InvalidPayloadLength);
    }
    let padding_start = PAYLOAD_OFFSET + payload_len;
    if bytes[padding_start..CRC_OFFSET]
        .iter()
        .any(|&byte| byte != 0)
    {
        return Err(RecordError::NonZeroPadding);
    }
    let crc_end = PAYLOAD_OFFSET + payload_len;
    let expected_crc = crc32c(&bytes[..crc_end]);
    let stored_crc = u32::from_be_bytes([
        bytes[CRC_OFFSET],
        bytes[CRC_OFFSET + 1],
        bytes[CRC_OFFSET + 2],
        bytes[CRC_OFFSET + 3],
    ]);
    if stored_crc != expected_crc {
        return Err(RecordError::CrcMismatch);
    }
    Ok(ValidatedRecord { bytes, payload_len })
}

#[cfg(test)]
mod tests {
    use super::{RecordError, encode_record, validate_record};
    use crate::{CRC_OFFSET, MAX_PAYLOAD_LEN, RECORD_LEN};

    const ARCHIVE: [u8; 32] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31,
    ];

    #[test]
    fn round_trip_and_exact_size() {
        let encoded = encode_record(&ARCHIVE, 7, b"RR001 record").unwrap();
        assert_eq!(encoded.len(), RECORD_LEN);
        let decoded = validate_record(&encoded, &ARCHIVE, 7).unwrap();
        assert_eq!(decoded.archive_id(), &ARCHIVE);
        assert_eq!(decoded.sequence(), 7);
        assert_eq!(decoded.payload(), b"RR001 record");
    }

    #[test]
    fn empty_payload_is_valid() {
        let encoded = encode_record(&ARCHIVE, 0, b"").unwrap();
        assert!(
            validate_record(&encoded, &ARCHIVE, 0)
                .unwrap()
                .payload()
                .is_empty()
        );
    }

    #[test]
    fn maximum_payload_is_valid() {
        let payload = [0xA5; MAX_PAYLOAD_LEN];
        let encoded = encode_record(&ARCHIVE, 9, &payload).unwrap();
        assert_eq!(
            validate_record(&encoded, &ARCHIVE, 9).unwrap().payload(),
            &payload
        );
    }

    #[test]
    fn rejects_every_single_bit_mutation_of_a_valid_record() {
        let encoded = encode_record(&ARCHIVE, 17, b"mutation-test").unwrap();
        for offset in 0..RECORD_LEN {
            for bit in 0..8 {
                let mut mutated = encoded;
                mutated[offset] ^= 1u8 << bit;
                assert!(
                    validate_record(&mutated, &ARCHIVE, 17).is_err(),
                    "single-bit mutation accepted at byte {offset}, bit {bit}"
                );
            }
        }
    }

    #[test]
    fn rejects_wrong_length() {
        assert!(matches!(
            validate_record(&[0u8; RECORD_LEN - 1], &ARCHIVE, 0),
            Err(RecordError::IncorrectRecordLength)
        ));
    }

    #[test]
    fn rejects_wrong_archive_and_sequence() {
        let encoded = encode_record(&ARCHIVE, 3, b"x").unwrap();
        let mut other = ARCHIVE;
        other[0] ^= 1;
        assert_eq!(
            validate_record(&encoded, &other, 3).unwrap_err(),
            RecordError::ArchiveIdMismatch
        );
        assert_eq!(
            validate_record(&encoded, &ARCHIVE, 4).unwrap_err(),
            RecordError::SequenceMismatch
        );
    }

    #[test]
    fn rejects_nonzero_padding_even_with_recomputed_crc() {
        let mut encoded = encode_record(&ARCHIVE, 0, b"x").unwrap();
        encoded[41] = 1;
        let checksum = crate::crc32c::crc32c(&encoded[..41]);
        encoded[CRC_OFFSET..].copy_from_slice(&checksum.to_be_bytes());
        assert_eq!(
            validate_record(&encoded, &ARCHIVE, 0).unwrap_err(),
            RecordError::NonZeroPadding
        );
    }

    #[test]
    fn rejects_crc_mismatch() {
        let mut encoded = encode_record(&ARCHIVE, 0, b"x").unwrap();
        encoded[40] ^= 1;
        assert_eq!(
            validate_record(&encoded, &ARCHIVE, 0).unwrap_err(),
            RecordError::CrcMismatch
        );
    }

    #[test]
    fn rejects_oversized_payload() {
        let payload = [0u8; MAX_PAYLOAD_LEN + 1];
        assert_eq!(
            encode_record(&ARCHIVE, 0, &payload),
            Err(RecordError::PayloadTooLarge)
        );
    }

    #[test]
    fn rejects_encoded_payload_length_over_capacity() {
        let mut encoded = encode_record(&ARCHIVE, 0, b"").unwrap();
        encoded[36..40].copy_from_slice(&4097u32.to_be_bytes());
        assert_eq!(
            validate_record(&encoded, &ARCHIVE, 0).unwrap_err(),
            RecordError::InvalidPayloadLength
        );
    }
}
