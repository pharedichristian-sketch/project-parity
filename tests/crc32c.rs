use rr001_core::{crc32c, validate_block_record, BlockRecordError};

fn make_record(archive_id: [u8; 32], sequence: u32, payload: &[u8]) -> Vec<u8> {
    let mut record = Vec::with_capacity(40 + payload.len() + 4);
    record.extend_from_slice(&archive_id);
    record.extend_from_slice(&sequence.to_be_bytes());
    record.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    record.extend_from_slice(payload);
    let checksum = crc32c(&record);
    record.extend_from_slice(&checksum.to_be_bytes());
    record
}

#[test]
fn crc32c_castagnoli_standard_check_vector() {
    assert_eq!(crc32c(b"123456789"), 0xE306_9283);
}

#[test]
fn valid_block_record_is_parsed_without_copying_payload() {
    let archive_id = [0xA5; 32];
    let record = make_record(archive_id, 7, b"PARITY");
    let parsed = validate_block_record(&record).unwrap();

    assert_eq!(parsed.archive_id, &archive_id);
    assert_eq!(parsed.sequence, 7);
    assert_eq!(parsed.payload, b"PARITY");
}

#[test]
fn accidental_payload_corruption_is_detected() {
    let mut record = make_record([0x11; 32], 9, b"ORIGINAL");
    // Header is 40 bytes; alter one payload byte without updating the CRC.
    record[42] ^= 0x01;

    assert!(matches!(
        validate_block_record(&record),
        Err(BlockRecordError::ChecksumMismatch { .. })
    ));
}

#[test]
fn truncated_and_trailing_data_are_rejected() {
    let mut record = make_record([0x22; 32], 10, b"DATA");
    record.pop();
    assert_eq!(
        validate_block_record(&record),
        Err(BlockRecordError::LengthMismatch)
    );

    let mut record = make_record([0x22; 32], 10, b"DATA");
    record.push(0);
    assert_eq!(
        validate_block_record(&record),
        Err(BlockRecordError::LengthMismatch)
    );
}

#[test]
fn recomputed_crc_does_not_prove_authenticity() {
    let mut record = make_record([0x33; 32], 11, b"ORIGINAL");
    // An attacker changes payload and recomputes the unkeyed CRC.
    record[40] ^= 0x20;
    let crc_offset = record.len() - 4;
    let replacement = crc32c(&record[..crc_offset]);
    record[crc_offset..].copy_from_slice(&replacement.to_be_bytes());

    let parsed = validate_block_record(&record).unwrap();
    assert_ne!(parsed.payload, b"ORIGINAL");
}
