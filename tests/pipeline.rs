use rr001_core::{
    crc32c, encode_10_4, recover_block_record_stripe_10_4, StripeRecoveryError,
    TOTAL_SHARDS,
};

const RECORD_LEN: usize = 52;

fn make_record(archive_id: &[u8; 32], sequence: u32) -> [u8; RECORD_LEN] {
    let mut record = [0u8; RECORD_LEN];
    record[..32].copy_from_slice(archive_id);
    record[32..36].copy_from_slice(&sequence.to_be_bytes());
    record[36..40].copy_from_slice(&8u32.to_be_bytes());
    for index in 0..8 {
        record[40 + index] = (sequence as u8)
            .wrapping_mul(13)
            .wrapping_add((index as u8).wrapping_mul(7));
    }
    let checksum = crc32c(&record[..48]);
    record[48..52].copy_from_slice(&checksum.to_be_bytes());
    record
}

fn fixture(archive_id: &[u8; 32], first_sequence: u32) -> [[u8; RECORD_LEN]; TOTAL_SHARDS] {
    let mut shards = [[0u8; RECORD_LEN]; TOTAL_SHARDS];
    for index in 0..10 {
        shards[index] = make_record(archive_id, first_sequence + index as u32);
    }
    encode_10_4(&mut shards);
    shards
}

#[test]
fn crc_triage_and_rs_recovery_restore_data_records() {
    let archive_id = [0xA7; 32];
    let original = fixture(&archive_id, 1000);
    let mut damaged = original;
    let mut present = [true; TOTAL_SHARDS];

    // A damaged CRC and a structurally unavailable record become erasures.
    damaged[1][43] ^= 0x40;
    present[6] = false;
    // Two unavailable parity shards bring the total to four erasures.
    present[11] = false;
    present[13] = false;

    let report = recover_block_record_stripe_10_4(
        &mut damaged,
        present,
        &archive_id,
        1000,
    )
    .unwrap();

    assert_eq!(report.recovered_data_records, 2);
    assert_eq!(report.recovered_parity_shards, 2);
    assert_eq!(damaged, original);
}

#[test]
fn five_bad_or_missing_data_records_are_rejected() {
    let archive_id = [0xB8; 32];
    let mut damaged = fixture(&archive_id, 200);
    let present = [true; TOTAL_SHARDS];

    for index in 0..5 {
        damaged[index][40] ^= 0x01;
    }

    assert_eq!(
        recover_block_record_stripe_10_4(&mut damaged, present, &archive_id, 200),
        Err(StripeRecoveryError::Recovery(
            rr001_core::RecoveryError::TooManyErasures
        ))
    );
}

#[test]
fn valid_crc_does_not_make_a_modified_record_authentic() {
    let archive_id = [0xC9; 32];
    let mut damaged = fixture(&archive_id, 500);
    damaged[0][41] ^= 0x80;

    // An attacker can recompute the unkeyed CRC after changing a payload.
    let replacement = crc32c(&damaged[0][..48]);
    damaged[0][48..52].copy_from_slice(&replacement.to_be_bytes());

    assert_eq!(
        recover_block_record_stripe_10_4(
            &mut damaged,
            [true; TOTAL_SHARDS],
            &archive_id,
            500,
        ),
        Err(StripeRecoveryError::Recovery(
            rr001_core::RecoveryError::InconsistentShard
        ))
    );
}

#[test]
fn wrong_archive_and_sequence_records_are_triaged_as_erasures() {
    let archive_id = [0xD1; 32];
    let original = fixture(&archive_id, 700);
    let mut damaged = original;
    damaged[3] = make_record(&[0xD2; 32], 703);

    let report = recover_block_record_stripe_10_4(
        &mut damaged,
        [true; TOTAL_SHARDS],
        &archive_id,
        700,
    )
    .unwrap();

    assert_eq!(report.recovered_data_records, 1);
    assert_eq!(damaged, original);
}
