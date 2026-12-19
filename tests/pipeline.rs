use rr001_core::{
    crc32c, encode_10_4, hash_leaf, hash_node, hash_parity_shard,
    recover_authenticated_block_record_stripe_10_4, recover_block_record_stripe_10_4,
    recover_verified_block_record_stripe_10_4, Digest, DigestState, StripeRecoveryError,
    VerifiedStripeContext, VerifiedStripeRecoveryError, TOTAL_SHARDS,
};
use sha2::{Digest as Sha2Digest, Sha256};

const RECORD_LEN: usize = 52;

struct Sha256Provider;
struct Sha256State(Sha256);

impl Digest for Sha256Provider {
    type State = Sha256State;

    fn new() -> Self::State {
        Sha256State(Sha256::new())
    }
}

impl DigestState for Sha256State {
    fn update(&mut self, bytes: &[u8]) {
        Sha2Digest::update(&mut self.0, bytes);
    }

    fn finalize(self) -> [u8; 32] {
        let digest = Sha2Digest::finalize(self.0);
        let mut output = [0u8; 32];
        output.copy_from_slice(&digest);
        output
    }
}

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
    for (index, shard) in shards.iter_mut().enumerate().take(10) {
        *shard = make_record(archive_id, first_sequence + index as u32);
    }
    encode_10_4(&mut shards);
    shards
}

fn archive_root(shards: &[[u8; RECORD_LEN]; TOTAL_SHARDS]) -> [u8; 32] {
    let mut level = Vec::with_capacity(10);
    for record in shards.iter().take(10) {
        let sequence = u32::from_be_bytes([record[32], record[33], record[34], record[35]]);
        let payload = &record[40..48];
        level.push(
            hash_leaf::<Sha256Provider>(&record[..32].try_into().unwrap(), sequence, payload)
                .unwrap(),
        );
    }
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let right = pair.get(1).unwrap_or(&pair[0]);
            next.push(hash_node::<Sha256Provider>(&pair[0], right));
        }
        level = next;
    }
    level[0]
}

#[test]
fn crc_triage_and_rs_recovery_restore_data_records() {
    let archive_id = [0xA7; 32];
    let original = fixture(&archive_id, 1000);
    let trusted_root = archive_root(&original);
    let mut damaged = original;
    let mut present = [true; TOTAL_SHARDS];

    damaged[1][43] ^= 0x40;
    present[6] = false;
    present[11] = false;
    present[13] = false;

    let report =
        recover_block_record_stripe_10_4(&mut damaged, present, &archive_id, 1000).unwrap();

    assert_eq!(report.recovered_data_records, 2);
    assert_eq!(report.recovered_parity_shards, 2);
    assert_eq!(damaged, original);
    assert_eq!(archive_root(&damaged), trusted_root);
}

#[test]
fn five_bad_or_missing_data_records_are_rejected() {
    let archive_id = [0xB8; 32];
    let mut damaged = fixture(&archive_id, 200);
    let present = [true; TOTAL_SHARDS];

    for shard in damaged.iter_mut().take(5) {
        shard[40] ^= 0x01;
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

    let replacement = crc32c(&damaged[0][..48]);
    damaged[0][48..52].copy_from_slice(&replacement.to_be_bytes());

    assert_eq!(
        recover_block_record_stripe_10_4(&mut damaged, [true; TOTAL_SHARDS], &archive_id, 500,),
        Err(StripeRecoveryError::Recovery(
            rr001_core::RecoveryError::InconsistentShard
        ))
    );
}

#[test]
fn wrong_archive_id_is_triaged_as_an_erasure() {
    let archive_id = [0xD1; 32];
    let original = fixture(&archive_id, 700);
    let mut damaged = original;
    damaged[3] = make_record(&[0xD2; 32], 703);

    let report =
        recover_block_record_stripe_10_4(&mut damaged, [true; TOTAL_SHARDS], &archive_id, 700)
            .unwrap();

    assert_eq!(report.recovered_data_records, 1);
    assert_eq!(damaged, original);
}

#[test]
fn wrong_sequence_is_triaged_as_an_erasure() {
    let archive_id = [0xE3; 32];
    let original = fixture(&archive_id, 900);
    let mut damaged = original;
    damaged[4] = make_record(&archive_id, 123456);

    let report =
        recover_block_record_stripe_10_4(&mut damaged, [true; TOTAL_SHARDS], &archive_id, 900)
            .unwrap();

    assert_eq!(report.recovered_data_records, 1);
    assert_eq!(damaged, original);
}

#[test]
fn merkle_root_rejects_crc_valid_forgery_when_exactly_ten_shards_survive() {
    let archive_id = [0xF4; 32];
    let original = fixture(&archive_id, 1200);
    let trusted_root = archive_root(&original);
    let mut forged = original;

    // Change a payload and recompute its unkeyed CRC. Then make all four
    // parity shards unavailable, leaving exactly ten valid-CRC data records.
    forged[2][42] ^= 0x55;
    let replacement_crc = crc32c(&forged[2][..48]);
    forged[2][48..52].copy_from_slice(&replacement_crc.to_be_bytes());

    let mut present = [true; TOTAL_SHARDS];
    present[10..].fill(false);

    let report = recover_block_record_stripe_10_4(&mut forged, present, &archive_id, 1200).unwrap();

    // Ten surviving data records define a valid RS codeword, so RS cannot
    // identify which record was maliciously changed. The trusted Merkle root
    // is the independent acceptance gate.
    assert_eq!(report.recovered_data_records, 0);
    assert_eq!(report.recovered_parity_shards, 4);
    assert_ne!(archive_root(&forged), trusted_root);
}

fn proof_for(shards: &[[u8; RECORD_LEN]; TOTAL_SHARDS], leaf_index: usize) -> Vec<[u8; 32]> {
    let mut level: Vec<[u8; 32]> = shards
        .iter()
        .take(10)
        .map(|record| {
            let sequence = u32::from_be_bytes([record[32], record[33], record[34], record[35]]);
            hash_leaf::<Sha256Provider>(
                &record[..32].try_into().unwrap(),
                sequence,
                &record[40..48],
            )
            .unwrap()
        })
        .collect();

    let mut index = leaf_index;
    let mut proof = Vec::new();
    while level.len() > 1 {
        if index & 1 == 0 {
            if index + 1 < level.len() {
                proof.push(level[index + 1]);
            }
        } else {
            proof.push(level[index - 1]);
        }

        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let right = pair.get(1).unwrap_or(&pair[0]);
            next.push(hash_node::<Sha256Provider>(&pair[0], right));
        }
        index /= 2;
        level = next;
    }
    proof
}

fn parity_commitments(
    shards: &[[u8; RECORD_LEN]; TOTAL_SHARDS],
    archive_id: &[u8; 32],
    stripe_index: u64,
) -> [[u8; 32]; 4] {
    let mut commitments = [[0u8; 32]; 4];
    for parity_index in 0..4 {
        commitments[parity_index] = hash_parity_shard::<Sha256Provider>(
            archive_id,
            stripe_index,
            parity_index as u16,
            &shards[10 + parity_index],
        )
        .unwrap();
    }
    commitments
}

#[test]
fn authenticated_recovery_rejects_tampered_parity_and_recovers() {
    let archive_id = [0x91; 32];
    let stripe_index = 44;
    let original = fixture(&archive_id, 3000);
    let commitments = parity_commitments(&original, &archive_id, stripe_index);
    let mut damaged = original;
    damaged[12][17] ^= 0xA5;

    let report = recover_authenticated_block_record_stripe_10_4::<RECORD_LEN, Sha256Provider>(
        &mut damaged,
        [true; TOTAL_SHARDS],
        &archive_id,
        3000,
        stripe_index,
        &commitments,
    )
    .unwrap();

    assert_eq!(report.rejected_parity_shards, 1);
    assert_eq!(report.recovery.recovered_data_records, 0);
    assert_eq!(report.recovery.recovered_parity_shards, 1);
    assert_eq!(damaged, original);
}

#[test]
fn authenticated_recovery_rejects_when_total_erasures_exceed_budget() {
    let archive_id = [0x92; 32];
    let stripe_index = 45;
    let original = fixture(&archive_id, 4000);
    let commitments = parity_commitments(&original, &archive_id, stripe_index);
    let mut damaged = original;
    damaged[10][3] ^= 0x11;

    let mut present = [true; TOTAL_SHARDS];
    present[..4].fill(false);

    assert_eq!(
        recover_authenticated_block_record_stripe_10_4::<RECORD_LEN, Sha256Provider>(
            &mut damaged,
            present,
            &archive_id,
            4000,
            stripe_index,
            &commitments,
        ),
        Err(StripeRecoveryError::Recovery(
            rr001_core::RecoveryError::TooManyErasures
        ))
    );
}

#[test]
fn verified_recovery_accepts_only_records_bound_to_trusted_archive_root() {
    let archive_id = [0xA1; 32];
    let stripe_index = 61;
    let original = fixture(&archive_id, 0);
    let trusted_root = archive_root(&original);
    let commitments = parity_commitments(&original, &archive_id, stripe_index);
    let proof_storage: Vec<Vec<[u8; 32]>> =
        (0..10).map(|index| proof_for(&original, index)).collect();
    let proofs: [&[[u8; 32]]; 10] = std::array::from_fn(|index| proof_storage[index].as_slice());

    let mut damaged = original;
    damaged[3][44] ^= 0x22; // CRC triage marks this data record as an erasure.
    let mut present = [true; TOTAL_SHARDS];
    present[11] = false;
    present[12] = false;
    present[13] = false;

    let context = VerifiedStripeContext {
        expected_archive_id: &archive_id,
        first_sequence: 0,
        stripe_index,
        expected_parity_commitments: &commitments,
        total_leaves: 10,
        expected_root: &trusted_root,
        proofs,
    };
    let report = recover_verified_block_record_stripe_10_4::<RECORD_LEN, Sha256Provider>(
        &mut damaged,
        present,
        &context,
    )
    .unwrap();

    assert_eq!(report.recovery.recovered_data_records, 1);
    assert_eq!(report.recovery.recovered_parity_shards, 3);
    assert_eq!(damaged, original);
}

#[test]
fn verified_recovery_rejects_crc_valid_forgery_without_mutating_input() {
    let archive_id = [0xA2; 32];
    let stripe_index = 62;
    let original = fixture(&archive_id, 0);
    let trusted_root = archive_root(&original);
    let commitments = parity_commitments(&original, &archive_id, stripe_index);
    let proof_storage: Vec<Vec<[u8; 32]>> =
        (0..10).map(|index| proof_for(&original, index)).collect();
    let proofs: [&[[u8; 32]]; 10] = std::array::from_fn(|index| proof_storage[index].as_slice());

    let mut forged = original;
    forged[4][42] ^= 0x7B;
    let replacement_crc = crc32c(&forged[4][..48]);
    forged[4][48..52].copy_from_slice(&replacement_crc.to_be_bytes());
    let before = forged;
    let mut present = [true; TOTAL_SHARDS];
    present[10..].fill(false);

    assert_eq!(
        recover_verified_block_record_stripe_10_4::<RECORD_LEN, Sha256Provider>(
            &mut forged,
            present,
            &VerifiedStripeContext {
                expected_archive_id: &archive_id,
                first_sequence: 0,
                stripe_index,
                expected_parity_commitments: &commitments,
                total_leaves: 10,
                expected_root: &trusted_root,
                proofs,
            },
        ),
        Err(VerifiedStripeRecoveryError::Merkle(
            rr001_core::MerkleError::RootMismatch
        ))
    );
    assert_eq!(forged, before);
}
