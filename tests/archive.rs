use rr001_core::{
    crc32c, encode_10_4, hash_leaf, hash_node, hash_parity_shard, hash_parity_tree_node,
    hash_stripe_commitment, hash_stripe_commitment_leaf, ArchiveStripeVerificationContext,
    ArchiveVerificationError, ArchiveVerificationSession, Digest, DigestState, StripeDescriptor,
    TOTAL_SHARDS,
};
use sha2::{Digest as Sha2Digest, Sha256};

const RECORD_LEN: usize = 52;
const LEAVES: usize = 20;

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
            .wrapping_mul(19)
            .wrapping_add((index as u8).wrapping_mul(11));
    }
    let checksum = crc32c(&record[..48]);
    record[48..52].copy_from_slice(&checksum.to_be_bytes());
    record
}

fn make_stripe(archive_id: &[u8; 32], first_sequence: u32) -> [[u8; RECORD_LEN]; TOTAL_SHARDS] {
    let mut shards = [[0u8; RECORD_LEN]; TOTAL_SHARDS];
    for (index, shard) in shards.iter_mut().enumerate().take(10) {
        *shard = make_record(archive_id, first_sequence + index as u32);
    }
    encode_10_4(&mut shards);
    shards
}

fn leaf_hashes(records: &[[u8; RECORD_LEN]]) -> Vec<[u8; 32]> {
    records
        .iter()
        .map(|record| {
            let archive_id: &[u8; 32] = record[..32].try_into().unwrap();
            let sequence = u32::from_be_bytes(record[32..36].try_into().unwrap());
            hash_leaf::<Sha256Provider>(archive_id, sequence, &record[40..48]).unwrap()
        })
        .collect()
}

fn merkle_root(records: &[[u8; RECORD_LEN]]) -> [u8; 32] {
    let mut level = leaf_hashes(records);
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            next.push(hash_node::<Sha256Provider>(
                &pair[0],
                pair.get(1).unwrap_or(&pair[0]),
            ));
        }
        level = next;
    }
    level[0]
}

fn merkle_proof(records: &[[u8; RECORD_LEN]], leaf_index: usize) -> Vec<[u8; 32]> {
    let mut level = leaf_hashes(records);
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
            next.push(hash_node::<Sha256Provider>(
                &pair[0],
                pair.get(1).unwrap_or(&pair[0]),
            ));
        }
        level = next;
        index /= 2;
    }
    proof
}

fn parity_commitments(
    shards: &[[u8; RECORD_LEN]; TOTAL_SHARDS],
    archive_id: &[u8; 32],
    stripe_index: u64,
) -> [[u8; 32]; 4] {
    std::array::from_fn(|parity_index| {
        hash_parity_shard::<Sha256Provider>(
            archive_id,
            stripe_index,
            parity_index as u16,
            &shards[10 + parity_index],
        )
        .unwrap()
    })
}

fn stripe_commitment(
    shards: &[[u8; RECORD_LEN]; TOTAL_SHARDS],
    archive_id: &[u8; 32],
    stripe_index: u64,
) -> [u8; 32] {
    let descriptor = StripeDescriptor {
        archive_id: *archive_id,
        stripe_index,
        data_shards: 10,
        parity_shards: 4,
        shard_len: RECORD_LEN as u32,
        original_data_bytes: (10 * RECORD_LEN) as u64,
    };
    hash_stripe_commitment::<Sha256Provider>(
        &descriptor,
        &[&shards[10], &shards[11], &shards[12], &shards[13]],
    )
    .unwrap()
}

fn parity_tree_material(
    commitment0: &[u8; 32],
    commitment1: &[u8; 32],
) -> ([u8; 32], [[u8; 32]; 2]) {
    let leaf0 = hash_stripe_commitment_leaf::<Sha256Provider>(0, commitment0);
    let leaf1 = hash_stripe_commitment_leaf::<Sha256Provider>(1, commitment1);
    let root = hash_parity_tree_node::<Sha256Provider>(&leaf0, &leaf1);
    (root, [leaf1, leaf0])
}

fn proofs_for_stripe(records: &[[u8; RECORD_LEN]], first_index: usize) -> [Vec<[u8; 32]>; 10] {
    std::array::from_fn(|offset| merkle_proof(records, first_index + offset))
}

#[test]
fn archive_session_verifies_complete_ordered_archive() {
    let archive_id = [0xD7; 32];
    let stripe0 = make_stripe(&archive_id, 0);
    let stripe1 = make_stripe(&archive_id, 10);
    let records: Vec<[u8; RECORD_LEN]> = stripe0[..10]
        .iter()
        .chain(stripe1[..10].iter())
        .copied()
        .collect();
    let root = merkle_root(&records);
    let proofs0 = proofs_for_stripe(&records, 0);
    let proofs1 = proofs_for_stripe(&records, 10);
    let proof_refs0 = std::array::from_fn(|i| proofs0[i].as_slice());
    let proof_refs1 = std::array::from_fn(|i| proofs1[i].as_slice());
    let commitments0 = parity_commitments(&stripe0, &archive_id, 0);
    let commitments1 = parity_commitments(&stripe1, &archive_id, 1);
    let stripe_commitment0 = stripe_commitment(&stripe0, &archive_id, 0);
    let stripe_commitment1 = stripe_commitment(&stripe1, &archive_id, 1);
    let (parity_root, parity_proofs) =
        parity_tree_material(&stripe_commitment0, &stripe_commitment1);

    let mut session =
        ArchiveVerificationSession::new(&archive_id, LEAVES as u64, &root, &parity_root).unwrap();

    let mut damaged0 = stripe0;
    damaged0[3][44] ^= 0x31;
    damaged0[12][7] ^= 0x55;
    let mut present0 = [true; TOTAL_SHARDS];
    present0[13] = false;

    let first = session
        .verify_next_stripe::<RECORD_LEN, Sha256Provider>(
            &mut damaged0,
            present0,
            &ArchiveStripeVerificationContext {
                stripe_index: 0,
                stripe_commitment: &stripe_commitment0,
                parity_tree_proof: &parity_proofs[0..1],
                expected_parity_commitments: &commitments0,
                proofs: proof_refs0,
            },
        )
        .unwrap();

    assert_eq!(first.recovery.recovered_data_records, 1);
    assert_eq!(first.recovery.recovered_parity_shards, 2);
    assert_eq!(first.rejected_parity_shards, 1);
    assert_eq!(damaged0, stripe0);

    let mut second = stripe1;
    let second_report = session
        .verify_next_stripe::<RECORD_LEN, Sha256Provider>(
            &mut second,
            [true; TOTAL_SHARDS],
            &ArchiveStripeVerificationContext {
                stripe_index: 1,
                stripe_commitment: &stripe_commitment1,
                parity_tree_proof: &parity_proofs[1..2],
                expected_parity_commitments: &commitments1,
                proofs: proof_refs1,
            },
        )
        .unwrap();
    assert_eq!(second_report.recovery.recovered_data_records, 0);

    let report = session.finish().unwrap();
    assert_eq!(report.total_leaves, 20);
    assert_eq!(report.verified_stripes, 2);
    assert_eq!(report.recovered_data_records, 1);
    assert_eq!(report.recovered_parity_shards, 2);
    assert_eq!(report.rejected_parity_shards, 1);
}

#[test]
fn archive_session_rejects_out_of_order_stripes_and_incomplete_finish() {
    let archive_id = [0xE8; 32];
    let stripe0 = make_stripe(&archive_id, 0);
    let stripe1 = make_stripe(&archive_id, 10);
    let records: Vec<[u8; RECORD_LEN]> = stripe0[..10]
        .iter()
        .chain(stripe1[..10].iter())
        .copied()
        .collect();
    let root = merkle_root(&records);
    let proofs1 = proofs_for_stripe(&records, 10);
    let proof_refs1 = std::array::from_fn(|i| proofs1[i].as_slice());
    let commitments0 = parity_commitments(&stripe0, &archive_id, 0);
    let commitments1 = parity_commitments(&stripe1, &archive_id, 1);
    let stripe_commitment0 = stripe_commitment(&stripe0, &archive_id, 0);
    let stripe_commitment1 = stripe_commitment(&stripe1, &archive_id, 1);
    let (parity_root, parity_proofs) =
        parity_tree_material(&stripe_commitment0, &stripe_commitment1);
    let mut session =
        ArchiveVerificationSession::new(&archive_id, 20, &root, &parity_root).unwrap();
    let mut out_of_order = stripe1;

    assert_eq!(
        session.verify_next_stripe::<RECORD_LEN, Sha256Provider>(
            &mut out_of_order,
            [true; TOTAL_SHARDS],
            &ArchiveStripeVerificationContext {
                stripe_index: 1,
                stripe_commitment: &stripe_commitment1,
                parity_tree_proof: &parity_proofs[1..2],
                expected_parity_commitments: &commitments1,
                proofs: proof_refs1,
            },
        ),
        Err(ArchiveVerificationError::UnexpectedStripe {
            expected: 0,
            actual: 1,
        })
    );
    assert_eq!(out_of_order, stripe1);

    let mut bad_proof_stripe = stripe0;
    let forged_sibling = [[0x44; 32]];
    assert_eq!(
        session.verify_next_stripe::<RECORD_LEN, Sha256Provider>(
            &mut bad_proof_stripe,
            [true; TOTAL_SHARDS],
            &ArchiveStripeVerificationContext {
                stripe_index: 0,
                stripe_commitment: &stripe_commitment0,
                parity_tree_proof: &forged_sibling,
                expected_parity_commitments: &commitments0,
                proofs: std::array::from_fn(|_| &[][..]),
            },
        ),
        Err(ArchiveVerificationError::ParityCommitmentProof(
            rr001_core::ParityMerkleError::RootMismatch
        ))
    );
    assert_eq!(bad_proof_stripe, stripe0);

    let mut mismatched_hashes = commitments0;
    mismatched_hashes[2][0] ^= 0x01;
    let mut mismatched_stripe = stripe0;
    assert_eq!(
        session.verify_next_stripe::<RECORD_LEN, Sha256Provider>(
            &mut mismatched_stripe,
            [true; TOTAL_SHARDS],
            &ArchiveStripeVerificationContext {
                stripe_index: 0,
                stripe_commitment: &stripe_commitment0,
                parity_tree_proof: &parity_proofs[0..1],
                expected_parity_commitments: &mismatched_hashes,
                proofs: std::array::from_fn(|_| &[][..]),
            },
        ),
        Err(ArchiveVerificationError::StripeCommitmentMismatch)
    );
    assert_eq!(mismatched_stripe, stripe0);

    assert_eq!(
        session.finish(),
        Err(ArchiveVerificationError::IncompleteCoverage {
            expected: 2,
            verified: 0,
        })
    );
}

#[test]
fn archive_session_rejects_unsupported_archive_shapes() {
    let archive_id = [0xF9; 32];
    let root = [0u8; 32];
    let parity_root = [1u8; 32];

    assert_eq!(
        ArchiveVerificationSession::new(&archive_id, 0, &root, &parity_root).err(),
        Some(ArchiveVerificationError::EmptyArchive)
    );
    assert_eq!(
        ArchiveVerificationSession::new(&archive_id, 11, &root, &parity_root).err(),
        Some(ArchiveVerificationError::PartialFinalStripeUnsupported)
    );
    assert_eq!(
        ArchiveVerificationSession::new(&archive_id, u64::from(u32::MAX) + 2, &root, &parity_root)
            .err(),
        Some(ArchiveVerificationError::LeafCountExceedsSequenceSpace)
    );
}
