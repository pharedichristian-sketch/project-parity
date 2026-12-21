//! RR-001 v1 parity-shard and stripe commitment tree operations.

use sha2::{Digest, Sha256};

use crate::RECORD_LEN;
use crate::reed_solomon::{DATA_SHARDS, PARITY_SHARDS};

/// Domain separator for a parity-shard commitment.
pub const DOMAIN_PARITY: [u8; 16] = *b"PARITY_PAR_V1\0\0\0";
/// Domain separator for a stripe commitment.
pub const DOMAIN_STRIPE: [u8; 16] = *b"PARITY_STRIPE_V1";
/// Domain separator for a parity-tree leaf.
pub const DOMAIN_PARITY_LEAF: [u8; 16] = *b"PARITY_SLEAF_V1\0";
/// Domain separator for a parity-tree internal node.
pub const DOMAIN_PARITY_NODE: [u8; 16] = *b"PARITY_SNODE_V1\0";

/// Failure while hashing or verifying parity commitments.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParityCommitmentError {
    /// Parity index is outside the v1 range 0 through 3.
    InvalidParityIndex,
    /// The parity commitment tree contains zero stripes.
    EmptyTree,
    /// The stripe count would overflow the supported 64-bit count.
    TooManyStripes,
    /// Stripe index is outside the committed stripe count.
    IndexOutOfRange,
    /// Inclusion proof has missing or extra siblings.
    InvalidProofLength,
    /// Computed commitment root differs from the expected root.
    RootMismatch,
}

/// Hash one complete parity shard using the RR-001 v1 parity-shard domain.
pub fn hash_parity_shard(
    archive_id: &[u8; 32],
    stripe_index: u64,
    parity_index: u16,
    shard: &[u8; RECORD_LEN],
) -> Result<[u8; 32], ParityCommitmentError> {
    if usize::from(parity_index) >= PARITY_SHARDS {
        return Err(ParityCommitmentError::InvalidParityIndex);
    }
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_PARITY);
    hasher.update(archive_id);
    hasher.update(stripe_index.to_be_bytes());
    hasher.update(parity_index.to_be_bytes());
    hasher.update((RECORD_LEN as u32).to_be_bytes());
    hasher.update(shard);
    Ok(hasher.finalize().into())
}

/// Hash the exact RR-001 v1 stripe descriptor and four ordered parity hashes.
pub fn hash_stripe_commitment(
    archive_id: &[u8; 32],
    stripe_index: u64,
    parity_hashes: &[[u8; 32]; PARITY_SHARDS],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_STRIPE);
    hasher.update(archive_id);
    hasher.update(stripe_index.to_be_bytes());
    hasher.update((DATA_SHARDS as u16).to_be_bytes());
    hasher.update((PARITY_SHARDS as u16).to_be_bytes());
    hasher.update((RECORD_LEN as u32).to_be_bytes());
    hasher.update(((DATA_SHARDS * RECORD_LEN) as u64).to_be_bytes());
    for parity_hash in parity_hashes {
        hasher.update(parity_hash);
    }
    hasher.finalize().into()
}

/// Hash a stripe commitment into its parity-tree leaf.
pub fn hash_parity_leaf(stripe_index: u64, stripe_commitment: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_PARITY_LEAF);
    hasher.update(stripe_index.to_be_bytes());
    hasher.update(stripe_commitment);
    hasher.finalize().into()
}

/// Hash an ordered pair of parity-tree child hashes.
pub fn hash_parity_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_PARITY_NODE);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// Reduce parity-tree leaves in place and return the single root.
///
/// The caller supplies scratch storage. Odd-width levels duplicate their
/// final hash, as required by RR-001 v1.
pub fn parity_root_in_place(hashes: &mut [[u8; 32]]) -> Result<[u8; 32], ParityCommitmentError> {
    if hashes.is_empty() {
        return Err(ParityCommitmentError::EmptyTree);
    }
    let mut width = hashes.len();
    while width > 1 {
        let next_width = width.div_ceil(2);
        for parent in 0..next_width {
            let left_index = parent * 2;
            let left = hashes[left_index];
            let right = if left_index + 1 < width {
                hashes[left_index + 1]
            } else {
                left
            };
            hashes[parent] = hash_parity_node(&left, &right);
        }
        width = next_width;
    }
    Ok(hashes[0])
}

/// Fixed-memory streaming parity Merkle accumulator.
///
/// The frontier stores at most one subtree root per level. Finalization
/// reproduces the RR-001 v1 odd-level duplicate rule.
pub struct ParityMerkleAccumulator {
    frontier: [Option<[u8; 32]>; 64],
    stripe_count: u64,
}

impl ParityMerkleAccumulator {
    /// Create an empty parity commitment accumulator.
    pub const fn new() -> Self {
        Self {
            frontier: [None; 64],
            stripe_count: 0,
        }
    }

    /// Return the number of stripe leaves accepted so far.
    pub const fn stripe_count(&self) -> u64 {
        self.stripe_count
    }

    /// Add one parity-tree leaf hash.
    pub fn push(&mut self, leaf: [u8; 32]) -> Result<(), ParityCommitmentError> {
        if self.stripe_count == u64::MAX {
            return Err(ParityCommitmentError::TooManyStripes);
        }
        let mut node = leaf;
        let mut level = 0usize;
        loop {
            if level >= self.frontier.len() {
                return Err(ParityCommitmentError::TooManyStripes);
            }
            if let Some(left) = self.frontier[level].take() {
                node = hash_parity_node(&left, &node);
                level += 1;
            } else {
                self.frontier[level] = Some(node);
                break;
            }
        }
        self.stripe_count += 1;
        Ok(())
    }

    /// Finalize the parity commitment tree without allocating.
    pub fn root(&self) -> Result<[u8; 32], ParityCommitmentError> {
        if self.stripe_count == 0 {
            return Err(ParityCommitmentError::EmptyTree);
        }
        let mut accumulated: Option<[u8; 32]> = None;
        let mut accumulated_level = 0usize;
        for (level, entry) in self.frontier.iter().enumerate() {
            if let Some(left) = entry {
                if let Some(mut right) = accumulated {
                    while accumulated_level < level {
                        right = hash_parity_node(&right, &right);
                        accumulated_level += 1;
                    }
                    accumulated = Some(hash_parity_node(left, &right));
                    accumulated_level = level + 1;
                } else {
                    accumulated = Some(*left);
                    accumulated_level = level;
                }
            }
        }
        accumulated.ok_or(ParityCommitmentError::EmptyTree)
    }
}

impl Default for ParityMerkleAccumulator {
    fn default() -> Self {
        Self::new()
    }
}

/// Verify a parity-stripe inclusion proof against a trusted expected root.
pub fn verify_parity_inclusion(
    mut current: [u8; 32],
    mut stripe_index: u64,
    mut total_stripes: u64,
    siblings: &[[u8; 32]],
    expected_root: &[u8; 32],
) -> Result<(), ParityCommitmentError> {
    if total_stripes == 0 {
        return Err(ParityCommitmentError::EmptyTree);
    }
    if stripe_index >= total_stripes {
        return Err(ParityCommitmentError::IndexOutOfRange);
    }
    let mut proof_position = 0usize;
    while total_stripes > 1 {
        let unpaired_final = total_stripes % 2 == 1 && stripe_index == total_stripes - 1;
        if unpaired_final {
            current = hash_parity_node(&current, &current);
        } else {
            let sibling = siblings
                .get(proof_position)
                .ok_or(ParityCommitmentError::InvalidProofLength)?;
            current = if stripe_index.is_multiple_of(2) {
                hash_parity_node(&current, sibling)
            } else {
                hash_parity_node(sibling, &current)
            };
            proof_position += 1;
        }
        stripe_index /= 2;
        total_stripes = total_stripes.div_ceil(2);
    }
    if proof_position != siblings.len() {
        return Err(ParityCommitmentError::InvalidProofLength);
    }
    if &current != expected_root {
        return Err(ParityCommitmentError::RootMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        ParityCommitmentError, hash_parity_leaf, hash_parity_node, hash_parity_shard,
        hash_stripe_commitment, parity_root_in_place, verify_parity_inclusion,
    };
    use crate::RECORD_LEN;
    use crate::record::encode_record;
    use crate::reed_solomon::{DATA_SHARDS, PARITY_SHARDS, encode_parity};

    const ARCHIVE: [u8; 32] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31,
    ];
    const PAYLOADS: [&[u8]; 10] = [
        b"RR001-VECTOR-RECORD-00",
        b"RR001-VECTOR-RECORD-01",
        b"RR001-VECTOR-RECORD-02",
        b"RR001-VECTOR-RECORD-03",
        b"RR001-VECTOR-RECORD-04",
        b"RR001-VECTOR-RECORD-05",
        b"RR001-VECTOR-RECORD-06",
        b"RR001-VECTOR-RECORD-07",
        b"RR001-VECTOR-RECORD-08",
        b"RR001-VECTOR-RECORD-09",
    ];
    const EXPECTED_PARITY_HASHES: [[u8; 32]; 4] = [
        [
            0x77, 0xb6, 0x92, 0xad, 0x0a, 0x5c, 0x4d, 0x7d, 0xa3, 0x30, 0x25, 0x5e, 0x42, 0x8d,
            0x9b, 0xa7, 0xc2, 0xa6, 0xa3, 0x69, 0x38, 0x35, 0xdc, 0xbc, 0x63, 0x1d, 0x36, 0xc4,
            0x21, 0x3f, 0xd1, 0xf8,
        ],
        [
            0x14, 0x11, 0x5e, 0xba, 0xce, 0x68, 0x60, 0xe5, 0x7c, 0x73, 0x78, 0xa1, 0xdf, 0x23,
            0xc0, 0x2c, 0x35, 0x95, 0xcf, 0x4d, 0x05, 0xf9, 0xb7, 0x00, 0xb8, 0x8f, 0xda, 0x82,
            0xd7, 0x71, 0x06, 0x2e,
        ],
        [
            0x36, 0x3a, 0x4a, 0x09, 0xb7, 0x63, 0x04, 0x12, 0xa0, 0x70, 0x57, 0x1a, 0x88, 0xb7,
            0xbb, 0x0f, 0x2c, 0x2a, 0x48, 0x91, 0xe8, 0x6c, 0x0d, 0x47, 0x1c, 0x40, 0xca, 0x3c,
            0x8d, 0x4e, 0xd2, 0x71,
        ],
        [
            0x06, 0x9c, 0x09, 0x0d, 0x20, 0xf2, 0x23, 0x2f, 0x3a, 0xf7, 0x62, 0x9b, 0x62, 0x02,
            0xa4, 0x53, 0x1d, 0x25, 0xc3, 0xbb, 0x91, 0xf1, 0xba, 0xdd, 0xbc, 0x72, 0xcd, 0x7d,
            0x20, 0x12, 0x7c, 0xd7,
        ],
    ];
    const EXPECTED_STRIPE: [u8; 32] = [
        0xc8, 0xfa, 0x38, 0x34, 0x5a, 0x0d, 0x2b, 0x17, 0xe2, 0x9b, 0xa3, 0x03, 0x54, 0xe3, 0xec,
        0x23, 0x16, 0x01, 0x0e, 0xe6, 0x7b, 0xf7, 0x87, 0xca, 0x64, 0xe5, 0x0e, 0xd0, 0x45, 0x3f,
        0xce, 0xbb,
    ];
    const EXPECTED_LEAF: [u8; 32] = [
        0x90, 0xd5, 0x69, 0x86, 0x9d, 0xd0, 0x83, 0xd0, 0xf8, 0xef, 0x72, 0x9f, 0x7f, 0x74, 0xfb,
        0x53, 0xa9, 0x5b, 0xcd, 0x99, 0xc5, 0xbd, 0x0d, 0x82, 0xec, 0xe5, 0xea, 0x6f, 0x0a, 0x7b,
        0x87, 0xa3,
    ];
    const EXPECTED_ROOT: [u8; 32] = [
        0x90, 0xd5, 0x69, 0x86, 0x9d, 0xd0, 0x83, 0xd0, 0xf8, 0xef, 0x72, 0x9f, 0x7f, 0x74, 0xfb,
        0x53, 0xa9, 0x5b, 0xcd, 0x99, 0xc5, 0xbd, 0x0d, 0x82, 0xec, 0xe5, 0xea, 0x6f, 0x0a, 0x7b,
        0x87, 0xa3,
    ];

    #[test]
    fn streaming_parity_accumulator_matches_in_place_roots() {
        for count in 1..=31 {
            let mut leaves = [[0u8; 32]; 31];
            let mut accumulator = super::ParityMerkleAccumulator::new();
            for (index, leaf) in leaves.iter_mut().take(count).enumerate() {
                *leaf = [index as u8; 32];
                accumulator.push(*leaf).unwrap();
            }
            assert_eq!(accumulator.stripe_count(), count as u64);
            assert_eq!(
                accumulator.root().unwrap(),
                parity_root_in_place(&mut leaves[..count]).unwrap()
            );
        }
    }

    #[test]
    fn streaming_parity_accumulator_rejects_overflow_and_empty_root() {
        let mut accumulator = super::ParityMerkleAccumulator::new();
        assert_eq!(accumulator.root(), Err(ParityCommitmentError::EmptyTree));
        accumulator.stripe_count = u64::MAX;
        assert_eq!(
            accumulator.push([0u8; 32]),
            Err(ParityCommitmentError::TooManyStripes)
        );
    }

    #[test]
    fn parity_shard_commitments_match_frozen_vectors() {
        let data: [[u8; RECORD_LEN]; DATA_SHARDS] =
            core::array::from_fn(|i| encode_record(&ARCHIVE, i as u32, PAYLOADS[i]).unwrap());
        let mut parity = [[0u8; RECORD_LEN]; PARITY_SHARDS];
        encode_parity(&data, &mut parity);
        for (index, shard) in parity.iter().enumerate() {
            assert_eq!(
                hash_parity_shard(&ARCHIVE, 0, index as u16, shard).unwrap(),
                EXPECTED_PARITY_HASHES[index]
            );
        }
    }

    #[test]
    fn stripe_commitment_matches_frozen_vector() {
        assert_eq!(
            hash_stripe_commitment(&ARCHIVE, 0, &EXPECTED_PARITY_HASHES),
            EXPECTED_STRIPE
        );
    }

    #[test]
    fn parity_leaf_and_single_stripe_root_match_frozen_vector() {
        let leaf = hash_parity_leaf(0, &EXPECTED_STRIPE);
        assert_eq!(leaf, EXPECTED_LEAF);
        let mut leaves = [leaf];
        assert_eq!(parity_root_in_place(&mut leaves).unwrap(), EXPECTED_ROOT);
        verify_parity_inclusion(leaf, 0, 1, &[], &EXPECTED_ROOT).unwrap();
    }

    #[test]
    fn parity_tree_odd_width_proofs_verify() {
        let leaves = [[1u8; 32], [2u8; 32], [3u8; 32]];
        let pair = hash_parity_node(&leaves[0], &leaves[1]);
        let duplicated = hash_parity_node(&leaves[2], &leaves[2]);
        let root = hash_parity_node(&pair, &duplicated);
        let mut scratch = leaves;
        assert_eq!(parity_root_in_place(&mut scratch).unwrap(), root);
        let first_proof = [leaves[1], duplicated];
        verify_parity_inclusion(leaves[0], 0, 3, &first_proof, &root).unwrap();
        let last_proof = [pair];
        verify_parity_inclusion(leaves[2], 2, 3, &last_proof, &root).unwrap();
    }

    #[test]
    fn rejects_invalid_parity_index_and_proof_shapes() {
        let shard = [0u8; RECORD_LEN];
        assert_eq!(
            hash_parity_shard(&ARCHIVE, 0, 4, &shard),
            Err(ParityCommitmentError::InvalidParityIndex)
        );
        assert_eq!(
            parity_root_in_place(&mut []),
            Err(ParityCommitmentError::EmptyTree)
        );
        assert_eq!(
            verify_parity_inclusion([0u8; 32], 0, 0, &[], &EXPECTED_ROOT),
            Err(ParityCommitmentError::EmptyTree)
        );
        assert_eq!(
            verify_parity_inclusion([0u8; 32], 1, 1, &[], &EXPECTED_ROOT),
            Err(ParityCommitmentError::IndexOutOfRange)
        );
        assert_eq!(
            verify_parity_inclusion([0u8; 32], 0, 3, &[], &EXPECTED_ROOT),
            Err(ParityCommitmentError::InvalidProofLength)
        );
    }
}
