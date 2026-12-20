//! SHA-256 data Merkle tree operations for RR-001 v1.
//! Tree construction uses caller-provided storage and performs no allocation.

use sha2::{Digest, Sha256};

/// RR-001 v1 data-leaf domain.
pub const DOMAIN_LEAF: [u8; 16] = *b"PARITY_LEAF_V01\0";
/// RR-001 v1 data-node domain.
pub const DOMAIN_NODE: [u8; 16] = *b"PARITY_NODE_V01\0";

/// Failure while constructing a tree or verifying an inclusion proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MerkleError {
    /// A Merkle tree cannot contain zero leaves.
    EmptyTree,
    /// The leaf count would overflow the supported 64-bit count.
    TooManyLeaves,
    /// The logical payload exceeds the RR-001 v1 limit.
    PayloadTooLarge,
    /// The requested leaf index is outside the tree.
    IndexOutOfRange,
    /// The proof contains too few or too many sibling hashes.
    InvalidProofLength,
    /// The computed root differs from the expected root.
    RootMismatch,
}

/// Hash one record's logical content into its RR-001 v1 leaf hash.
pub fn hash_leaf(
    archive_id: &[u8; 32],
    sequence: u32,
    payload: &[u8],
) -> Result<[u8; 32], MerkleError> {
    let payload_len = u32::try_from(payload.len()).map_err(|_| MerkleError::PayloadTooLarge)?;
    if payload_len > 4_096 {
        return Err(MerkleError::PayloadTooLarge);
    }
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_LEAF);
    hasher.update(archive_id);
    hasher.update(sequence.to_be_bytes());
    hasher.update(payload_len.to_be_bytes());
    hasher.update(payload);
    Ok(hasher.finalize().into())
}

/// Hash an ordered pair of 32-byte child hashes.
pub fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_NODE);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// Reduce leaf hashes in place and return the single Merkle root.
///
/// The caller supplies scratch storage. Its first element is replaced by
/// the root. Odd-width levels duplicate their final hash.
pub fn root_in_place(hashes: &mut [[u8; 32]]) -> Result<[u8; 32], MerkleError> {
    if hashes.is_empty() {
        return Err(MerkleError::EmptyTree);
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
            hashes[parent] = hash_node(&left, &right);
        }
        width = next_width;
    }
    Ok(hashes[0])
}


/// Fixed-memory streaming Merkle accumulator.
///
/// The frontier stores at most one subtree root per level. It uses O(log N)
/// fixed storage and reproduces the v1 odd-level duplicate rule at finalize.
pub struct MerkleAccumulator {
    frontier: [Option<[u8; 32]>; 64],
    leaf_count: u64,
}

impl MerkleAccumulator {
    /// Create an empty streaming Merkle accumulator.
    pub const fn new() -> Self {
        Self {
            frontier: [None; 64],
            leaf_count: 0,
        }
    }

    /// Return the number of leaves accepted so far.
    pub const fn leaf_count(&self) -> u64 {
        self.leaf_count
    }

    /// Add one leaf hash to the streaming tree.
    pub fn push(&mut self, leaf: [u8; 32]) -> Result<(), MerkleError> {
        if self.leaf_count == u64::MAX {
            return Err(MerkleError::TooManyLeaves);
        }
        let mut node = leaf;
        let mut level = 0usize;
        loop {
            if level >= self.frontier.len() {
                return Err(MerkleError::TooManyLeaves);
            }
            if let Some(left) = self.frontier[level].take() {
                node = hash_node(&left, &node);
                level += 1;
            } else {
                self.frontier[level] = Some(node);
                break;
            }
        }
        self.leaf_count += 1;
        Ok(())
    }

    /// Finalize the current tree and return its root without allocating.
    pub fn root(&self) -> Result<[u8; 32], MerkleError> {
        if self.leaf_count == 0 {
            return Err(MerkleError::EmptyTree);
        }
        let mut accumulated: Option<[u8; 32]> = None;
        let mut accumulated_level = 0usize;
        for (level, entry) in self.frontier.iter().enumerate() {
            if let Some(left) = entry {
                if let Some(mut right) = accumulated {
                    while accumulated_level < level {
                        right = hash_node(&right, &right);
                        accumulated_level += 1;
                    }
                    accumulated = Some(hash_node(left, &right));
                    accumulated_level = level + 1;
                } else {
                    accumulated = Some(*left);
                    accumulated_level = level;
                }
            }
        }
        accumulated.ok_or(MerkleError::EmptyTree)
    }
}

impl Default for MerkleAccumulator {
    fn default() -> Self {
        Self::new()
    }
}

/// Verify a data-leaf inclusion proof against an expected root.
///
/// Direction and odd-node duplication are derived from the index and width;
/// duplicated odd nodes consume no proof sibling.
pub fn verify_inclusion(
    mut current: [u8; 32],
    mut leaf_index: u64,
    mut total_leaves: u64,
    siblings: &[[u8; 32]],
    expected_root: &[u8; 32],
) -> Result<(), MerkleError> {
    if total_leaves == 0 {
        return Err(MerkleError::EmptyTree);
    }
    if leaf_index >= total_leaves {
        return Err(MerkleError::IndexOutOfRange);
    }
    let mut proof_position = 0usize;
    while total_leaves > 1 {
        let unpaired_final = total_leaves % 2 == 1 && leaf_index == total_leaves - 1;
        if unpaired_final {
            current = hash_node(&current, &current);
        } else {
            let sibling = siblings
                .get(proof_position)
                .ok_or(MerkleError::InvalidProofLength)?;
            current = if leaf_index % 2 == 0 {
                hash_node(&current, sibling)
            } else {
                hash_node(sibling, &current)
            };
            proof_position += 1;
        }
        leaf_index /= 2;
        total_leaves = total_leaves.div_ceil(2);
    }
    if proof_position != siblings.len() {
        return Err(MerkleError::InvalidProofLength);
    }
    if &current != expected_root {
        return Err(MerkleError::RootMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{MerkleError, hash_leaf, root_in_place, verify_inclusion};

    const ARCHIVE: [u8; 32] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31,
    ];
    const ROOT: [u8; 32] = [
        0x2a, 0x25, 0x82, 0x4c, 0x0f, 0x71, 0xb7, 0x2f, 0x40, 0x3b, 0xc1, 0x03, 0x7d, 0x84, 0x33,
        0xa9, 0x72, 0x7f, 0x98, 0x63, 0xd5, 0x83, 0x9c, 0x05, 0x07, 0x97, 0xc8, 0x29, 0xaf, 0x96,
        0x41, 0xa8,
    ];
    const LEAVES: [[u8; 32]; 10] = [
        [
            0xa2, 0x94, 0xd5, 0xf0, 0x04, 0x45, 0x14, 0x16, 0x64, 0x4c, 0x88, 0x39, 0x11, 0x8d,
            0xba, 0xb7, 0x59, 0x6c, 0x98, 0x29, 0x9a, 0x8c, 0xd9, 0x16, 0x2c, 0x8f, 0x0e, 0x84,
            0x4d, 0x24, 0x96, 0x23,
        ],
        [
            0x1a, 0xda, 0xed, 0xd6, 0xde, 0xa8, 0xe2, 0x27, 0xf4, 0x70, 0xf3, 0xbd, 0x05, 0x4f,
            0x1a, 0x1e, 0x26, 0x5b, 0x1c, 0x8e, 0xa4, 0xa6, 0x5c, 0xda, 0xf3, 0xa2, 0xf3, 0xd2,
            0xdb, 0xb8, 0x45, 0x9c,
        ],
        [
            0x3c, 0xa0, 0x24, 0x0e, 0x56, 0xca, 0x29, 0x49, 0x5b, 0xd0, 0x1b, 0x1d, 0x4a, 0x8d,
            0x09, 0xb5, 0xa7, 0x0b, 0xfb, 0xdb, 0xe3, 0x5b, 0x61, 0x3e, 0x73, 0x85, 0xec, 0x0c,
            0xa1, 0x73, 0xff, 0xd2,
        ],
        [
            0xe4, 0x54, 0xf4, 0xea, 0x6f, 0x8b, 0x2c, 0xfa, 0x4d, 0x22, 0x3e, 0x38, 0x7a, 0x35,
            0xac, 0xde, 0xf9, 0xdc, 0x08, 0x45, 0xf0, 0x29, 0x8f, 0x13, 0xd5, 0xda, 0x6d, 0xea,
            0x99, 0x99, 0x75, 0xfe,
        ],
        [
            0x3e, 0xbf, 0xb3, 0x82, 0xa8, 0x9f, 0x7b, 0xb8, 0x05, 0x5c, 0xef, 0x48, 0xaa, 0x8f,
            0xfb, 0xb4, 0x09, 0x40, 0xa7, 0xa9, 0x4c, 0xcd, 0x94, 0x7b, 0x32, 0x11, 0x97, 0x2d,
            0x32, 0x69, 0xa7, 0x34,
        ],
        [
            0xd5, 0xc1, 0xbf, 0xef, 0xd3, 0xd9, 0x6b, 0xa1, 0x07, 0xc1, 0x1d, 0xd5, 0x5b, 0x87,
            0x82, 0x55, 0xe0, 0x4b, 0xbd, 0xf3, 0x1b, 0x1c, 0xc6, 0x6f, 0xfb, 0xbf, 0x9f, 0x92,
            0x74, 0x02, 0x12, 0x6f,
        ],
        [
            0x66, 0x01, 0x3b, 0xe0, 0x53, 0x1a, 0x07, 0x9f, 0xa6, 0xb4, 0x0e, 0x30, 0x62, 0x54,
            0x4a, 0x4d, 0x80, 0x91, 0x95, 0x5a, 0x43, 0x5b, 0xc2, 0xe5, 0x00, 0xea, 0x3b, 0xe9,
            0x7b, 0x91, 0x8f, 0x5f,
        ],
        [
            0x39, 0xd7, 0x44, 0x6e, 0x56, 0xa8, 0x54, 0x30, 0x91, 0xd9, 0x12, 0x03, 0xf1, 0xf6,
            0x84, 0xcb, 0x7d, 0x91, 0x7c, 0xae, 0x91, 0x03, 0xf4, 0x7f, 0x99, 0x36, 0x8b, 0x4c,
            0x06, 0x84, 0x03, 0x36,
        ],
        [
            0xd8, 0x9e, 0xdf, 0xba, 0x71, 0xa5, 0x70, 0xca, 0x89, 0x68, 0xe9, 0xbd, 0x30, 0xb4,
            0x3c, 0x53, 0xe9, 0x51, 0x91, 0x58, 0xd6, 0x8e, 0x3e, 0xb6, 0xa7, 0x66, 0x0b, 0x8a,
            0xd7, 0xdf, 0x90, 0x2b,
        ],
        [
            0x9b, 0x99, 0xca, 0x7f, 0x91, 0xb3, 0xd0, 0x2d, 0x59, 0x89, 0x46, 0xaa, 0x10, 0xcc,
            0x00, 0x62, 0x8e, 0x8a, 0x61, 0xdb, 0x3a, 0xe7, 0x90, 0x6b, 0x40, 0x5f, 0xef, 0x30,
            0x51, 0xee, 0xdf, 0xdc,
        ],
    ];

    #[test]
    fn streaming_accumulator_matches_in_place_roots_for_odd_and_even_sizes() {
        for count in 1..=31 {
            let mut leaves = [[0u8; 32]; 31];
            let mut accumulator = super::MerkleAccumulator::new();
            for (index, leaf) in leaves.iter_mut().take(count).enumerate() {
                *leaf = [index as u8; 32];
                accumulator.push(*leaf).unwrap();
            }
            assert_eq!(accumulator.leaf_count(), count as u64);
            assert_eq!(
                accumulator.root().unwrap(),
                root_in_place(&mut leaves[..count]).unwrap()
            );
        }
    }

    #[test]
    fn streaming_accumulator_rejects_count_overflow_and_empty_root() {
        let mut accumulator = super::MerkleAccumulator::new();
        assert_eq!(accumulator.root(), Err(MerkleError::EmptyTree));
        accumulator.leaf_count = u64::MAX;
        assert_eq!(
            accumulator.push([0u8; 32]),
            Err(MerkleError::TooManyLeaves)
        );
    }

    #[test]
    fn leaf_hash_matches_frozen_vector() {
        assert_eq!(
            hash_leaf(&ARCHIVE, 0, b"RR001-VECTOR-RECORD-00").unwrap(),
            LEAVES[0]
        );
    }

    #[test]
    fn ten_leaf_root_matches_frozen_vector() {
        let mut leaves = LEAVES;
        assert_eq!(root_in_place(&mut leaves).unwrap(), ROOT);
    }

    #[test]
    fn verifies_first_and_last_inclusion_proofs_with_odd_duplication() {
        let level_one = [
            super::hash_node(&LEAVES[0], &LEAVES[1]),
            super::hash_node(&LEAVES[2], &LEAVES[3]),
            super::hash_node(&LEAVES[4], &LEAVES[5]),
            super::hash_node(&LEAVES[6], &LEAVES[7]),
            super::hash_node(&LEAVES[8], &LEAVES[9]),
        ];
        let level_two = [
            super::hash_node(&level_one[0], &level_one[1]),
            super::hash_node(&level_one[2], &level_one[3]),
            super::hash_node(&level_one[4], &level_one[4]),
        ];
        let level_three = [
            super::hash_node(&level_two[0], &level_two[1]),
            super::hash_node(&level_two[2], &level_two[2]),
        ];
        let first_proof = [LEAVES[1], level_one[1], level_two[1], level_three[1]];
        verify_inclusion(LEAVES[0], 0, 10, &first_proof, &ROOT).unwrap();
        let last_proof = [LEAVES[8], level_three[0]];
        verify_inclusion(LEAVES[9], 9, 10, &last_proof, &ROOT).unwrap();
    }

    #[test]
    fn rejects_payload_over_capacity() {
        let payload = [0u8; 4097];
        assert_eq!(
            hash_leaf(&ARCHIVE, 0, &payload),
            Err(MerkleError::PayloadTooLarge)
        );
    }

    #[test]
    fn rejects_empty_tree_and_bad_indices() {
        assert_eq!(root_in_place(&mut []), Err(MerkleError::EmptyTree));
        assert_eq!(
            verify_inclusion(LEAVES[0], 0, 0, &[], &ROOT),
            Err(MerkleError::EmptyTree)
        );
        assert_eq!(
            verify_inclusion(LEAVES[0], 10, 10, &[], &ROOT),
            Err(MerkleError::IndexOutOfRange)
        );
    }

    #[test]
    fn rejects_missing_and_extra_proof_siblings() {
        assert_eq!(
            verify_inclusion(LEAVES[0], 0, 10, &[], &ROOT),
            Err(MerkleError::InvalidProofLength)
        );
        let extra = [[0u8; 32]; 5];
        assert_eq!(
            verify_inclusion(LEAVES[0], 0, 10, &extra, &ROOT),
            Err(MerkleError::InvalidProofLength)
        );
    }
}
