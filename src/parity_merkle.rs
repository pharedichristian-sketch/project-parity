use crate::{Digest, DigestState};

/// Domain separator for a leaf in the parity-commitment tree.
pub const DOMAIN_PARITY_TREE_LEAF: [u8; 16] = *b"PARITY_SLEAF_V1\0";
/// Domain separator for an internal node in the parity-commitment tree.
pub const DOMAIN_PARITY_TREE_NODE: [u8; 16] = *b"PARITY_SNODE_V1\0";

/// Errors returned by parity-commitment Merkle proof verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParityMerkleError {
    EmptyTree,
    IndexOutOfRange,
    InvalidProofLength,
    RootMismatch,
}

/// Hash a stripe commitment as a position-bound parity-tree leaf.
///
/// Encoding: DOMAIN_PARITY_TREE_LEAF (16) || stripe_index (u64 BE) ||
/// stripe_commitment (32).
pub fn hash_stripe_commitment_leaf<D: Digest>(
    stripe_index: u64,
    stripe_commitment: &[u8; 32],
) -> [u8; 32] {
    let mut state = D::new();
    state.update(&DOMAIN_PARITY_TREE_LEAF);
    state.update(&stripe_index.to_be_bytes());
    state.update(stripe_commitment);
    state.finalize()
}

/// Hash an internal parity-commitment tree node.
pub fn hash_parity_tree_node<D: Digest>(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut state = D::new();
    state.update(&DOMAIN_PARITY_TREE_NODE);
    state.update(left);
    state.update(right);
    state.finalize()
}

/// Verify a stripe commitment against the trusted parity-commitment root.
///
/// Leaves are ordered by stripe index, beginning at zero. Odd-width final
/// nodes are duplicated exactly as in RR-001-M01. Proofs contain sibling
/// hashes only; direction and self-duplication are derived from index/width.
pub fn verify_stripe_commitment_proof<D: Digest>(
    stripe_index: u64,
    total_stripes: u64,
    stripe_commitment: &[u8; 32],
    proof: &[[u8; 32]],
    expected_root: &[u8; 32],
) -> Result<(), ParityMerkleError> {
    if total_stripes == 0 {
        return Err(ParityMerkleError::EmptyTree);
    }
    if stripe_index >= total_stripes {
        return Err(ParityMerkleError::IndexOutOfRange);
    }

    let mut current =
        hash_stripe_commitment_leaf::<D>(stripe_index, stripe_commitment);
    let mut index = stripe_index;
    let mut width = total_stripes;
    let mut proof_pos = 0usize;

    while width > 1 {
        if index & 1 == 0 {
            if index + 1 < width {
                let sibling = proof
                    .get(proof_pos)
                    .ok_or(ParityMerkleError::InvalidProofLength)?;
                current = hash_parity_tree_node::<D>(&current, sibling);
                proof_pos += 1;
            } else {
                current = hash_parity_tree_node::<D>(&current, &current);
            }
        } else {
            let sibling = proof
                .get(proof_pos)
                .ok_or(ParityMerkleError::InvalidProofLength)?;
            current = hash_parity_tree_node::<D>(sibling, &current);
            proof_pos += 1;
        }
        index /= 2;
        width = width / 2 + width % 2;
    }

    if proof_pos != proof.len() {
        return Err(ParityMerkleError::InvalidProofLength);
    }
    if &current != expected_root {
        return Err(ParityMerkleError::RootMismatch);
    }
    Ok(())
}
