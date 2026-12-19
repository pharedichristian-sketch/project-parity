use crate::{hash_leaf, hash_node, Digest, MerkleError};

/// Verify one leaf against a trusted root using its sibling-hash proof.
///
/// Sibling ordering and odd-width self-duplication are derived solely from
/// leaf_index and total_leaves. Proofs contain only sibling hashes; they do
/// not carry direction flags.
pub fn verify_proof<D: Digest>(
    archive_id: &[u8; 32],
    leaf_index: u64,
    total_leaves: u64,
    payload: &[u8],
    proof: &[[u8; 32]],
    expected_root: &[u8; 32],
) -> Result<(), MerkleError> {
    if total_leaves == 0 {
        return Err(MerkleError::EmptyTree);
    }
    if leaf_index >= total_leaves {
        return Err(MerkleError::IndexOutOfRange);
    }

    let mut current = hash_leaf::<D>(
        archive_id,
        u32::try_from(leaf_index).map_err(|_| MerkleError::IndexOutOfRange)?,
        payload,
    )?;
    let mut index = leaf_index;
    let mut width = total_leaves;
    let mut proof_pos = 0usize;

    while width > 1 {
        if index % 2 == 0 {
            if index + 1 < width {
                let sibling = proof
                    .get(proof_pos)
                    .ok_or(MerkleError::InvalidProofLength)?;
                current = hash_node::<D>(&current, sibling);
                proof_pos += 1;
            } else {
                // Odd-width final node is duplicated; no proof item is consumed.
                current = hash_node::<D>(&current, &current);
            }
        } else {
            let sibling = proof
                .get(proof_pos)
                .ok_or(MerkleError::InvalidProofLength)?;
            current = hash_node::<D>(sibling, &current);
            proof_pos += 1;
        }

        index /= 2;
        width = width / 2 + width % 2;
    }

    if proof_pos != proof.len() {
        return Err(MerkleError::InvalidProofLength);
    }
    if &current != expected_root {
        return Err(MerkleError::RootMismatch);
    }
    Ok(())
}
