use rr001_core::{
    hash_parity_tree_node, hash_stripe_commitment_leaf, verify_stripe_commitment_proof, Digest,
    DigestState, ParityMerkleError,
};
use sha2::{Digest as Sha2Digest, Sha256};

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

fn commitments() -> [[u8; 32]; 5] {
    let mut values = [[0u8; 32]; 5];
    for (i, value) in values.iter_mut().enumerate() {
        value.fill((i as u8).wrapping_mul(37).wrapping_add(9));
    }
    values
}

fn levels() -> Vec<Vec<[u8; 32]>> {
    let commitments = commitments();
    let mut levels = vec![(0..commitments.len())
        .map(|i| hash_stripe_commitment_leaf::<Sha256Provider>(i as u64, &commitments[i]))
        .collect::<Vec<_>>()];

    while levels.last().unwrap().len() > 1 {
        let current = levels.last().unwrap();
        let mut next = Vec::new();
        for pair in current.chunks(2) {
            let right = pair.get(1).unwrap_or(&pair[0]);
            next.push(hash_parity_tree_node::<Sha256Provider>(&pair[0], right));
        }
        levels.push(next);
    }
    levels
}

fn proof_for(index: usize, levels: &[Vec<[u8; 32]>]) -> Vec<[u8; 32]> {
    let mut proof = Vec::new();
    let mut position = index;
    for level in levels.iter().take(levels.len() - 1) {
        let sibling = if position & 1 == 0 {
            position + 1
        } else {
            position - 1
        };
        if sibling < level.len() {
            proof.push(level[sibling]);
        }
        position /= 2;
    }
    proof
}

#[test]
fn parity_tree_verifies_every_stripe_in_odd_width_tree() {
    let values = commitments();
    let levels = levels();
    let root = levels.last().unwrap()[0];
    assert_eq!(
        hex::encode(root),
        "bc4052f021c03e6ea76e97596afa95a4d3f7b7b5ff3da5ec3af7fe11dae3bc99"
    );

    for index in 0..values.len() {
        let proof = proof_for(index, &levels);
        assert_eq!(
            verify_stripe_commitment_proof::<Sha256Provider>(
                index as u64,
                values.len() as u64,
                &values[index],
                &proof,
                &root,
            ),
            Ok(())
        );
    }
}

#[test]
fn parity_tree_binds_stripe_position_and_commitment() {
    let values = commitments();
    let levels = levels();
    let root = levels.last().unwrap()[0];
    let proof = proof_for(3, &levels);

    assert_eq!(
        verify_stripe_commitment_proof::<Sha256Provider>(
            2,
            values.len() as u64,
            &values[3],
            &proof,
            &root
        ),
        Err(ParityMerkleError::RootMismatch)
    );

    let mut changed = values[3];
    changed[0] ^= 0x80;
    assert_eq!(
        verify_stripe_commitment_proof::<Sha256Provider>(
            3,
            values.len() as u64,
            &changed,
            &proof,
            &root
        ),
        Err(ParityMerkleError::RootMismatch)
    );
}

#[test]
fn parity_tree_rejects_malformed_proofs_and_indices() {
    let values = commitments();
    let levels = levels();
    let root = levels.last().unwrap()[0];
    let proof = proof_for(4, &levels);

    assert_eq!(
        verify_stripe_commitment_proof::<Sha256Provider>(
            4, 0, &values[4], &proof, &root
        ),
        Err(ParityMerkleError::EmptyTree)
    );
    assert_eq!(
        verify_stripe_commitment_proof::<Sha256Provider>(
            5, 5, &values[4], &proof, &root
        ),
        Err(ParityMerkleError::IndexOutOfRange)
    );

    let mut missing = proof.clone();
    missing.pop();
    assert_eq!(
        verify_stripe_commitment_proof::<Sha256Provider>(
            4, 5, &values[4], &missing, &root
        ),
        Err(ParityMerkleError::InvalidProofLength)
    );

    let mut extra = proof;
    extra.push([0xAA; 32]);
    assert_eq!(
        verify_stripe_commitment_proof::<Sha256Provider>(
            4, 5, &values[4], &extra, &root
        ),
        Err(ParityMerkleError::InvalidProofLength)
    );
}
