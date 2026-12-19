use rr001_core::{
    hash_archive_id, hash_leaf, verify_proof, CanonicalMetadata, Digest, DigestState, FormatError,
    MerkleError,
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

fn decode(hex_value: &str) -> [u8; 32] {
    let bytes = hex::decode(hex_value).expect("valid hex vector");
    let mut output = [0u8; 32];
    output.copy_from_slice(&bytes);
    output
}

#[test]
fn frozen_three_leaf_interoperability_vector() {
    let archive_id = [0u8; 32];
    let leaf0 = decode("5ca7570e1734f79653e5d1908648921a3448eab09489cc05e1674139fccabcac");
    let leaf1 = decode("29bbc18c68b4bbae9110efe8f9c0ed7cff88393d3446f9c09c460c0082b3ec3a");
    let leaf2 = decode("0a4c1a861040546b33e9eade4eed4d7284e35b095741cec450be12f3b5eddf0c");
    let node01 = decode("174fb5b94155304759b0ea10f1b0fe3005bfa074d4d43d8a56cf315318061293");
    let node22 = decode("ef4276e67478816c60b2bac968875cf8bed2f528946d7b5684d4bd82e31283fb");
    let root = decode("493e8dd99765a5afe54af39d3e2c2fc9ddbebb34e887f809c8ca9ef9e98ace2e");

    assert_eq!(
        hash_leaf::<Sha256Provider>(&archive_id, 0, b"HELLO").unwrap(),
        leaf0
    );
    assert_eq!(
        hash_leaf::<Sha256Provider>(&archive_id, 1, b"WORLD").unwrap(),
        leaf1
    );
    assert_eq!(
        hash_leaf::<Sha256Provider>(&archive_id, 2, b"PARITY").unwrap(),
        leaf2
    );

    // The third leaf is duplicated at the first level; it is not supplied
    // as a proof sibling. Its parent is then combined with node01.
    assert_eq!(
        rr001_core::hash_node::<Sha256Provider>(&leaf0, &leaf1),
        node01
    );
    assert_eq!(
        rr001_core::hash_node::<Sha256Provider>(&leaf2, &leaf2),
        node22
    );
    assert_eq!(
        rr001_core::hash_node::<Sha256Provider>(&node01, &node22),
        root
    );

    verify_proof::<Sha256Provider>(&archive_id, 0, 3, b"HELLO", &[leaf1, node22], &root).unwrap();
    verify_proof::<Sha256Provider>(&archive_id, 1, 3, b"WORLD", &[leaf0, node22], &root).unwrap();
    verify_proof::<Sha256Provider>(&archive_id, 2, 3, b"PARITY", &[node01], &root).unwrap();
}

#[test]
fn metadata_archive_id_is_deterministic_and_distinct_from_zero_id_vector() {
    let metadata = CanonicalMetadata {
        creator: b"Project Parity",
        timestamp: b"2026-12-19T00:00:00Z",
        title: b"RR-001 test archive",
        description: b"Metadata-derived Archive_ID test",
    };

    let first = hash_archive_id::<Sha256Provider>(&metadata).unwrap();
    let second = hash_archive_id::<Sha256Provider>(&metadata).unwrap();
    assert_eq!(first, second);
    assert_ne!(first, [0u8; 32]);

    let leaf = hash_leaf::<Sha256Provider>(&first, 0, b"HELLO").unwrap();
    assert_ne!(
        leaf,
        decode("5ca7570e1734f79653e5d1908648921a3448eab09489cc05e1674139fccabcac")
    );
}

#[test]
fn invalid_metadata_utf8_is_rejected() {
    let metadata = CanonicalMetadata {
        creator: &[0xff],
        timestamp: b"2026-12-19T00:00:00Z",
        title: b"title",
        description: b"description",
    };
    assert_eq!(
        hash_archive_id::<Sha256Provider>(&metadata),
        Err(FormatError::InvalidUtf8)
    );
}

#[test]
fn malformed_merkle_proofs_are_rejected() {
    let archive_id = [0u8; 32];
    let root = decode("493e8dd99765a5afe54af39d3e2c2fc9ddbebb34e887f809c8ca9ef9e98ace2e");
    let leaf1 = decode("29bbc18c68b4bbae9110efe8f9c0ed7cff88393d3446f9c09c460c0082b3ec3a");
    let node22 = decode("ef4276e67478816c60b2bac968875cf8bed2f528946d7b5684d4bd82e31283fb");

    assert_eq!(
        verify_proof::<Sha256Provider>(&archive_id, 0, 0, b"HELLO", &[], &root),
        Err(MerkleError::EmptyTree)
    );
    assert_eq!(
        verify_proof::<Sha256Provider>(&archive_id, 3, 3, b"NOPE", &[], &root),
        Err(MerkleError::IndexOutOfRange)
    );
    assert_eq!(
        verify_proof::<Sha256Provider>(&archive_id, 0, 3, b"HELLO", &[leaf1], &root),
        Err(MerkleError::InvalidProofLength)
    );
    assert_eq!(
        verify_proof::<Sha256Provider>(
            &archive_id,
            0,
            3,
            b"HELLO",
            &[leaf1, node22, node22],
            &root
        ),
        Err(MerkleError::InvalidProofLength)
    );
    assert_eq!(
        verify_proof::<Sha256Provider>(&archive_id, 0, 3, b"WRONG", &[leaf1, node22], &root),
        Err(MerkleError::RootMismatch)
    );
}
