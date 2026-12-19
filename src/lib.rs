#![no_std]

//! RR-001-M01 canonical hashing and Merkle proof verification core.
//!
//! The core is no_std and delegates incremental SHA-256 to the caller.
//! A conforming RR-001-M01 implementation MUST use SHA-256.

pub mod archive;
pub mod crc32c;
pub mod error;
pub mod format;
pub mod merkle;
pub mod parity_merkle;
pub mod recovery;

pub use archive::{
    ArchiveStripeVerificationContext, ArchiveVerificationError, ArchiveVerificationReport,
    ArchiveVerificationSession,
};
pub use crc32c::{crc32c, validate_block_record, BlockRecordError, BlockRecordView};
pub use error::{CommitmentError, FormatError, MerkleError};
pub use format::{
    decode_manifest_header_v1, encode_manifest_header_v1, hash_archive_id, hash_leaf, hash_node,
    hash_parity_shard, hash_stripe_commitment, hash_stripe_commitment_from_parity_hashes,
    verify_parity_shard, verify_stripe_commitment, CanonicalMetadata, ManifestHeaderV1,
    StripeDescriptor, DOMAIN_LEAF, DOMAIN_MANIFEST, DOMAIN_META, DOMAIN_NODE, DOMAIN_PARITY,
    DOMAIN_STRIPE, MANIFEST_HEADER_V1_LEN, PROFILE_RS_14_10_V1,
};
pub use merkle::verify_proof;
pub use recovery::{
    encode_10_4, recover_10_4, recover_authenticated_block_record_stripe_10_4,
    recover_block_record_stripe_10_4, recover_verified_block_record_stripe_10_4,
    AuthenticatedStripeRecoveryReport, RecoveryError, StripeRecoveryError, StripeRecoveryReport,
    VerifiedStripeContext, VerifiedStripeRecoveryError, DATA_SHARDS, PARITY_SHARDS, TOTAL_SHARDS,
};

/// Incremental digest state used by the no_std core.
pub trait DigestState {
    fn update(&mut self, bytes: &[u8]);
    fn finalize(self) -> [u8; 32];
}

/// SHA-256 provider. Implementations must return SHA-256, not another digest.
pub trait Digest {
    type State: DigestState;
    fn new() -> Self::State;
}

pub use parity_merkle::{
    hash_parity_tree_node, hash_stripe_commitment_leaf, verify_stripe_commitment_proof,
    ParityMerkleError, DOMAIN_PARITY_TREE_LEAF, DOMAIN_PARITY_TREE_NODE,
};
