#![no_std]

//! RR-001-M01 canonical hashing and Merkle proof verification core.
//!
//! The core is no_std and delegates SHA-256 to the caller through the
//! Digest trait. A conforming RR-001-M01 implementation MUST use SHA-256.

pub mod error;
pub mod format;
pub mod merkle;

pub use error::{FormatError, MerkleError};
pub use format::{hash_leaf, hash_node, CanonicalMetadata, DOMAIN_LEAF, DOMAIN_META, DOMAIN_NODE};
pub use merkle::verify_proof;

/// Minimal SHA-256 adapter required by the RR-001-M01 profile.
pub trait Digest {
    /// Return the SHA-256 digest of the supplied bytes.
    fn sha256(data: &[u8]) -> [u8; 32];
}
