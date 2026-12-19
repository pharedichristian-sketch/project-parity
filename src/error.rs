/// Errors produced while constructing canonical RR-001-M01 encodings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatError {
    /// A variable-length field cannot be represented by the u32 length prefix.
    LengthOverflow,
    /// A metadata field is not valid UTF-8.
    InvalidUtf8,
    /// Stripe dimensions or parity count are invalid.
    InvalidStripeParameters,
    /// A parity shard length differs from the descriptor.
    InvalidShardLength,
    /// Fixed manifest header fields do not describe a supported v1 archive.
    InvalidManifestHeader,
}

/// Errors produced while verifying an RR-001-M01 Merkle proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MerkleError {
    /// A Merkle tree cannot contain zero leaves.
    EmptyTree,
    /// The requested leaf index is outside the tree.
    IndexOutOfRange,
    /// The proof has missing or unused sibling hashes.
    InvalidProofLength,
    /// The reconstructed root differs from the trusted expected root.
    RootMismatch,
    /// Canonical leaf encoding failed.
    Format(FormatError),
}

impl From<FormatError> for MerkleError {
    fn from(error: FormatError) -> Self {
        Self::Format(error)
    }
}

/// Errors produced while verifying a trusted parity-stripe commitment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitmentError {
    /// The stripe descriptor or supplied parity shards are malformed.
    Format(FormatError),
    /// The calculated commitment differs from the trusted expected value.
    Mismatch,
}

impl From<FormatError> for CommitmentError {
    fn from(error: FormatError) -> Self {
        Self::Format(error)
    }
}
