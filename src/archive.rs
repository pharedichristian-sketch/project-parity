//! Bounded-memory archive-level verification orchestration.
//!
//! This first profile accepts complete RS(14,10) stripes only. Every stripe is
//! verified against the same trusted Archive_ID, leaf count and Merkle root,
//! and stripes must be supplied exactly once in ascending order.

use crate::{
    hash_stripe_commitment_from_parity_hashes, recover_verified_block_record_stripe_10_4,
    verify_stripe_commitment_proof, AuthenticatedStripeRecoveryReport, Digest, FormatError,
    ParityMerkleError, StripeDescriptor, VerifiedStripeContext, VerifiedStripeRecoveryError,
    DATA_SHARDS, PARITY_SHARDS, TOTAL_SHARDS,
};

/// Errors produced by archive-level verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveVerificationError {
    /// Empty archives are not represented by this initial profile.
    EmptyArchive,
    /// RR-001-M01 leaf indices are u32, so the archive cannot exceed 2^32 leaves.
    LeafCountExceedsSequenceSpace,
    /// The initial fixed-width stripe profile requires a multiple of ten leaves.
    PartialFinalStripeUnsupported,
    /// The caller supplied a stripe other than the next required stripe.
    UnexpectedStripe { expected: u64, actual: u64 },
    /// A stripe commitment is not included in the trusted parity root.
    ParityCommitmentProof(ParityMerkleError),
    /// The individual parity hashes do not match the proved stripe commitment.
    StripeCommitmentMismatch,
    /// The supplied shard dimensions cannot form a valid stripe descriptor.
    StripeCommitmentFormat(FormatError),
    /// A stripe failed parity, recovery, record or Merkle verification.
    Stripe(VerifiedStripeRecoveryError),
    /// finish() was called before all expected stripes were verified.
    IncompleteCoverage { expected: u64, verified: u64 },
}

impl From<VerifiedStripeRecoveryError> for ArchiveVerificationError {
    fn from(value: VerifiedStripeRecoveryError) -> Self {
        Self::Stripe(value)
    }
}

/// Summary emitted only after every archive stripe has been verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveVerificationReport {
    pub total_leaves: u64,
    pub verified_stripes: u64,
    pub recovered_data_records: u64,
    pub recovered_parity_shards: u64,
    pub rejected_parity_shards: u64,
}


/// Proof and commitment inputs for one archive stripe.
pub struct ArchiveStripeVerificationContext<'a> {
    pub stripe_index: u64,
    pub stripe_commitment: &'a [u8; 32],
    pub parity_tree_proof: &'a [[u8; 32]],
    pub expected_parity_commitments: &'a [[u8; 32]; PARITY_SHARDS],
    pub proofs: [&'a [[u8; 32]]; DATA_SHARDS],
}

/// Stateful, allocation-free coordinator for complete RS(14,10) archive stripes.
///
/// The caller must supply Archive_ID, Merkle root, leaf count and parity
/// commitments from a trusted manifest or authenticated channel. This type
/// enforces contiguous stripe order and complete coverage; it does not
/// authenticate the manifest itself or persist recovered shard bytes.
pub struct ArchiveVerificationSession<'a> {
    archive_id: &'a [u8; 32],
    merkle_root: &'a [u8; 32],
    parity_commitment_root: &'a [u8; 32],
    total_leaves: u64,
    expected_stripes: u64,
    next_stripe: u64,
    recovered_data_records: u64,
    recovered_parity_shards: u64,
    rejected_parity_shards: u64,
}

impl<'a> ArchiveVerificationSession<'a> {
    /// Start verification for an archive whose leaf count is a multiple of ten.
    pub fn new(
        archive_id: &'a [u8; 32],
        total_leaves: u64,
        merkle_root: &'a [u8; 32],
        parity_commitment_root: &'a [u8; 32],
    ) -> Result<Self, ArchiveVerificationError> {
        if total_leaves == 0 {
            return Err(ArchiveVerificationError::EmptyArchive);
        }
        if total_leaves > u64::from(u32::MAX) + 1 {
            return Err(ArchiveVerificationError::LeafCountExceedsSequenceSpace);
        }
        if !total_leaves.is_multiple_of(DATA_SHARDS as u64) {
            return Err(ArchiveVerificationError::PartialFinalStripeUnsupported);
        }

        Ok(Self {
            archive_id,
            merkle_root,
            parity_commitment_root,
            total_leaves,
            expected_stripes: total_leaves / DATA_SHARDS as u64,
            next_stripe: 0,
            recovered_data_records: 0,
            recovered_parity_shards: 0,
            rejected_parity_shards: 0,
        })
    }

    /// Authenticate and recover the next stripe, committing it only on success.
    ///
    /// Stripe indices are implicit in the session's required order. The
    /// The stripe commitment must prove inclusion in the trusted parity root;
    /// its per-shard commitments must then match the actual parity bytes.
    /// Each of the ten records must have a valid inclusion proof against the
    /// session's archive root.
    pub fn verify_next_stripe<const L: usize, D: Digest>(
        &mut self,
        shards: &mut [[u8; L]; TOTAL_SHARDS],
        present: [bool; TOTAL_SHARDS],
        context: &ArchiveStripeVerificationContext<'_>,
    ) -> Result<AuthenticatedStripeRecoveryReport, ArchiveVerificationError> {
        if context.stripe_index != self.next_stripe {
            return Err(ArchiveVerificationError::UnexpectedStripe {
                expected: self.next_stripe,
                actual: context.stripe_index,
            });
        }

        verify_stripe_commitment_proof::<D>(
            self.next_stripe,
            self.expected_stripes,
            context.stripe_commitment,
            context.parity_tree_proof,
            self.parity_commitment_root,
        )
        .map_err(ArchiveVerificationError::ParityCommitmentProof)?;

        let shard_len = u32::try_from(L).map_err(|_| {
            ArchiveVerificationError::StripeCommitmentFormat(FormatError::InvalidShardLength)
        })?;
        let original_data_bytes = u64::try_from(L)
            .ok()
            .and_then(|length| length.checked_mul(DATA_SHARDS as u64))
            .ok_or(ArchiveVerificationError::StripeCommitmentFormat(
                FormatError::InvalidStripeParameters,
            ))?;
        let descriptor = StripeDescriptor {
            archive_id: *self.archive_id,
            stripe_index: self.next_stripe,
            data_shards: DATA_SHARDS as u16,
            parity_shards: PARITY_SHARDS as u16,
            shard_len,
            original_data_bytes,
        };
        let calculated_commitment = hash_stripe_commitment_from_parity_hashes::<D>(
            &descriptor,
            context.expected_parity_commitments,
        )
        .map_err(ArchiveVerificationError::StripeCommitmentFormat)?;
        if &calculated_commitment != context.stripe_commitment {
            return Err(ArchiveVerificationError::StripeCommitmentMismatch);
        }

        let first_sequence = self
            .next_stripe
            .checked_mul(DATA_SHARDS as u64)
            .and_then(|value| u32::try_from(value).ok())
            .ok_or(ArchiveVerificationError::LeafCountExceedsSequenceSpace)?;

        let context = VerifiedStripeContext {
            expected_archive_id: self.archive_id,
            first_sequence,
            stripe_index: self.next_stripe,
            expected_parity_commitments: context.expected_parity_commitments,
            total_leaves: self.total_leaves,
            expected_root: self.merkle_root,
            proofs: context.proofs,
        };

        let report = recover_verified_block_record_stripe_10_4::<L, D>(shards, present, &context)?;

        self.recovered_data_records += u64::from(report.recovery.recovered_data_records);
        self.recovered_parity_shards += u64::from(report.recovery.recovered_parity_shards);
        self.rejected_parity_shards += u64::from(report.rejected_parity_shards);
        self.next_stripe += 1;
        Ok(report)
    }

    /// Finish only when every expected stripe has been verified exactly once.
    pub fn finish(self) -> Result<ArchiveVerificationReport, ArchiveVerificationError> {
        if self.next_stripe != self.expected_stripes {
            return Err(ArchiveVerificationError::IncompleteCoverage {
                expected: self.expected_stripes,
                verified: self.next_stripe,
            });
        }

        Ok(ArchiveVerificationReport {
            total_leaves: self.total_leaves,
            verified_stripes: self.next_stripe,
            recovered_data_records: self.recovered_data_records,
            recovered_parity_shards: self.recovered_parity_shards,
            rejected_parity_shards: self.rejected_parity_shards,
        })
    }
}
