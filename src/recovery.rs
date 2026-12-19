//! Fixed-profile Reed-Solomon erasure coding reference implementation.
//!
//! Profile: RS(14,10) over GF(2^8), using the Cauchy systematic generator
//! [I; C], where C[p][d] = inverse(d XOR (10+p)). The 14 field elements used
//! as Cauchy coordinates are distinct. This is an MDS construction.
//!
//! This small profile is for correctness and interoperability testing. It is
//! not the production RS(140,100) implementation.

#![allow(clippy::needless_range_loop)]

use crate::{CommitmentError, Digest};

// Matrix operations intentionally use indexed loops to keep row/column
// coordinates explicit and auditable.
pub const DATA_SHARDS: usize = 10;
pub const PARITY_SHARDS: usize = 4;
pub const TOTAL_SHARDS: usize = DATA_SHARDS + PARITY_SHARDS;

const GENERATOR: u16 = 0x11D;

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut result = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            result ^= a;
        }
        let carry = a & 0x80;
        a <<= 1;
        if carry != 0 {
            a ^= (GENERATOR & 0xFF) as u8;
        }
        b >>= 1;
    }
    result
}

fn gf_pow(mut base: u8, mut exponent: u16) -> u8 {
    let mut result = 1u8;
    while exponent != 0 {
        if exponent & 1 != 0 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
        exponent >>= 1;
    }
    result
}

fn gf_inv(value: u8) -> Option<u8> {
    if value == 0 {
        None
    } else {
        Some(gf_pow(value, 254))
    }
}

fn coefficient(parity_index: usize, data_index: usize) -> u8 {
    gf_inv((data_index as u8) ^ ((DATA_SHARDS + parity_index) as u8))
        .expect("Cauchy coordinates are distinct")
}

fn invert_matrix(
    mut matrix: [[u8; DATA_SHARDS]; DATA_SHARDS],
) -> Option<[[u8; DATA_SHARDS]; DATA_SHARDS]> {
    let mut inverse = [[0u8; DATA_SHARDS]; DATA_SHARDS];
    for i in 0..DATA_SHARDS {
        inverse[i][i] = 1;
    }

    for column in 0..DATA_SHARDS {
        let pivot = (column..DATA_SHARDS).find(|&row| matrix[row][column] != 0)?;
        if pivot != column {
            matrix.swap(pivot, column);
            inverse.swap(pivot, column);
        }
        let scale = gf_inv(matrix[column][column])?;
        for j in 0..DATA_SHARDS {
            matrix[column][j] = gf_mul(matrix[column][j], scale);
            inverse[column][j] = gf_mul(inverse[column][j], scale);
        }
        for row in 0..DATA_SHARDS {
            if row == column {
                continue;
            }
            let factor = matrix[row][column];
            if factor != 0 {
                for j in 0..DATA_SHARDS {
                    matrix[row][j] ^= gf_mul(factor, matrix[column][j]);
                    inverse[row][j] ^= gf_mul(factor, inverse[column][j]);
                }
            }
        }
    }
    Some(inverse)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryError {
    TooManyErasures,
    SingularMatrix,
    InconsistentShard,
}

/// Encode ten data shards and four parity shards. All shards have equal length.
pub fn encode_10_4<const L: usize>(shards: &mut [[u8; L]; TOTAL_SHARDS]) {
    for parity in 0..PARITY_SHARDS {
        for byte_index in 0..L {
            let mut value = 0u8;
            for data in 0..DATA_SHARDS {
                value ^= gf_mul(coefficient(parity, data), shards[data][byte_index]);
            }
            shards[DATA_SHARDS + parity][byte_index] = value;
        }
    }
}

/// Recover up to four erased shard positions. Erased buffers are overwritten;
/// buffers marked present are not modified. All surviving shards are checked
/// against the reconstructed codeword before success is returned.
pub fn recover_10_4<const L: usize>(
    shards: &mut [[u8; L]; TOTAL_SHARDS],
    present: [bool; TOTAL_SHARDS],
) -> Result<(), RecoveryError> {
    let available = present.iter().filter(|&&v| v).count();
    if TOTAL_SHARDS - available > PARITY_SHARDS {
        return Err(RecoveryError::TooManyErasures);
    }

    let mut selected = [[0u8; DATA_SHARDS]; DATA_SHARDS];
    let mut selected_indices = [0usize; DATA_SHARDS];
    let mut count = 0usize;
    for index in 0..TOTAL_SHARDS {
        if present[index] && count < DATA_SHARDS {
            selected_indices[count] = index;
            if index < DATA_SHARDS {
                selected[count][index] = 1;
            } else {
                let parity = index - DATA_SHARDS;
                for data in 0..DATA_SHARDS {
                    selected[count][data] = coefficient(parity, data);
                }
            }
            count += 1;
        }
    }

    let inverse = invert_matrix(selected).ok_or(RecoveryError::SingularMatrix)?;
    let mut recovered_data = [[0u8; L]; DATA_SHARDS];
    for data in 0..DATA_SHARDS {
        for byte_index in 0..L {
            let mut value = 0u8;
            for row in 0..DATA_SHARDS {
                value ^= gf_mul(
                    inverse[data][row],
                    shards[selected_indices[row]][byte_index],
                );
            }
            recovered_data[data][byte_index] = value;
        }
    }

    // Validate every surviving shard against the candidate codeword. With
    // exactly ten survivors, this check cannot detect a malicious survivor:
    // those ten shards uniquely define a codeword. The trusted Merkle root
    // remains the required authenticity check.
    for index in 0..TOTAL_SHARDS {
        if !present[index] {
            continue;
        }
        for byte_index in 0..L {
            let expected = if index < DATA_SHARDS {
                recovered_data[index][byte_index]
            } else {
                let parity = index - DATA_SHARDS;
                let mut value = 0u8;
                for data in 0..DATA_SHARDS {
                    value ^= gf_mul(coefficient(parity, data), recovered_data[data][byte_index]);
                }
                value
            };
            if shards[index][byte_index] != expected {
                return Err(RecoveryError::InconsistentShard);
            }
        }
    }

    for data in 0..DATA_SHARDS {
        if !present[data] {
            shards[data] = recovered_data[data];
        }
    }
    for parity in 0..PARITY_SHARDS {
        let index = DATA_SHARDS + parity;
        if !present[index] {
            for byte_index in 0..L {
                let mut value = 0u8;
                for data in 0..DATA_SHARDS {
                    value ^= gf_mul(coefficient(parity, data), recovered_data[data][byte_index]);
                }
                shards[index][byte_index] = value;
            }
        }
    }
    Ok(())
}

/// Failure while triaging and recovering a stripe of physical data records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StripeRecoveryError {
    Recovery(RecoveryError),
    ArchiveIdMismatch,
    SequenceMismatch { data_index: usize },
    Commitment(CommitmentError),
}

impl From<RecoveryError> for StripeRecoveryError {
    fn from(value: RecoveryError) -> Self {
        Self::Recovery(value)
    }
}

/// Summary of a successful block-record stripe recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StripeRecoveryReport {
    /// Number of data records rejected by CRC or metadata triage and rebuilt.
    pub recovered_data_records: u8,
    /// Number of unavailable parity shards reconstructed.
    pub recovered_parity_shards: u8,
}

/// Triage, reconstruct, and revalidate one RS(14,10) stripe.
///
/// The first ten shards must contain complete, fixed-length physical block
/// records (Archive_ID || Sequence || Length || Payload || CRC-32C).
/// The final four shards are raw Reed-Solomon parity bytes, not block records.
/// All fourteen shard buffers must have the same length.
///
/// Data records that are absent, structurally invalid, CRC-invalid, bound to a
/// different archive, or carry an unexpected sequence are treated as erasures.
/// Parity availability is supplied by the caller; parity integrity must be
/// protected by a separately specified parity commitment or trusted storage
/// metadata. After reconstruction, all ten data records are validated again.
///
/// This function does not authenticate the recovered archive. The caller MUST
/// subsequently verify the reconstructed payloads against the trusted
/// RR-001 Merkle root.
pub fn recover_block_record_stripe_10_4<const L: usize>(
    shards: &mut [[u8; L]; TOTAL_SHARDS],
    present: [bool; TOTAL_SHARDS],
    expected_archive_id: &[u8; 32],
    first_sequence: u32,
) -> Result<StripeRecoveryReport, StripeRecoveryError> {
    let mut usable = present;
    let mut rejected_data = 0u8;
    let mut unavailable_parity = 0u8;

    for data_index in 0..DATA_SHARDS {
        if !present[data_index] {
            rejected_data += 1;
            continue;
        }

        let expected_sequence = first_sequence
            .checked_add(data_index as u32)
            .ok_or(StripeRecoveryError::SequenceMismatch { data_index })?;

        let valid = match crate::validate_block_record(&shards[data_index]) {
            Ok(record) => {
                record.archive_id == expected_archive_id && record.sequence == expected_sequence
            }
            Err(_) => false,
        };

        if !valid {
            usable[data_index] = false;
            rejected_data += 1;
        }
    }

    for parity_index in 0..PARITY_SHARDS {
        if !present[DATA_SHARDS + parity_index] {
            unavailable_parity += 1;
        }
    }

    recover_10_4(shards, usable)?;

    for data_index in 0..DATA_SHARDS {
        let record = crate::validate_block_record(&shards[data_index])
            .map_err(|_| StripeRecoveryError::Recovery(RecoveryError::InconsistentShard))?;
        if record.archive_id != expected_archive_id {
            return Err(StripeRecoveryError::ArchiveIdMismatch);
        }
        let expected_sequence = first_sequence
            .checked_add(data_index as u32)
            .ok_or(StripeRecoveryError::SequenceMismatch { data_index })?;
        if record.sequence != expected_sequence {
            return Err(StripeRecoveryError::SequenceMismatch { data_index });
        }
    }

    Ok(StripeRecoveryReport {
        recovered_data_records: rejected_data,
        recovered_parity_shards: unavailable_parity,
    })
}

/// Summary of authenticated stripe recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticatedStripeRecoveryReport {
    /// Ordinary block-record recovery results.
    pub recovery: StripeRecoveryReport,
    /// Present parity shards rejected by their trusted individual commitments.
    pub rejected_parity_shards: u8,
}

/// Authenticate available parity shards individually, then recover the stripe.
///
/// The expected commitments must come from a trusted manifest or equivalent
/// authenticated channel. A parity shard whose commitment mismatches is
/// downgraded to an erasure before Reed-Solomon decoding. Malformed commitment
/// inputs are returned as errors rather than silently treated as corruption.
///
/// The final recovered data still requires verification against the trusted
/// archive Merkle root; this function does not perform that archive-level check.
pub fn recover_authenticated_block_record_stripe_10_4<const L: usize, D: Digest>(
    shards: &mut [[u8; L]; TOTAL_SHARDS],
    present: [bool; TOTAL_SHARDS],
    expected_archive_id: &[u8; 32],
    first_sequence: u32,
    stripe_index: u64,
    expected_parity_commitments: &[[u8; 32]; PARITY_SHARDS],
) -> Result<AuthenticatedStripeRecoveryReport, StripeRecoveryError> {
    let mut authenticated = present;
    let mut rejected_parity_shards = 0u8;

    for parity_index in 0..PARITY_SHARDS {
        let shard_index = DATA_SHARDS + parity_index;
        if !present[shard_index] {
            continue;
        }

        match crate::verify_parity_shard::<D>(
            expected_archive_id,
            stripe_index,
            parity_index as u16,
            &shards[shard_index],
            &expected_parity_commitments[parity_index],
        ) {
            Ok(()) => {}
            Err(CommitmentError::Mismatch) => {
                authenticated[shard_index] = false;
                rejected_parity_shards += 1;
            }
            Err(error) => return Err(StripeRecoveryError::Commitment(error)),
        }
    }

    let recovery = recover_block_record_stripe_10_4(
        shards,
        authenticated,
        expected_archive_id,
        first_sequence,
    )?;

    Ok(AuthenticatedStripeRecoveryReport {
        recovery,
        rejected_parity_shards,
    })
}

/// Failure while recovering a stripe and authenticating every data record
/// against the archive's trusted Merkle root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifiedStripeRecoveryError {
    Stripe(StripeRecoveryError),
    Merkle(crate::MerkleError),
}

impl From<StripeRecoveryError> for VerifiedStripeRecoveryError {
    fn from(value: StripeRecoveryError) -> Self {
        Self::Stripe(value)
    }
}

impl From<crate::MerkleError> for VerifiedStripeRecoveryError {
    fn from(value: crate::MerkleError) -> Self {
        Self::Merkle(value)
    }
}

/// Recover a stripe and verify all ten data records against a trusted archive
/// Merkle root before committing the recovered bytes to the caller's buffer.
///
/// `proofs[i]` is the Merkle sibling path for global leaf index
/// `first_sequence + i`. The proof paths and expected root MUST be obtained
/// from a trusted manifest or authenticated source. The block payload—not the
/// physical record header or CRC—is the RR-001-M01 Merkle leaf payload.
///
/// Recovery is transactional: if parity authentication, reconstruction,
/// record validation, or any Merkle proof fails, `shards` is left unchanged.
/// A successful return means all ten data records are individually bound to
/// `expected_root`; callers must still verify that the supplied proof set
/// covers the intended archive/stripe sequence range.
pub struct VerifiedStripeContext<'a> {
    pub expected_archive_id: &'a [u8; 32],
    pub first_sequence: u32,
    pub stripe_index: u64,
    pub expected_parity_commitments: &'a [[u8; 32]; PARITY_SHARDS],
    pub total_leaves: u64,
    pub expected_root: &'a [u8; 32],
    pub proofs: [&'a [[u8; 32]]; DATA_SHARDS],
}

/// Recover a stripe and verify all ten data records against a trusted root.
pub fn recover_verified_block_record_stripe_10_4<const L: usize, D: Digest>(
    shards: &mut [[u8; L]; TOTAL_SHARDS],
    present: [bool; TOTAL_SHARDS],
    context: &VerifiedStripeContext<'_>,
) -> Result<AuthenticatedStripeRecoveryReport, VerifiedStripeRecoveryError> {
    let mut candidate = *shards;
    let report = recover_authenticated_block_record_stripe_10_4::<L, D>(
        &mut candidate,
        present,
        context.expected_archive_id,
        context.first_sequence,
        context.stripe_index,
        context.expected_parity_commitments,
    )?;

    for data_index in 0..DATA_SHARDS {
        let record = crate::validate_block_record(&candidate[data_index]).map_err(|_| {
            VerifiedStripeRecoveryError::Stripe(StripeRecoveryError::Recovery(
                RecoveryError::InconsistentShard,
            ))
        })?;
        let leaf_index = u64::from(record.sequence);
        crate::verify_proof::<D>(
            context.expected_archive_id,
            leaf_index,
            context.total_leaves,
            record.payload,
            context.proofs[data_index],
            context.expected_root,
        )?;
    }

    *shards = candidate;
    Ok(report)
}
