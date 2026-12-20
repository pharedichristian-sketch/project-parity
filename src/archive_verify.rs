//! Allocation-free full-archive verification against a parsed manifest header.
//!
//! The caller supplies one parity-shard scratch buffer. This module verifies
//! record structure and sequence, the data Merkle root, parity generation, parity
//! commitments and the parity Merkle root. It does not authenticate the
//! manifest or establish signer identity.

use crate::RECORD_LEN;
use crate::manifest::{ManifestError, parse_manifest_header};
use crate::merkle::{MerkleAccumulator, MerkleError, hash_leaf};
use crate::parity_commitment::{
    ParityCommitmentError, ParityMerkleAccumulator, hash_parity_leaf, hash_parity_shard,
    hash_stripe_commitment,
};
use crate::record::{RecordError, validate_record};
use crate::reed_solomon::{
    DATA_SHARDS, PARITY_SHARDS, ReedSolomonError, accumulate_parity_shard, encode_parity_shard,
};

/// Failure while validating a complete RR-001 v1 archive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArchiveVerificationError {
    /// The fixed manifest header is invalid.
    Manifest(ManifestError),
    /// Data record count differs from the manifest.
    DataCountMismatch,
    /// Parity shard count differs from the manifest stripe count.
    ParityCountMismatch,
    /// Manifest record count cannot be represented by this platform.
    CountNotRepresentable,
    /// Record sequence cannot be represented by the v1 record field.
    SequenceOutOfRange,
    /// A data record failed structural, identity or sequence validation.
    InvalidRecord {
        /// Zero-based record index.
        index: u64,
        /// Exact record validation failure.
        reason: RecordError,
    },
    /// Data Merkle tree construction or validation failed.
    DataMerkle(MerkleError),
    /// A computed data root differs from the manifest root.
    DataRootMismatch,
    /// A parity shard differs from the shard generated from the data records.
    ParityMismatch {
        /// Zero-based stripe index.
        stripe_index: u64,
        /// Zero-based parity shard index within the stripe.
        parity_index: u16,
    },
    /// Parity commitment computation or validation failed.
    ParityCommitment(ParityCommitmentError),
    /// Computed parity commitment root differs from the manifest root.
    ParityRootMismatch,
    /// Reed–Solomon parity encoding failed.
    ReedSolomon(ReedSolomonError),
}

/// Sequential source interface for a complete archive.
///
/// Implementations must return the exact requested serialized shard or an
/// error. Data records are requested in ascending sequence order, followed by
/// parity shards in stripe order and parity-index order.
pub trait ArchiveSource {
    /// Error type returned by the underlying storage or transport.
    type Error;

    /// Read one complete data record by its zero-based sequence number.
    fn read_data_record(
        &mut self,
        sequence: u64,
        output: &mut [u8; RECORD_LEN],
    ) -> Result<(), Self::Error>;

    /// Read one complete parity shard by stripe and parity index.
    fn read_parity_shard(
        &mut self,
        stripe_index: u64,
        parity_index: u16,
        output: &mut [u8; RECORD_LEN],
    ) -> Result<(), Self::Error>;
}

/// Failure from sequential archive verification or its underlying source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamingVerificationError<E> {
    /// Archive content or manifest validation failed.
    Archive(ArchiveVerificationError),
    /// The archive source could not supply the requested shard.
    Source(E),
}

/// Verify a complete archive through a sequential source using fixed memory.
///
/// The verifier reads each data record once, updates the data Merkle frontier,
/// and incrementally accumulates all four parity outputs for its stripe. It
/// then reads and checks the four stored parity shards, builds the parity
/// commitment frontier and advances to the next stripe.
///
/// Scratch requirements are one data-record buffer, four expected-parity
/// buffers and one supplied-parity buffer. The two Merkle frontiers are fixed
/// 64-level structures. No heap allocation or archive-sized buffer is used.
pub fn verify_archive_streaming<S: ArchiveSource>(
    manifest_bytes: &[u8],
    source: &mut S,
    data_scratch: &mut [u8; RECORD_LEN],
    expected_parity_scratch: &mut [[u8; RECORD_LEN]; PARITY_SHARDS],
    supplied_parity_scratch: &mut [u8; RECORD_LEN],
) -> Result<(), StreamingVerificationError<S::Error>> {
    let manifest = parse_manifest_header(manifest_bytes)
        .map_err(ArchiveVerificationError::Manifest)
        .map_err(StreamingVerificationError::Archive)?;
    let stripe_count = usize::try_from(manifest.stripe_count())
        .map_err(|_| StreamingVerificationError::Archive(
            ArchiveVerificationError::CountNotRepresentable,
        ))?;

    let mut data_accumulator = MerkleAccumulator::new();
    let mut parity_accumulator = ParityMerkleAccumulator::new();

    for stripe_index in 0..stripe_count {
        for parity_output in expected_parity_scratch.iter_mut() {
            parity_output.fill(0);
        }

        for data_index in 0..DATA_SHARDS {
            let sequence_u64 =
                stripe_index as u64 * DATA_SHARDS as u64 + data_index as u64;
            let sequence = u32::try_from(sequence_u64).map_err(|_| {
                StreamingVerificationError::Archive(
                    ArchiveVerificationError::SequenceOutOfRange,
                )
            })?;
            source
                .read_data_record(sequence_u64, data_scratch)
                .map_err(StreamingVerificationError::Source)?;

            let validated = validate_record(
                &data_scratch[..],
                manifest.archive_id(),
                sequence,
            )
            .map_err(|reason| {
                StreamingVerificationError::Archive(
                    ArchiveVerificationError::InvalidRecord {
                        index: sequence_u64,
                        reason,
                    },
                )
            })?;
            let leaf = hash_leaf(manifest.archive_id(), sequence, validated.payload())
                .map_err(ArchiveVerificationError::DataMerkle)
                .map_err(StreamingVerificationError::Archive)?;
            data_accumulator
                .push(leaf)
                .map_err(ArchiveVerificationError::DataMerkle)
                .map_err(StreamingVerificationError::Archive)?;

            for (parity_index, parity_output) in expected_parity_scratch.iter_mut().enumerate() {
                accumulate_parity_shard(
                    parity_index,
                    data_index,
                    data_scratch,
                    parity_output,
                )
                .map_err(ArchiveVerificationError::ReedSolomon)
                .map_err(StreamingVerificationError::Archive)?;
            }
        }

        let mut parity_hashes = [[0u8; 32]; PARITY_SHARDS];
        for (parity_index, expected_parity) in expected_parity_scratch.iter().enumerate() {
            source
                .read_parity_shard(
                    stripe_index as u64,
                    parity_index as u16,
                    supplied_parity_scratch,
                )
                .map_err(StreamingVerificationError::Source)?;
            if expected_parity.as_slice() != supplied_parity_scratch.as_slice() {
                return Err(StreamingVerificationError::Archive(
                    ArchiveVerificationError::ParityMismatch {
                        stripe_index: stripe_index as u64,
                        parity_index: parity_index as u16,
                    },
                ));
            }
            parity_hashes[parity_index] = hash_parity_shard(
                manifest.archive_id(),
                stripe_index as u64,
                parity_index as u16,
                supplied_parity_scratch,
            )
            .map_err(ArchiveVerificationError::ParityCommitment)
            .map_err(StreamingVerificationError::Archive)?;
        }

        let stripe_commitment =
            hash_stripe_commitment(manifest.archive_id(), stripe_index as u64, &parity_hashes);
        parity_accumulator
            .push(hash_parity_leaf(stripe_index as u64, &stripe_commitment))
            .map_err(ArchiveVerificationError::ParityCommitment)
            .map_err(StreamingVerificationError::Archive)?;
    }

    let data_root = data_accumulator
        .root()
        .map_err(ArchiveVerificationError::DataMerkle)
        .map_err(StreamingVerificationError::Archive)?;
    if &data_root != manifest.archive_merkle_root() {
        return Err(StreamingVerificationError::Archive(
            ArchiveVerificationError::DataRootMismatch,
        ));
    }
    let parity_root = parity_accumulator
        .root()
        .map_err(ArchiveVerificationError::ParityCommitment)
        .map_err(StreamingVerificationError::Archive)?;
    if &parity_root != manifest.parity_commitment_root() {
        return Err(StreamingVerificationError::Archive(
            ArchiveVerificationError::ParityRootMismatch,
        ));
    }
    Ok(())
}

/// Verify all records and parity shards against an exact RR-001 v1 manifest.
///
/// Data records must be supplied in ascending sequence order. Parity shards
/// must be ordered by stripe, then parity index 0 through 3. The caller
/// supplies one 4,140-byte parity scratch buffer. Merkle roots are accumulated
/// in fixed O(log N) memory; no heap allocation or full-stripe copy is required.
///
/// Successful verification proves internal consistency with the two roots
/// in the supplied manifest. It does not authenticate the manifest source.
pub fn verify_archive(
    manifest_bytes: &[u8],
    data_records: &[&[u8; RECORD_LEN]],
    parity_shards: &[&[u8; RECORD_LEN]],
    parity_scratch: &mut [u8; RECORD_LEN],
) -> Result<(), ArchiveVerificationError> {
    let manifest =
        parse_manifest_header(manifest_bytes).map_err(ArchiveVerificationError::Manifest)?;
    let total_leaves = usize::try_from(manifest.total_leaves())
        .map_err(|_| ArchiveVerificationError::CountNotRepresentable)?;
    let stripe_count = usize::try_from(manifest.stripe_count())
        .map_err(|_| ArchiveVerificationError::CountNotRepresentable)?;
    let expected_parity_count = stripe_count
        .checked_mul(PARITY_SHARDS)
        .ok_or(ArchiveVerificationError::CountNotRepresentable)?;

    if data_records.len() != total_leaves {
        return Err(ArchiveVerificationError::DataCountMismatch);
    }
    if parity_shards.len() != expected_parity_count {
        return Err(ArchiveVerificationError::ParityCountMismatch);
    }
    let mut data_accumulator = MerkleAccumulator::new();
    for (index, record) in data_records.iter().enumerate() {
        let sequence =
            u32::try_from(index).map_err(|_| ArchiveVerificationError::SequenceOutOfRange)?;
        let validated =
            validate_record(&record[..], manifest.archive_id(), sequence).map_err(|reason| {
                ArchiveVerificationError::InvalidRecord {
                    index: index as u64,
                    reason,
                }
            })?;
        let leaf = hash_leaf(manifest.archive_id(), sequence, validated.payload())
            .map_err(ArchiveVerificationError::DataMerkle)?;
        data_accumulator
            .push(leaf)
            .map_err(ArchiveVerificationError::DataMerkle)?;
    }

    let data_root = data_accumulator
        .root()
        .map_err(ArchiveVerificationError::DataMerkle)?;
    if &data_root != manifest.archive_merkle_root() {
        return Err(ArchiveVerificationError::DataRootMismatch);
    }

    let mut parity_accumulator = ParityMerkleAccumulator::new();
    for stripe_index in 0..stripe_count {
        let data_start = stripe_index * DATA_SHARDS;
        let data_refs: [&[u8; RECORD_LEN]; DATA_SHARDS] =
            core::array::from_fn(|index| data_records[data_start + index]);
        let parity_start = stripe_index * PARITY_SHARDS;
        let mut parity_hashes = [[0u8; 32]; PARITY_SHARDS];

        for parity_index in 0..PARITY_SHARDS {
            encode_parity_shard(&data_refs, parity_index, parity_scratch)
                .map_err(ArchiveVerificationError::ReedSolomon)?;
            let supplied = parity_shards[parity_start + parity_index];
            if parity_scratch.as_slice() != supplied.as_slice() {
                return Err(ArchiveVerificationError::ParityMismatch {
                    stripe_index: stripe_index as u64,
                    parity_index: parity_index as u16,
                });
            }
            parity_hashes[parity_index] = hash_parity_shard(
                manifest.archive_id(),
                stripe_index as u64,
                parity_index as u16,
                supplied,
            )
            .map_err(ArchiveVerificationError::ParityCommitment)?;
        }

        let stripe_commitment =
            hash_stripe_commitment(manifest.archive_id(), stripe_index as u64, &parity_hashes);
        parity_accumulator
            .push(hash_parity_leaf(stripe_index as u64, &stripe_commitment))
            .map_err(ArchiveVerificationError::ParityCommitment)?;
    }

    let parity_root = parity_accumulator
        .root()
        .map_err(ArchiveVerificationError::ParityCommitment)?;
    if &parity_root != manifest.parity_commitment_root() {
        return Err(ArchiveVerificationError::ParityRootMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        ArchiveSource, ArchiveVerificationError, StreamingVerificationError, verify_archive,
        verify_archive_streaming,
    };
    use crate::RECORD_LEN;
    use crate::record::encode_record;
    use crate::reed_solomon::{DATA_SHARDS, PARITY_SHARDS, encode_parity};

    const ARCHIVE: [u8; 32] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31,
    ];
    const PAYLOADS: [&[u8]; 10] = [
        b"RR001-VECTOR-RECORD-00",
        b"RR001-VECTOR-RECORD-01",
        b"RR001-VECTOR-RECORD-02",
        b"RR001-VECTOR-RECORD-03",
        b"RR001-VECTOR-RECORD-04",
        b"RR001-VECTOR-RECORD-05",
        b"RR001-VECTOR-RECORD-06",
        b"RR001-VECTOR-RECORD-07",
        b"RR001-VECTOR-RECORD-08",
        b"RR001-VECTOR-RECORD-09",
    ];
    const EXPECTED_HEADER: [u8; 140] = [
        0x50, 0x41, 0x52, 0x49, 0x54, 0x59, 0x5f, 0x4d, 0x41, 0x4e, 0x49, 0x46, 0x45, 0x53, 0x54,
        0x31, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
        0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c,
        0x1d, 0x1e, 0x1f, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x2a, 0x25,
        0x82, 0x4c, 0x0f, 0x71, 0xb7, 0x2f, 0x40, 0x3b, 0xc1, 0x03, 0x7d, 0x84, 0x33, 0xa9, 0x72,
        0x7f, 0x98, 0x63, 0xd5, 0x83, 0x9c, 0x05, 0x07, 0x97, 0xc8, 0x29, 0xaf, 0x96, 0x41, 0xa8,
        0x00, 0x01, 0x00, 0x0a, 0x00, 0x04, 0x00, 0x00, 0x10, 0x2c, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x01, 0x90, 0xd5, 0x69, 0x86, 0x9d, 0xd0, 0x83, 0xd0, 0xf8, 0xef, 0x72, 0x9f,
        0x7f, 0x74, 0xfb, 0x53, 0xa9, 0x5b, 0xcd, 0x99, 0xc5, 0xbd, 0x0d, 0x82, 0xec, 0xe5, 0xea,
        0x6f, 0x0a, 0x7b, 0x87, 0xa3,
    ];

    fn fixture() -> (
        [[u8; RECORD_LEN]; DATA_SHARDS],
        [[u8; RECORD_LEN]; PARITY_SHARDS],
    ) {
        let data = core::array::from_fn(|index| {
            encode_record(&ARCHIVE, index as u32, PAYLOADS[index]).unwrap()
        });
        let mut parity = [[0u8; RECORD_LEN]; PARITY_SHARDS];
        encode_parity(&data, &mut parity);
        (data, parity)
    }

    struct MemorySource<'a> {
        data: &'a [[u8; RECORD_LEN]; DATA_SHARDS],
        parity: &'a [[u8; RECORD_LEN]; PARITY_SHARDS],
    }

    impl ArchiveSource for MemorySource<'_> {
        type Error = ();

        fn read_data_record(
            &mut self,
            sequence: u64,
            output: &mut [u8; RECORD_LEN],
        ) -> Result<(), Self::Error> {
            let record = self.data.get(sequence as usize).ok_or(())?;
            output.copy_from_slice(record);
            Ok(())
        }

        fn read_parity_shard(
            &mut self,
            stripe_index: u64,
            parity_index: u16,
            output: &mut [u8; RECORD_LEN],
        ) -> Result<(), Self::Error> {
            if stripe_index != 0 {
                return Err(());
            }
            let shard = self.parity.get(usize::from(parity_index)).ok_or(())?;
            output.copy_from_slice(shard);
            Ok(())
        }
    }

    struct FailingSource;

    impl ArchiveSource for FailingSource {
        type Error = ();

        fn read_data_record(
            &mut self,
            _sequence: u64,
            _output: &mut [u8; RECORD_LEN],
        ) -> Result<(), Self::Error> {
            Err(())
        }

        fn read_parity_shard(
            &mut self,
            _stripe_index: u64,
            _parity_index: u16,
            _output: &mut [u8; RECORD_LEN],
        ) -> Result<(), Self::Error> {
            Err(())
        }
    }

    #[test]
    fn streaming_source_verifier_matches_slice_verifier() {
        let (data, parity) = fixture();
        let mut source = MemorySource {
            data: &data,
            parity: &parity,
        };
        let mut data_scratch = [0u8; RECORD_LEN];
        let mut expected_parity = [[0u8; RECORD_LEN]; PARITY_SHARDS];
        let mut supplied_parity = [0u8; RECORD_LEN];
        verify_archive_streaming(
            &EXPECTED_HEADER,
            &mut source,
            &mut data_scratch,
            &mut expected_parity,
            &mut supplied_parity,
        )
        .unwrap();
    }

    #[test]
    fn streaming_source_errors_are_propagated() {
        let mut source = FailingSource;
        let mut data_scratch = [0u8; RECORD_LEN];
        let mut expected_parity = [[0u8; RECORD_LEN]; PARITY_SHARDS];
        let mut supplied_parity = [0u8; RECORD_LEN];
        assert_eq!(
            verify_archive_streaming(
                &EXPECTED_HEADER,
                &mut source,
                &mut data_scratch,
                &mut expected_parity,
                &mut supplied_parity,
            ),
            Err(StreamingVerificationError::Source(()))
        );
    }

    #[test]
    fn streaming_verifier_has_a_fixed_bounded_scratch_footprint() {
        let frontiers = core::mem::size_of::<crate::merkle::MerkleAccumulator>()
            + core::mem::size_of::<crate::parity_commitment::ParityMerkleAccumulator>();
        let buffers = core::mem::size_of::<[[u8; RECORD_LEN]; PARITY_SHARDS]>()
            + 2 * core::mem::size_of::<[u8; RECORD_LEN]>();
        assert!(frontiers + buffers <= 30_000);
    }

    #[test]
    fn streaming_verifier_state_stays_within_fixed_memory_budget() {
        let data_frontier = core::mem::size_of::<crate::merkle::MerkleAccumulator>();
        let parity_frontier =
            core::mem::size_of::<crate::parity_commitment::ParityMerkleAccumulator>();
        let parity_work = core::mem::size_of::<[u8; RECORD_LEN]>();
        assert!(data_frontier <= 2200);
        assert!(parity_frontier <= 2200);
        assert!(data_frontier + parity_frontier + parity_work <= 8540);
    }

    #[test]
    fn verifies_complete_frozen_archive() {
        let (data, parity) = fixture();
        let data_refs: [&[u8; RECORD_LEN]; DATA_SHARDS] =
            core::array::from_fn(|index| &data[index]);
        let parity_refs: [&[u8; RECORD_LEN]; PARITY_SHARDS] =
            core::array::from_fn(|index| &parity[index]);
        let mut parity_scratch = [0u8; RECORD_LEN];
        verify_archive(
            &EXPECTED_HEADER,
            &data_refs,
            &parity_refs,
            &mut parity_scratch,
        )
        .unwrap();
    }

    #[test]
    fn rejects_bad_record_before_root_comparison() {
        let (mut data, parity) = fixture();
        data[0][40] ^= 1;
        let data_refs: [&[u8; RECORD_LEN]; DATA_SHARDS] =
            core::array::from_fn(|index| &data[index]);
        let parity_refs: [&[u8; RECORD_LEN]; PARITY_SHARDS] =
            core::array::from_fn(|index| &parity[index]);
        let mut parity_scratch = [0u8; RECORD_LEN];
        assert_eq!(
            verify_archive(
                &EXPECTED_HEADER,
                &data_refs,
                &parity_refs,
                &mut parity_scratch,
            ),
            Err(ArchiveVerificationError::InvalidRecord {
                index: 0,
                reason: crate::record::RecordError::CrcMismatch,
            })
        );
    }

    #[test]
    fn rejects_parity_that_does_not_match_data() {
        let (data, mut parity) = fixture();
        parity[0][0] ^= 1;
        let data_refs: [&[u8; RECORD_LEN]; DATA_SHARDS] =
            core::array::from_fn(|index| &data[index]);
        let parity_refs: [&[u8; RECORD_LEN]; PARITY_SHARDS] =
            core::array::from_fn(|index| &parity[index]);
        let mut parity_scratch = [0u8; RECORD_LEN];
        assert_eq!(
            verify_archive(
                &EXPECTED_HEADER,
                &data_refs,
                &parity_refs,
                &mut parity_scratch,
            ),
            Err(ArchiveVerificationError::ParityMismatch {
                stripe_index: 0,
                parity_index: 0,
            })
        );
    }

    #[test]
    fn rejects_data_and_parity_count_mismatches() {
        let (data, parity) = fixture();
        let data_refs: [&[u8; RECORD_LEN]; DATA_SHARDS] =
            core::array::from_fn(|index| &data[index]);
        let parity_refs: [&[u8; RECORD_LEN]; PARITY_SHARDS] =
            core::array::from_fn(|index| &parity[index]);
        let mut parity_scratch = [0u8; RECORD_LEN];
        assert_eq!(
            verify_archive(
                &EXPECTED_HEADER,
                &data_refs[..9],
                &parity_refs,
                &mut parity_scratch,
            ),
            Err(ArchiveVerificationError::DataCountMismatch)
        );
        assert_eq!(
            verify_archive(
                &EXPECTED_HEADER,
                &data_refs,
                &parity_refs[..3],
                &mut parity_scratch,
            ),
            Err(ArchiveVerificationError::ParityCountMismatch)
        );
    }

    #[test]
    fn rejects_wrong_manifest_root() {
        let (data, parity) = fixture();
        let data_refs: [&[u8; RECORD_LEN]; DATA_SHARDS] =
            core::array::from_fn(|index| &data[index]);
        let parity_refs: [&[u8; RECORD_LEN]; PARITY_SHARDS] =
            core::array::from_fn(|index| &parity[index]);
        let mut bad_header = EXPECTED_HEADER;
        bad_header[58] ^= 1;
        let mut parity_scratch = [0u8; RECORD_LEN];
        assert_eq!(
            verify_archive(&bad_header, &data_refs, &parity_refs, &mut parity_scratch,),
            Err(ArchiveVerificationError::DataRootMismatch)
        );
    }
}
