//! RR-001 v1 systematic Reed–Solomon RS(14,10) parity encoding.
//!
//! Arithmetic is over GF(256) with primitive polynomial 0x11D. The
//! systematic generator uses the normative Cauchy parity coefficients.

use crate::RECORD_LEN;

/// Number of data shards in one RR-001 v1 stripe.
pub const DATA_SHARDS: usize = 10;
/// Number of parity shards in one RR-001 v1 stripe.
pub const PARITY_SHARDS: usize = 4;

/// Invalid index supplied when requesting a generator coefficient.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReedSolomonError {
    /// Parity row must be in the range 0 through 3.
    InvalidParityIndex,
    /// Data column must be in the range 0 through 9.
    InvalidDataIndex,
    /// Fewer than ten distinct shards were supplied.
    NotEnoughShards,
    /// The selected generator submatrix was singular.
    SingularMatrix,
    /// A surviving shard disagrees with the reconstructed stripe.
    InconsistentShard,
}

/// Multiply two elements in GF(256), using the polynomial 0x11D.
fn gf_mul(mut left: u8, mut right: u8) -> u8 {
    let mut product = 0u8;
    for _ in 0..8 {
        if right & 1 != 0 {
            product ^= left;
        }
        let carry = left & 0x80;
        left <<= 1;
        if carry != 0 {
            left ^= 0x1D;
        }
        right >>= 1;
    }
    product
}

/// Raise a nonzero GF(256) element to an integer power.
fn gf_pow(mut value: u8, mut exponent: u16) -> u8 {
    let mut result = 1u8;
    while exponent != 0 {
        if exponent & 1 != 0 {
            result = gf_mul(result, value);
        }
        value = gf_mul(value, value);
        exponent >>= 1;
    }
    result
}

/// Return the multiplicative inverse of a nonzero field element.
fn gf_inverse(value: u8) -> u8 {
    debug_assert_ne!(value, 0);
    gf_pow(value, 254)
}

/// Return the normative Cauchy coefficient for one parity row and data column.
pub fn generator_coefficient(
    parity_index: usize,
    data_index: usize,
) -> Result<u8, ReedSolomonError> {
    if parity_index >= PARITY_SHARDS {
        return Err(ReedSolomonError::InvalidParityIndex);
    }
    if data_index >= DATA_SHARDS {
        return Err(ReedSolomonError::InvalidDataIndex);
    }
    Ok(gf_inverse(
        (data_index as u8) ^ (DATA_SHARDS as u8 + parity_index as u8),
    ))
}

/// Return one row of the systematic 14-by-10 generator matrix.
fn generator_row(shard_index: usize) -> [u8; DATA_SHARDS] {
    let mut row = [0u8; DATA_SHARDS];
    if shard_index < DATA_SHARDS {
        row[shard_index] = 1;
    } else {
        let parity_index = shard_index - DATA_SHARDS;
        for (data_index, coefficient) in row.iter_mut().enumerate() {
            *coefficient =
                gf_inverse((data_index as u8) ^ (DATA_SHARDS as u8 + parity_index as u8));
        }
    }
    row
}

/// Invert a 10-by-10 matrix over GF(256) using Gauss–Jordan elimination.
fn invert_matrix(
    matrix: [[u8; DATA_SHARDS]; DATA_SHARDS],
) -> Option<[[u8; DATA_SHARDS]; DATA_SHARDS]> {
    let mut augmented = [[0u8; DATA_SHARDS * 2]; DATA_SHARDS];
    for row in 0..DATA_SHARDS {
        augmented[row][..DATA_SHARDS].copy_from_slice(&matrix[row]);
        augmented[row][DATA_SHARDS + row] = 1;
    }
    for column in 0..DATA_SHARDS {
        let pivot = (column..DATA_SHARDS).find(|&row| augmented[row][column] != 0)?;
        augmented.swap(column, pivot);
        let scale = gf_inverse(augmented[column][column]);
        for value in &mut augmented[column] {
            *value = gf_mul(*value, scale);
        }
        for row in 0..DATA_SHARDS {
            if row == column {
                continue;
            }
            let factor = augmented[row][column];
            if factor != 0 {
                for index in 0..(DATA_SHARDS * 2) {
                    augmented[row][index] ^= gf_mul(factor, augmented[column][index]);
                }
            }
        }
    }
    let mut inverse = [[0u8; DATA_SHARDS]; DATA_SHARDS];
    for row in 0..DATA_SHARDS {
        inverse[row].copy_from_slice(&augmented[row][DATA_SHARDS..]);
    }
    Some(inverse)
}

/// Reconstruct ten data records from any ten or more available stripe shards.
///
/// Shard positions 0–9 are data and 10–13 are parity. Missing positions
/// are represented by None. On success, data_out contains all ten
/// reconstructed 4,140-byte records. Every supplied shard is checked
/// against the reconstructed stripe; disagreement returns InconsistentShard.
/// If exactly ten shards are supplied, corruption among those ten cannot be
/// detected by erasure coding alone. The archive Merkle root remains the
/// final integrity check.
pub fn decode_data(
    shards: &[Option<&[u8; RECORD_LEN]>; DATA_SHARDS + PARITY_SHARDS],
    data_out: &mut [[u8; RECORD_LEN]; DATA_SHARDS],
) -> Result<(), ReedSolomonError> {
    let mut selected = [0usize; DATA_SHARDS];
    let mut selected_count = 0usize;
    for (index, shard) in shards.iter().enumerate() {
        if shard.is_some() && selected_count < DATA_SHARDS {
            selected[selected_count] = index;
            selected_count += 1;
        }
    }
    if selected_count < DATA_SHARDS {
        return Err(ReedSolomonError::NotEnoughShards);
    }

    let mut matrix = [[0u8; DATA_SHARDS]; DATA_SHARDS];
    for (row_index, &shard_index) in selected.iter().enumerate() {
        matrix[row_index] = generator_row(shard_index);
    }
    let inverse = invert_matrix(matrix).ok_or(ReedSolomonError::SingularMatrix)?;

    for (data_index, output) in data_out.iter_mut().enumerate() {
        for (offset, output_byte) in output.iter_mut().enumerate() {
            let mut value = 0u8;
            for (row_index, &shard_index) in selected.iter().enumerate() {
                let shard = shards[shard_index].ok_or(ReedSolomonError::NotEnoughShards)?;
                value ^= gf_mul(inverse[data_index][row_index], shard[offset]);
            }
            *output_byte = value;
        }
    }

    for data_index in 0..DATA_SHARDS {
        if let Some(shard) = shards[data_index] {
            if &data_out[data_index] != shard {
                return Err(ReedSolomonError::InconsistentShard);
            }
        }
    }

    for parity_index in 0..PARITY_SHARDS {
        if let Some(shard) = shards[DATA_SHARDS + parity_index] {
            for offset in 0..RECORD_LEN {
                let mut expected = 0u8;
                for (data_index, data_shard) in data_out.iter().enumerate() {
                    let coefficient =
                        gf_inverse((data_index as u8) ^ (DATA_SHARDS as u8 + parity_index as u8));
                    expected ^= gf_mul(coefficient, data_shard[offset]);
                }
                if expected != shard[offset] {
                    return Err(ReedSolomonError::InconsistentShard);
                }
            }
        }
    }
    Ok(())
}
/// Add one data shard's weighted contribution to a parity output buffer.
///
/// The caller must zero the output buffer before the first contribution and
/// supply each data index exactly once. This supports sequential, bounded-memory
/// parity construction without retaining ten full data shards.
pub fn accumulate_parity_shard(
    parity_index: usize,
    data_index: usize,
    data: &[u8; RECORD_LEN],
    output: &mut [u8; RECORD_LEN],
) -> Result<(), ReedSolomonError> {
    if parity_index >= PARITY_SHARDS {
        return Err(ReedSolomonError::InvalidParityIndex);
    }
    if data_index >= DATA_SHARDS {
        return Err(ReedSolomonError::InvalidDataIndex);
    }
    accumulate_parity_shard_unchecked(parity_index, data_index, data, output);
    Ok(())
}

fn accumulate_parity_shard_unchecked(
    parity_index: usize,
    data_index: usize,
    data: &[u8; RECORD_LEN],
    output: &mut [u8; RECORD_LEN],
) {
    let coefficient =
        gf_inverse((data_index as u8) ^ (DATA_SHARDS as u8 + parity_index as u8));
    for (out_byte, &data_byte) in output.iter_mut().zip(data.iter()) {
        *out_byte ^= gf_mul(coefficient, data_byte);
    }
}

/// Encode one parity shard from ten complete data-record shards.
pub fn encode_parity_shard(
    data: &[&[u8; RECORD_LEN]; DATA_SHARDS],
    parity_index: usize,
    output: &mut [u8; RECORD_LEN],
) -> Result<(), ReedSolomonError> {
    if parity_index >= PARITY_SHARDS {
        return Err(ReedSolomonError::InvalidParityIndex);
    }
    encode_parity_shard_unchecked(data, parity_index, output);
    Ok(())
}

fn encode_parity_shard_unchecked(
    data: &[&[u8; RECORD_LEN]; DATA_SHARDS],
    parity_index: usize,
    output: &mut [u8; RECORD_LEN],
) {
    output.fill(0);
    for (data_index, shard) in data.iter().enumerate() {
        accumulate_parity_shard_unchecked(parity_index, data_index, shard, output);
    }
}

/// Fill four parity shards from ten complete serialized data records.
///
/// Each parity shard is exactly 4,140 bytes. The operation covers every byte
/// of each data record, including zero padding and the stored CRC-32C.
pub fn encode_parity(
    data: &[[u8; RECORD_LEN]; DATA_SHARDS],
    parity: &mut [[u8; RECORD_LEN]; PARITY_SHARDS],
) {
    let data_refs: [&[u8; RECORD_LEN]; DATA_SHARDS] = core::array::from_fn(|index| &data[index]);
    for (parity_index, output) in parity.iter_mut().enumerate() {
        encode_parity_shard_unchecked(&data_refs, parity_index, output);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DATA_SHARDS, PARITY_SHARDS, ReedSolomonError, decode_data, encode_parity,
        generator_coefficient, generator_row, invert_matrix,
    };
    use crate::RECORD_LEN;
    use crate::record::encode_record;
    use sha2::{Digest, Sha256};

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
    const EXPECTED_MATRIX: [[u8; 10]; 4] = [
        [0xdd, 0x98, 0xad, 0x9d, 0x5d, 0x96, 0x3d, 0xaa, 0x8e, 0xf4],
        [0x98, 0xdd, 0x9d, 0xad, 0x96, 0x5d, 0xaa, 0x3d, 0xf4, 0x8e],
        [0x3d, 0xaa, 0x5d, 0x96, 0xad, 0x9d, 0xdd, 0x98, 0x47, 0xa7],
        [0xaa, 0x3d, 0x96, 0x5d, 0x9d, 0xad, 0x98, 0xdd, 0xa7, 0x47],
    ];
    const EXPECTED_PARITY_HASHES: [[u8; 32]; 4] = [
        [
            0x46, 0xe5, 0x2a, 0xbc, 0x32, 0xef, 0x86, 0xf3, 0xad, 0x17, 0x84, 0x8b, 0xbf, 0x6d,
            0x37, 0x46, 0xf1, 0x86, 0xfd, 0x14, 0xfb, 0x9e, 0x66, 0x14, 0xd5, 0xc4, 0x49, 0xb2,
            0x29, 0xb5, 0xec, 0xbe,
        ],
        [
            0x5a, 0x66, 0x44, 0x3c, 0xaa, 0xf3, 0x3b, 0x13, 0xfa, 0x48, 0x31, 0x70, 0xd9, 0xbc,
            0x28, 0xcb, 0xe0, 0x5e, 0x02, 0x7a, 0xb7, 0xd1, 0x1b, 0xa5, 0x57, 0xdc, 0x1e, 0x3a,
            0x6d, 0xb2, 0x63, 0x92,
        ],
        [
            0xf0, 0xe0, 0x72, 0x3b, 0x49, 0xdd, 0x34, 0x80, 0x94, 0xa4, 0x59, 0x68, 0xb4, 0x13,
            0x5c, 0x1d, 0xda, 0xd0, 0x0c, 0xf0, 0x4e, 0x6c, 0x0f, 0x0a, 0x6c, 0x2e, 0x38, 0x54,
            0x69, 0xf9, 0x5f, 0x7c,
        ],
        [
            0xd5, 0xdd, 0x06, 0x01, 0xa4, 0xe6, 0xf5, 0x37, 0x65, 0x13, 0xe2, 0xf1, 0x32, 0x8a,
            0x63, 0x77, 0x1a, 0x1f, 0xb7, 0x40, 0x52, 0xf6, 0x8e, 0xf7, 0x81, 0x06, 0x5f, 0x14,
            0xa4, 0xad, 0x45, 0xfd,
        ],
    ];

    fn make_data() -> [[u8; RECORD_LEN]; DATA_SHARDS] {
        core::array::from_fn(|i| encode_record(&ARCHIVE, i as u32, PAYLOADS[i]).unwrap())
    }

    fn make_parity(data: &[[u8; RECORD_LEN]; DATA_SHARDS]) -> [[u8; RECORD_LEN]; PARITY_SHARDS] {
        let mut parity = [[0u8; RECORD_LEN]; PARITY_SHARDS];
        encode_parity(data, &mut parity);
        parity
    }

    #[test]
    fn every_erasure_pattern_up_to_four_has_an_invertible_decode_matrix() {
        let shard_count = DATA_SHARDS + PARITY_SHARDS;
        for erased_mask in 0u16..(1u16 << shard_count) {
            if erased_mask.count_ones() > PARITY_SHARDS as u32 {
                continue;
            }
            let mut matrix = [[0u8; DATA_SHARDS]; DATA_SHARDS];
            let mut row = 0usize;
            for shard_index in 0..shard_count {
                if erased_mask & (1u16 << shard_index) == 0 {
                    matrix[row] = generator_row(shard_index);
                    row += 1;
                    if row == DATA_SHARDS {
                        break;
                    }
                }
            }
            assert_eq!(row, DATA_SHARDS);
            assert!(invert_matrix(matrix).is_some(), "mask {erased_mask:#06x}");
        }
    }

    #[test]
    fn reconstructs_data_with_four_erasures() {
        let data = make_data();
        let parity = make_parity(&data);
        let mut shards: [Option<&[u8; RECORD_LEN]>; DATA_SHARDS + PARITY_SHARDS] =
            core::array::from_fn(|index| {
                if index < DATA_SHARDS {
                    Some(&data[index])
                } else {
                    Some(&parity[index - DATA_SHARDS])
                }
            });
        for erased in [1usize, 5, 10, 13] {
            shards[erased] = None;
        }

        let mut recovered = [[0u8; RECORD_LEN]; DATA_SHARDS];
        decode_data(&shards, &mut recovered).unwrap();
        assert_eq!(recovered, data);
    }

    #[test]
    fn rejects_fewer_than_ten_shards() {
        let shards: [Option<&[u8; RECORD_LEN]>; DATA_SHARDS + PARITY_SHARDS] =
            [None; DATA_SHARDS + PARITY_SHARDS];
        let mut recovered = [[0u8; RECORD_LEN]; DATA_SHARDS];
        assert_eq!(
            decode_data(&shards, &mut recovered),
            Err(ReedSolomonError::NotEnoughShards)
        );
    }

    #[test]
    fn rejects_inconsistent_surviving_parity() {
        let data = make_data();
        let mut parity = make_parity(&data);
        parity[0][0] ^= 1;
        let shards: [Option<&[u8; RECORD_LEN]>; DATA_SHARDS + PARITY_SHARDS] =
            core::array::from_fn(|index| {
                if index < DATA_SHARDS {
                    Some(&data[index])
                } else {
                    Some(&parity[index - DATA_SHARDS])
                }
            });

        let mut recovered = [[0u8; RECORD_LEN]; DATA_SHARDS];
        assert_eq!(
            decode_data(&shards, &mut recovered),
            Err(ReedSolomonError::InconsistentShard)
        );
    }

    #[test]
    fn cauchy_matrix_matches_frozen_vector() {
        for (p, row) in EXPECTED_MATRIX.iter().enumerate() {
            for (d, &expected) in row.iter().enumerate() {
                assert_eq!(generator_coefficient(p, d).unwrap(), expected);
            }
        }
    }

    #[test]
    fn rejects_out_of_range_matrix_indices() {
        assert_eq!(
            generator_coefficient(4, 0),
            Err(ReedSolomonError::InvalidParityIndex)
        );
        assert_eq!(
            generator_coefficient(0, 10),
            Err(ReedSolomonError::InvalidDataIndex)
        );
    }

    #[test]
    fn parity_shard_hashes_match_frozen_vector() {
        let data: [[u8; RECORD_LEN]; DATA_SHARDS] =
            core::array::from_fn(|i| encode_record(&ARCHIVE, i as u32, PAYLOADS[i]).unwrap());
        let mut parity = [[0u8; RECORD_LEN]; PARITY_SHARDS];
        encode_parity(&data, &mut parity);
        for (shard, expected_hash) in parity.iter().zip(EXPECTED_PARITY_HASHES.iter()) {
            let hash: [u8; 32] = Sha256::digest(shard).into();
            assert_eq!(&hash, expected_hash);
        }
    }
}
