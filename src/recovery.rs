//! Fixed-profile Reed-Solomon erasure coding reference implementation.
//!
//! Profile: RS(14,10) over GF(2^8), using the Cauchy systematic generator
//! [I; C], where C[p][d] = inverse(d XOR (10+p)). The 14 field elements used
//! as Cauchy coordinates are distinct. This is an MDS construction.
//!
//! This small profile is for correctness and interoperability testing. It is
//! not the production RS(140,100) implementation.

// Matrix operations intentionally use indexed loops to keep row/column
// coordinates explicit and auditable.
#![allow(clippy::needless_range_loop)]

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
