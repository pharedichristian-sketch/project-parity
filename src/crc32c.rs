//! Allocation-free CRC-32C (Castagnoli).

/// Compute CRC-32C using the reflected Castagnoli polynomial.
///
/// Parameters follow RR-001 v1: initial register 0xFFFF_FFFF,
/// reflected polynomial 0x82F6_3B78, and final XOR 0xFFFF_FFFF.
pub fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::crc32c;

    #[test]
    fn standard_check_value() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    }

    #[test]
    fn empty_input_is_zero() {
        assert_eq!(crc32c(b""), 0);
    }
}
