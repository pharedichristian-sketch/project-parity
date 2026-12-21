//! Fixed 140-byte RR-001 v1 manifest header parsing and encoding.
//!
//! The header is an integrity descriptor, not an authentication envelope.

/// Exact RR-001 v1 manifest domain.
pub const DOMAIN_MANIFEST: [u8; 16] = *b"PARITY_MANIFEST1";
/// Exact serialized v1 manifest header length.
pub const MANIFEST_HEADER_LEN: usize = 140;

/// Invalid or unsupported RR-001 manifest header data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManifestError {
    /// Header length is not exactly 140 bytes.
    IncorrectLength,
    /// Manifest domain separator does not match v1.
    DomainMismatch,
    /// Manifest version is not supported.
    UnsupportedVersion,
    /// Manifest profile identifier is not supported.
    UnsupportedProfile,
    /// Fixed RS profile parameters do not match v1.
    InvalidProfileParameters,
    /// Record count is zero or not divisible by ten.
    InvalidLeafCount,
    /// Stripe count does not equal total_leaves divided by ten.
    InvalidStripeCount,
}

/// A validated RR-001 v1 manifest header.
///
/// Fixed profile fields are not stored because they are constants in v1.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ManifestHeader {
    archive_id: [u8; 32],
    total_leaves: u64,
    archive_merkle_root: [u8; 32],
    parity_commitment_root: [u8; 32],
}

impl ManifestHeader {
    /// Create a valid v1 manifest header from its variable fields.
    pub fn new(
        archive_id: [u8; 32],
        total_leaves: u64,
        archive_merkle_root: [u8; 32],
        parity_commitment_root: [u8; 32],
    ) -> Result<Self, ManifestError> {
        if total_leaves == 0
            || !total_leaves.is_multiple_of(10)
            || total_leaves > (u32::MAX as u64) + 1
        {
            return Err(ManifestError::InvalidLeafCount);
        }
        Ok(Self {
            archive_id,
            total_leaves,
            archive_merkle_root,
            parity_commitment_root,
        })
    }

    /// Return the archive identifier.
    pub fn archive_id(&self) -> &[u8; 32] {
        &self.archive_id
    }

    /// Return the number of data records in the archive.
    pub fn total_leaves(&self) -> u64 {
        self.total_leaves
    }

    /// Return the data-record Merkle root.
    pub fn archive_merkle_root(&self) -> &[u8; 32] {
        &self.archive_merkle_root
    }

    /// Return the parity commitment tree root.
    pub fn parity_commitment_root(&self) -> &[u8; 32] {
        &self.parity_commitment_root
    }

    /// Return the number of complete RS(14,10) stripes.
    pub fn stripe_count(&self) -> u64 {
        self.total_leaves / 10
    }

    /// Serialize this validated header into its exact 140-byte v1 form.
    pub fn encode(&self) -> [u8; MANIFEST_HEADER_LEN] {
        let mut bytes = [0u8; MANIFEST_HEADER_LEN];
        bytes[..16].copy_from_slice(&DOMAIN_MANIFEST);
        bytes[16..48].copy_from_slice(&self.archive_id);
        bytes[48..50].copy_from_slice(&1u16.to_be_bytes());
        bytes[50..58].copy_from_slice(&self.total_leaves.to_be_bytes());
        bytes[58..90].copy_from_slice(&self.archive_merkle_root);
        bytes[90..92].copy_from_slice(&1u16.to_be_bytes());
        bytes[92..94].copy_from_slice(&10u16.to_be_bytes());
        bytes[94..96].copy_from_slice(&4u16.to_be_bytes());
        bytes[96..100].copy_from_slice(&4140u32.to_be_bytes());
        bytes[100..108].copy_from_slice(&self.stripe_count().to_be_bytes());
        bytes[108..140].copy_from_slice(&self.parity_commitment_root);
        bytes
    }
}

/// Parse and validate an exact RR-001 v1 manifest header.
pub fn parse_manifest_header(bytes: &[u8]) -> Result<ManifestHeader, ManifestError> {
    if bytes.len() != MANIFEST_HEADER_LEN {
        return Err(ManifestError::IncorrectLength);
    }
    if bytes[..16] != DOMAIN_MANIFEST {
        return Err(ManifestError::DomainMismatch);
    }

    let version = u16::from_be_bytes([bytes[48], bytes[49]]);
    if version != 1 {
        return Err(ManifestError::UnsupportedVersion);
    }
    let profile_id = u16::from_be_bytes([bytes[90], bytes[91]]);
    if profile_id != 1 {
        return Err(ManifestError::UnsupportedProfile);
    }

    let data_shards = u16::from_be_bytes([bytes[92], bytes[93]]);
    let parity_shards = u16::from_be_bytes([bytes[94], bytes[95]]);
    let shard_len = u32::from_be_bytes([bytes[96], bytes[97], bytes[98], bytes[99]]);
    if data_shards != 10 || parity_shards != 4 || shard_len != 4140 {
        return Err(ManifestError::InvalidProfileParameters);
    }

    let total_leaves = u64::from_be_bytes([
        bytes[50], bytes[51], bytes[52], bytes[53], bytes[54], bytes[55], bytes[56], bytes[57],
    ]);
    if total_leaves == 0 || !total_leaves.is_multiple_of(10) || total_leaves > (u32::MAX as u64) + 1
    {
        return Err(ManifestError::InvalidLeafCount);
    }
    let stripe_count = u64::from_be_bytes([
        bytes[100], bytes[101], bytes[102], bytes[103], bytes[104], bytes[105], bytes[106],
        bytes[107],
    ]);
    if stripe_count != total_leaves / 10 {
        return Err(ManifestError::InvalidStripeCount);
    }

    let mut archive_id = [0u8; 32];
    archive_id.copy_from_slice(&bytes[16..48]);
    let mut archive_merkle_root = [0u8; 32];
    archive_merkle_root.copy_from_slice(&bytes[58..90]);
    let mut parity_commitment_root = [0u8; 32];
    parity_commitment_root.copy_from_slice(&bytes[108..140]);

    Ok(ManifestHeader {
        archive_id,
        total_leaves,
        archive_merkle_root,
        parity_commitment_root,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        DOMAIN_MANIFEST, MANIFEST_HEADER_LEN, ManifestError, ManifestHeader, parse_manifest_header,
    };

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

    #[test]
    fn frozen_manifest_header_parses_and_round_trips() {
        let parsed = parse_manifest_header(&EXPECTED_HEADER).unwrap();
        assert_eq!(parsed.total_leaves(), 10);
        assert_eq!(parsed.stripe_count(), 1);
        assert_eq!(parsed.archive_id(), &EXPECTED_HEADER[16..48]);
        assert_eq!(parsed.encode(), EXPECTED_HEADER);
    }

    #[test]
    fn constructor_rejects_invalid_record_counts() {
        assert_eq!(
            ManifestHeader::new([0; 32], 0, [0; 32], [0; 32]),
            Err(ManifestError::InvalidLeafCount)
        );
        assert_eq!(
            ManifestHeader::new([0; 32], 11, [0; 32], [0; 32]),
            Err(ManifestError::InvalidLeafCount)
        );
    }

    #[test]
    fn parser_rejects_bad_length_domain_version_and_profile() {
        assert_eq!(
            parse_manifest_header(&EXPECTED_HEADER[..MANIFEST_HEADER_LEN - 1]),
            Err(ManifestError::IncorrectLength)
        );
        let mut bad = EXPECTED_HEADER;
        bad[0] ^= 1;
        assert_eq!(
            parse_manifest_header(&bad),
            Err(ManifestError::DomainMismatch)
        );
        let mut bad = EXPECTED_HEADER;
        bad[49] = 2;
        assert_eq!(
            parse_manifest_header(&bad),
            Err(ManifestError::UnsupportedVersion)
        );
        let mut bad = EXPECTED_HEADER;
        bad[91] = 2;
        assert_eq!(
            parse_manifest_header(&bad),
            Err(ManifestError::UnsupportedProfile)
        );
    }

    #[test]
    fn parser_rejects_invalid_profile_parameters_and_counts() {
        let mut bad = EXPECTED_HEADER;
        bad[93] = 9;
        assert_eq!(
            parse_manifest_header(&bad),
            Err(ManifestError::InvalidProfileParameters)
        );
        let mut bad = EXPECTED_HEADER;
        bad[57] = 0;
        bad[56] = 0;
        bad[55] = 0;
        bad[54] = 0;
        bad[53] = 0;
        bad[52] = 0;
        bad[51] = 0;
        bad[50] = 0;
        assert_eq!(
            parse_manifest_header(&bad),
            Err(ManifestError::InvalidLeafCount)
        );
        let mut bad = EXPECTED_HEADER;
        bad[107] = 2;
        assert_eq!(
            parse_manifest_header(&bad),
            Err(ManifestError::InvalidStripeCount)
        );
    }

    #[test]
    fn sequence_number_space_bounds_archive_size() {
        assert!(ManifestHeader::new([0; 32], 4_294_967_290, [0; 32], [0; 32]).is_ok());
        assert_eq!(
            ManifestHeader::new([0; 32], 4_294_967_300, [0; 32], [0; 32]),
            Err(ManifestError::InvalidLeafCount)
        );

        let mut oversized = EXPECTED_HEADER;
        oversized[50..58].copy_from_slice(&4_294_967_300u64.to_be_bytes());
        oversized[100..108].copy_from_slice(&429_496_730u64.to_be_bytes());
        assert_eq!(
            parse_manifest_header(&oversized),
            Err(ManifestError::InvalidLeafCount)
        );
    }

    #[test]
    fn parser_handles_every_single_bit_manifest_mutation_without_panicking() {
        for offset in 0..MANIFEST_HEADER_LEN {
            for bit in 0..8 {
                let mut mutated = EXPECTED_HEADER;
                mutated[offset] ^= 1u8 << bit;
                let _ = parse_manifest_header(&mutated);
            }
        }
    }

    #[test]
    fn manifest_domain_is_exactly_sixteen_bytes() {
        assert_eq!(&EXPECTED_HEADER[..16], &DOMAIN_MANIFEST);
    }
}
