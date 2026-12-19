use rr001_core::{
    decode_manifest_header_v1, encode_manifest_header_v1, FormatError, ManifestHeaderV1,
    MANIFEST_HEADER_V1_LEN, PROFILE_RS_14_10_V1,
};

fn fixture() -> ManifestHeaderV1 {
    ManifestHeaderV1 {
        archive_id: [0x11; 32],
        total_leaves: 20,
        merkle_root: [0x22; 32],
        profile_id: PROFILE_RS_14_10_V1,
        data_shards: 10,
        parity_shards: 4,
        shard_len: 4096,
        stripe_count: 2,
        parity_commitment_root: [0x33; 32],
    }
}

#[test]
fn manifest_header_v1_round_trips_exactly() {
    let expected = fixture();
    let encoded = encode_manifest_header_v1(&expected).unwrap();
    assert_eq!(encoded.len(), MANIFEST_HEADER_V1_LEN);
    assert_eq!(&encoded[..16], b"PARITY_MAN_V1\0\0\0");
    assert_eq!(u16::from_be_bytes(encoded[48..50].try_into().unwrap()), 1);
    assert_eq!(decode_manifest_header_v1(&encoded), Ok(expected));
    assert_eq!(
        encode_manifest_header_v1(&decode_manifest_header_v1(&encoded).unwrap()).unwrap(),
        encoded
    );
}

#[test]
fn manifest_header_decoder_rejects_wrong_length_and_domain() {
    let encoded = encode_manifest_header_v1(&fixture()).unwrap();
    assert_eq!(
        decode_manifest_header_v1(&encoded[..encoded.len() - 1]),
        Err(FormatError::InvalidManifestHeader)
    );
    let mut trailing = encoded.to_vec();
    trailing.push(0);
    assert_eq!(
        decode_manifest_header_v1(&trailing),
        Err(FormatError::InvalidManifestHeader)
    );
    let mut wrong_domain = encoded;
    wrong_domain[0] ^= 1;
    assert_eq!(
        decode_manifest_header_v1(&wrong_domain),
        Err(FormatError::InvalidManifestHeader)
    );
}

#[test]
fn manifest_header_decoder_rejects_unknown_version_and_unsupported_profile() {
    let encoded = encode_manifest_header_v1(&fixture()).unwrap();
    let mut wrong_version = encoded;
    wrong_version[48..50].copy_from_slice(&2u16.to_be_bytes());
    assert_eq!(
        decode_manifest_header_v1(&wrong_version),
        Err(FormatError::InvalidManifestHeader)
    );

    let mut wrong_profile = encode_manifest_header_v1(&fixture()).unwrap();
    wrong_profile[90..92].copy_from_slice(&99u16.to_be_bytes());
    assert_eq!(
        decode_manifest_header_v1(&wrong_profile),
        Err(FormatError::InvalidManifestHeader)
    );
}

#[test]
fn manifest_header_encoder_rejects_inconsistent_archive_shape() {
    let mut header = fixture();
    header.stripe_count = 3;
    assert_eq!(
        encode_manifest_header_v1(&header),
        Err(FormatError::InvalidManifestHeader)
    );

    let mut header = fixture();
    header.total_leaves = 21;
    assert_eq!(
        encode_manifest_header_v1(&header),
        Err(FormatError::InvalidManifestHeader)
    );

    let mut header = fixture();
    header.shard_len = 0;
    assert_eq!(
        encode_manifest_header_v1(&header),
        Err(FormatError::InvalidManifestHeader)
    );
}
