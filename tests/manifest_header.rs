use rr001_core::{
    encode_manifest_header_v1, Digest, DigestState, FormatError, ManifestHeaderV1,
    MANIFEST_HEADER_V1_LEN, PROFILE_RS_14_10_V1,
};
use sha2::{Digest as Sha2Digest, Sha256};

struct Sha256Provider;
struct Sha256State(Sha256);

impl Digest for Sha256Provider {
    type State = Sha256State;

    fn new() -> Self::State {
        Sha256State(Sha256::new())
    }
}

impl DigestState for Sha256State {
    fn update(&mut self, bytes: &[u8]) {
        Sha2Digest::update(&mut self.0, bytes);
    }

    fn finalize(self) -> [u8; 32] {
        let digest = Sha2Digest::finalize(self.0);
        let mut output = [0u8; 32];
        output.copy_from_slice(&digest);
        output
    }
}

fn header() -> ManifestHeaderV1 {
    ManifestHeaderV1 {
        archive_id: [0x11; 32],
        total_leaves: 20,
        merkle_root: [0x22; 32],
        profile_id: PROFILE_RS_14_10_V1,
        data_shards: 10,
        parity_shards: 4,
        shard_len: 52,
        stripe_count: 2,
        parity_commitment_root: [0x33; 32],
    }
}

#[test]
fn manifest_header_has_fixed_canonical_length_and_reference_hash() {
    let encoded = encode_manifest_header_v1(&header()).unwrap();
    assert_eq!(encoded.len(), MANIFEST_HEADER_V1_LEN);
    assert_eq!(
        hex::encode(Sha256::digest(encoded)),
        "8babdf31a8f2a8a9b91957444a2b2c8db88d866f113d181f71c7408f2ce5d778"
    );
}

#[test]
fn manifest_header_encoding_is_deterministic() {
    let value = header();
    assert_eq!(
        encode_manifest_header_v1(&value).unwrap(),
        encode_manifest_header_v1(&value).unwrap()
    );
}

#[test]
fn manifest_header_rejects_unsupported_archive_shapes_and_profiles() {
    let mut invalid = header();
    invalid.total_leaves = 0;
    assert_eq!(
        encode_manifest_header_v1(&invalid),
        Err(FormatError::InvalidManifestHeader)
    );

    let mut invalid = header();
    invalid.total_leaves = 21;
    assert_eq!(
        encode_manifest_header_v1(&invalid),
        Err(FormatError::InvalidManifestHeader)
    );

    let mut invalid = header();
    invalid.stripe_count = 3;
    assert_eq!(
        encode_manifest_header_v1(&invalid),
        Err(FormatError::InvalidManifestHeader)
    );

    let mut invalid = header();
    invalid.data_shards = 100;
    invalid.parity_shards = 40;
    assert_eq!(
        encode_manifest_header_v1(&invalid),
        Err(FormatError::InvalidManifestHeader)
    );

    let mut invalid = header();
    invalid.shard_len = 0;
    assert_eq!(
        encode_manifest_header_v1(&invalid),
        Err(FormatError::InvalidManifestHeader)
    );

    let mut invalid = header();
    invalid.profile_id = 99;
    assert_eq!(
        encode_manifest_header_v1(&invalid),
        Err(FormatError::InvalidManifestHeader)
    );
}
