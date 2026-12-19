use rr001_core::{
    hash_parity_shard, hash_stripe_commitment, hash_stripe_commitment_from_parity_hashes,
    verify_parity_shard, verify_stripe_commitment, CommitmentError, Digest, DigestState,
    FormatError, StripeDescriptor,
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

fn descriptor() -> StripeDescriptor {
    StripeDescriptor {
        archive_id: [0x5A; 32],
        stripe_index: 7,
        data_shards: 10,
        parity_shards: 4,
        shard_len: 16,
        original_data_bytes: 160,
    }
}

fn parity() -> [[u8; 16]; 4] {
    let mut shards = [[0u8; 16]; 4];
    for (index, shard) in shards.iter_mut().enumerate() {
        for (byte_index, byte) in shard.iter_mut().enumerate() {
            *byte = (index as u8)
                .wrapping_mul(31)
                .wrapping_add((byte_index as u8).wrapping_mul(11));
        }
    }
    shards
}

fn refs(shards: &[[u8; 16]; 4]) -> [&[u8]; 4] {
    [&shards[0], &shards[1], &shards[2], &shards[3]]
}

#[test]
fn stripe_commitment_is_deterministic() {
    let d = descriptor();
    let p = parity();
    let first = hash_stripe_commitment::<Sha256Provider>(&d, &refs(&p)).unwrap();
    let second = hash_stripe_commitment::<Sha256Provider>(&d, &refs(&p)).unwrap();
    assert_eq!(first, second);
    assert_eq!(
        hex::encode(first),
        "0d3a19f2320cede3fa6136210c04966f8910098c91f9db33da9d834d73a5faad"
    );
}

#[test]
fn stripe_commitment_binds_parity_bytes_and_order() {
    let d = descriptor();
    let p = parity();
    let original = hash_stripe_commitment::<Sha256Provider>(&d, &refs(&p)).unwrap();

    let mut changed = p;
    changed[1][3] ^= 0x80;
    assert_ne!(
        original,
        hash_stripe_commitment::<Sha256Provider>(&d, &refs(&changed)).unwrap()
    );

    let reordered = [&p[1][..], &p[0][..], &p[2][..], &p[3][..]];
    assert_ne!(
        original,
        hash_stripe_commitment::<Sha256Provider>(&d, &reordered).unwrap()
    );
}

#[test]
fn stripe_commitment_binds_descriptor_fields() {
    let p = parity();
    let original = hash_stripe_commitment::<Sha256Provider>(&descriptor(), &refs(&p)).unwrap();

    let mut changed = descriptor();
    changed.stripe_index += 1;
    assert_ne!(
        original,
        hash_stripe_commitment::<Sha256Provider>(&changed, &refs(&p)).unwrap()
    );

    let mut changed = descriptor();
    changed.original_data_bytes -= 1;
    assert_ne!(
        original,
        hash_stripe_commitment::<Sha256Provider>(&changed, &refs(&p)).unwrap()
    );
}

#[test]
fn stripe_commitment_rejects_wrong_parity_count_and_length() {
    let d = descriptor();
    let p = parity();
    assert_eq!(
        hash_stripe_commitment::<Sha256Provider>(&d, &refs(&p)[..3]),
        Err(FormatError::InvalidStripeParameters)
    );

    let short = [0u8; 15];
    let wrong_length = [&p[0][..], &p[1][..], &p[2][..], &short[..]];
    assert_eq!(
        hash_stripe_commitment::<Sha256Provider>(&d, &wrong_length),
        Err(FormatError::InvalidShardLength)
    );
}

#[test]
fn stripe_commitment_rejects_empty_or_oversized_stripes() {
    let p = parity();

    let mut invalid = descriptor();
    invalid.shard_len = 0;
    assert_eq!(
        hash_stripe_commitment::<Sha256Provider>(&invalid, &[&[], &[], &[], &[]]),
        Err(FormatError::InvalidStripeParameters)
    );

    let mut invalid = descriptor();
    invalid.original_data_bytes = 0;
    assert_eq!(
        hash_stripe_commitment::<Sha256Provider>(&invalid, &refs(&p)),
        Err(FormatError::InvalidStripeParameters)
    );

    let mut invalid = descriptor();
    invalid.original_data_bytes = 161;
    assert_eq!(
        hash_stripe_commitment::<Sha256Provider>(&invalid, &refs(&p)),
        Err(FormatError::InvalidStripeParameters)
    );
}

#[test]
fn trusted_commitment_verifier_accepts_matching_parity() {
    let d = descriptor();
    let p = parity();
    let expected = hash_stripe_commitment::<Sha256Provider>(&d, &refs(&p)).unwrap();

    assert_eq!(
        verify_stripe_commitment::<Sha256Provider>(&d, &refs(&p), &expected),
        Ok(())
    );
}

#[test]
fn trusted_commitment_verifier_rejects_changed_parity() {
    let d = descriptor();
    let p = parity();
    let expected = hash_stripe_commitment::<Sha256Provider>(&d, &refs(&p)).unwrap();

    let mut changed = p;
    changed[2][9] ^= 0x01;
    assert_eq!(
        verify_stripe_commitment::<Sha256Provider>(&d, &refs(&changed), &expected),
        Err(CommitmentError::Mismatch)
    );
}

#[test]
fn trusted_commitment_verifier_rejects_untrusted_expected_value() {
    let d = descriptor();
    let p = parity();
    let mut wrong_expected = [0u8; 32];
    wrong_expected[0] = 1;

    assert_eq!(
        verify_stripe_commitment::<Sha256Provider>(&d, &refs(&p), &wrong_expected),
        Err(CommitmentError::Mismatch)
    );
}

#[test]
fn trusted_commitment_verifier_preserves_format_errors() {
    let mut d = descriptor();
    d.shard_len = 15;
    d.original_data_bytes = 150;
    let p = parity();
    let expected = [0u8; 32];

    assert_eq!(
        verify_stripe_commitment::<Sha256Provider>(&d, &refs(&p), &expected),
        Err(CommitmentError::Format(FormatError::InvalidShardLength))
    );
}

#[test]
fn individual_parity_commitment_verifies_and_rejects_tampering() {
    let d = descriptor();
    let p = parity();
    let expected =
        hash_parity_shard::<Sha256Provider>(&d.archive_id, d.stripe_index, 2, &p[2]).unwrap();

    assert_eq!(
        verify_parity_shard::<Sha256Provider>(&d.archive_id, d.stripe_index, 2, &p[2], &expected),
        Ok(())
    );

    let mut changed = p[2];
    changed[0] ^= 0x40;
    assert_eq!(
        verify_parity_shard::<Sha256Provider>(
            &d.archive_id,
            d.stripe_index,
            2,
            &changed,
            &expected
        ),
        Err(CommitmentError::Mismatch)
    );
}

#[test]
fn individual_parity_commitment_binds_archive_stripe_and_position() {
    let d = descriptor();
    let p = parity();
    let expected =
        hash_parity_shard::<Sha256Provider>(&d.archive_id, d.stripe_index, 2, &p[2]).unwrap();

    assert_eq!(
        verify_parity_shard::<Sha256Provider>(
            &d.archive_id,
            d.stripe_index + 1,
            2,
            &p[2],
            &expected
        ),
        Err(CommitmentError::Mismatch)
    );
    assert_eq!(
        verify_parity_shard::<Sha256Provider>(&d.archive_id, d.stripe_index, 1, &p[2], &expected),
        Err(CommitmentError::Mismatch)
    );
}

#[test]
fn aggregate_from_individual_hashes_matches_aggregate_from_parity_bytes() {
    let descriptor = descriptor();
    let shards = parity();
    let individual: [[u8; 32]; 4] = std::array::from_fn(|index| {
        hash_parity_shard::<Sha256Provider>(
            &descriptor.archive_id,
            descriptor.stripe_index,
            index as u16,
            &shards[index],
        )
        .unwrap()
    });
    let from_bytes = hash_stripe_commitment::<Sha256Provider>(&descriptor, &refs(&shards)).unwrap();
    let from_hashes =
        hash_stripe_commitment_from_parity_hashes::<Sha256Provider>(&descriptor, &individual)
            .unwrap();
    assert_eq!(from_hashes, from_bytes);
}
