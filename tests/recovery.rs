#![allow(clippy::needless_range_loop)]

use rr001_core::{encode_10_4, recover_10_4, RecoveryError, TOTAL_SHARDS};

fn fixture() -> [[u8; 32]; TOTAL_SHARDS] {
    let mut shards = [[0u8; 32]; TOTAL_SHARDS];
    for data in 0..10 {
        for byte in 0..32 {
            shards[data][byte] = (data as u8)
                .wrapping_mul(29)
                .wrapping_add((byte as u8).wrapping_mul(17))
                .wrapping_add(3);
        }
    }
    encode_10_4(&mut shards);
    shards
}

#[test]
fn every_erasure_pattern_up_to_four_recovers_exact_codeword() {
    let original = fixture();
    for mask in 0u16..(1u16 << TOTAL_SHARDS) {
        if mask.count_ones() > 4 {
            continue;
        }
        if mask == 0 {
            continue;
        }
        let mut damaged = original;
        let mut present = [true; TOTAL_SHARDS];
        for index in 0..TOTAL_SHARDS {
            if mask & (1 << index) != 0 {
                present[index] = false;
                damaged[index] = [0xCC; 32];
            }
        }
        recover_10_4(&mut damaged, present).unwrap();
        assert_eq!(damaged, original, "failed erasure mask {mask:#06x}");
    }
}

#[test]
fn five_erasures_are_rejected() {
    let mut shards = fixture();
    let mut present = [true; TOTAL_SHARDS];
    for index in 0..5 {
        present[index] = false;
    }
    assert_eq!(
        recover_10_4(&mut shards, present),
        Err(RecoveryError::TooManyErasures)
    );
}

#[test]
fn parity_only_and_mixed_data_parity_losses_recover() {
    let original = fixture();
    for erased in [
        [10usize, 11, 12, 13],
        [0usize, 3, 10, 13],
        [1usize, 5, 7, 12],
    ] {
        let mut damaged = original;
        let mut present = [true; TOTAL_SHARDS];
        for index in erased {
            present[index] = false;
            damaged[index] = [0x5A; 32];
        }
        recover_10_4(&mut damaged, present).unwrap();
        assert_eq!(damaged, original);
    }
}

#[test]
fn no_erasures_is_a_valid_noop_reconstruction() {
    let original = fixture();
    let mut actual = original;
    recover_10_4(&mut actual, [true; TOTAL_SHARDS]).unwrap();
    assert_eq!(actual, original);
}

#[test]
fn recomputed_crc_cannot_hide_inconsistent_surviving_shard() {
    let mut shards = fixture();
    shards[0][0] ^= 0x80;
    assert_eq!(
        recover_10_4(&mut shards, [true; TOTAL_SHARDS]),
        Err(RecoveryError::InconsistentShard)
    );
}

fn decode_hex(value: &str) -> [u8; 32] {
    let bytes = hex::decode(value).expect("valid hexadecimal vector");
    let mut output = [0u8; 32];
    output.copy_from_slice(&bytes);
    output
}

#[test]
fn rs_14_10_reference_encoding_vector() {
    let mut shards = [[0u8; 32]; TOTAL_SHARDS];
    for data in 0..10 {
        for byte in 0..32 {
            shards[data][byte] = (data as u8)
                .wrapping_mul(29)
                .wrapping_add((byte as u8).wrapping_mul(17))
                .wrapping_add(3);
        }
    }

    encode_10_4(&mut shards);

    let expected = [
        "49e105fb4002d549f9d1b8f426b8e98a7946f09fd2bab45ef089fd5ba37d8050",
        "be39330c7ce5420a179743e3c31c64a5e639bde462453bf7ddbe778ddf6de65f",
        "12287c78654cdb4a0d387ccc6667207e356d4e6bbb03b155271843078834d4bd",
        "1ae290dfc8cc7f09914234c223ae1ef5ec3a5ed57ff86d7e69cfd638c291e4f0",
    ];

    for parity in 0..4 {
        assert_eq!(shards[10 + parity], decode_hex(expected[parity]));
    }
}
