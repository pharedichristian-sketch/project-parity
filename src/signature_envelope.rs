//! Fixed-profile parser and encoder for the RR-001 detached COSE signature envelope.
//!
//! This module validates the exact deterministic CBOR structure and computes
//! the RFC 9679 public-key thumbprint. It does not perform ML-DSA signature
//! verification or establish key authorization.

use sha2::{Digest, Sha256};

/// Exact encoded length of the tagged RR-001 COSE_Sign1 envelope.
pub const SIGNATURE_ENVELOPE_LEN: usize = 3_408;
/// Exact encoded length of the protected CBOR header map.
pub const PROTECTED_HEADER_LEN: usize = 90;
/// Exact ML-DSA-65 public-key length in bytes.
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1_952;
/// Exact ML-DSA-65 signature length in bytes.
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3_309;
/// Exact ML-DSA-65 COSE key identifier length in bytes.
pub const KEY_ID_LEN: usize = 32;

const KEY_ID_START: usize = 62;
const KEY_ID_END: usize = KEY_ID_START + KEY_ID_LEN;
const SIGNATURE_START: usize = 99;
const CONTENT_TYPE: &[u8; 48] = b"application/vnd.project-parity.rr001-manifest-v1";

/// Structural error in an RR-001 detached signature envelope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignatureEnvelopeError {
    /// Encoded envelope length is not exactly 3,408 bytes.
    IncorrectLength,
    /// The outer CBOR tag, array or protected-byte-string header is invalid.
    InvalidOuterStructure,
    /// The protected map does not match the exact version 1 profile.
    InvalidProtectedHeader,
    /// The unprotected map is not empty.
    InvalidUnprotectedHeader,
    /// The payload is not detached (CBOR null).
    PayloadNotDetached,
    /// The signature byte-string header or length is invalid.
    InvalidSignatureLength,
}

/// A structurally valid RR-001 v1 detached signature envelope.
///
/// The key identifier and signature are borrowed directly from the encoded
/// envelope. This parser does not authenticate either value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ParsedSignatureEnvelope<'a> {
    protected_header: &'a [u8; PROTECTED_HEADER_LEN],
    key_id: &'a [u8; KEY_ID_LEN],
    signature: &'a [u8; ML_DSA_65_SIGNATURE_LEN],
}

impl<'a> ParsedSignatureEnvelope<'a> {
    /// Return the exact 90-byte deterministic protected-header encoding.
    pub fn protected_header(&self) -> &'a [u8; PROTECTED_HEADER_LEN] {
        self.protected_header
    }

    /// Return the 32-byte COSE Key Thumbprint carried in the protected header.
    pub fn key_id(&self) -> &'a [u8; KEY_ID_LEN] {
        self.key_id
    }

    /// Return the 3,309-byte ML-DSA-65 signature.
    pub fn signature(&self) -> &'a [u8; ML_DSA_65_SIGNATURE_LEN] {
        self.signature
    }
}

/// Compute the RFC 9679 SHA-256 COSE Key Thumbprint for an ML-DSA-65 public key.
///
/// The hashed deterministic CBOR COSE_Key contains only the required AKP
/// parameters: `1: 7` (kty), `3: -49` (alg), and `-1: public-key bstr`.
/// This function identifies the public key; it does not validate the ML-DSA
/// key encoding or establish signer identity or authorization.
pub fn cose_key_thumbprint(public_key: &[u8; ML_DSA_65_PUBLIC_KEY_LEN]) -> [u8; KEY_ID_LEN] {
    let mut hasher = Sha256::new();
    // Deterministic CBOR for { 1: 7, 3: -49, -1: h'<1952-byte public key>' }.
    hasher.update([0xA3, 0x01, 0x07, 0x03, 0x38, 0x30, 0x20, 0x59, 0x07, 0xA0]);
    hasher.update(public_key);
    let digest = hasher.finalize();
    let mut thumbprint = [0u8; KEY_ID_LEN];
    thumbprint.copy_from_slice(&digest);
    thumbprint
}

/// Encode one exact RR-001 v1 tagged COSE_Sign1 envelope.
///
/// The caller supplies the 32-byte COSE Key Thumbprint and 3,309-byte
/// ML-DSA-65 signature. The signed payload is detached and is supplied
/// separately to the cryptographic verification operation.
pub fn encode_signature_envelope(
    key_id: &[u8; KEY_ID_LEN],
    signature: &[u8; ML_DSA_65_SIGNATURE_LEN],
) -> [u8; SIGNATURE_ENVELOPE_LEN] {
    let mut encoded = [0u8; SIGNATURE_ENVELOPE_LEN];

    // Tag 18, array(4), bstr(90), then the deterministic protected map.
    encoded[0..11].copy_from_slice(&[
        0xD2, 0x84, 0x58, 0x5A, 0xA3, 0x01, 0x38, 0x30, 0x03, 0x78, 0x30,
    ]);
    encoded[11..59].copy_from_slice(CONTENT_TYPE);
    encoded[59..62].copy_from_slice(&[0x04, 0x58, 0x20]);
    encoded[KEY_ID_START..KEY_ID_END].copy_from_slice(key_id);

    // Empty unprotected map, detached payload (null), and bstr(3309).
    encoded[94..99].copy_from_slice(&[0xA0, 0xF6, 0x59, 0x0C, 0xED]);
    encoded[SIGNATURE_START..].copy_from_slice(signature);
    encoded
}

/// Parse the exact deterministic RR-001 v1 detached signature envelope.
///
/// This validates only the CBOR structure and fixed profile fields. The
/// returned signature still requires ML-DSA-65 verification against the
/// separately supplied manifest header and an independently trusted public
/// key.
pub fn parse_signature_envelope(
    encoded: &[u8],
) -> Result<ParsedSignatureEnvelope<'_>, SignatureEnvelopeError> {
    if encoded.len() != SIGNATURE_ENVELOPE_LEN {
        return Err(SignatureEnvelopeError::IncorrectLength);
    }

    if encoded[0..4] != [0xD2, 0x84, 0x58, 0x5A] {
        return Err(SignatureEnvelopeError::InvalidOuterStructure);
    }

    if encoded[4..11] != [0xA3, 0x01, 0x38, 0x30, 0x03, 0x78, 0x30]
        || encoded[11..59] != CONTENT_TYPE[..]
        || encoded[59..62] != [0x04, 0x58, 0x20]
    {
        return Err(SignatureEnvelopeError::InvalidProtectedHeader);
    }

    if encoded[94] != 0xA0 {
        return Err(SignatureEnvelopeError::InvalidUnprotectedHeader);
    }
    if encoded[95] != 0xF6 {
        return Err(SignatureEnvelopeError::PayloadNotDetached);
    }
    if encoded[96..99] != [0x59, 0x0C, 0xED] {
        return Err(SignatureEnvelopeError::InvalidSignatureLength);
    }

    let protected_header = encoded[4..94]
        .try_into()
        .map_err(|_| SignatureEnvelopeError::InvalidProtectedHeader)?;
    let key_id = encoded[KEY_ID_START..KEY_ID_END]
        .try_into()
        .map_err(|_| SignatureEnvelopeError::InvalidProtectedHeader)?;
    let signature = encoded[SIGNATURE_START..]
        .try_into()
        .map_err(|_| SignatureEnvelopeError::InvalidSignatureLength)?;

    Ok(ParsedSignatureEnvelope {
        protected_header,
        key_id,
        signature,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        KEY_ID_END, KEY_ID_START, ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SIGNATURE_LEN,
        SIGNATURE_ENVELOPE_LEN, SignatureEnvelopeError, cose_key_thumbprint,
        encode_signature_envelope, parse_signature_envelope,
    };

    fn fixture() -> ([u8; 32], [u8; ML_DSA_65_SIGNATURE_LEN]) {
        let mut key_id = [0u8; 32];
        for (index, byte) in key_id.iter_mut().enumerate() {
            *byte = index as u8;
        }
        let mut signature = [0u8; ML_DSA_65_SIGNATURE_LEN];
        for (index, byte) in signature.iter_mut().enumerate() {
            *byte = (index as u8).wrapping_mul(29).wrapping_add(7);
        }
        (key_id, signature)
    }

    #[test]
    fn cose_key_thumbprint_matches_independent_frozen_vectors() {
        let zero_key = [0u8; ML_DSA_65_PUBLIC_KEY_LEN];
        assert_eq!(
            cose_key_thumbprint(&zero_key),
            [
                0x74, 0x71, 0xce, 0xa5, 0xdc, 0x35, 0xbf, 0x9b, 0xcb, 0xda, 0xb3, 0x36, 0x17, 0x9f,
                0xb9, 0xf3, 0xe9, 0xe9, 0x2c, 0xb2, 0x70, 0xff, 0x97, 0xbd, 0xdc, 0xf6, 0xbd, 0x6d,
                0xdf, 0x79, 0xe9, 0x59,
            ]
        );

        let mut patterned_key = [0u8; ML_DSA_65_PUBLIC_KEY_LEN];
        for (index, byte) in patterned_key.iter_mut().enumerate() {
            *byte = (index as u8).wrapping_mul(17).wrapping_add(3);
        }
        assert_eq!(
            cose_key_thumbprint(&patterned_key),
            [
                0xe8, 0xf7, 0x4a, 0xdb, 0xc4, 0xa2, 0xd0, 0x90, 0xd6, 0x45, 0x20, 0xa1, 0xd2, 0x54,
                0xce, 0x3c, 0x8f, 0x7d, 0x59, 0x6b, 0xdf, 0x82, 0x31, 0xe7, 0xc0, 0xb8, 0x99, 0x7d,
                0x29, 0xf1, 0x5c, 0x11,
            ]
        );
    }

    #[test]
    fn exact_envelope_encodes_and_parses_without_copying_payload() {
        let (key_id, signature) = fixture();
        let encoded = encode_signature_envelope(&key_id, &signature);
        assert_eq!(encoded.len(), SIGNATURE_ENVELOPE_LEN);
        let parsed = parse_signature_envelope(&encoded).unwrap();
        assert_eq!(parsed.key_id(), &key_id);
        assert_eq!(parsed.signature(), &signature);
    }

    #[test]
    fn parser_rejects_wrong_envelope_lengths() {
        let (key_id, signature) = fixture();
        let encoded = encode_signature_envelope(&key_id, &signature);
        assert_eq!(
            parse_signature_envelope(&encoded[..encoded.len() - 1]),
            Err(SignatureEnvelopeError::IncorrectLength)
        );
        let mut extended = [0u8; SIGNATURE_ENVELOPE_LEN + 1];
        extended[..SIGNATURE_ENVELOPE_LEN].copy_from_slice(&encoded);
        assert_eq!(
            parse_signature_envelope(&extended),
            Err(SignatureEnvelopeError::IncorrectLength)
        );
    }

    #[test]
    fn parser_rejects_each_single_bit_mutation_of_structural_bytes() {
        let (key_id, signature) = fixture();
        let encoded = encode_signature_envelope(&key_id, &signature);

        for offset in 0..SIGNATURE_ENVELOPE_LEN {
            if (KEY_ID_START..KEY_ID_END).contains(&offset)
                || (99..SIGNATURE_ENVELOPE_LEN).contains(&offset)
            {
                continue;
            }
            for bit in 0..8 {
                let mut mutated = encoded;
                mutated[offset] ^= 1u8 << bit;
                assert!(
                    parse_signature_envelope(&mutated).is_err(),
                    "structural mutation accepted at byte {offset}, bit {bit}"
                );
            }
        }
    }

    #[test]
    fn parser_treats_key_id_and_signature_as_opaque_values() {
        let (key_id, signature) = fixture();
        let encoded = encode_signature_envelope(&key_id, &signature);
        let mut changed = encoded;
        changed[KEY_ID_START] ^= 1;
        changed[99] ^= 1;
        let parsed = parse_signature_envelope(&changed).unwrap();
        assert_ne!(parsed.key_id(), &key_id);
        assert_ne!(parsed.signature(), &signature);
    }
}
