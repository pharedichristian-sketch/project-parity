//! FIPS 204 ML-DSA-65 verification for the RR-001 detached COSE envelope.
//!
//! The implementation uses RustCrypto's no_std `ml-dsa` crate. That crate
//! explicitly reports that it has not been independently audited; this module
//! is a reference verification path, not a production security certification.

use ml_dsa::{KeyInit, MlDsa65, Signature, VerifyingKey};

use crate::manifest::{MANIFEST_HEADER_LEN, ManifestError, parse_manifest_header};
use crate::signature_envelope::{
    KEY_ID_LEN, ML_DSA_65_PUBLIC_KEY_LEN, ParsedSignatureEnvelope, SignatureEnvelopeError,
    cose_key_thumbprint, parse_signature_envelope,
};

const SIGNED_PAYLOAD_LEN: usize = 156;
const COSE_SIG_STRUCTURE_LEN: usize = 263;
const SIGNED_PAYLOAD_DOMAIN: &[u8; 16] = b"PARITY_SIGNED_M1";

/// Failure while verifying an RR-001 detached manifest signature.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManifestSignatureError {
    /// The supplied manifest header is not a valid RR-001 v1 header.
    ManifestHeader(ManifestError),
    /// The supplied COSE envelope is structurally invalid.
    Envelope(SignatureEnvelopeError),
    /// The supplied public key is not exactly 1,952 bytes.
    InvalidPublicKeyLength,
    /// The supplied public key has the right length but an invalid encoding.
    InvalidPublicKeyEncoding,
    /// The envelope key identifier does not match the supplied public key.
    KeyIdentifierMismatch,
    /// The signature bytes are not a valid ML-DSA-65 signature encoding.
    InvalidSignatureEncoding,
    /// The ML-DSA-65 signature does not verify for this manifest.
    SignatureInvalid,
}

/// Failure while verifying a raw, domain-separated ML-DSA-65 message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mldsa65VerifyError {
    /// The supplied public key is not exactly 1,952 bytes.
    InvalidPublicKeyLength,
    /// The public key has the correct length but an invalid encoding.
    InvalidPublicKeyEncoding,
    /// The ML-DSA context exceeds the FIPS 204 maximum of 255 bytes.
    InvalidContextLength,
    /// The supplied signature is not exactly 3,309 bytes.
    InvalidSignatureLength,
    /// The signature bytes are not a valid ML-DSA-65 encoding.
    InvalidSignatureEncoding,
    /// The signature does not verify for this message and context.
    SignatureInvalid,
}

/// Verify a raw ML-DSA-65 message with an explicit FIPS 204 context.
///
/// This low-level primitive does not define a signed-message format or establish
/// signer identity, authorization, trusted time, or production suitability.
/// Higher-level protocols MUST supply fixed, versioned domain-separation
/// contexts and canonical message encodings.
pub fn verify_mldsa65_message(
    public_key_bytes: &[u8],
    message: &[u8],
    context: &[u8],
    signature_bytes: &[u8],
) -> Result<(), Mldsa65VerifyError> {
    if public_key_bytes.len() != ML_DSA_65_PUBLIC_KEY_LEN {
        return Err(Mldsa65VerifyError::InvalidPublicKeyLength);
    }
    if context.len() > 255 {
        return Err(Mldsa65VerifyError::InvalidContextLength);
    }
    if signature_bytes.len() != crate::signature_envelope::ML_DSA_65_SIGNATURE_LEN {
        return Err(Mldsa65VerifyError::InvalidSignatureLength);
    }

    let verifying_key = VerifyingKey::<MlDsa65>::new_from_slice(public_key_bytes)
        .map_err(|_| Mldsa65VerifyError::InvalidPublicKeyEncoding)?;
    let signature = Signature::<MlDsa65>::try_from(signature_bytes)
        .map_err(|_| Mldsa65VerifyError::InvalidSignatureEncoding)?;
    if verifying_key.verify_with_context(message, context, &signature) {
        Ok(())
    } else {
        Err(Mldsa65VerifyError::SignatureInvalid)
    }
}

/// Verify an RR-001 v1 detached ML-DSA-65 signature.
///
/// This function checks the manifest header, exact COSE envelope structure,
/// RFC 9679 key thumbprint and FIPS 204 signature. It verifies the signature
/// over the RFC 9052 `Signature1` structure with the exact protected-header
/// bytes, empty external_aad and empty ML-DSA context required by RFC 9964.
///
/// A successful result proves only that the supplied public key verifies the
/// signature. It does not establish the key's identity, authorization,
/// revocation status or trusted signing time.
pub fn verify_manifest_signature(
    manifest_header: &[u8],
    envelope_bytes: &[u8],
    public_key_bytes: &[u8],
) -> Result<(), ManifestSignatureError> {
    parse_manifest_header(manifest_header).map_err(ManifestSignatureError::ManifestHeader)?;
    let manifest: &[u8; MANIFEST_HEADER_LEN] = manifest_header
        .try_into()
        .map_err(|_| ManifestSignatureError::ManifestHeader(ManifestError::IncorrectLength))?;

    let envelope =
        parse_signature_envelope(envelope_bytes).map_err(ManifestSignatureError::Envelope)?;

    let public_key: &[u8; ML_DSA_65_PUBLIC_KEY_LEN] = public_key_bytes
        .try_into()
        .map_err(|_| ManifestSignatureError::InvalidPublicKeyLength)?;
    let expected_key_id: [u8; KEY_ID_LEN] = cose_key_thumbprint(public_key);
    if envelope.key_id() != &expected_key_id {
        return Err(ManifestSignatureError::KeyIdentifierMismatch);
    }

    let sig_structure = build_cose_sig_structure(manifest, envelope);
    verify_mldsa65_message(public_key_bytes, &sig_structure, &[], envelope.signature()).map_err(
        |error| match error {
            Mldsa65VerifyError::InvalidPublicKeyLength => {
                ManifestSignatureError::InvalidPublicKeyLength
            }
            Mldsa65VerifyError::InvalidPublicKeyEncoding => {
                ManifestSignatureError::InvalidPublicKeyEncoding
            }
            Mldsa65VerifyError::InvalidContextLength => ManifestSignatureError::SignatureInvalid,
            Mldsa65VerifyError::InvalidSignatureLength => {
                ManifestSignatureError::Envelope(SignatureEnvelopeError::InvalidSignatureLength)
            }
            Mldsa65VerifyError::InvalidSignatureEncoding => {
                ManifestSignatureError::InvalidSignatureEncoding
            }
            Mldsa65VerifyError::SignatureInvalid => ManifestSignatureError::SignatureInvalid,
        },
    )
}

fn build_cose_sig_structure(
    manifest: &[u8; MANIFEST_HEADER_LEN],
    envelope: ParsedSignatureEnvelope<'_>,
) -> [u8; COSE_SIG_STRUCTURE_LEN] {
    let mut structure = [0u8; COSE_SIG_STRUCTURE_LEN];

    // CBOR array(4), tstr("Signature1"), bstr(protected), bstr(empty), bstr(payload).
    structure[0..2].copy_from_slice(&[0x84, 0x6A]);
    structure[2..12].copy_from_slice(b"Signature1");
    structure[12..14].copy_from_slice(&[0x58, 0x5A]);
    structure[14..104].copy_from_slice(envelope.protected_header());
    structure[104] = 0x40;
    structure[105..107].copy_from_slice(&[0x58, 0x9C]);
    structure[107..123].copy_from_slice(SIGNED_PAYLOAD_DOMAIN);
    structure[123..263].copy_from_slice(manifest);

    debug_assert_eq!(SIGNED_PAYLOAD_LEN, 16 + MANIFEST_HEADER_LEN);
    structure
}

#[cfg(test)]
mod tests {
    use ml_dsa::{Keypair, MlDsa65, Seed, Signer, SigningKey};

    use crate::manifest::ManifestHeader;
    use crate::signature_envelope::{
        ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SIGNATURE_LEN, cose_key_thumbprint,
        encode_signature_envelope, parse_signature_envelope,
    };

    use sha2::{Digest, Sha256};

    use super::{
        ManifestSignatureError, Mldsa65VerifyError, build_cose_sig_structure,
        verify_manifest_signature, verify_mldsa65_message,
    };

    fn signed_fixture() -> ([u8; 140], [u8; ML_DSA_65_PUBLIC_KEY_LEN], [u8; 3_408]) {
        let signing_key = SigningKey::<MlDsa65>::from_seed(&Seed::default());
        let verifying_key = signing_key.verifying_key();
        let encoded_public_key = verifying_key.encode();
        let mut public_key = [0u8; ML_DSA_65_PUBLIC_KEY_LEN];
        public_key.copy_from_slice(encoded_public_key.as_ref());

        let manifest = ManifestHeader::new([0x11; 32], 10, [0x22; 32], [0x33; 32])
            .unwrap()
            .encode();
        let key_id = cose_key_thumbprint(&public_key);

        // The protected map is independent of the signature value.
        let placeholder_signature = [0u8; ML_DSA_65_SIGNATURE_LEN];
        let placeholder_envelope = encode_signature_envelope(&key_id, &placeholder_signature);
        let parsed = parse_signature_envelope(&placeholder_envelope).unwrap();
        let sig_structure = build_cose_sig_structure(&manifest, parsed);

        // Deterministic signing is used only to create a reproducible test fixture.
        let signature = signing_key.sign(&sig_structure);
        let encoded_signature = signature.encode();
        let mut signature_bytes = [0u8; ML_DSA_65_SIGNATURE_LEN];
        signature_bytes.copy_from_slice(encoded_signature.as_ref());
        let envelope = encode_signature_envelope(&key_id, &signature_bytes);

        (manifest, public_key, envelope)
    }

    #[test]
    fn sig_structure_matches_independent_frozen_digest() {
        let manifest = ManifestHeader::new([0x11; 32], 10, [0x22; 32], [0x33; 32])
            .unwrap()
            .encode();
        let mut key_id = [0u8; 32];
        for (index, byte) in key_id.iter_mut().enumerate() {
            *byte = index as u8;
        }
        let placeholder_signature = [0u8; ML_DSA_65_SIGNATURE_LEN];
        let envelope = encode_signature_envelope(&key_id, &placeholder_signature);
        let parsed = parse_signature_envelope(&envelope).unwrap();
        let transcript = build_cose_sig_structure(&manifest, parsed);

        assert_eq!(transcript.len(), 263);
        let digest = Sha256::digest(transcript);
        let expected = [
            0xfe, 0x10, 0x4c, 0x2e, 0x2d, 0x1d, 0xd4, 0x6b, 0xf9, 0xdb, 0x3a, 0xa0, 0xa3, 0x1d,
            0x4e, 0xe0, 0xe3, 0xc8, 0x38, 0x43, 0x44, 0xe2, 0xb2, 0xdc, 0x64, 0x04, 0xe5, 0x23,
            0xa6, 0x9e, 0x0c, 0xc4,
        ];
        assert_eq!(&digest[..], &expected);
    }

    #[test]
    fn verifies_valid_detached_manifest_signature() {
        let (manifest, public_key, envelope) = signed_fixture();
        assert_eq!(
            verify_manifest_signature(&manifest, &envelope, &public_key),
            Ok(())
        );
    }

    #[test]
    fn raw_verifier_accepts_exact_message_and_context() {
        let (manifest, public_key, envelope) = signed_fixture();
        let parsed = parse_signature_envelope(&envelope).unwrap();
        let message = build_cose_sig_structure(&manifest, parsed);
        assert_eq!(
            verify_mldsa65_message(&public_key, &message, &[], parsed.signature()),
            Ok(())
        );
        assert_eq!(
            verify_mldsa65_message(&public_key, &message, b"wrong-context", parsed.signature()),
            Err(Mldsa65VerifyError::SignatureInvalid)
        );
    }

    #[test]
    fn raw_verifier_accepts_context_bound_signature() {
        let signing_key = SigningKey::<MlDsa65>::from_seed(&Seed::default());
        let public_key = signing_key.verifying_key().encode();
        let message = b"exact domain-separated trust statement";
        let context = b"RR001-AUTH-V1";
        // ML-DSA.Sign frames M' as 0x00 || len(ctx) || ctx || M. This test-only
        // fixture uses the crate's exposed internal routine because Signer only
        // implements the empty-context COSE case.
        let mut framed_message = [0u8; 256];
        let context_prefix = [0, context.len() as u8];
        framed_message[..2].copy_from_slice(&context_prefix);
        framed_message[2..2 + context.len()].copy_from_slice(context);
        let message_offset = 2 + context.len();
        framed_message[message_offset..message_offset + message.len()].copy_from_slice(message);
        let framed_len = message_offset + message.len();
        let signature = signing_key
            .expanded_key()
            .sign_internal(&[&framed_message[..framed_len]], &Seed::default())
            .encode();
        assert_eq!(
            verify_mldsa65_message(public_key.as_ref(), message, context, signature.as_ref()),
            Ok(())
        );
    }

    #[test]
    fn raw_verifier_rejects_oversized_context_and_nonmatching_key() {
        let (manifest, mut public_key, envelope) = signed_fixture();
        let parsed = parse_signature_envelope(&envelope).unwrap();
        let message = build_cose_sig_structure(&manifest, parsed);
        assert_eq!(
            verify_mldsa65_message(&public_key, &message, &[0; 256], parsed.signature()),
            Err(Mldsa65VerifyError::InvalidContextLength)
        );
        public_key.fill(0xff);
        assert_eq!(
            verify_mldsa65_message(&public_key, &message, &[], parsed.signature()),
            Err(Mldsa65VerifyError::SignatureInvalid)
        );
    }

    #[test]
    fn rejects_manifest_changed_after_signing() {
        let (mut manifest, public_key, envelope) = signed_fixture();
        manifest[58] ^= 1;
        assert_eq!(
            verify_manifest_signature(&manifest, &envelope, &public_key),
            Err(ManifestSignatureError::SignatureInvalid)
        );
    }

    #[test]
    fn rejects_public_key_that_does_not_match_protected_key_id() {
        let (manifest, mut public_key, envelope) = signed_fixture();
        public_key[0] ^= 1;
        assert_eq!(
            verify_manifest_signature(&manifest, &envelope, &public_key),
            Err(ManifestSignatureError::KeyIdentifierMismatch)
        );
    }

    #[test]
    fn rejects_signature_mutation() {
        let (manifest, public_key, mut envelope) = signed_fixture();
        envelope[99] ^= 1;
        assert!(verify_manifest_signature(&manifest, &envelope, &public_key).is_err());
    }

    #[test]
    fn rejects_repeated_hint_indices() {
        let (manifest, public_key, envelope) = signed_fixture();
        let parsed = parse_signature_envelope(&envelope).unwrap();
        let mut signature = *parsed.signature();

        // ML-DSA-65 encodes c_tilde (48), z (5 * 640), then h (omega=55
        // index bytes followed by six cumulative polynomial counts).
        // Repeating an index inside one polynomial must be rejected.
        const HINT_START: usize = 48 + 5 * 640;
        const COUNTS_START: usize = HINT_START + 55;
        let mut previous_count = 0usize;
        let mut changed = false;
        for polynomial in 0..6 {
            let end = usize::from(signature[COUNTS_START + polynomial]);
            if end >= previous_count + 2 {
                signature[HINT_START + previous_count + 1] = signature[HINT_START + previous_count];
                changed = true;
                break;
            }
            previous_count = end;
        }
        assert!(
            changed,
            "fixture must contain a polynomial with two hint indices"
        );

        let malformed_envelope = encode_signature_envelope(parsed.key_id(), &signature);
        assert_eq!(
            verify_manifest_signature(&manifest, &malformed_envelope, &public_key),
            Err(ManifestSignatureError::InvalidSignatureEncoding)
        );
    }

    #[test]
    fn rejects_wrong_public_key_length() {
        let (manifest, _, envelope) = signed_fixture();
        assert_eq!(
            verify_manifest_signature(&manifest, &envelope, &[0u8; 1]),
            Err(ManifestSignatureError::InvalidPublicKeyLength)
        );
    }

    #[test]
    fn rejects_invalid_manifest_header_before_signature_work() {
        let (_, public_key, envelope) = signed_fixture();
        assert_eq!(
            verify_manifest_signature(&[0u8; 139], &envelope, &public_key),
            Err(ManifestSignatureError::ManifestHeader(
                crate::manifest::ManifestError::IncorrectLength
            ))
        );
    }

    #[test]
    fn rejects_malformed_signature_encoding() {
        let (manifest, public_key, envelope) = signed_fixture();
        let parsed = parse_signature_envelope(&envelope).unwrap();
        let malformed = [0u8; ML_DSA_65_SIGNATURE_LEN];
        let malformed_envelope = encode_signature_envelope(parsed.key_id(), &malformed);
        assert_eq!(
            verify_manifest_signature(&manifest, &malformed_envelope, &public_key),
            Err(ManifestSignatureError::InvalidSignatureEncoding)
        );
    }
}
