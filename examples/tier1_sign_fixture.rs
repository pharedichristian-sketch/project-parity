//! Test-only deterministic signer for Tier 1 fixture generation.
//!
//! NEVER use this example or its public deterministic key to sign production
//! archives. It exists only so offline integration tests can bind a signature
//! to a generated manifest without storing or exporting a private key.

use std::env;
use std::fs;

use ml_dsa::{Keypair, MlDsa65, Seed, Signer, SigningKey};
use rr001::signature_envelope::{
    ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SIGNATURE_LEN, cose_key_thumbprint,
    encode_signature_envelope, parse_signature_envelope,
};

const MANIFEST_LEN: usize = 140;
const SIGNED_DOMAIN: &[u8; 16] = b"PARITY_SIGNED_M1";
const SIG_STRUCTURE_LEN: usize = 263;

fn sig_structure(manifest: &[u8; MANIFEST_LEN], protected: &[u8; 90]) -> [u8; SIG_STRUCTURE_LEN] {
    let mut structure = [0u8; SIG_STRUCTURE_LEN];
    structure[0..2].copy_from_slice(&[0x84, 0x6A]);
    structure[2..12].copy_from_slice(b"Signature1");
    structure[12..14].copy_from_slice(&[0x58, 0x5A]);
    structure[14..104].copy_from_slice(protected);
    structure[104] = 0x40;
    structure[105..107].copy_from_slice(&[0x58, 0x9C]);
    structure[107..123].copy_from_slice(SIGNED_DOMAIN);
    structure[123..263].copy_from_slice(manifest);
    structure
}

fn main() {
    let arguments: Vec<String> = env::args().collect();
    if arguments.len() != 4 || arguments[1] == "--help" || arguments[1] == "-h" {
        eprintln!("TEST FIXTURE ONLY; never use this known deterministic key for production.");
        eprintln!(
            "usage: cargo run --example tier1_sign_fixture -- <manifest.bin> <signature-envelope.bin> <public-key.bin>"
        );
        std::process::exit(if arguments.len() == 2 { 0 } else { 2 });
    }

    let manifest_bytes = fs::read(&arguments[1]).expect("read manifest fixture");
    let manifest: [u8; MANIFEST_LEN] = manifest_bytes
        .try_into()
        .expect("manifest must be exactly 140 bytes");
    rr001::manifest::parse_manifest_header(&manifest).expect("valid RR-001 manifest");

    // The known, public test seed makes the generated artifact reproducible.
    // No private key bytes are written to disk.
    let signing_key = SigningKey::<MlDsa65>::from_seed(&Seed::default());
    let verifying_key = signing_key.verifying_key();
    let encoded_public = verifying_key.encode();
    let mut public_key = [0u8; ML_DSA_65_PUBLIC_KEY_LEN];
    public_key.copy_from_slice(encoded_public.as_ref());
    let key_id = cose_key_thumbprint(&public_key);
    let placeholder = [0u8; ML_DSA_65_SIGNATURE_LEN];
    let placeholder_envelope = encode_signature_envelope(&key_id, &placeholder);
    let parsed = parse_signature_envelope(&placeholder_envelope).expect("canonical envelope");
    let to_sign = sig_structure(&manifest, parsed.protected_header());
    let signature = signing_key.sign(&to_sign);
    let encoded_signature = signature.encode();
    let mut signature_bytes = [0u8; ML_DSA_65_SIGNATURE_LEN];
    signature_bytes.copy_from_slice(encoded_signature.as_ref());
    let envelope = encode_signature_envelope(&key_id, &signature_bytes);

    fs::write(&arguments[2], envelope).expect("write signature envelope");
    fs::write(&arguments[3], public_key).expect("write public key");
    println!("wrote deterministic test signature and public key; no private key was exported");
}
