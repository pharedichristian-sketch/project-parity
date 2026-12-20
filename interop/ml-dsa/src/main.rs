use std::{env, error::Error, fs};

use coset::{CoseSign, Header, TaggedCborSerializable};
use sha2::{Digest as Sha2Digest, Sha256};

use ml_dsa::{
    Generate, Keypair, MlDsa65, Signature, SigningKey, VerifyingKey,
    pkcs8::{DecodePublicKey, EncodePublicKey},
    signature::{Signer, Verifier},
};

fn usage() -> &'static str {
    "usage:\n  rr001-mldsa-interop sign MESSAGE PUBLIC_KEY_DER SIGNATURE\n  rr001-mldsa-interop verify PUBLIC_KEY_DER MESSAGE SIGNATURE\n  rr001-mldsa-interop sig-structure BODY_PROTECTED SIGNER_PROTECTED EXTERNAL_AAD PAYLOAD OUTPUT\n  rr001-mldsa-interop sign-sig-structure BODY_PROTECTED EXTERNAL_AAD PAYLOAD PUBLIC_KEY_DER SIGNER_PROTECTED SIG_STRUCTURE SIGNATURE\n  rr001-mldsa-interop coset-check ENVELOPE BODY_PROTECTED SIGNER_PROTECTED EXTERNAL_AAD PAYLOAD SIG_STRUCTURE ROUNDTRIP\n  rr001-mldsa-interop coset-multi-check ENVELOPE BODY_PROTECTED EXTERNAL_AAD PAYLOAD DIRECTORY ROUNDTRIP\n  rr001-mldsa-interop policy-fixture DIRECTORY"
}


fn policy_uint(value: u64) -> ciborium::value::Value {
    ciborium::value::Value::Integer(value.into())
}

fn policy_bytes(value: Vec<u8>) -> ciborium::value::Value {
    ciborium::value::Value::Bytes(value)
}

fn policy_map(entries: Vec<(u64, ciborium::value::Value)>) -> ciborium::value::Value {
    ciborium::value::Value::Map(
        entries
            .into_iter()
            .map(|(key, value)| (policy_uint(key), value))
            .collect(),
    )
}

fn trust_policy_fixture(public_keys_der: &[Vec<u8>]) -> ciborium::value::Value {
    use ciborium::value::Value;

    let mut signer_records: Vec<(Vec<u8>, ciborium::value::Value)> = public_keys_der
        .iter()
        .enumerate()
        .map(|(index, public_der)| {
            let mut hasher = Sha256::new();
            hasher.update(b"PARITY_KEY_V1\\0\\0\\0");
            hasher.update(public_der);
            let fingerprint = hasher.finalize().to_vec();
            let record = policy_map(vec![
                (0, policy_bytes(fingerprint.clone())),
                (1, policy_bytes(fingerprint[..16].to_vec())),
                (2, Value::Array(vec![policy_uint((index + 1) as u64)])),
                (3, policy_uint(1_760_000_000)),
                (4, Value::Null),
            ]);
            (fingerprint, record)
        })
        .collect();
    signer_records.sort_by(|left, right| left.0.cmp(&right.0));

    let policy_id = Sha256::digest(b"RR-001 deterministic trust-policy fixture id v1").to_vec();
    let archive_id = Sha256::digest(b"RR-001 deterministic archive fixture id v1").to_vec();

    policy_map(vec![
        (0, Value::Text("RR-001-TRUST-POLICY".to_owned())),
        (1, policy_uint(1)),
        (2, policy_bytes(policy_id)),
        (3, policy_uint(1)),
        (4, Value::Null),
        (5, policy_uint(1_760_000_000)),
        (6, policy_uint(1_760_000_000)),
        (7, Value::Null),
        (8, policy_bytes(archive_id)),
        (9, Value::Array(vec![Value::Integer((-49).into())])),
        (10, policy_uint(2)),
        (11, Value::Array(signer_records.into_iter().map(|(_, record)| record).collect())),
        (12, Value::Array(vec![policy_uint(1), policy_uint(2)])),
        (13, policy_uint(1)),
        (14, policy_uint(1)),
    ])
}

fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("sign") if args.len() == 5 => {
            let message = fs::read(&args[2])?;

            // Generate a fresh ephemeral key for this test invocation.
            // No private key or seed is serialized or written to disk.
            let signing_key = SigningKey::<MlDsa65>::generate();
            let public_key_der = signing_key.verifying_key().to_public_key_der()?;

            // RustCrypto's SigningKey implements the deterministic FIPS 204
            // Signer variant. The test key itself is generated from the OS CSPRNG.
            let signature = signing_key.try_sign(&message)?;

            fs::write(&args[3], public_key_der.as_bytes())?;
            fs::write(&args[4], signature.encode().as_slice())?;
            println!("RustCrypto ML-DSA-65 generated a fresh key and signature.");
            Ok(())
        }
        Some("sig-structure") if args.len() == 7 => {
            let body_protected = fs::read(&args[2])?;
            let signer_protected = fs::read(&args[3])?;
            let external_aad = fs::read(&args[4])?;
            let payload = fs::read(&args[5])?;

            let structure = ciborium::value::Value::Array(vec![
                ciborium::value::Value::Text("Signature".to_owned()),
                ciborium::value::Value::Bytes(body_protected),
                ciborium::value::Value::Bytes(signer_protected),
                ciborium::value::Value::Bytes(external_aad),
                ciborium::value::Value::Bytes(payload),
            ]);
            let mut encoded = Vec::new();
            ciborium::ser::into_writer(&structure, &mut encoded)?;
            fs::write(&args[6], encoded)?;
            println!("Ciborium encoded COSE_Sign Sig_structure.");
            Ok(())
        }
        Some("sign-sig-structure") if args.len() == 9 => {
            let body_protected = fs::read(&args[2])?;
            let external_aad = fs::read(&args[3])?;
            let payload = fs::read(&args[4])?;

            // Generate an ephemeral key, then bind its actual public-key
            // identifier into the protected header before signing.
            let signing_key = SigningKey::<MlDsa65>::generate();
            let public_key_der = signing_key.verifying_key().to_public_key_der()?;
            let key_hash = Sha256::digest(public_key_der.as_bytes());
            let mut signer_protected = vec![0xa2, 0x01, 0x38, 0x30, 0x04, 0x48];
            signer_protected.extend_from_slice(&key_hash[..8]);

            let structure = ciborium::value::Value::Array(vec![
                ciborium::value::Value::Text("Signature".to_owned()),
                ciborium::value::Value::Bytes(body_protected),
                ciborium::value::Value::Bytes(signer_protected.clone()),
                ciborium::value::Value::Bytes(external_aad),
                ciborium::value::Value::Bytes(payload),
            ]);
            let mut encoded = Vec::new();
            ciborium::ser::into_writer(&structure, &mut encoded)?;
            let signature = signing_key.try_sign(&encoded)?;

            fs::write(&args[5], public_key_der.as_bytes())?;
            fs::write(&args[6], signer_protected)?;
            fs::write(&args[7], &encoded)?;
            fs::write(&args[8], signature.encode().as_slice())?;
            println!("RustCrypto generated an ephemeral key and signed the deterministic COSE_Sign Sig_structure.");
            Ok(())
        }
        Some("coset-check") if args.len() == 9 => {
            let envelope = fs::read(&args[2])?;
            let body_protected = fs::read(&args[3])?;
            let signer_protected = fs::read(&args[4])?;
            let external_aad = fs::read(&args[5])?;
            let payload = fs::read(&args[6])?;
            let expected_structure = fs::read(&args[7])?;

            // Parse with the independent COSE data model, not the fixture's
            // hand-written CBOR array validator.
            let parsed = CoseSign::from_tagged_slice(&envelope)?;
            if parsed.payload.is_some() {
                return Err("coset parsed an embedded payload, expected detached null".into());
            }
            if parsed.signatures.len() != 1 {
                return Err("coset parsed an unexpected signature count".into());
            }
            if parsed.unprotected != Header::default() {
                return Err("COSE_Sign body unprotected map is not empty".into());
            }
            if parsed.protected.original_data.as_deref() != Some(body_protected.as_slice()) {
                return Err("coset body protected bytes differ from the signed fixture".into());
            }

            let signature = &parsed.signatures[0];
            if signature.unprotected != Header::default() {
                return Err("COSE_Signature unprotected map is not empty".into());
            }
            if signature.protected.original_data.as_deref()
                != Some(signer_protected.as_slice())
            {
                return Err("coset signer protected bytes differ from the signed fixture".into());
            }
            if signature.signature.len() != 3309 {
                return Err("COSE ML-DSA-65 signature has an unexpected length".into());
            }

            let reconstructed = parsed.tbs_detached_data(&payload, &external_aad, signature);
            if reconstructed != expected_structure {
                return Err("coset Sig_structure differs from the independent fixture bytes".into());
            }

            // Re-encoding through coset must reproduce the exact canonical
            // tagged envelope bytes, including the protected byte strings.
            let roundtrip = parsed.to_tagged_vec()?;
            if roundtrip != envelope {
                return Err("coset tagged envelope round-trip changed the encoded bytes".into());
            }
            fs::write(&args[8], roundtrip)?;
            println!("coset independently parsed, reconstructed and re-encoded the detached COSE_Sign envelope.");
            Ok(())
        }
        Some("coset-multi-check") if args.len() == 8 => {
            let envelope = fs::read(&args[2])?;
            let body_protected = fs::read(&args[3])?;
            let external_aad = fs::read(&args[4])?;
            let payload = fs::read(&args[5])?;
            let directory = std::path::Path::new(&args[6]);

            let parsed = CoseSign::from_tagged_slice(&envelope)?;
            if parsed.payload.is_some() || parsed.signatures.len() != 2 {
                return Err("expected detached COSE_Sign with exactly two signatures".into());
            }
            if parsed.unprotected != Header::default() {
                return Err("COSE_Sign body unprotected map is not empty".into());
            }
            if parsed.protected.original_data.as_deref() != Some(body_protected.as_slice()) {
                return Err("body protected bytes differ from fixture".into());
            }

            for (index, signature) in parsed.signatures.iter().enumerate() {
                let protected_path = directory.join(format!("signer-{index}-protected.bin"));
                let structure_path = directory.join(format!("signer-{index}-sig-structure.bin"));
                let expected_protected = fs::read(protected_path)?;
                let expected_structure = fs::read(structure_path)?;
                if signature.unprotected != Header::default() {
                    return Err("COSE_Signature unprotected map is not empty".into());
                }
                if signature.protected.original_data.as_deref()
                    != Some(expected_protected.as_slice())
                {
                    return Err("signer protected bytes differ from fixture".into());
                }
                if signature.signature.len() != 3309 {
                    return Err("COSE ML-DSA-65 signature has an unexpected length".into());
                }
                let reconstructed =
                    parsed.tbs_detached_data(&payload, &external_aad, signature);
                if reconstructed != expected_structure {
                    return Err("coset Sig_structure differs from fixture".into());
                }

                // Verify each OpenSSL-produced signature independently with RustCrypto.
                let order_text = fs::read_to_string(directory.join("signer-order.txt"))?;
                let source_index = order_text
                    .lines()
                    .nth(index)
                    .ok_or("missing signer source index")?;
                let public_der = fs::read(
                    directory.join(format!("public-{source_index}.der"))
                )?;
                let verifying_key = VerifyingKey::<MlDsa65>::from_public_key_der(&public_der)?;
                let decoded_signature = Signature::<MlDsa65>::try_from(
                    signature.signature.as_slice()
                )?;
                verifying_key.verify(&reconstructed, &decoded_signature)?;
            }

            let roundtrip = parsed.to_tagged_vec()?;
            if roundtrip != envelope {
                return Err("coset round-trip changed the two-signer envelope".into());
            }
            fs::write(&args[7], roundtrip)?;
            println!("coset parsed both signers, reconstructed both Sig_structures and round-tripped the envelope.");
            Ok(())
        }
        Some("policy-fixture") if args.len() == 3 => {
            let directory = std::path::Path::new(&args[2]);
            fs::create_dir_all(directory)?;
            let public_keys_der = [
                fs::read(directory.join("public-0.der"))?,
                fs::read(directory.join("public-1.der"))?,
            ];
            let mut body = Vec::new();
            ciborium::ser::into_writer(&trust_policy_fixture(&public_keys_der), &mut body)?;
            let mut hasher = Sha256::new();
            hasher.update(b"PARITY_POLICY_V1");
            hasher.update(&body);
            let digest = hasher.finalize();
            fs::write(directory.join("rust-policy-body.bin"), &body)?;
            fs::write(directory.join("rust-policy-digest.bin"), digest)?;
            println!("Rust ciborium encoded the trust-policy fixture from two actual ephemeral SPKI public keys.");
            Ok(())
        }
        Some("verify") if args.len() == 5 => {
            let public_key_der = fs::read(&args[2])?;
            let message = fs::read(&args[3])?;
            let signature_bytes = fs::read(&args[4])?;

            let verifying_key = VerifyingKey::<MlDsa65>::from_public_key_der(&public_key_der)?;
            let signature = Signature::<MlDsa65>::try_from(signature_bytes.as_slice())?;
            verifying_key.verify(&message, &signature)?;
            println!("RustCrypto ML-DSA-65 verification succeeded.");
            Ok(())
        }
        _ => {
            eprintln!("{}", usage());
            Err("invalid command line".into())
        }
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("interop failure: {error}");
        std::process::exit(1);
    }
}
