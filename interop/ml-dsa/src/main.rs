use std::{env, error::Error, fs};

use ml_dsa::{
    Generate, Keypair, MlDsa65, Signature, SigningKey, VerifyingKey,
    pkcs8::{DecodePublicKey, EncodePublicKey},
    signature::{Signer, Verifier},
};

fn usage() -> &'static str {
    "usage:\n  rr001-mldsa-interop sign MESSAGE PUBLIC_KEY_DER SIGNATURE\n  rr001-mldsa-interop verify PUBLIC_KEY_DER MESSAGE SIGNATURE"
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
