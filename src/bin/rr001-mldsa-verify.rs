//! Offline verifier for raw, domain-separated ML-DSA-65 evidence signatures.
//!
//! This primitive verifies bytes and context only. The calling profile is
//! responsible for defining canonical messages, trusted anchors, scope, and
//! status policy.

use std::env;
use std::fs;
use std::path::Path;

use rr001::signature_verify::{Mldsa65VerifyError, verify_mldsa65_message};

fn usage(program: &str) {
    eprintln!("usage: {program} <public-key> <message> <context-hex> <signature>");
    eprintln!("verifies one raw ML-DSA-65 message with an explicit FIPS 204 context");
}

fn decode_hex(value: &str) -> Result<Vec<u8>, String> {
    if !value.len().is_multiple_of(2) {
        return Err("context hex must contain an even number of digits".to_owned());
    }
    let mut output = Vec::with_capacity(value.len() / 2);
    for pair in value.as_bytes().chunks_exact(2) {
        let high = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| "context hex contains a non-hexadecimal digit".to_owned())?;
        let low = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| "context hex contains a non-hexadecimal digit".to_owned())?;
        output.push(((high << 4) | low) as u8);
    }
    if output.len() > 255 {
        return Err("context exceeds the FIPS 204 limit of 255 bytes".to_owned());
    }
    Ok(output)
}

fn run(
    public_key: &Path,
    message: &Path,
    context_hex: &str,
    signature: &Path,
) -> Result<(), (i32, String)> {
    let public_key =
        fs::read(public_key).map_err(|error| (2, format!("read public key: {error}")))?;
    let message = fs::read(message).map_err(|error| (2, format!("read message: {error}")))?;
    let context = decode_hex(context_hex).map_err(|error| (2, error))?;
    let signature = fs::read(signature).map_err(|error| (2, format!("read signature: {error}")))?;
    verify_mldsa65_message(&public_key, &message, &context, &signature).map_err(|error| {
        let exit_code = match error {
            Mldsa65VerifyError::InvalidSignatureEncoding | Mldsa65VerifyError::SignatureInvalid => {
                1
            }
            Mldsa65VerifyError::InvalidPublicKeyLength
            | Mldsa65VerifyError::InvalidPublicKeyEncoding
            | Mldsa65VerifyError::InvalidContextLength
            | Mldsa65VerifyError::InvalidSignatureLength => 2,
        };
        (
            exit_code,
            format!("ML-DSA-65 verification failed: {error:?}"),
        )
    })?;
    println!("valid raw ML-DSA-65 signature (message and context only)");
    Ok(())
}

fn main() {
    let mut arguments = env::args();
    let program = arguments
        .next()
        .unwrap_or_else(|| "rr001-mldsa-verify".to_owned());
    let values: Vec<String> = arguments.collect();
    if values.as_slice() == ["--help"] || values.as_slice() == ["-h"] {
        usage(&program);
        return;
    }
    if values.len() != 4 {
        usage(&program);
        std::process::exit(2);
    }
    if let Err(error) = run(
        Path::new(&values[0]),
        Path::new(&values[1]),
        &values[2],
        Path::new(&values[3]),
    ) {
        eprintln!("{program}: {}", error.1);
        std::process::exit(error.0);
    }
}
