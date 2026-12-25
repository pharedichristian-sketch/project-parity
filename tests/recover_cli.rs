use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use rr001::record::encode_record;

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let base = std::env::temp_dir();
        for _ in 0..128 {
            let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!(
                "rr001-recover-cli-{}-{sequence}",
                std::process::id()
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("create test directory {}: {error}", path.display()),
            }
        }
        panic!("could not allocate a unique test directory");
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("reports/tier1-fixture-final")
        .join(name)
}

fn expected_bundle() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("reports/tier1-fixture-final/expected.rr001")
}

fn copy_tree(source: &Path, destination: &Path) -> io::Result<()> {
    fs::create_dir_all(destination)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let target = destination.join(entry.file_name());
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else if file_type.is_file() {
            fs::copy(entry.path(), target)?;
        } else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "fixture contains a non-regular file",
            ));
        }
    }
    Ok(())
}

fn recover(input: &Path, output: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rr001-recover"))
        .arg(input)
        .arg(output)
        .output()
        .expect("run rr001-recover")
}

fn recover_force(input: &Path, output: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rr001-recover"))
        .arg(input)
        .arg(output)
        .arg("--force")
        .output()
        .expect("run rr001-recover --force")
}

fn raw_verify(public_key: &Path, message: &Path, signature: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rr001-mldsa-verify"))
        .arg(public_key)
        .arg(message)
        .arg("")
        .arg(signature)
        .output()
        .expect("run rr001-mldsa-verify")
}

#[test]
fn rejects_output_inside_input_without_modifying_source() {
    let temporary = TestDirectory::new();
    let input = temporary.path().join("input");
    copy_tree(&fixture("shards-complete"), &input).expect("copy complete fixture");
    let shard = input.join("data/00000000.bin");
    let original_shard = fs::read(&shard).expect("read original shard");

    let result = recover(&input, &shard);

    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("outside the shard input directory"));
    assert_eq!(
        fs::read(&shard).expect("read shard after rejection"),
        original_shard
    );
}

#[test]
fn conflicting_shard_rejection_preserves_existing_output_and_cleans_temporary_files() {
    let temporary = TestDirectory::new();
    let input = temporary.path().join("input");
    copy_tree(&fixture("shards-complete"), &input).expect("copy complete fixture");
    let manifest = fs::read(input.join("manifest.bin")).expect("read manifest");
    let archive_id: [u8; 32] = manifest[16..48].try_into().expect("manifest archive id");
    let conflict = encode_record(
        &archive_id,
        0,
        b"valid record inconsistent with supplied parity",
    )
    .expect("encode valid conflicting record");
    let conflicting_shard = input.join("data/00000000.bin");
    fs::write(&conflicting_shard, conflict).expect("write conflicting record");
    let conflict_bytes = fs::read(&conflicting_shard).expect("read conflicting record");
    let output_directory = temporary.path().join("output");
    fs::create_dir(&output_directory).expect("create output directory");
    let output = output_directory.join("recovered.rr001");
    let sentinel = b"keep the old output if recovery fails";
    fs::write(&output, sentinel).expect("write existing output sentinel");

    let result = recover_force(&input, &output);

    assert!(
        !result.status.success(),
        "structurally valid conflicting shard unexpectedly recovered"
    );
    assert_eq!(fs::read(&output).expect("read preserved output"), sentinel);
    assert_eq!(
        fs::read(&conflicting_shard).expect("read input after recovery"),
        conflict_bytes
    );
    assert_eq!(
        fs::read_dir(&output_directory)
            .expect("list output directory")
            .count(),
        1
    );
}

#[test]
fn crc_invalid_data_record_is_reported_and_recovered_as_an_erasure() {
    let temporary = TestDirectory::new();
    let input = temporary.path().join("input");
    copy_tree(&fixture("shards-complete"), &input).expect("copy complete fixture");
    let shard = input.join("data/00000000.bin");
    let mut damaged = fs::read(&shard).expect("read data shard");
    damaged[40] ^= 1;
    fs::write(&shard, &damaged).expect("write corrupted data shard");
    let output = temporary.path().join("recovered.rr001");

    let result = recover(&input, &output);

    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(String::from_utf8_lossy(&result.stderr).contains("as erasure"));
    assert_eq!(
        fs::read(&shard).expect("read input shard after recovery"),
        damaged
    );
    assert_eq!(
        fs::read(&output).expect("read recovered bundle"),
        fs::read(expected_bundle()).unwrap()
    );
    assert_eq!(
        fs::read_dir(temporary.path())
            .expect("list temp dir")
            .count(),
        2
    );
}

#[test]
fn truncated_data_record_is_reported_and_recovered_as_an_erasure() {
    let temporary = TestDirectory::new();
    let input = temporary.path().join("input");
    copy_tree(&fixture("shards-complete"), &input).expect("copy complete fixture");
    let shard = input.join("data/00000000.bin");
    let original = fs::read(&shard).expect("read data shard");
    fs::write(&shard, &original[..original.len() - 1]).expect("truncate data shard");
    let output = temporary.path().join("recovered.rr001");

    let result = recover(&input, &output);

    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(stderr.contains("has 4139 bytes, expected 4140"));
    assert!(stderr.contains("as erasure"));
    assert_eq!(
        fs::read(&output).expect("read recovered bundle"),
        fs::read(expected_bundle()).unwrap()
    );
}

#[test]
fn five_invalid_data_records_exceed_the_four_erasure_limit() {
    let temporary = TestDirectory::new();
    let input = temporary.path().join("input");
    copy_tree(&fixture("shards-complete"), &input).expect("copy complete fixture");
    for sequence in 0..5 {
        let shard = input.join(format!("data/{sequence:08}.bin"));
        let mut bytes = fs::read(&shard).expect("read data shard");
        bytes[40] ^= 1;
        fs::write(shard, bytes).expect("corrupt data shard");
    }
    let output = temporary.path().join("recovered.rr001");

    let result = recover(&input, &output);

    assert!(!result.status.success());
    assert!(
        String::from_utf8_lossy(&result.stderr)
            .contains("has 9 surviving shards; ten are required")
    );
    assert!(!output.exists());
}

#[test]
fn corrupted_fixed_length_parity_is_rejected() {
    let temporary = TestDirectory::new();
    let input = temporary.path().join("input");
    copy_tree(&fixture("shards-complete"), &input).expect("copy complete fixture");
    let parity = input.join("parity/00000000-00.bin");
    let mut bytes = fs::read(&parity).expect("read parity shard");
    bytes[0] ^= 1;
    fs::write(&parity, bytes).expect("corrupt parity shard");
    let output = temporary.path().join("recovered.rr001");

    let result = recover(&input, &output);

    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("InconsistentShard"));
    assert!(!output.exists());
    assert_eq!(
        fs::read_dir(temporary.path())
            .expect("list temp dir")
            .count(),
        1
    );
}

#[test]
fn truncated_parity_is_rejected() {
    let temporary = TestDirectory::new();
    let input = temporary.path().join("input");
    copy_tree(&fixture("shards-complete"), &input).expect("copy complete fixture");
    let parity = input.join("parity/00000000-00.bin");
    let bytes = fs::read(&parity).expect("read parity shard");
    fs::write(&parity, &bytes[..bytes.len() - 1]).expect("truncate parity shard");
    let output = temporary.path().join("recovered.rr001");

    let result = recover(&input, &output);

    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("has 4139 bytes, expected 4140"));
    assert!(!output.exists());
    assert_eq!(
        fs::read_dir(temporary.path())
            .expect("list temp dir")
            .count(),
        1
    );
}

#[test]
fn successful_recovery_publishes_verified_bundle_without_overwriting() {
    let temporary = TestDirectory::new();
    let input = temporary.path().join("input");
    copy_tree(&fixture("shards-damaged"), &input).expect("copy damaged fixture");
    let output = temporary.path().join("recovered.rr001");

    let result = recover(&input, &output);

    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(
        fs::read(&output).expect("read recovered bundle"),
        fs::read(expected_bundle()).unwrap()
    );
    assert_eq!(
        fs::read_dir(temporary.path())
            .expect("list temp dir")
            .count(),
        2
    );
}

#[test]
fn existing_output_is_preserved_unless_force_is_explicit() {
    let temporary = TestDirectory::new();
    let input = temporary.path().join("input");
    copy_tree(&fixture("shards-damaged"), &input).expect("copy damaged fixture");
    let output = temporary.path().join("recovered.rr001");
    let sentinel = b"pre-existing output must not be replaced implicitly";
    fs::write(&output, sentinel).expect("write existing output");

    let refused = recover(&input, &output);

    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("pass --force to replace it"));
    assert_eq!(fs::read(&output).expect("read preserved output"), sentinel);
    assert_eq!(
        fs::read_dir(temporary.path())
            .expect("list temp dir")
            .count(),
        2
    );

    let replaced = recover_force(&input, &output);

    assert!(
        replaced.status.success(),
        "{}",
        String::from_utf8_lossy(&replaced.stderr)
    );
    assert_eq!(
        fs::read(&output).expect("read replaced output"),
        fs::read(expected_bundle()).unwrap()
    );
    assert_eq!(
        fs::read_dir(temporary.path())
            .expect("list temp dir")
            .count(),
        2
    );
}

#[test]
fn raw_verifier_cli_distinguishes_valid_invalid_and_operational_results() {
    let temporary = TestDirectory::new();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("reports/tier1-fixture-final");
    let public_key = root.join("fixture-public-key.bin");
    let manifest = fs::read(root.join("shards-damaged/manifest.bin")).expect("read manifest");
    let envelope = fs::read(root.join("manifest.sig")).expect("read envelope");
    let mut message = Vec::new();
    message.extend_from_slice(&[0x84, 0x6a]);
    message.extend_from_slice(b"Signature1");
    message.extend_from_slice(&[0x58, 0x5a]);
    message.extend_from_slice(&envelope[4..94]);
    message.extend_from_slice(&[0x40, 0x58, 0x9c]);
    message.extend_from_slice(b"PARITY_SIGNED_M1");
    message.extend_from_slice(&manifest);
    let message_path = temporary.path().join("message.bin");
    let signature_path = temporary.path().join("signature.bin");
    fs::write(&message_path, message).expect("write message");
    fs::write(&signature_path, &envelope[99..]).expect("write signature");

    let valid = raw_verify(&public_key, &message_path, &signature_path);
    assert_eq!(
        valid.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&valid.stderr)
    );

    let mut mutated = fs::read(&signature_path).expect("read raw signature");
    mutated[200] ^= 1;
    fs::write(&signature_path, mutated).expect("write mutated signature");
    let invalid = raw_verify(&public_key, &message_path, &signature_path);
    assert_eq!(invalid.status.code(), Some(1));

    let operational = raw_verify(
        &temporary.path().join("missing-key"),
        &message_path,
        &signature_path,
    );
    assert_eq!(operational.status.code(), Some(2));
}
