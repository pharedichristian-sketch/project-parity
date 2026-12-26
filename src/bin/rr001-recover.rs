//! Offline RR-001 shard recovery wrapper.
//!
//! The input is a directory containing `manifest.bin`, optional data shards in
//! `data/00000000.bin`, and optional parity shards in
//! `parity/00000000-00.bin`. Missing files are erasures. Recovery writes a new
//! complete bundle and never modifies the input directory.

use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rr001::RECORD_LEN;
use rr001::archive_verify::{ArchiveSource, verify_archive_streaming};
use rr001::manifest::{MANIFEST_HEADER_LEN, parse_manifest_header};
use rr001::record::validate_record;
use rr001::reed_solomon::{DATA_SHARDS, PARITY_SHARDS, decode_data, encode_parity_shard};

fn shard_path(root: &Path, kind: &str, stripe: u64, index: usize) -> PathBuf {
    let filename = if kind == "data" {
        format!("{stripe:08}.bin")
    } else {
        format!("{stripe:08}-{index:02}.bin")
    };
    root.join(kind).join(filename)
}

fn read_optional_bytes(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn read_optional(path: &Path) -> io::Result<Option<Box<[u8; RECORD_LEN]>>> {
    let Some(bytes) = read_optional_bytes(path)? else {
        return Ok(None);
    };
    let array: [u8; RECORD_LEN] = bytes.try_into().map_err(|bytes: Vec<u8>| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{} has {} bytes, expected {}",
                path.display(),
                bytes.len(),
                RECORD_LEN
            ),
        )
    })?;
    Ok(Some(Box::new(array)))
}

fn read_data_optional(
    path: &Path,
    archive_id: &[u8; 32],
    sequence: u32,
) -> io::Result<Option<Box<[u8; RECORD_LEN]>>> {
    let Some(bytes) = read_optional_bytes(path)? else {
        return Ok(None);
    };
    let array: [u8; RECORD_LEN] = match bytes.try_into() {
        Ok(array) => array,
        Err(bytes) => {
            eprintln!(
                "rr001-recover: treating invalid data shard {} as erasure: has {} bytes, expected {}",
                path.display(),
                bytes.len(),
                RECORD_LEN
            );
            return Ok(None);
        }
    };
    if let Err(error) = validate_record(&array, archive_id, sequence) {
        eprintln!(
            "rr001-recover: treating invalid data shard {} as erasure: {error:?}",
            path.display()
        );
        return Ok(None);
    }
    Ok(Some(Box::new(array)))
}

fn required_manifest(root: &Path) -> io::Result<[u8; MANIFEST_HEADER_LEN]> {
    let bytes = fs::read(root.join("manifest.bin"))?;
    bytes.try_into().map_err(|bytes: Vec<u8>| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "manifest.bin has {} bytes, expected {}",
                bytes.len(),
                MANIFEST_HEADER_LEN
            ),
        )
    })
}

static TEMP_FILE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

struct TemporaryFile {
    path: PathBuf,
}

impl Drop for TemporaryFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn create_temporary_file(parent: &Path, purpose: &str) -> io::Result<(TemporaryFile, File)> {
    for _ in 0..128 {
        let sequence = TEMP_FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!(
            ".rr001-{}-{sequence}-{purpose}.tmp",
            std::process::id()
        ));
        match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => return Ok((TemporaryFile { path }, file)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate a unique recovery temporary file",
    ))
}

fn validated_output_path(input: &Path, output: &Path) -> io::Result<PathBuf> {
    let input_root = fs::canonicalize(input)?;
    if !input_root.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "shard input must be a directory",
        ));
    }
    let output_name = output.file_name().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "output path must name a file")
    })?;
    let output_parent = output
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let output_parent = fs::canonicalize(output_parent)?;
    let output_path = output_parent.join(output_name);
    if output_path.starts_with(&input_root) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "output path must be outside the shard input directory",
        ));
    }
    Ok(output_path)
}

fn write_bundle(
    output_file: &mut File,
    manifest: &[u8; MANIFEST_HEADER_LEN],
    data_path: &Path,
    parity_path: &Path,
    record_count: u64,
    stripe_count: u64,
) -> io::Result<()> {
    output_file.write_all(manifest)?;
    let mut data_file = File::open(data_path)?;
    io::copy(&mut data_file, &mut *output_file)?;
    let mut parity_file = File::open(parity_path)?;
    io::copy(&mut parity_file, &mut *output_file)?;
    let expected_len = MANIFEST_HEADER_LEN as u64
        + record_count * RECORD_LEN as u64
        + stripe_count * PARITY_SHARDS as u64 * RECORD_LEN as u64;
    output_file.flush()?;
    if output_file.metadata()?.len() != expected_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "recovered bundle length mismatch",
        ));
    }
    Ok(())
}

struct FileSource {
    file: File,
    data_offset: u64,
    parity_offset: u64,
}

impl FileSource {
    fn new(path: &Path, record_count: u64) -> io::Result<Self> {
        let data_offset = MANIFEST_HEADER_LEN as u64;
        Ok(Self {
            file: File::open(path)?,
            data_offset,
            parity_offset: data_offset + record_count * RECORD_LEN as u64,
        })
    }

    fn read_at(&mut self, offset: u64, output: &mut [u8]) -> io::Result<()> {
        use std::io::{Read, Seek, SeekFrom};
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read_exact(output)
    }
}

impl ArchiveSource for FileSource {
    type Error = io::Error;

    fn read_data_record(
        &mut self,
        sequence: u64,
        output: &mut [u8; RECORD_LEN],
    ) -> Result<(), Self::Error> {
        self.read_at(self.data_offset + sequence * RECORD_LEN as u64, output)
    }

    fn read_parity_shard(
        &mut self,
        stripe: u64,
        index: u16,
        output: &mut [u8; RECORD_LEN],
    ) -> Result<(), Self::Error> {
        let shard = stripe * PARITY_SHARDS as u64 + u64::from(index);
        self.read_at(self.parity_offset + shard * RECORD_LEN as u64, output)
    }
}

fn hard_link_unavailable(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::Unsupported | io::ErrorKind::PermissionDenied
    )
}

fn copy_bundle_to_new_path(source_path: &Path, output_path: &Path) -> io::Result<()> {
    let mut source = File::open(source_path)?;
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output_path)?;
    let result = io::copy(&mut source, &mut output).and_then(|_| output.sync_all());
    drop(output);
    if let Err(error) = result {
        let _ = fs::remove_file(output_path);
        return Err(error);
    }
    Ok(())
}

fn publish_no_replace_with<F>(source_path: &Path, output_path: &Path, link: F) -> io::Result<()>
where
    F: FnOnce(&Path, &Path) -> io::Result<()>,
{
    match link(source_path, output_path) {
        Ok(()) => Ok(()),
        Err(error) if hard_link_unavailable(&error) => {
            copy_bundle_to_new_path(source_path, output_path)
        }
        Err(error) => Err(error),
    }
}

fn publish_no_replace(source_path: &Path, output_path: &Path) -> io::Result<()> {
    publish_no_replace_with(source_path, output_path, |source, output| {
        fs::hard_link(source, output)
    })
}

fn recover(input: &Path, output: &Path, force: bool) -> io::Result<()> {
    let output = validated_output_path(input, output)?;
    if !force {
        match fs::symlink_metadata(&output) {
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "output already exists: {}; pass --force to replace it",
                        output.display()
                    ),
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    let output_parent = output.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "output path has no parent directory",
        )
    })?;
    let manifest_bytes = required_manifest(input)?;
    let manifest = parse_manifest_header(&manifest_bytes).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid manifest: {error:?}"),
        )
    })?;
    let (data_tmp, mut data_file) = create_temporary_file(output_parent, "data")?;
    let (parity_tmp, mut parity_file) = create_temporary_file(output_parent, "parity")?;

    for stripe in 0..manifest.stripe_count() {
        let mut shards: [Option<Box<[u8; RECORD_LEN]>>; DATA_SHARDS + PARITY_SHARDS] =
            core::array::from_fn(|_| None);
        for (data_index, shard_slot) in shards.iter_mut().enumerate().take(DATA_SHARDS) {
            let sequence = stripe * DATA_SHARDS as u64 + data_index as u64;
            let sequence_u32 = u32::try_from(sequence).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "record sequence exceeds v1 range",
                )
            })?;
            *shard_slot = read_data_optional(
                &shard_path(input, "data", sequence, 0),
                manifest.archive_id(),
                sequence_u32,
            )?;
        }
        for parity_index in 0..PARITY_SHARDS {
            shards[DATA_SHARDS + parity_index] =
                read_optional(&shard_path(input, "parity", stripe, parity_index))?;
        }
        let available = shards.iter().filter(|shard| shard.is_some()).count();
        if available < DATA_SHARDS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("stripe {stripe} has {available} surviving shards; ten are required"),
            ));
        }
        let references: [Option<&[u8; RECORD_LEN]>; DATA_SHARDS + PARITY_SHARDS] =
            core::array::from_fn(|index| shards[index].as_deref());
        let mut data = [[0u8; RECORD_LEN]; DATA_SHARDS];
        decode_data(&references, &mut data).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("stripe {stripe} recovery failed: {error:?}"),
            )
        })?;
        let data_refs: [&[u8; RECORD_LEN]; DATA_SHARDS] =
            core::array::from_fn(|index| &data[index]);
        let mut parity = [[0u8; RECORD_LEN]; PARITY_SHARDS];
        for (parity_index, parity_shard) in parity.iter_mut().enumerate().take(PARITY_SHARDS) {
            encode_parity_shard(&data_refs, parity_index, parity_shard).map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("stripe {stripe} parity failed: {error:?}"),
                )
            })?;
        }
        for record in &data {
            data_file.write_all(record)?;
        }
        for shard in &parity {
            parity_file.write_all(shard)?;
        }
    }
    drop(data_file);
    drop(parity_file);
    let (bundle_tmp, mut bundle_file) = create_temporary_file(output_parent, "bundle")?;
    write_bundle(
        &mut bundle_file,
        &manifest_bytes,
        &data_tmp.path,
        &parity_tmp.path,
        manifest.total_leaves(),
        manifest.stripe_count(),
    )?;
    bundle_file.sync_all()?;
    drop(bundle_file);

    let mut source = FileSource::new(&bundle_tmp.path, manifest.total_leaves())?;
    let mut data_scratch = [0u8; RECORD_LEN];
    let mut expected_parity = [[0u8; RECORD_LEN]; PARITY_SHARDS];
    let mut supplied_parity = [0u8; RECORD_LEN];
    verify_archive_streaming(
        &manifest_bytes,
        &mut source,
        &mut data_scratch,
        &mut expected_parity,
        &mut supplied_parity,
    )
    .map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("recovered bundle failed verification: {error:?}"),
        )
    })?;
    drop(source);
    if force {
        fs::rename(&bundle_tmp.path, &output)?;
    } else {
        // Hard links provide atomic no-clobber publication where supported.
        // Other filesystems use create_new + copy + sync and may leave a
        // partial output if the process is interrupted during the copy.
        publish_no_replace(&bundle_tmp.path, &output)?;
    }
    Ok(())
}

fn usage(program: &str) {
    eprintln!("usage: {program} <shard-directory> <output.rr001> [--force]");
    eprintln!("reconstructs missing shards into a new verified offline bundle");
    eprintln!("existing outputs are preserved unless --force is specified");
}

fn main() {
    let mut args = env::args();
    let program = args.next().unwrap_or_else(|| "rr001-recover".to_owned());
    let (Some(input), Some(output)) = (args.next(), args.next()) else {
        usage(&program);
        std::process::exit(2);
    };
    let force = match args.next() {
        None => false,
        Some(flag) if flag == "--force" && args.next().is_none() => true,
        _ => {
            usage(&program);
            std::process::exit(2);
        }
    };
    if input == "--help" || input == "-h" {
        usage(&program);
        std::process::exit(if input == "--help" || input == "-h" {
            0
        } else {
            2
        });
    }
    if let Err(error) = recover(Path::new(&input), Path::new(&output), force) {
        eprintln!("{program}: {error}");
        std::process::exit(1);
    }
    println!("recovered and verified: {output}");
}

#[cfg(test)]
mod tests {
    use super::publish_no_replace_with;
    use std::fs;
    use std::io;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            for _ in 0..128 {
                let sequence = TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
                let path = std::env::temp_dir().join(format!(
                    "rr001-recover-publish-{}-{sequence}",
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
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn unsupported_or_denied_hard_links_fall_back_to_synced_no_clobber_copy() {
        let temporary = TestDirectory::new();
        let source = temporary.0.join("verified-bundle.rr001");
        let bundle = b"verified bundle bytes";
        fs::write(&source, bundle).expect("write verified bundle");

        for (index, hard_link_error) in
            [io::ErrorKind::Unsupported, io::ErrorKind::PermissionDenied]
                .into_iter()
                .enumerate()
        {
            let output = temporary.0.join(format!("recovered-{index}.rr001"));
            publish_no_replace_with(&source, &output, |_, _| {
                Err(io::Error::new(
                    hard_link_error,
                    "hard links are unavailable on this filesystem",
                ))
            })
            .expect("copy fallback should publish the bundle");
            assert_eq!(fs::read(&output).expect("read published bundle"), bundle);

            let existing = b"preserve an output created before the fallback";
            fs::write(&output, existing).expect("write sentinel for no-clobber check");
            let result = publish_no_replace_with(&source, &output, |_, _| {
                Err(io::Error::new(
                    hard_link_error,
                    "hard links are unavailable on this filesystem",
                ))
            });
            assert_eq!(
                result
                    .expect_err("existing output must be preserved")
                    .kind(),
                io::ErrorKind::AlreadyExists
            );
            assert_eq!(fs::read(&output).expect("read preserved output"), existing);
        }
    }
}
