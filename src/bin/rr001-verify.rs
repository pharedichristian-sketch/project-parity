//! Offline RR-001 bundle verifier.
//!
//! The binary is deliberately a thin std wrapper around the no_std kernel. It
//! performs no network access and reads one fixed-size shard at a time.

use std::env;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

use rr001::RECORD_LEN;
use rr001::archive_verify::{ArchiveSource, verify_archive_streaming};
use rr001::manifest::{MANIFEST_HEADER_LEN, parse_manifest_header};
use rr001::reed_solomon::{DATA_SHARDS, PARITY_SHARDS};

struct FileSource {
    file: File,
    data_offset: u64,
    parity_offset: u64,
}

impl FileSource {
    fn open(path: &Path, total_leaves: u64, stripe_count: u64) -> io::Result<Self> {
        let data_len = total_leaves
            .checked_mul(RECORD_LEN as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "data length overflow"))?;
        let parity_len = stripe_count
            .checked_mul(PARITY_SHARDS as u64)
            .and_then(|count| count.checked_mul(RECORD_LEN as u64))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "parity length overflow"))?;
        let expected_len = (MANIFEST_HEADER_LEN as u64)
            .checked_add(data_len)
            .and_then(|length| length.checked_add(parity_len))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bundle length overflow"))?;
        let file = File::open(path)?;
        let actual_len = file.metadata()?.len();
        if actual_len != expected_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("bundle length is {actual_len}, expected {expected_len}"),
            ));
        }
        Ok(Self {
            file,
            data_offset: MANIFEST_HEADER_LEN as u64,
            parity_offset: MANIFEST_HEADER_LEN as u64 + data_len,
        })
    }

    fn read_at(&mut self, offset: u64, output: &mut [u8]) -> io::Result<()> {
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
        let offset = sequence
            .checked_mul(RECORD_LEN as u64)
            .and_then(|offset| self.data_offset.checked_add(offset))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "data offset overflow"))?;
        self.read_at(offset, output)
    }

    fn read_parity_shard(
        &mut self,
        stripe_index: u64,
        parity_index: u16,
        output: &mut [u8; RECORD_LEN],
    ) -> Result<(), Self::Error> {
        if usize::from(parity_index) >= PARITY_SHARDS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "parity index outside RR-001 v1",
            ));
        }
        let shard_index = stripe_index
            .checked_mul(PARITY_SHARDS as u64)
            .and_then(|index| index.checked_add(u64::from(parity_index)))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "parity offset overflow"))?;
        let offset = shard_index
            .checked_mul(RECORD_LEN as u64)
            .and_then(|offset| self.parity_offset.checked_add(offset))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "parity offset overflow"))?;
        self.read_at(offset, output)
    }
}

fn usage(program: &str) {
    eprintln!("usage: {program} <rr001-bundle>");
    eprintln!("verifies one offline RR-001 v1 bundle without network access");
}

fn run(path: &Path) -> io::Result<()> {
    let mut manifest_bytes = [0u8; MANIFEST_HEADER_LEN];
    File::open(path)?.read_exact(&mut manifest_bytes)?;
    let manifest = parse_manifest_header(&manifest_bytes).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid manifest: {error:?}"),
        )
    })?;
    let mut source = FileSource::open(path, manifest.total_leaves(), manifest.stripe_count())?;
    let mut data_scratch = [0u8; RECORD_LEN];
    let mut expected_parity_scratch = [[0u8; RECORD_LEN]; PARITY_SHARDS];
    let mut supplied_parity_scratch = [0u8; RECORD_LEN];
    verify_archive_streaming(
        &manifest_bytes,
        &mut source,
        &mut data_scratch,
        &mut expected_parity_scratch,
        &mut supplied_parity_scratch,
    )
    .map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("verification failed: {error:?}"),
        )
    })?;
    println!(
        "verified RR-001 v1: {} records, {} stripes, {} data shards and {} parity shards",
        manifest.total_leaves(),
        manifest.stripe_count(),
        DATA_SHARDS,
        PARITY_SHARDS
    );
    Ok(())
}

fn main() {
    let mut arguments = env::args();
    let program = arguments
        .next()
        .unwrap_or_else(|| "rr001-verify".to_owned());
    let Some(path) = arguments.next() else {
        usage(&program);
        std::process::exit(2);
    };
    if arguments.next().is_some() || path == "--help" || path == "-h" {
        usage(&program);
        std::process::exit(if path == "--help" || path == "-h" {
            0
        } else {
            2
        });
    }
    if let Err(error) = run(Path::new(&path)) {
        eprintln!("{program}: {error}");
        std::process::exit(1);
    }
}
