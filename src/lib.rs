#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! Minimal, allocation-free RR-001 core components.

pub mod archive_verify;
pub mod crc32c;
pub mod manifest;
pub mod merkle;
pub mod parity_commitment;
pub mod record;
pub mod reed_solomon;
pub mod signature_envelope;
pub mod signature_verify;

pub use record::{RecordError, ValidatedRecord, encode_record, validate_record};

/// Exact serialized size of an RR-001 v1 data record.
pub const RECORD_LEN: usize = 4_140;
/// Maximum RR-001 v1 payload size.
pub const MAX_PAYLOAD_LEN: usize = 4_096;
/// Byte offset at which the payload slot begins.
pub const PAYLOAD_OFFSET: usize = 40;
/// Byte offset at which the stored CRC-32C begins.
pub const CRC_OFFSET: usize = 4_136;
