# RR-001 offline recovery profile

**Status:** Operational profile for the RR-001 v1 kernel. It does not change the RR-001 wire format.

The recovery command consumes a directory containing a fixed `manifest.bin` and any surviving data and parity shards. Missing shard files and invalid data records are treated as erasures, as required by RR-001 §5. The input directory is never modified.

```text
input/
├── manifest.bin
├── data/
│   ├── 00000000.bin
│   ├── 00000001.bin
│   └── ...
└── parity/
    ├── 00000000-00.bin
    ├── 00000000-01.bin
    └── ...
```

Data names use the zero-based record sequence: `data/00000000.bin`. Parity names use the zero-based stripe and parity index: `parity/00000000-00.bin`. `manifest.bin` must be exactly 140 bytes and must describe the shard profile. Each present data record is validated for exact length, archive identifier, expected sequence, payload length, zero padding, and CRC-32C before it is selected by the decoder. A data file that fails any of these checks—including a truncated or oversized record—is reported to standard error and treated as an erasure. File-system read errors other than a missing file remain operational errors. Present parity files must be exactly 4,140 bytes; malformed-length or unreadable parity is an error, and a fixed-length parity shard that conflicts with the recovered data fails closed.

For every stripe, at least ten of the fourteen data and parity positions must be present. The decoder reconstructs all ten data records, checks every supplied shard for consistency, regenerates all four parity shards and writes a new complete single-file bundle.

```text
cargo run --locked --release --bin rr001-recover -- input-directory recovered.rr001
cargo run --locked --release --bin rr001-verify -- recovered.rr001
```

If and only if intentional replacement of an existing output is required, pass `--force` to `rr001-recover`. Without `--force`, publication refuses an existing path and uses no-clobber creation so a concurrently created file is not silently replaced.

Recovery fails closed when a stripe has fewer than ten surviving valid shard positions, when surviving valid shards are inconsistent, when reconstructed records fail their CRC or identity/sequence checks, or when the resulting bundle does not match both manifest commitment roots. Invalid data records are excluded before Reed–Solomon decoding; a data shard that passes record validation but conflicts with other surviving shards is not silently discarded.

The requested output path must be outside the input directory. The command constructs temporary files beside the output and verifies the completed bundle before publication. Without `--force`, it atomically links the verified file where hard links are supported. If the filesystem does not support hard links, it creates the output with exclusive `create_new`, copies the verified bundle, and calls `sync_all`; this fallback never replaces an existing path, including one created concurrently. An interruption during fallback copying can leave a partial output file. Treat the output as valid only when the command reports success, and remove any partial output before retrying. With `--force`, the command atomically renames over the requested path only after verification. A failed run leaves any pre-existing output unchanged and removes temporary files on a best-effort basis; interruption cleanup remains best-effort.

The current recovery wrapper uses ordinary host filesystem I/O and may allocate storage for one stripe. The trusted no_std kernel remains responsible for deterministic parsing, reconstruction and verification. A future constrained implementation may provide the same profile through caller-owned buffers.
