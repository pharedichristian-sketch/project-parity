# RR-001 offline recovery profile

**Status:** Operational profile for the RR-001 v1 kernel. It does not change the RR-001 wire format.

The recovery command consumes a directory containing a fixed `manifest.bin` and any surviving data and parity shards. Missing shard files are treated as erasures. The input directory is never modified.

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

Data names use the zero-based record sequence: `data/00000000.bin`. Parity names use the zero-based stripe and parity index: `parity/00000000-00.bin`. Every present shard must be exactly 4,140 bytes. `manifest.bin` must be exactly 140 bytes and must describe the shard profile.

For every stripe, at least ten of the fourteen data and parity positions must be present. The decoder reconstructs all ten data records, checks every supplied shard for consistency, regenerates all four parity shards and writes a new complete single-file bundle.

```text
cargo run --locked --release --bin rr001-recover -- input-directory recovered.rr001
cargo run --locked --release --bin rr001-verify -- recovered.rr001
```

Recovery fails closed when a stripe has fewer than ten surviving shards, when surviving shards are inconsistent, when a recovered record fails its CRC or identity/sequence checks, or when the resulting bundle does not match both manifest commitment roots.

The requested output path must be outside the input directory. The command constructs temporary files beside the output, verifies the completed bundle before publication, then atomically renames the verified bundle to the requested output path. A failed run leaves any pre-existing output unchanged and removes temporary files on a best-effort basis. Operators must treat the requested output as valid only when the command reports success.

The current recovery wrapper uses ordinary host filesystem I/O and may allocate storage for one stripe. The trusted no_std kernel remains responsible for deterministic parsing, reconstruction and verification. A future constrained implementation may provide the same profile through caller-owned buffers.
