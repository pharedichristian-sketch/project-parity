# RR-001 offline bundle layout

**Status:** Operational profile for the RR-001 v1 kernel. It does not change the RR-001 wire format.

An offline RR-001 bundle is a single file containing one manifest header, all data records in sequence order, and all parity shards in stripe order. The layout is deliberately simple so it can be inspected and copied with basic tools.

```text
+----------------------+  offset 0
| 140-byte manifest    |
+----------------------+
| data record 0        | 4,140 bytes
+----------------------+
| data record 1        |
+----------------------+
| ...                  |
+----------------------+
| data record N - 1    |
+----------------------+
| stripe 0 parity 0    | 4,140 bytes
+----------------------+
| stripe 0 parity 1    |
+----------------------+
| stripe 0 parity 2    |
+----------------------+
| stripe 0 parity 3    |
+----------------------+
| stripe 1 parity 0    |
+----------------------+
| ...                  |
+----------------------+
```

The data section contains `total_leaves` records. The parity section contains `stripe_count * 4` parity shards. Within each stripe, parity indexes are ordered 0 through 3. The exact expected file length is:

```text
140 + (total_leaves * 4,140) + (stripe_count * 4 * 4,140)
```

A bundle with any other length is invalid. The verifier reads the manifest first, checks this length before verification, and then seeks to each requested record or parity shard while retaining only fixed-size scratch buffers.

## Verification command

From the repository root:

```text
cargo run --locked --release --bin rr001-verify -- path/to/archive.rr001
```

The command is offline and non-destructive. It never overwrites the source bundle. It verifies record structure, CRCs, data commitments, generated parity, parity commitments and both manifest roots. A successful result proves internal consistency relative to the supplied manifest. It does not by itself establish that the manifest came from an authorized signer; use the detached signature and preserved trust evidence for that decision.

The bundle profile is intentionally a verification milestone. A future recovery profile may represent missing shards separately and write reconstructed records to a new output bundle. It MUST preserve the source bundle and MUST report whether recovery was complete, partial or impossible.
