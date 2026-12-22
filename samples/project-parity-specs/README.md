# Project Parity specification archive sample

This sample carries a deterministic RR-001 archive of the four public normative/operational specifications listed in `SAMPLE-MANIFEST.json`. Only the manifest and surviving shards are stored: four shard positions are erased in every stripe.

Recover and verify it from the repository or extracted capsule with:

```sh
./target/release/rr001-recover samples/project-parity-specs/damaged-shards recovered-docs.rr001
./target/release/rr001-verify recovered-docs.rr001
python3 tools/extract_sample_documents.py recovered-docs.rr001 output-docs/
```

The archive is intentionally unsigned. Its manifest commitments verify recovered bytes relative to the supplied manifest; they do not prove who authored or authorized the content. The recorded expected bundle hash is reproducibility metadata, not an independent trust anchor.
