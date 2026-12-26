# Offline capsule and recovery operator runbook

This runbook describes the current host recovery workflow. It is suitable for rehearsals and controlled recovery work after the software has been independently reviewed for the intended deployment. The present ML-DSA verifier is reference-only, and target-hardware evidence is still open.

## Preserve the recovery materials

Keep at least two independently stored copies of the capsule archive, this runbook, the standard-library intake scripts, and a digest obtained through a separately authenticated channel. A checksum stored beside an archive detects accidental damage only when the checksum itself is trusted. The capsule's inventory checks internal consistency; it does not authenticate its publisher.

The safe intake script must be available before extracting the archive. Preserve `tools/extract_capsule.py` together with `tools/verify_capsule.py` on trusted media or obtain them from a separately authenticated project release. Record the source commit, archive SHA-256, and the source of the expected digest in the recovery record.

## Safely inspect and build the capsule

Use a new, empty destination path. The extractor refuses an existing destination, performs archive path/type/size checks, verifies the capsule inventory, then publishes the extracted directory. Pass the independently obtained digest when available:

```text
python3 tools/extract_capsule.py rr001-recovery-capsule.tar.gz capsule \
  --expected-sha256 <64-lowercase-hex-digest>
python3 tools/verify_capsule.py capsule
cd capsule
sh BUILD-OFFLINE.sh
```

If the digest does not match, if extraction or inventory verification fails, or if any offline build check fails, stop. Preserve the original archive and capture the error output. Do not work around failed integrity checks by editing the inventory or extracting with a general-purpose tool into a trusted destination.

## Preserve source media and stage inputs

Write-protect source media where the hardware supports it. Create a forensic copy of the shard directory on separate working storage. Keep the source media untouched. Ensure the copy contains `manifest.bin` and the expected `data/` and `parity/` files.

Record a sorted SHA-256 listing of every regular input file before recovery. Store the listing outside the input directory. Confirm that the output path is new and located outside the shard input directory. Prefer a different physical device for output where available. Never use the original source media as the output target.

## Recover and verify

From the extracted capsule, build or use its pinned release binaries. Select a fresh, nonexistent output name. Run recovery and then verify the complete output bundle:

```text
./target/release/rr001-recover /path/to/working-shards /path/to/new-device/recovered.rr001
./target/release/rr001-verify /path/to/new-device/recovered.rr001
sha256sum /path/to/new-device/recovered.rr001
```

A successful recovery exit and successful independent bundle verification are both required. Record the commands, exit codes, capsule digest, source-file listing, output digest, host or target identity, software commit, and operator notes. Keep the source media and working copy until the recovered output has been copied to the planned independent destinations and checked again.

## Stop conditions and interpretation

Stop and preserve all inputs if recovery reports too few surviving shards, inconsistent shards, a malformed manifest, a failed commitment, or any unexpected I/O error. Do not delete, rename, or repair source shards to force a successful result. Make a new working copy before any further investigative action.

A verified bundle establishes consistency with the supplied RR-001 manifest commitments. It does not by itself establish authorship, signer authorization, trusted signing time, newest state, or absence of a fork. Signature and trust-evidence evaluation is a separate step and requires independently selected anchors. An `unknown` trust or checkpoint result is not authorization to claim provenance or currentness.

## Practice and target evidence

Run the packaged Tier 1 trial from a fresh work directory before relying on a host environment. The trial harness refuses pre-existing work directories and retains files only at the requested new path. Record its report with the exact source commit and capsule hash.

A host CI or sandbox result is not Raspberry Pi evidence. A production deployment still requires the target boot/storage configuration, memory and runtime measurements, key/trust lifecycle procedures, external cryptographic review, and rollback-resistant accepted-head storage to be selected and tested for that deployment. The last recorded QEMU attempt timed out on an older capsule before producing serial output or a guest report; it is inconclusive.
