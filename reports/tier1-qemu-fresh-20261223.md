# Fresh QEMU Tier 1 attempt — 2026-12-23

**Result:** Timed out before the guest reached the RR-001 Tier 1 trial. This attempt produced no QEMU recovery evidence and is not a pass.

## Trial inputs

The guest used the official Raspberry Pi OS Lite 64-bit image dated 2026-12-22. The decompressed image SHA-256 was verified as `eeb76a2bec3d755afe14cca833dded457e31dbdc5048bfbef50d8d855d7c5d86`. QEMU 8.2.2 emulated a `raspi3b` using TCG, four vCPUs, 1 GiB RAM, and no network interface. The staged recovery capsule hash was `e60877fd7dddddbba4bfd4b97f44fbbae16177f36416f87a7dfc89ff0b4e321b`. The trial report did not capture a Git source commit.

The guest runner was `/opt/parity-trial/run_guest_trial.sh`. It first verifies and extracts a pinned Rust 1.100.1 AArch64 toolchain, then extracts the capsule, verifies its inventory, and runs `tools/run_tier1_trial.sh`. The expected guest report is `/opt/parity-trial/tier1-qemu-report.json`.

## Observed outcome

The QEMU watchdog stopped the process at the three-hour limit. The host exit marker contains `124`, the standard timeout exit code. The host log contains the raw-image format warning and QEMU termination signal. It contains no guest serial output.

After QEMU stopped, the guest partition was inspected read-only with ext4 journal replay disabled. The toolchain archive was still present and the Rust toolchain directory was only partially extracted. The capsule directory and expected Tier 1 report were absent. A read of one partial Rust library file returned `Bad message`; the interrupted filesystem was not used as recovery evidence.

These artifacts indicate the guest was still at the toolchain extraction stage when the watchdog stopped it. The recovery runner had not reached capsule verification or the Tier 1 test. The cause of the long startup remains unresolved. The raw-image warning and lack of host-visible progress also need correction or investigation.

## Next attempt

1. Start from a clean guest image and stage the extracted toolchain before boot, or otherwise avoid decompressing the 205 MB toolchain archive under TCG.
2. Pass the disk as an explicitly raw image to remove QEMU's format-probing warning.
3. Confirm the `raspi3b` serial-console mapping and make boot/progress markers visible to the host.
4. Run the complete guest trial and preserve its JSON report only after a clean guest shutdown. Do not reuse the timed-out image as a pass artifact.

The capsule built after this attempt for a later transcript-oracle change had SHA-256 `0e73558cb40db7607cba09befc65e9e12094fb34e459250203d9bfdffba086f4`. That is a historical post-attempt capsule, not the capsule used in the failed run or the current PR capsule. The current PR capsule SHA-256 is `70e7f3cf8aaca3800aceaeb5c6118f457ffc3e010bade5f312e3359b3050f45f`; no QEMU trial has tested it. No physical Raspberry Pi test was performed.
