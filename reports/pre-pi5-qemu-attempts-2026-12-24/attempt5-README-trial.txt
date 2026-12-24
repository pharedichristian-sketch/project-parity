Project Parity QEMU clean-image Tier 1 retry, 2026-12-24

Intent: reproduce boot and Tier 1 using a fresh sparse raw clone of the pinned pristine Raspberry Pi OS image. The pristine source file must remain unchanged.

Inputs pinned by prepare_trial.sh:
- pristine image SHA-256 eeb76a2bec3d755afe14cca833dded457e31dbdc5048bfbef50d8d855d7c5d86
- source commit 10ef3cedd19a4f82d7c2a7fac5b4cbf54eb17195
- recovery capsule SHA-256 70e7f3cf8aaca3800aceaeb5c6118f457ffc3e010bade5f312e3359b3050f45f
- Rust 1.100.1 AArch64 toolchain archive SHA-256 2d09b3f40ba1f0eb01d5cc6d984b2241ea775b69c1c995c61b4381efab9487c0

Harness-only correction: do not pre-create the Tier 1 work directory; direct the existing runner to a unique path that the existing RR-001 program itself creates. No RR-001 source, algorithms, recovery semantics, normative specification, or capsule contents are changed.

QEMU conditions: raspi3b / Cortex-A53, TCG multithread, 4 vCPUs, 1 GiB, network disabled, QMP enabled, -no-reboot/-no-shutdown, serial capture, and systemd.watchdog_device=/dev/watchdog666 on the kernel command line. This is Pi 3B emulation, not Pi 5 or physical-board evidence.
