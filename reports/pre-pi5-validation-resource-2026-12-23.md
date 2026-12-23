# Pre-Raspberry Pi 5 validation: scoped resource measurements — 2026-12-23

These measurements are tied to the exact executions below. Native AArch64 host measurements, QEMU/TCG host-process measurements, x86_64 CI, and physical Raspberry Pi measurements are distinct evidence classes. No Raspberry Pi 5 or other physical-board run was performed.

## Native AArch64 host Tier 1

**Source commit:** `10ef3cedd19a4f82d7c2a7fac5b4cbf54eb17195`

**Capsule SHA-256:** `70e7f3cf8aaca3800aceaeb5c6118f457ffc3e010bade5f312e3359b3050f45f`

**Environment:** Linux AArch64, six host CPUs, Python 3.12.3; offline host trial, not QEMU.

| Measure | Observed value | Scope / caveat |
|---|---:|---|
| Tier 1 elapsed time | 2,313,761,871 ns | Trial report’s wall measurement. |
| Child user CPU | 1.914495 s | Trial process children. |
| Child system CPU | 0.144270 s | Trial process children. |
| Cumulative child peak RSS | 258,328 KiB | `getrusage` cumulative child peak; not a per-process peak. |
| Release `rr001-verify` | 637,424 bytes | Exact `stat` of capsule build output. |
| Release `rr001-recover` | 559,872 bytes | Exact `stat` of capsule build output. |
| Release `rr001-mldsa-verify` | 560,216 bytes | Exact `stat` of capsule build output. |

The report’s recovery fixture has 20 records, two stripes, and 14 shards per stripe. The recovered output matched SHA-256 `88d1eefe51e8bc0133bc5f0417fc0f63a984c86e23eecdd579ae6c8eb00111bd`. These are host-only measurements and are not predictive of Raspberry Pi performance.

## QEMU/TCG host-process measurements

All three runs used QEMU 8.2.2 on the six-CPU AArch64 cloud host, `raspi3b`/Cortex-A53, four guest vCPUs, 1 GiB guest RAM, TCG multithread, raw 8 GiB logical guest images, and no network. Each run used the current source commit and capsule above, its own expanded guest-image clone, kernel SHA-256 `893b8a6de21c16d7e1031df0083a62b35804f5b9e7a0c44d60a5a8898fb1fecd`, and DTB SHA-256 `f8c5188a8e16ed64455491898fc9292f5a95e849e7e9909856c4198ff1b38a01`.

| Attempt | Wall | Child user / system CPU | QEMU-process RSS | QEMU `/proc` I/O counters | Result |
|---|---:|---:|---:|---:|---|
| 1 — wrong serial mapping | 30.004 s | 31.515 / 2.560 s | sampled max 1,249,271,808 bytes; `wait4` max 1,245,680 KiB | read 108,630,016 bytes; write 4,112,384 bytes | QEMU exited 0; no guest runner artifacts. |
| 2 — corrected `ttyAMA1` serial | 30.004 s | 31.408 / 2.680 s | sampled max 1,247,703,040 bytes; `wait4` max 1,223,448 KiB | read 2,129,920 bytes; write 3,493,888 bytes | QEMU exited 0; systemd started but the runner did not. |
| 3 — QMP reset diagnostic | 690.069 s | 867.252 / 65.107 s | sampled max 1,308,700,672 bytes; `wait4` max 1,279,544 KiB | read 138,084,352 bytes; write 59,932,672 bytes | 27 guest-reset events; stopped by operator before the 7,200-second watchdog. No runner artifacts. |

The QMP run’s last sample recorded 20,927,348 KiB host memory available; the host’s recorded total was 24,999,560 KiB. The QEMU-process `read_bytes`/`write_bytes` counters are cumulative Linux `/proc` values. They are **not** guest block-device throughput; cache behavior can affect them. Sampled RSS can miss brief peaks. QEMU RSS includes the emulator and guest-memory mapping, so it is not a guest application’s RAM measurement. The guest kernel reports 983,040 KiB total memory at boot, but no RR-001 process started in QEMU and no guest application peak-RSS value was collected.

The expanded disk image was 8,589,934,592 bytes logical size. No trustworthy guest `df`-before/after measurement exists because the runner never started. On the third image, a read-only `e2fsck -fn` after the operator stop reported orphan/journal-related filesystem errors; no repair or journal replay was performed, and that image was not reused. The guest did mount its root filesystem on each observed boot, but this does not establish sustained guest storage throughput.

## Measurements not available

- **Stack high-water:** not measured. No reliable stack-watermark instrumentation was executed; no value is inferred.
- **QEMU recovery or build resource use:** unavailable. Capsule extraction, offline build, and Tier 1 never began in the guest.
- **Raspberry Pi 5 RAM, CPU, storage, duration, or stack:** not measured; no Pi 5 hardware was attached.
- **GitHub-hosted x86_64 CI resource profile:** not used for these scoped measurements. Its passing jobs establish test outcomes, not a comparable resource benchmark.

The [host Tier 1 JSON](pre-pi5-validation-host-report-2026-12-23.json) contains native host provenance and timings. The [QEMU report](pre-pi5-validation-qemu-2026-12-23.md) links each run’s command, monitor summary, process samples and serial/QMP evidence. These results do not establish production readiness or physical Pi performance.
