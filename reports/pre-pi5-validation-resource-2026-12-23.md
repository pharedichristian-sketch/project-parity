# Pre-Raspberry Pi 5 validation: scoped resource measurements — 2026-12-24 update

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

All five runs used QEMU 8.2.2 on the six-CPU AArch64 cloud host, `raspi3b`/Cortex-A53, four guest vCPUs, 1 GiB guest RAM, TCG multithread, raw 8 GiB logical guest images, and no network. Each used the current source commit and capsule above, a separate guest-image clone, kernel SHA-256 `893b8a6de21c16d7e1031df0083a62b35804f5b9e7a0c44d60a5a8898fb1fecd`, and DTB SHA-256 `f8c5188a8e16ed64455491898fc9292f5a95e849e7e9909856c4198ff1b38a01`; per-attempt command differences and outcomes are documented in the [QEMU report](pre-pi5-validation-qemu-2026-12-23.md).

| Attempt | Wall | Child user / system CPU | QEMU-process RSS | QEMU `/proc` I/O counters | Result |
|---|---:|---:|---:|---:|---|
| 1 — wrong serial mapping | 30.004 s | 31.515 / 2.560 s | sampled max 1,249,271,808 bytes; `wait4` max 1,245,680 KiB | read 108,630,016 bytes; write 4,112,384 bytes | QEMU exited 0; no guest runner artifacts. |
| 2 — corrected `ttyAMA1` serial | 30.004 s | 31.408 / 2.680 s | sampled max 1,247,703,040 bytes; `wait4` max 1,223,448 KiB | read 2,129,920 bytes; write 3,493,888 bytes | QEMU exited 0; systemd started but the runner did not. |
| 3 — QMP reset diagnostic | 690.069 s | 867.252 / 65.107 s | sampled max 1,308,700,672 bytes; `wait4` max 1,279,544 KiB | read 138,084,352 bytes; write 59,932,672 bytes | 27 guest-reset events; stopped by operator before the 7,200-second watchdog. No runner artifacts. |
| 4 — watchdog override, harness workdir collision | 7,200.219 s | 8,313.672 / 197.858 s | sampled max 2,184,642,560 bytes; `wait4` max 2,135,372 KiB | read 2,435,358,720 bytes; write 4,959,752,192 bytes | Zero QMP resets; no guest shutdown; host monitor timed out. Runner refused a pre-existing exclusive work directory; later `userconfig.service` wait consumed the remaining host limit. |
| 5 — clean-clone Tier 1 pass | 3,472.147 s | 8,668.790 / 213.268 s | sampled max 2,192,093,184 bytes; `wait4` max 2,145,192 KiB | read 2,393,202,688 bytes; write 4,886,265,856 bytes | Zero QMP resets; Tier 1 pass marker, guest shutdown, QEMU exit 0, no timeout. |

The QEMU-process `read_bytes`/`write_bytes` counters are cumulative Linux `/proc` values. They are **not** guest block-device throughput; cache behavior can affect them. Sampled RSS can miss brief peaks. QEMU RSS includes the emulator and guest-memory mapping, so it is not a guest application’s RAM measurement. The guest kernel reports 983,040 KiB total memory at boot. Attempt 5's guest Tier 1 JSON independently recorded 106.423 s trial elapsed time, 78.684 s child user CPU, 14.901 s child system CPU, and 186,236 KiB cumulative child peak RSS; the latter is not a per-process peak. These are trial-reported guest process measurements, not physical Pi measurements.

The expanded disk image was 8,589,934,592 bytes logical size. Attempt 5's guest `df` at the end of the run reported 4,188,880,896 bytes used and 3,242,565,632 bytes available on `/dev/root` (57% used). This is an after-run point observation, not a sustained I/O benchmark. On attempt 3, a read-only `e2fsck -fn` after the operator stop reported orphan/journal-related filesystem errors; no repair or journal replay was performed, and that image was not reused. Attempt 5 completed without an observed storage exhaustion or filesystem error; its disposable clone was removed only after its logs, report, work artifacts, and image hashes were safely archived.

## Measurements not available

- **Stack high-water:** not measured. No reliable stack-watermark instrumentation was executed; no value is inferred.
- **QEMU guest build resource breakdown:** not separately instrumented. Attempt 5 completed capsule extraction, offline build, and Tier 1, but the guest report does not provide per-process peak memory or stack usage for those stages.
- **Raspberry Pi 5 RAM, CPU, storage, duration, or stack:** not measured; no Pi 5 hardware was attached.
- **GitHub-hosted x86_64 CI resource profile:** not used for these scoped measurements. Its passing jobs establish test outcomes, not a comparable resource benchmark.

The [host Tier 1 JSON](pre-pi5-validation-host-report-2026-12-23.json) contains native host provenance and timings. The [QEMU report](pre-pi5-validation-qemu-2026-12-23.md) links each run’s command, monitor summary, process samples, serial/QMP evidence, and successful guest report. The complete new attempt package is [`pre-pi5-qemu-attempts-2026-12-24`](pre-pi5-qemu-attempts-2026-12-24/README.md) with a verified SHA-256 manifest. These results do not establish production readiness or physical Pi performance.
