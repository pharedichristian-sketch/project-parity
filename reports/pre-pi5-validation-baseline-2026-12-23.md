# Pre-Pi 5 validation baseline — 2026-12-23

At baseline, the active PR is at `10ef3cedd19a4f82d7c2a7fac5b4cbf54eb17195`, and the checked-in recovery capsule is `70e7f3cf8aaca3800aceaeb5c6118f457ffc3e010bade5f312e3359b3050f45f`. The latest exact-head CI run passed all four jobs. No source or documentation changes had been made for this assignment when this baseline was recorded.

## Repository and current inputs

The working branch is `parity/uploaded-zip-20261222`. Local `HEAD` and `origin/parity/uploaded-zip-20261222` both resolve to `10ef3cedd19a4f82d7c2a7fac5b4cbf54eb17195`. The clean baseline worktree contains 298 tracked files: 221 reports, 13 each in `src`, `samples`, and `tools`, 12 specifications, 9 tests, 6 vector files, 2 distribution files, 7 root files, 1 example, and 1 workflow file. A generated Python bytecode cache was removed before recording this state.

`dist/rr001-recovery-capsule.tar.gz` is 5,539,795 bytes. Its sidecar contains the digest above, and `sha256sum -c` returned `OK`. The README was read before inspecting the rest of the project. Its founder statement and exact priority line remain unchanged: **“Project Parity was founded by Basie Pharedi. Our priorities are ordered: Recoverability first. Verifiability second. Provenance third. Longevity throughout.”**

## Exact-head CI evidence

PR #1 is open on the baseline branch and points to `10ef3cedd19a4f82d7c2a7fac5b4cbf54eb17195`. Actions run `51357158113` completed successfully on that PR head. Its four successful jobs were Rust format/lint/tests, offline capsule and host Tier 1, Python reference/trust/capsule tests, and independent ML-DSA-65 vectors. The CI workflow checks formatting, Clippy, locked Rust tests, an embedded `no_std` target, capsule checksum and safe extraction, two deterministic capsule rebuilds, an offline build and host Tier 1 trial, Python tests, and locked independent cryptographic vectors. [1] [2]

The uploaded host Tier 1 report records capsule digest `70e7f3cf8aaca3800aceaeb5c6118f457ffc3e010bade5f312e3359b3050f45f` and source commit `66d348db6e33fdee0b215dff23eac2f1f7c8f395`. That source commit is the pull-request merge commit, with parents `75b5b12a85312b7e66a5d0adced1866bc6d89116` and the PR head `10ef3cedd19a4f82d7c2a7fac5b4cbf54eb17195`. The run metadata itself identifies the PR head, so both identities are retained rather than treating them as interchangeable. [1] [2]

The uploaded host report is x86_64 GitHub Actions evidence, not QEMU or Pi evidence. It reports trial elapsed time of 1,165,959,046 ns, child CPU deltas of 0.772 user seconds and 0.154 system seconds, and cumulative child peak RSS of 262,916 KiB. The report itself cautions that this is not a per-process peak-RAM measurement. Its per-case output and command records are retained at `/tmp/project-parity-ci-51357158113/tier1-report.json` in this validation environment.

## Existing QEMU attempts are separate evidence

| Attempt | Source commit | Capsule SHA-256 | Guest setup and result |
|---|---|---|---|
| Three-hour attempt, report `tier1-qemu-fresh-20261223.md` | Not recorded | `e60877fd7dddddbba4bfd4b97f44fbbae16177f36416f87a7dfc89ff0b4e321b` | QEMU 8.2.2, TCG, `raspi3b`, four vCPUs, 1 GiB RAM, no network. The watchdog returned 124 after three hours. The guest root still contained the 205,459,823-byte toolchain archive and a partial Rust 1.100.1 AArch64 tree. The capsule had not been extracted and no Tier 1 report existed. The modified guest disk image SHA-256 is `72e5115c701aa54ac23fd00a8a22cfe7e04b307da5aecb14b2cbd20d40c01211`; the source Raspberry Pi OS image SHA-256 is recorded in the existing QEMU report. |
| Separate two-hour attempt in `/tmp/rr001-qemu-final-PREAP4` | `6a4c826d8b116b0b09ebb80c90ab30ba08d99fd6` | `ef1c64ee3790237a38091f305cf4843a9630202ed869d4f8b347b58e8f1ec783` | QEMU 8.2.2, TCG multi-thread, `raspi3b`, Cortex-A53, four vCPUs, 1 GiB RAM, no network, raw disk explicitly specified. The guest image had the pinned Rust toolchain pre-staged. The 7,200-second watchdog returned 124; both serial logs were zero bytes, the host log contained only QEMU's timeout termination, and no guest Tier 1 report or completion marker existed. The input guest disk image SHA-256 is `80a4592a777f49d3efe998f9a68f03d3feea3278880cd5444ae89598f41831dd`. |

The three-hour report identifies the **stage** at timeout, not a proven CPU, RAM, storage, archive, or filesystem root cause. Its retained launch log shows a raw-image probing warning and QEMU termination, but does not preserve the complete QEMU invocation or host CPU/I/O samples. Read-only, no-journal-replay inspection found 4,710,039,552 bytes free in that image's root filesystem after the timeout. That rules out a full root filesystem at inspection time; it does not identify why extraction was slow.

The separate two-hour command used `timeout --foreground 7200s qemu-system-aarch64 -accel tcg,thread=multi -machine raspi3b -cpu cortex-a53 -smp 4 -m 1024`, the staged `kernel8.img` and `bcm2710-rpi-3-b.dtb`, `-drive file=<image>,format=raw,if=sd,index=0`, `root=/dev/mmcblk0p2`, both `console=ttyAMA0,115200` and `console=ttyS0,115200`, `init=/opt/parity-trial/run_guest_trial.sh`, two serial-file backends, `-display none -monitor none -nic none -no-reboot`. The guest image had the toolchain under `/opt/parity-trial/rust`; its capsule was still `ef1c64ee…`, not the current PR capsule. Read-only inspection found 4,796,612,608 bytes free in its root filesystem after the timeout. There is no current-capsule QEMU result at baseline.

The available host is an AArch64 Neoverse-N1 cloud sandbox with six CPUs, 12 GiB RAM, no swap, and 25 GiB free on the filesystem. These are present-environment facts, not historical measurements from either failed QEMU process. No physical Raspberry Pi was attached.

## Baseline conclusion

The current PR has passing exact-head CI and a verified capsule. Neither retained QEMU attempt tested the current capsule. The three-hour attempt stopped during in-guest toolchain extraction without diagnostic telemetry. The separate pre-staged attempt stopped without serial output or guest completion evidence. The failure mechanism remains unproven; a new current-capsule QEMU run must capture startup markers, serial output, and host process resource samples before any cause is attributed.

## 2026-12-24 QEMU evidence addendum

This section updates the historical 2026-12-23 snapshot without rewriting it. A fresh clone of the pinned pristine image, tested against source commit `10ef3cedd19a4f82d7c2a7fac5b4cbf54eb17195` and capsule SHA-256 `70e7f3cf8aaca3800aceaeb5c6118f457ffc3e010bade5f312e3359b3050f45f`, completed the existing Tier 1 runner under QEMU 8.2.2 `raspi3b` emulation. Attempt 5 had zero QMP resets, wrote the guest pass marker, requested graceful poweroff, emitted QMP guest shutdown/STOP, and exited QEMU with code 0. Attempt 4 remains separate: the watchdog override prevented observed resets, but a harness-created work-directory collision correctly stopped the runner, after which `userconfig.service` waited until the two-hour host timeout. Attempt 5 corrected only that temporary harness setup; RR-001, the capsule, and normative specifications were unchanged.

This closes the current-capsule QEMU emulation milestone for the recorded `raspi3b` scope only; it does not constitute Pi 5 or physical-board evidence, production authorization, or a claim of multiple-run statistical reliability. The SIGINT temporary-file cleanup issue remains separate and unresolved. See the [updated QEMU report](pre-pi5-validation-qemu-2026-12-23.md), [resource measurements](pre-pi5-validation-resource-2026-12-23.md), and [hash-manifested attempt artifacts](pre-pi5-qemu-attempts-2026-12-24/README.md).

## References

[1]: https://github.com/pharedichristian-sketch/project-parity/actions/runs/51357158113 "Actions run 51357158113"
[2]: https://github.com/pharedichristian-sketch/project-parity/pull/1 "Project Parity pull request 1"
[3]: https://github.com/pharedichristian-sketch/project-parity/blob/10ef3cedd19a4f82d7c2a7fac5b4cbf54eb17195/.github/workflows/ci.yml "CI workflow at baseline commit"
