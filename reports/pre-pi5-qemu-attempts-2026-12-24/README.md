# Current-capsule QEMU evidence — 2026-12-24

This directory preserves two distinct QEMU watchdog-override trials. Attempt 4 stopped repeated resets but its runner refused a pre-existing work directory, then the host monitor reached its two-hour limit while `userconfig.service` remained waiting. Attempt 5 used a fresh clone of the pinned pristine image and a harness-only work-directory correction; it completed the guest Tier 1 report, pass marker, and graceful poweroff.

`attempt4-*` contains the failed runner attempt’s exact command, monitor summary, QMP and process samples, serial logs, guest progress, staged-input hashes, and original runner. `attempt5-*` contains the successful command, QMP and process samples, serial logs, guest progress, report, test work artifacts, setup records, and the corrected runner and host setup/supervisor scripts. `SHA256SUMS` hashes every evidence file in this directory except itself.

The successful guest disk’s pre-run and post-run hashes are recorded in `attempt5-image-hashes.txt`; the large disposable image is not included. The pristine source image hash is recorded before and after, with no change. The QEMU report in the parent directory explains the reset diagnosis, the Tier 1 result, resource limits, sources, and the still-open physical Raspberry Pi 5 gate.
