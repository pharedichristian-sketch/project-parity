# Tier 1 evidence provenance

These reports record trials run from the local Project Parity validation workspace, not from the baseline GitHub revision identified below.

At capture time, GitHub `main` was `75b5b12a85312b7e66a5d0adced1866bc6d89116`. The historical QEMU report identifies its tested recovery capsule as SHA-256 `dd96d7ae7fe6b2690319344c1b04f6e8ad90b7aeefafa5e92fbc3efdef4f80c5`; the capsule currently on that `main` revision is SHA-256 `5dbf976382a12a94a98992fb44d650a2a7b023126b181cb732b3ca3b6686dade`. The validation workspace also differed from `main` in the verifier, capsule builder and README, and contained additional Tier 1 helper files not present at that revision.

The 200-stripe scale report states that it used QEMU-built release CLIs on a native AArch64 sandbox host; it does not identify a Git commit or capsule hash. Consequently, the historical QEMU and scale reports are evidence for the validation workspace snapshot, not the earlier baseline GitHub revision. Neither report is physical Raspberry Pi evidence, and the QEMU report explicitly states that the normal systemd boot path and stack high-water measurement remain unvalidated.

The host recovery report [`tier1-host-report-d3be416.json`](tier1-host-report-d3be416.json) is tied to source commit `d3be416dbacab6e5bee88da9b49b7449f4e90350` and capsule SHA-256 `e60877fd7dddddbba4bfd4b97f44fbbae16177f36416f87a7dfc89ff0b4e321b`. In addition to its synthetic signature/negative-case fixture, that trial recovered the packaged, unsigned archive of four public Project Parity specifications from a one-stripe damaged shard set, verified the RR-001 bundle, extracted all four documents, and matched their bytes to the allowlisted sources. The recovered document bundle SHA-256 is `70d1e36ba787e9c6c2d6151044eefad52e36268dc5c67e5b59f265a447485697`. This demonstrates recovery and byte-level verification, not authorship or signer authorization.

The cryptographic-audit commit `dd1c26e133f8ea03aa47aee250034ce4351372f6` rebuilt the capsule deterministically; its checked-in SHA-256 is `0e73558cb40db7607cba09befc65e9e12094fb34e459250203d9bfdffba086f4`. That update added a test-only transcript digest oracle and did not change recovery or signature-verification behavior.

A fresh QEMU attempt on 2026-12-23 used the then-current capsule `e60877fd…` and timed out at the three-hour watchdog before reaching capsule extraction or the Tier 1 runner. The stopped guest image was inspected read-only with journal replay disabled; the toolchain archive remained, while the capsule directory and expected guest report were absent. It is not a QEMU pass or evidence for the current capsule. See [`tier1-qemu-fresh-20261223.md`](tier1-qemu-fresh-20261223.md) for the full inputs, observed artifacts, and next steps.

No physical Raspberry Pi test was run. None of these reports is retroactive evidence for the earlier `75b5b12` revision.
