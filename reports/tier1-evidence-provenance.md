# Tier 1 evidence provenance

These reports record trials run from the local Project Parity validation workspace, not from the baseline GitHub revision identified below.

At capture time, GitHub `main` was `75b5b12a85312b7e66a5d0adced1866bc6d89116`. The QEMU report identifies the tested recovery capsule as SHA-256 `dd96d7ae7fe6b2690319344c1b04f6e8ad90b7aeefafa5e92fbc3efdef4f80c5`; the capsule currently on that `main` revision is SHA-256 `5dbf976382a12a94a98992fb44d650a2a7b023126b181cb732b3ca3b6686dade`. The validation workspace also differed from `main` in the verifier, capsule builder and README, and contained additional Tier 1 helper files not present at that revision.

The 200-stripe scale report states that it used QEMU-built release CLIs on a native AArch64 sandbox host; it does not identify a Git commit or capsule hash. Consequently, the QEMU and scale reports are evidence for the validation workspace snapshot, not the earlier baseline GitHub revision. Neither report is physical Raspberry Pi evidence, and the QEMU report explicitly states that the normal systemd boot path and stack high-water measurement remain unvalidated.

This branch imports the verifier, capsule builder, README, test-only signer, Tier 1 harness and recovery capsule from the validation workspace alongside these reports. The committed capsule matches the QEMU-tested SHA-256 above, and its adjacent checksum sidecar has been corrected to match. The reports remain evidence for that validation snapshot only; they are not retroactive evidence for the earlier `75b5b12` revision.
