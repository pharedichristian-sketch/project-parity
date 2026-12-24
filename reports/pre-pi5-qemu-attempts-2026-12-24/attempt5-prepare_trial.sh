#!/bin/bash
set -Eeuo pipefail
W=/tmp/project-parity-qemu-success-20261224
SRC=/tmp/parity-qemu-20261223/raspios-lite-arm64-2026-12-22.img
IMG="$W/raspios-watchdogfix.raw"
CAPSULE=/home/ubuntu/project-parity-github/dist/rr001-recovery-capsule.tar.gz
RUST=/tmp/parity-qemu-20261223/rust-1.100.1-aarch64-toolchain.tar.gz
KERNEL=/tmp/parity-qemu-20261223/boot/kernel8.img
DTB=/tmp/parity-qemu-20261223/boot/bcm2710-rpi-3-b.dtb
MNT="$W/rootfs"
BASE="$MNT/opt/parity-trial"
EXPECTED_IMAGE=eeb76a2bec3d755afe14cca833dded457e31dbdc5048bfbef50d8d855d7c5d86
EXPECTED_CAPSULE=70e7f3cf8aaca3800aceaeb5c6118f457ffc3e010bade5f312e3359b3050f45f
EXPECTED_RUST=2d09b3f40ba1f0eb01d5cc6d984b2241ea775b69c1c995c61b4381efab9487c0
mkdir -p "$MNT"
test "$(sha256sum "$SRC" | cut -d' ' -f1)" = "$EXPECTED_IMAGE"
test "$(sha256sum "$CAPSULE" | cut -d' ' -f1)" = "$EXPECTED_CAPSULE"
test "$(sha256sum "$RUST" | cut -d' ' -f1)" = "$EXPECTED_RUST"
test ! -e "$IMG"
# A sparse full clone keeps the pristine input immutable and limits host storage use.
cp --sparse=always "$SRC" "$IMG"
truncate -s 8589934592 "$IMG"
sfdisk --dump "$SRC" > "$W/partition-table-original.txt"
python3 - "$W/partition-table-original.txt" "$W/partition-table-expanded.txt" "$SRC" "$IMG" <<'PY'
from pathlib import Path
import re
import sys
src_table, dst_table = map(Path, sys.argv[1:3])
source_image, trial_image = sys.argv[3:5]
s = src_table.read_text()
assert 'label-id: 0x2cbb566d' in s
s = s.replace(source_image, trial_image)
pattern = re.compile(r'^(.*: start=\s*1064960,\s*size=\s*)5029888(,\s*type=83)$', re.M)
s, n = pattern.subn(r'\g<1>15712256\g<2>', s)
assert n == 1, s
assert '/dev/' not in s
Path(dst_table).write_text(s)
PY
sfdisk "$IMG" < "$W/partition-table-expanded.txt"
fdisk -l "$IMG" > "$W/partition-table-after.txt"
cat "$W/partition-table-after.txt"
OFFSET=$((1064960*512))
LIMIT=$((15712256*512))
ROOTLOOP=$(sudo losetup --find --show --offset "$OFFSET" --sizelimit "$LIMIT" "$IMG")
printf '%s\n' "$ROOTLOOP" > "$W/rootfs-loop-device.txt"
cleanup(){ sudo umount "$MNT" 2>/dev/null || true; sudo losetup -d "$ROOTLOOP" 2>/dev/null || true; }
trap cleanup EXIT
set +e
sudo e2fsck -f -p "$ROOTLOOP" > "$W/e2fsck-pre-resize.txt" 2>&1
fsck_rc=$?
set -e
cat "$W/e2fsck-pre-resize.txt"
if (( fsck_rc > 1 )); then echo "e2fsck failed rc=$fsck_rc" >&2; exit "$fsck_rc"; fi
sudo resize2fs "$ROOTLOOP" | tee "$W/resize2fs.txt"
sudo mount "$ROOTLOOP" "$MNT"
# All guest-side writes are confined to this disposable raw clone.
sudo install -d -m 0755 "$BASE/rust" "$BASE/capsule" "$BASE/cargo-home"
sudo install -m 0644 "$CAPSULE" "$BASE/rr001-recovery-capsule.tar.gz"
sudo install -m 0644 "$RUST" "$BASE/rust-toolchain-source.tar.gz"
sudo tar -xzf "$RUST" -C "$BASE/rust"
sudo install -m 0755 "$W/run_guest_trial.sh" "$BASE/run_guest_trial.sh"
sudo tee "$MNT/etc/systemd/system/rr001-tier1.service" >/dev/null <<'UNIT'
[Unit]
Description=Project Parity current-capsule QEMU Tier 1 trial
After=local-fs.target

[Service]
Type=oneshot
ExecStartPre=/usr/bin/touch /opt/parity-trial/UNIT_START.marker
ExecStart=/opt/parity-trial/run_guest_trial.sh
TimeoutStartSec=infinity
StandardOutput=journal+console
StandardError=journal+console

[Install]
WantedBy=multi-user.target graphical.target
UNIT
sudo install -d -m 0755 "$MNT/etc/systemd/system/multi-user.target.wants"
sudo ln -s ../rr001-tier1.service "$MNT/etc/systemd/system/multi-user.target.wants/rr001-tier1.service"
sudo sync
sudo umount "$MNT"
sudo losetup -d "$ROOTLOOP"
trap - EXIT
sudo chown -R "$(id -u):$(id -g)" "$W"
qemu-img info "$IMG" > "$W/qemu-img-info-pre-run.txt"
{
  echo "pristine-image $EXPECTED_IMAGE"
  echo "capsule $(sha256sum "$CAPSULE" | cut -d' ' -f1)"
  echo "toolchain $(sha256sum "$RUST" | cut -d' ' -f1)"
  echo "kernel $(sha256sum "$KERNEL" | cut -d' ' -f1)"
  echo "dtb $(sha256sum "$DTB" | cut -d' ' -f1)"
  echo "runner $(sha256sum "$W/run_guest_trial.sh" | cut -d' ' -f1)"
  echo "disk-image $(sha256sum "$IMG" | cut -d' ' -f1)"
} > "$W/pre-run-inputs.sha256"
printf '%s\n' '--- trial inputs ---'; cat "$W/pre-run-inputs.sha256"
printf '%s\n' '--- pristine source image unchanged ---'; sha256sum "$SRC"
