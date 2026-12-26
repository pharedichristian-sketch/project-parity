#!/bin/bash
set -Eeuo pipefail
BASE=/opt/parity-trial
LOG="$BASE/guest-progress.log"
SECONDS=0
mark(){ printf '%s\telapsed_s=%s\t%s\n' "$(date -u --iso-8601=ns)" "$SECONDS" "$*" | tee -a "$LOG"; sync; }
trap 'rc=$?; mark "ERROR exit=$rc line=${LINENO:-unknown}"; exit "$rc"' ERR
export PATH="$BASE/rust/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export RUSTUP_HOME="$BASE/rust"
export CARGO_HOME="$BASE/cargo-home"
export CARGO_NET_OFFLINE=true
export RR001_GIT_COMMIT=10ef3cedd19a4f82d7c2a7fac5b4cbf54eb17195
export RR001_CAPSULE_SHA256=70e7f3cf8aaca3800aceaeb5c6118f457ffc3e010bade5f312e3359b3050f45f
# RR-001 creates and exclusively owns this fresh work directory; do not pre-create it.
mkdir -p "$BASE/capsule" "$CARGO_HOME"
mark BOOT_RUNNER_START
uname -a
printf 'guest_cpu='; grep -m1 'model name\|Hardware' /proc/cpuinfo || true
printf 'memory_before='; grep -E 'MemTotal|MemAvailable' /proc/meminfo | tr '\n' ' '; printf '\n'
df -B1 / /opt
mark INPUT_HASH_CHECK_START
printf '%s  %s\n' "$RR001_CAPSULE_SHA256" "$BASE/rr001-recovery-capsule.tar.gz" | sha256sum -c -
printf 'toolchain_archive='; sha256sum "$BASE/rust-toolchain-source.tar.gz"
printf 'rustc='; rustc --version
printf 'cargo='; cargo --version
mark CAPSULE_EXTRACTION_START
tar -xzf "$BASE/rr001-recovery-capsule.tar.gz" -C "$BASE/capsule"
mark CAPSULE_EXTRACTION_DONE
cd "$BASE/capsule"
mark CAPSULE_INVENTORY_VERIFY_START
python3 tools/verify_capsule.py .
mark CAPSULE_INVENTORY_VERIFY_DONE
mark OFFLINE_BUILD_START
./BUILD-OFFLINE.sh
mark OFFLINE_BUILD_DONE
mark TIER1_RUNNER_START
python3 tools/tier1_resurrection.py --work-dir "$BASE/work-tier1-7e940c8" --output "$BASE/tier1-qemu-report.json"
mark TIER1_RUNNER_DONE
printf '\n%s\n' '--- target binary sizes ---'
stat -c '%n %s bytes' target/release/rr001-verify target/release/rr001-recover target/release/rr001-mldsa-verify
printf '\n%s\n' '--- report digest ---'
sha256sum "$BASE/tier1-qemu-report.json"
df -B1 / /opt
touch "$BASE/TIER1_PASS.marker"
mark TIER1_PASS_MARKER_WRITTEN
sync
mark GRACEFUL_POWEROFF_REQUEST
systemctl poweroff --no-block
