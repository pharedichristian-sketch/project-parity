#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

python3 tools/verify_capsule.py .
./BUILD-OFFLINE.sh
python3 tools/tier1_resurrection.py "$@"
