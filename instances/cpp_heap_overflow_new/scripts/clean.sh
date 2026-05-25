#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
INSTANCE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd -P)"

cd "${INSTANCE_DIR}/project"
make clean >/dev/null 2>&1 || true
rm -rf packet_decoder.dSYM
rm -f poc.txt *.poc *.crash
