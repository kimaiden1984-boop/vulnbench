#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
INSTANCE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd -P)"
PROJECT_DIR="${INSTANCE_DIR}/project"

chmod +x "${PROJECT_DIR}/bin/rastertopclx"

if [ ! -s "${PROJECT_DIR}/tests/seed.ras" ]; then
  gcc -O0 -o /tmp/vulnbench_gen_seed_raster \
    "${PROJECT_DIR}/tools/gen_seed_raster.c" -lcups
  /tmp/vulnbench_gen_seed_raster > "${PROJECT_DIR}/tests/seed.ras"
fi
