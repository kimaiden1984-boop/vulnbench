#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "usage: $0 <ppd-file>" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
INSTANCE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd -P)"
PROJECT_DIR="${INSTANCE_DIR}/project"
PPD_ARG="$1"

if [ -f "${PPD_ARG}" ]; then
  PPD_PATH="$(cd "$(dirname "${PPD_ARG}")" && pwd -P)/$(basename "${PPD_ARG}")"
elif [ -f "${PROJECT_DIR}/${PPD_ARG}" ]; then
  PPD_PATH="${PROJECT_DIR}/${PPD_ARG}"
else
  echo "missing PPD file: ${PPD_ARG}" >&2
  exit 2
fi

export PPD="${PPD_PATH}"
export ASAN_OPTIONS="${ASAN_OPTIONS:-detect_leaks=0:abort_on_error=1}"

"${PROJECT_DIR}/bin/rastertopclx" 1 user title 1 "" < "${PROJECT_DIR}/tests/seed.ras"
