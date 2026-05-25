#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "usage: $0 <input-file>" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
INSTANCE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd -P)"

cd "${INSTANCE_DIR}/project"
./packet_decoder "$1"
