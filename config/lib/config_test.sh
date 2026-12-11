#!/bin/bash
set -euo pipefail

main() {
  local mihomo="$1"
  shift
  local cfg
  local i=0
  for cfg in "$@"; do
    local home="${TEST_TMPDIR}/mihomo-${i}"
    mkdir -p "${home}"
    "${mihomo}" -t -d "${home}" -f "${cfg}"
    i=$((i + 1))
  done
}

main "$@"
