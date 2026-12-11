#!/bin/bash
#
# Copies generated Jsonnet schema files into the workspace tree.

set -euo pipefail

main() {
  local repo="${BUILD_WORKSPACE_DIRECTORY}"
  local src dst

  while (( $# >= 2 )); do
    src=$1
    dst="${repo}/$2"
    shift 2
    cp "${src}" "${dst}"
    chmod 644 "${dst}"
  done
}

main "$@"
