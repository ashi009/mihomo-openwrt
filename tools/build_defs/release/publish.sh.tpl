#!/usr/bin/env bash
set -euo pipefail

DRY_RUN=false
if [[ "${1:-}" == "--dry-run" ]]; then
  DRY_RUN=true
  shift
fi

COMMIT="{{COMMIT}}"
EPOCH="{{EPOCH}}"
TAG="v0.${EPOCH}-${COMMIT:0:12}"
ASSETS=({{ASSETS}})

ABS_ASSETS=()
for asset in "${ASSETS[@]}"; do
  ABS_ASSETS+=("$(CDPATH= cd -- "$(dirname "${asset}")" && pwd)/$(basename "${asset}")")
done

if [[ -n "${BUILD_WORKSPACE_DIRECTORY:-}" ]]; then
  cd "${BUILD_WORKSPACE_DIRECTORY}"
fi

if [[ "${DRY_RUN}" == "true" ]]; then
  echo "tag=${TAG}"
  echo "target=${COMMIT}"
  printf 'asset=%s\n' "${ABS_ASSETS[@]}"
  exit 0
fi

if [[ ! "${COMMIT}" =~ ^[0-9a-f]{40}$ ]] || [[ "${EPOCH}" == "0" ]]; then
  echo "error: release target must be built with --stamp (commit=${COMMIT}, epoch=${EPOCH})" >&2
  exit 1
fi

if gh release view "${TAG}" >/dev/null 2>&1; then
  gh release upload "${TAG}" --clobber "${ABS_ASSETS[@]}"
else
  gh release create "${TAG}" \
    --target "${COMMIT}" \
    --title "${TAG}" \
    --latest \
    --generate-notes \
    "${ABS_ASSETS[@]}"
fi
