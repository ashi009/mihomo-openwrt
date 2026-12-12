#!/bin/bash
#
# Hermetically packages an OpenWrt APK v3 archive using static apk-tools.

set -euo pipefail

WORK_DIR=""

err() {
  echo "[$(date +'%Y-%m-%dT%H:%M:%S%z')]: $*" >&2
}

cleanup() {
  if [[ -n "${WORK_DIR}" ]]; then
    rm -rf "${WORK_DIR}"
  fi
}

main() {
  local apk_bin=""
  local status=""
  local out=""
  local pkg_name=""
  local arch=""
  local description=""
  local license=""
  local origin=""
  local url=""
  local depends=""
  local hooks=""
  local -a files=()
  local -a hook_events=()

  while (( $# > 0 )); do
    case "$1" in
      --apk) apk_bin=$2; shift 2 ;;
      --status) status=$2; shift 2 ;;
      --out) out=$2; shift 2 ;;
      --name) pkg_name=$2; shift 2 ;;
      --arch) arch=$2; shift 2 ;;
      --description) description=$2; shift 2 ;;
      --license) license=$2; shift 2 ;;
      --origin) origin=$2; shift 2 ;;
      --url) url=$2; shift 2 ;;
      --depends) depends=$2; shift 2 ;;
      --file) files+=("$2"); shift 2 ;;
      --hooks) hooks=$2; shift 2 ;;
      --hook-event) hook_events+=("$2"); shift 2 ;;
      *) err "unknown argument: $1"; exit 1 ;;
    esac
  done

  local revision epoch version
  revision=$(awk '$1 == "STABLE_REPO_COMMIT" {print $2; exit}' "${status}")
  epoch=$(awk '$1 == "STABLE_REPO_COMMIT_EPOCH" {print $2; exit}' "${status}")
  revision=${revision:-0000000000000000000000000000000000000000}
  epoch=${epoch:-0}
  version="0.${epoch}~$(printf '%.12s' "${revision}")-r0"
  export SOURCE_DATE_EPOCH="${epoch}"

  WORK_DIR=$(mktemp -d)
  trap cleanup EXIT

  local stage="${WORK_DIR}/stage"
  local fakeroot="${WORK_DIR}/fakeroot"
  mkdir -p "${stage}/lib/apk/packages" "${fakeroot}/etc"

  printf 'root:x:%s:%s:root:/root:/bin/sh\n' "$(id -u)" "$(id -g)" \
    > "${fakeroot}/etc/passwd"
  printf 'root:x:%s:\n' "$(id -g)" > "${fakeroot}/etc/group"

  local spec mode rest dest src target
  for spec in "${files[@]}"; do
    mode=${spec%%:*}
    rest=${spec#*:}
    dest=${rest%%:*}
    src=${rest#*:}
    target="${stage}${dest}"
    mkdir -p "$(dirname "${target}")"
    cp "${src}" "${target}"
    if [[ -n "${mode}" ]]; then
      chmod "${mode}" "${target}"
    elif [[ -x "${src}" ]]; then
      chmod 0755 "${target}"
    else
      chmod 0644 "${target}"
    fi
  done

  (cd "${stage}" && find . -type f | sed 's|^\.||' | sort) \
    > "${stage}/lib/apk/packages/${pkg_name}.list"

  local -a info_args=(
    --info "name:${pkg_name}"
    --info "version:${version}"
    --info "arch:${arch}"
    --info "description:${description}"
    --info "license:${license}"
    --info "repo-commit:${revision}"
    --info "build-time:${epoch}"
  )
  [[ -z "${origin}" ]] || info_args+=(--info "origin:${origin}")
  [[ -z "${url}" ]] || info_args+=(--info "url:${url}")
  [[ -z "${depends}" ]] || info_args+=(--info "depends:${depends}")

  local -a script_args=()
  local event
  if [[ -n "${hooks}" ]]; then
    for event in "${hook_events[@]}"; do
      {
        printf '#!/bin/sh\nset -eu\nset -- %s "$@"\n' "${event}"
        cat "${hooks}"
      } > "${WORK_DIR}/${event}"
      script_args+=(--script "${event}:${WORK_DIR}/${event}")
    done
  fi

  "${apk_bin}" --root "${fakeroot}" mkpkg \
    --compat 3.0.0 \
    --no-xattrs \
    --compression deflate:9 \
    "${info_args[@]}" \
    "${script_args[@]}" \
    --files "${stage}" \
    --output "${out}"
}

main "$@"
