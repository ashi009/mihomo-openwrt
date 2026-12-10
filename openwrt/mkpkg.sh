#!/usr/bin/env bash
set -euo pipefail

apk_arm64=""
apk_amd64=""
status=""
out=""
pkg_name=""
arch=""
description=""
license=""
origin=""
url=""
depends=""
hooks=""
declare -a files=()
declare -a hook_events=()

while [ $# -gt 0 ]; do
    case "$1" in
        --apk-arm64) apk_arm64=$2; shift 2 ;;
        --apk-amd64) apk_amd64=$2; shift 2 ;;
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
        *) echo "unknown argument: $1" >&2; exit 1 ;;
    esac
done

: "${apk_arm64:?missing --apk-arm64}"
: "${apk_amd64:?missing --apk-amd64}"
: "${status:?missing --status}"
: "${out:?missing --out}"
: "${pkg_name:?missing --name}"
: "${arch:?missing --arch}"
: "${description:?missing --description}"
: "${license:?missing --license}"

case "$(uname -m)" in
    aarch64|arm64) apk_bin="$apk_arm64" ;;
    x86_64|amd64) apk_bin="$apk_amd64" ;;
    *) echo "unsupported host architecture for apk.static: $(uname -m)" >&2; exit 1 ;;
esac

revision=$(awk '$1 == "STABLE_REPO_COMMIT" {print $2; exit}' "$status")
epoch=$(awk '$1 == "STABLE_REPO_COMMIT_EPOCH" {print $2; exit}' "$status")
revision=${revision:-0000000000000000000000000000000000000000}
epoch=${epoch:-0}
version="0.${epoch}~$(printf '%.12s' "$revision")-r0"
export SOURCE_DATE_EPOCH="$epoch"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

stage="$work/stage"
fakeroot="$work/fakeroot"
mkdir -p "$stage/lib/apk/packages" "$fakeroot/etc"

printf 'root:x:%s:%s:root:/root:/bin/sh\n' "$(id -u)" "$(id -g)" > "$fakeroot/etc/passwd"
printf 'root:x:%s:\n' "$(id -g)" > "$fakeroot/etc/group"

for spec in "${files[@]}"; do
    mode=${spec%%:*}
    rest=${spec#*:}
    dest=${rest%%:*}
    src=${rest#*:}
    target="$stage$dest"
    mkdir -p "$(dirname "$target")"
    cp "$src" "$target"
    chmod "$mode" "$target"
done

(cd "$stage" && find . -type f | sed 's|^\.||' | sort) > "$stage/lib/apk/packages/${pkg_name}.list"

info_args=(
    --info "name:$pkg_name"
    --info "version:$version"
    --info "arch:$arch"
    --info "description:$description"
    --info "license:$license"
    --info "repo-commit:$revision"
    --info "build-time:$epoch"
)
[ -z "$origin" ] || info_args+=(--info "origin:$origin")
[ -z "$url" ] || info_args+=(--info "url:$url")
[ -z "$depends" ] || info_args+=(--info "depends:$depends")

script_args=()
if [ -n "$hooks" ]; then
    for event in "${hook_events[@]}"; do
        { printf '#!/bin/sh\nset -eu\nset -- %s "$@"\n' "$event"; cat "$hooks"; } > "$work/$event"
        script_args+=(--script "$event:$work/$event")
    done
fi

"$apk_bin" --root "$fakeroot" mkpkg \
    --compat 3.0.0 \
    --no-xattrs \
    --compression deflate:9 \
    "${info_args[@]}" \
    "${script_args[@]}" \
    --files "$stage" \
    --output "$out"
