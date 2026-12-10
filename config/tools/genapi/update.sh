#!/bin/sh
set -eu

repo=${BUILD_WORKSPACE_DIRECTORY:?run via bazel run //config/tools/genapi:update}
while [ "$#" -ge 2 ]; do
    src=$1
    dst=$repo/$2
    shift 2
    cp "$src" "$dst"
    chmod 644 "$dst"
done
