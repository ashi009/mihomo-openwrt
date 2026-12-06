#!/bin/sh
set -eu
rev=$(sed -nE 's#.*https://github\.com/vernesong/mihomo/archive/([0-9a-f]{40})\.tar\.gz.*#\1#p' MODULE.bazel | head -n 1)
[ -n "$rev" ] || { echo "failed to read mihomo revision from MODULE.bazel" >&2; exit 1; }
rev=$(printf '%.12s' "$rev")
head=$(git rev-parse --short=12 HEAD)
if ! git diff --quiet HEAD --; then
    head="${head}-dirty"
fi
echo "STABLE_MIHOMO_VERSION alpha-smart-${rev}-native-${head}"
