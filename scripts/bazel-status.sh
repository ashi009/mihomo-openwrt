#!/bin/sh
set -eu
rev=$(sed -nE 's#.*https://github\.com/vernesong/mihomo/archive/([0-9a-f]{40})\.tar\.gz.*#\1#p' MODULE.bazel | head -n 1)
[ -n "$rev" ] || { echo "failed to read mihomo revision from MODULE.bazel" >&2; exit 1; }
rev=$(printf '%.12s' "$rev")
head=$(git rev-parse --short=12 HEAD)
full_head=$(git rev-parse HEAD)
if ! git diff --quiet HEAD --; then
    head="${head}-dirty"
fi
ts_ver=$(sed -nE 's/^[[:space:]]*tailscale\.com[[:space:]]+v([^[:space:]]+).*/\1/p' go.mod | head -n 1)
[ -n "$ts_ver" ] || { echo "failed to read tailscale.com version from go.mod" >&2; exit 1; }
echo "STABLE_MIHOMO_VERSION alpha-smart-${rev}-native-${head}"
echo "STABLE_TAILSCALE_SHORT ${ts_ver}"
echo "STABLE_TAILSCALE_LONG ${ts_ver}-g${head}"
echo "STABLE_TAILSCALE_EXTRA_COMMIT ${full_head}"
echo "STABLE_REPO_COMMIT ${full_head}"
echo "STABLE_REPO_COMMIT_EPOCH $(git show -s --format=%ct HEAD)"
