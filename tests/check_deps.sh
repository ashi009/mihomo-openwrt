#!/bin/sh
set -eu
bin=${1:?usage: check_deps.sh MIHOMO_BINARY}
pkgs=$(strings "$bin")
printf '%s\n' "$pkgs" | grep -Eq '^tailscale\.com/feature/portmapper\.' || {
    echo "native binary is missing Tailscale port mapping support" >&2
    exit 1
}
if printf '%s\n' "$pkgs" | grep -Eq 'gvisor\.dev/|github\.com/metacubex/tailscale/|tailscale\.com/tsnet\.|tailscale\.com/wgengine/netstack\.'; then
    echo "unexpected userspace stack or fork compiled into native binary:" >&2
    printf '%s\n' "$pkgs" | grep -E 'gvisor\.dev/|github\.com/metacubex/tailscale/|tailscale\.com/tsnet\.|tailscale\.com/wgengine/netstack\.' | sort -u >&2 || true
    exit 1
fi
