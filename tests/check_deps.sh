#!/bin/sh
set -eu
mode=native
if [ "${1:-}" = "--no-tailnet" ]; then
    mode=no-tailnet
    shift
fi
bin=${1:?usage: check_deps.sh [--no-tailnet] MIHOMO_BINARY}
pkgs=$(strings "$bin")
slim_forbidden='github\.com/metacubex/mipstack|github\.com/metacubex/sevenzip|github\.com/metacubex/jls-tls|github\.com/metacubex/jls-quic-go|github\.com/metacubex/restls-client-go|github\.com/metacubex/amneziawg-go|github\.com/metacubex/wireguard-go|github\.com/metacubex/sing-wireguard|github\.com/metacubex/ssh|github\.com/enfein/mieru|github\.com/metacubex/mihomo/listener/(http|socks|mixed|redir|tproxy|tunnel|tuic|sing_vmess|sing_shadowsocks|shadowsocks|inbound)/'
if [ "$mode" = native ]; then
    printf '%s\n' "$pkgs" | grep -Eq '^tailscale\.com/feature/portmapper\.' || {
        echo "native binary is missing Tailscale port mapping support" >&2
        exit 1
    }
    forbidden="gvisor\\.dev/|github\\.com/metacubex/tailscale/|tailscale\\.com/tsnet\\.|tailscale\\.com/wgengine/netstack\\.|${slim_forbidden}"
else
    forbidden="gvisor\\.dev/|github\\.com/metacubex/tailscale/|tailscale\\.com/|${slim_forbidden}"
fi
if printf '%s\n' "$pkgs" | grep -Eq "$forbidden"; then
    echo "unexpected userspace stack or tailscale package compiled into binary:" >&2
    printf '%s\n' "$pkgs" | grep -E "$forbidden" | sort -u >&2 || true
    exit 1
fi
