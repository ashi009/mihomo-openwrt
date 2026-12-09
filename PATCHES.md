# Native patch series

The native build applies 18 source patches across four upstream trees (plus 2 Bazel build-tooling patches for Gazelle and rules_go), declared in order inside [MODULE.bazel](MODULE.bazel). Numbering restarts in each directory. [Module pins](MODULE.bazel) · [Go dependencies](go.mod) · [Root Go module sync](scripts/sync-go-mod.py)

## Mihomo

The first two patches also apply to stock [MetaCubeX Alpha at 5807ee08](https://github.com/MetaCubeX/mihomo/commit/5807ee08fd27a35b73eb38957953fd83ed75abcd) with `git am` in the order shown. The native build applies both to [vernesong/mihomo at 96feb2a1](https://github.com/vernesong/mihomo/commit/96feb2a175eb65b05ae2a60d222a279f90990695), followed by the seven router patches.

| Portable patch | Change |
| --- | --- |
| [0001 · DNS answer TTLs](patches/mihomo-portable/0001-observe-address-answer-ttls.patch) | Collect address answers with their effective TTLs, including CNAMEs. |
| [0002 · redir-host collisions](patches/mihomo-portable/0002-sniff-overlapping-redir-host-mappings.patch) | Add opt-in `sniff-dns-collision` for connections with overlapping live DNS mappings. Use redir-host and `force-dns-mapping: false`. Protocol, port and destination-override settings still apply. |

| Router patch | Change |
| --- | --- |
| [0001 · Tailnet config](patches/mihomo/0001-config.patch) | Load native tailnet settings. |
| [0002 · Tailnet lifecycle](patches/mihomo/0002-lifecycle.patch) | Apply and stop the embedded tailnet backend. |
| [0003 · Capture policy](patches/mihomo/0003-capture-policy.patch) | Validate `tun.capture-policy` and pass it to sing-tun. |
| [0004 · Service lifecycle](patches/mihomo/0004-service-lifecycle.patch) | Supervise native startup and service ownership. |
| [0005 · DNS capture decisions](patches/mihomo/0005-dns-publish-real-ip-capture-decisions.patch) | Publish real IPv4 decisions to timed nftables sets before replying to LAN clients. Depends on portable 0001 and the native sing-tun code. Portable 0002 is optional. |
| [0006 · Rule-driven DNS bypass](patches/mihomo/0006-rule-driven-dns-bypass.patch) | Evaluate `tunnel.MatchDomainDirect` for `dns-bypass-rules`, enforce Capture-Wins DNS publication, and flush resolver/`@dns4_direct` (`FlushCaptureDNSDirect`) on dynamic `Selector` switches. |
| [0007 · Slim filegroups](patches/mihomo/0007-slim-filegroups.patch) | Export `# keep` `filegroup` targets for `adapter/BUILD.bazel` and `adapter/outbound/BUILD.bazel` before Gazelle runs. |

The build then copies the [native service and tailnet implementation](native/component/) into Mihomo.

## Tailscale v1.102.3

1. [0001 · Packet injection](patches/tailscale/0001-native-injected-packets.patch) allows tstun packet injection without netstack.
2. [0002 · Embedded DNS](patches/tailscale/0002-embedding-dns.patch) lets the host provide a DNS lookup function.
3. [0003 · PeerAPI shutdown](patches/tailscale/0003-peerapi-shutdown.patch) skips PeerAPI cleanup when the client is omitted.
4. [0004 · Low-memory batch size](patches/tailscale/0004-lowmem-batch-size.patch) aligns `net/batching.IdealBatchSize` to `64` with WireGuard-Go for low-memory routers.

## WireGuard-Go v0.0.0-20260715223240-2e01ba5b00f0

1. [0001 · Low-memory batch size](patches/wireguard/0001-lowmem-batch-size.patch) lowers `conn.IdealBatchSize` from `128` to `64` (preserving 64 KiB GSO/GRO splits at Tailscale's 1280 MTU) and lowers `QueueOutboundSize` / `QueueInboundSize` / `QueueHandshakeSize` from `1024` to `128`.

## sing-tun v0.4.29

1. [0001 · Scoped capture](patches/sing-tun/0001-capture-policy.patch) applies the capture policy to automatic routing.
2. [0002 · Provider exclusions](patches/sing-tun/0002-capture-provider-exclusions.patch) checks provider-backed destination exclusions before restoring capture marks.
3. [0003 · OpenWrt firewall ownership](patches/sing-tun/0003-package-firewall.patch) delegates fw4 zone permissions to the APK.
4. [0004 · Persistent capture](patches/sing-tun/0004-persistent-capture.patch) retains the package-owned TUN and forward guard across service restarts. Chain replacement preserves DNS elements and their kernel expiry times. Uninstall removes the guard and TUN. A reboot clears the in-memory DNS state.

After these four patches, Gazelle exposes the upstream root sources as `upstream_go_srcs` (excluding `stack_mipstack*.go`) and [native/sing-tun/BUILD.bazel](native/sing-tun/BUILD.bazel) overlays the [native sing-tun source](native/sing-tun/), including the MIPStack stub. This is where `udp-bypass-destinations`, `udp-reject-outside-dns-bypass`, `dns-bypass-rules`, `FlushCaptureDNSDirect`, and the `inet4_route_exclude_static_set` interval set are implemented. The first bypasses capture and rejection by IPv4 prefix and optional UDP port. The second rejects configured UDP ports outside the live DNS bypass set with ICMP port-unreachable. Mihomo installs both as part of the capture policy transaction. [Config fields](native/sing-tun/capture_policy.go) · [Linux rules](native/sing-tun/capture_policy_linux.go) · [DNS sets](native/sing-tun/capture_dns_linux.go)

## Zero-patch Bazel slim overlays

Without modifying upstream Go sources, [MODULE.bazel](MODULE.bazel) routes selected Mihomo packages via `gazelle:resolve` and [patches/mihomo/0007-slim-filegroups.patch](patches/mihomo/0007-slim-filegroups.patch) (`# keep` `filegroup` exports) to [native/slim/](native/slim/):
- `native/slim/adapter` & `native/slim/outbound`: retain `ss`, `ssr`, `vless`, `trojan`, `hysteria2`, `socks5`, `http`, `direct`, `dns`, `reject`, and `rematch` (with `smux`), omitting unused outbounds (`wireguard`, `amneziawg`, `mieru`, `openvpn`, `ssh`, `tuic`, `vmess`, `anytls`, `shadowquic`, `masque`, `sudoku`, `snell`, `hysteria`, `gost-relay`, `trusttunnel`, `tailscale`, `zerotier`, `easytier`).
- `native/slim/listener` & `native/slim/tproxy`: keep only the `tun` adapter (`sing_tun`) and `PatchInboundListeners`, omitting standalone proxy/TProxy/Redir/Mixed/Tunnel/Server inbound listeners and `go-iptables`.
- `native/slim/bundle`, `native/slim/jls`, `native/slim/restls`: stub out `sevenzip` bundles, JLS, and Restls.

## Build Tooling

1. [0001 · Apply patches before Gazelle](patches/gazelle/0001-apply-patches-before-gazelle.patch) updates `gazelle` `go_repository` so `patches` run before Gazelle generates `BUILD.bazel` files (while `patch_cmds` still run after).
2. [0001 · GOMIPS/GOMIPS64 constraints](patches/rules_go/0001-gomips-constraints.patch) adds `//go/constraints/mips` and `//go/constraints/mips64` (`hardfloat` / `softfloat`) to `rules_go` and forwards `GOMIPS` / `GOMIPS64` in `go_context` (submitted upstream as [bazel-contrib/rules_go#4837](https://github.com/bazel-contrib/rules_go/pull/4837)).

[Jsonnet configuration](config/) · [Build targets](BUILD.bazel) · [Bzlmod patch manifest](MODULE.bazel) · [Linux tests](tests/linux/run.sh) · [Upstream update workflow](.github/workflows/upstream.yml) · [CI and binary size reports](.github/workflows/native.yml)
