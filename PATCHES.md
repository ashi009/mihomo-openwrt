# Native patch series

The native build applies 19 source patches across four upstream trees (plus 2 Bazel build-tooling patches for Gazelle and rules_go), declared in order inside [MODULE.bazel](MODULE.bazel). Numbering restarts in each directory. [Module pins](MODULE.bazel) · [Go dependencies](go.mod)

## Mihomo

The native build applies the two portable patches and eight router patches directly to [MetaCubeX/mihomo Alpha at 478af2a5](https://github.com/MetaCubeX/mihomo/commit/478af2a57c48bdb8e85f6ed93b2c3735e90ceabd).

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
| [0007 · Slim profile](patches/mihomo/0007-slim.patch) | Add `slim_*.go` replacements and `# gazelle:exclude` directives for `adapter`, `adapter/outbound`, `listener`, `listener/tproxy`, `rules/bundle`, `transport/jls`, and `transport/restls` so Gazelle auto-generates minimal `deps` without editing upstream `.go` files. |
| [0008 · Native Smart group](patches/mihomo/0008-smart-group.patch) | Wire `type: smart` to [native/component/smart](native/component/smart/) (dual-window Beta reliability, regex cost multiplier, circuit-breaker cooldown, panic guard, bounded per-host stickiness, zero-copy-safe first-read observer, `cache.db` persistence) and expose `/group/weights` and `/cache/smart/flush` for Zashboard. |

The build then resolves the [native service, smart group, and tailnet implementation](native/component/) into Mihomo.

## Tailscale v1.106.4

1. [0001 · Packet injection](patches/tailscale/0001-native-injected-packets.patch) allows tstun packet injection without netstack.
2. [0002 · Embedded DNS](patches/tailscale/0002-embedding-dns.patch) lets the host provide a DNS lookup function.
3. [0003 · Low-memory batch size](patches/tailscale/0003-lowmem-batch-size.patch) lowers `net/batching.MaximumWriteBatchSize` to `64` to match WireGuard-Go for low-memory routers.

## WireGuard-Go v0.0.0-20261204003109-5d2f71d36889

1. [0001 · Low-memory batch size](patches/wireguard/0001-lowmem-batch-size.patch) lowers `conn.IdealBatchSize` from `128` to `64` (preserving 64 KiB GSO/GRO splits at Tailscale's 1280 MTU) and lowers `DefaultQueueOutboundSize` / `DefaultQueueInboundSize` / `DefaultQueueHandshakeSize` from `1024` to `128`.

## sing-tun v0.4.29

1. [0001 · Scoped capture](patches/sing-tun/0001-capture-policy.patch) applies the capture policy to automatic routing.
2. [0002 · Provider exclusions](patches/sing-tun/0002-capture-provider-exclusions.patch) checks provider-backed destination exclusions before restoring capture marks.
3. [0003 · OpenWrt firewall ownership](patches/sing-tun/0003-package-firewall.patch) delegates fw4 zone permissions to the APK.
4. [0004 · Persistent capture](patches/sing-tun/0004-persistent-capture.patch) retains the package-owned TUN and forward guard across service restarts. Chain replacement preserves DNS elements and their kernel expiry times. Uninstall removes the guard and TUN. A reboot clears the in-memory DNS state.
5. [0005 · Native capture and slim MIPStack](patches/sing-tun/0005-native-capture.patch) adds `capture-policy` validation/nftables rules, `dns4_direct`/`dns4_capture` updates, `interface_prefixes.go`, and the `slim_mipstack_stub.go` replacement (with `stack_mipstack*.go` excluded via `gazelle_override`).

## Slim profile scope

`0007-slim.patch` and `0005-native-capture.patch` prune unused features directly inside the patched upstream trees via `# gazelle:exclude` + `slim_*.go` so Gazelle maintains all `deps` automatically:
- `adapter` & `adapter/outbound`: retain `ss`, `ssr`, `vless`, `trojan`, `hysteria2`, `socks5`, `http`, `direct`, `dns`, `reject`, and `rematch` (with `smux`), omitting unused outbounds (`wireguard`, `amneziawg`, `mieru`, `openvpn`, `ssh`, `tuic`, `vmess`, `anytls`, `shadowquic`, `masque`, `sudoku`, `snell`, `hysteria`, `gost-relay`, `trusttunnel`, `tailscale`, `zerotier`, `easytier`).
- `listener` & `listener/tproxy`: keep only the `tun` adapter (`sing_tun`) and `PatchInboundListeners`, omitting standalone proxy/TProxy/Redir/Mixed/Tunnel/Server inbound listeners and `go-iptables`.
- `rules/bundle`, `transport/jls`, `transport/restls`, `sing-tun`: stub out `sevenzip` bundles, JLS, Restls, and `MIPStack` (system TUN only).

## Build Tooling

1. [0001 · Apply patches before Gazelle](patches/gazelle/0001-apply-patches-before-gazelle.patch) updates `gazelle` `go_repository` so `patches` run before Gazelle generates `BUILD.bazel` files (while `patch_cmds` still run after).
2. [0001 · GOMIPS/GOMIPS64 constraints](patches/rules_go/0001-gomips-constraints.patch) adds `//go/constraints/mips` and `//go/constraints/mips64` (`hardfloat` / `softfloat`) to `rules_go` and forwards `GOMIPS` / `GOMIPS64` in `go_context` (submitted upstream as [bazel-contrib/rules_go#4837](https://github.com/bazel-contrib/rules_go/pull/4837)).

[Jsonnet configuration](config/) · [Build targets](BUILD.bazel) · [APK packaging](openwrt/apk.bzl) · [Bzlmod patch manifest](MODULE.bazel) · [Linux integration test](tests/linux/BUILD.bazel) · [Upstream update workflow](.github/workflows/upstream.yml) · [CI and binary size reports](.github/workflows/native.yml)
