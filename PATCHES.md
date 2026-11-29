# Native build

The native build applies the portable Mihomo series first, then the router patches.

[Portable Mihomo patches](patches/mihomo-portable/) target
[MetaCubeX/mihomo Alpha at 5807ee08](https://github.com/MetaCubeX/mihomo/commit/5807ee08fd27a35b73eb38957953fd83ed75abcd).
Apply them in order to the stock tree with `git am`. The first extracts
address TTLs from DNS replies. The second adds `sniffer.sniff-dns-collision`
(default off). Enable it with redir-host DNS and `force-dns-mapping: false`
to sniff overlapping mappings selectively. Mihomo must see the DNS
replies and receive the connection. Sniffer protocol and port filters
and the destination override still apply.

[Native Mihomo patch 0005](patches/mihomo/0005-dns-publish-real-ip-capture-decisions.patch)
uses the first portable patch to publish IPv4 decisions before replying
to DNS clients. It requires the [native capture policy](patches/mihomo/),
[sing-tun patches](patches/sing-tun/) and the router's
[nftables implementation](native/sing-tun/). The publisher also works
without the sniffer patch.

The OpenWrt package creates a persistent `mihomo0` before the service
starts. Stopping Mihomo removes its live interceptors and policy routes.
The forward guard continues applying the capture classifier to packets
routed away from the TUN. Reload and respawn replace the chains atomically
while retaining DNS set elements and their kernel expiration times.
Uninstalling the package removes the guard and TUN. A router reboot
clears this in-memory state.

The remaining [Tailscale patches](patches/tailscale/) support the native build.

- [Upstream pins](upstream.json)
- [Source preparation](scripts/prepare-native.sh)
- [Build](scripts/build-native.sh) and [Linux tests](tests/linux/run.sh)
- [Jsonnet configuration](config/)
- [Upstream update workflow](.github/workflows/upstream.yml)
- [CI and binary size reports](.github/workflows/native.yml)
