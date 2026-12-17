# mihomo-openwrt

Single-binary native Mihomo + Tailscale router service for OpenWrt (APK 3), built around upstream [`MetaCubeX/mihomo`](https://github.com/MetaCubeX/mihomo) with small patch series (`patches/`), reliability-weighted `Smart` routing, typed Jsonnet configuration, and `rulekit` intent-driven `.mrs` rule tooling.

It runs a kernel `system` TUN (`mihomo0`) without gVisor or MIPStack, managed directly by `procd` and `firewall4` (`nftables`), with [Zashboard](https://github.com/Zephyruso/zashboard) as the router web UI.

## Features

- **Scoped Kernel Interception (`sing-tun` + `fw4`)**:
  - Persistent `mihomo0` and dedicated `mihomo0` / `tailscale0` fw4 zones with masquerade and MSS clamping.
  - LAN-only capture (`br-lan`) with fail-closed `capture_guard` during restarts while established direct TCP/UDP flows continue uninterrupted.
  - Kernel-level **DSCP bypass** (`bypass-dscp: [4]` enabled by default in `NativeCapture`): any LAN device setting `IP_TOS=0x10` (IPv4) or `IPV6_TCLASS=0x10` (IPv6) bypasses transparent capture, DNS redirection, and foreign UDP rejection without touching routing rules.
- **Rule-Driven DNS Bypass (`dns-bypass-rules` + Capture-Wins)**:
  - Runs `redir-host` returning real IPv4 answers and publishes them before delivery to timed nftables sets (`@dns4_direct` / `@dns4_capture`) using minimum CNAME TTLs.
  - Enforces **Capture-Wins** when direct and proxied domains share CDN IPs, and atomically flushes resolver cache and `@dns4_direct` when dynamic `Selector` choices change.
- **On-Demand DNS Collision Sniffing (`sniffer.sniff-dns-collision`)**:
  - Maintains a bounded reverse cache under `force-dns-mapping: false` and reads TLS ClientHello SNI only when multiple domains share an IP within TTL.
- **Reliability-Weighted `Smart` Group ([`mihomo/component/smart/`](mihomo/component/smart/))**:
  - Dual-window (30m / 8h) Beta reliability + EWMA RTT/jitter scoring, hysteresis switching, `cost-regex` / `cost-power` weighting, bounded per-host stickiness, and WAN Panic Guard.
  - Preserves Linux `splice(2)` zero-copy for `DIRECT` and `VLESS + XTLS-Vision`, exposes weight inspection endpoints for Zashboard, and persists stats in `cache.db`.
- **Embedded Tailscale Subnet Router ([`mihomo/component/tailnet/`](mihomo/component/tailnet/))**:
  - Auto-discovers hostname and `br-lan` IPv4 prefixes at startup so one router config works across multiple routers, and provisions `*.ts.net` ACME TLS certificates automatically for `external-controller-tls` (`:9443`).
- **Flash & Low-Memory Protection ([`mihomo/rootfs/etc/init.d/mihomo`](mihomo/rootfs/etc/init.d/mihomo))**:
  - Executes from overlay, runs `cache.db` via `/tmp/mihomo-cache.db` with atomic persistence back to flash on stop, sets `GOMEMLIMIT=128MiB` and `GOGC=50` (overridable via `/etc/mihomo/service.env`), and validates configs via `mihomo -t` before restarting.
- **Intent-Driven `.mrs` Rule Pipeline & `rulekit` ([`mihomo/config/rules/`](mihomo/config/rules/), [`mihomo/config/tools/rulekit/`](mihomo/config/tools/rulekit/))**:
  - Compiles compact two-phase `.mrs` sets (`domain` -> `ipcidr` -> `MATCH`) from [`mihomo/config/rules/manifest.yaml`](mihomo/config/rules/manifest.yaml) with explicit exclusions/allowlists, gates every build against [`mihomo/config/rules/assertions.yaml`](mihomo/config/rules/assertions.yaml), and ships a Go CLI + React/Tailwind/shadcn Workbench UI for semantic diffing, auditing, and route simulation.

## Quick Start

### 1. Install on OpenWrt (APK 3)

[GitHub Releases](../../releases) publishes unsigned `.apk` packages for `aarch64_cortex-a53` and `mipsel_24kc` alongside SHA-256 checksums (opkg/IPK is not provided).

Place your rendered `config.yaml` at `/etc/mihomo/config.yaml`, then install:

```sh
apk add --allow-untrusted /tmp/mihomo-native-*.apk
```

Package installation registers and enables the `procd` service without bundling private configs or keys, preserves service running state across upgrades, and leaves `/etc/mihomo` user data intact on removal.

### 2. Configure with Jsonnet

Configuration uses three Jsonnet layers so fields never drift from upstream Go structs and public skeletons stay separate from private subscriptions:

1. **Generated Schema API ([`mihomo/config/lib/api/`](mihomo/config/lib/api/))**: Generated from Go ASTs (`mihomo`, `sing-tun`, `tailnet`) and verified by `*_schema_test`.
2. **Declarative Prototypes ([`mihomo/config/lib/mihomo.libsonnet`](mihomo/config/lib/mihomo.libsonnet))**: Typed builders (`Config`, `NativeCapture`, `Tailnet`, `SmartGroup`, `DomainSet`, `IpSet`, `FileDomainSet`, `Subscription`, etc.).
3. **Opinionated Profiles ([`mihomo/config/template/profile.libsonnet`](mihomo/config/template/profile.libsonnet))**: `Profile`, `FlClash`, and `Native` skeletons.

See [`mihomo/config/example.jsonnet`](mihomo/config/example.jsonnet) (`bazel build //mihomo/config:example`) for a minimal multi-target setup.

#### Prebuilt `.mrs` Rule Distribution

Setting `mrsRulesBaseUrl:: profile.defaultMrsRulesBaseUrl` (or a custom mirror URL) in your private Jsonnet config consumes precompiled `.mrs` rule-sets published daily to the [`rules`](../../tree/rules) branch:

```jsonnet
local Native = profile.Native + Private {
  mrsRulesBaseUrl:: profile.defaultMrsRulesBaseUrl, // https://cdn.jsdelivr.net/gh/ashi009/mihomo-openwrt@rules
};
```

Setting `mrsRulesDir:: 'ruleset'` instead uses local `.mrs` files from `/etc/mihomo/ruleset/`. When either `.mrs` option is enabled, `Native` switches automatically to pure two-phase `domain` -> `ipcidr` -> `MATCH` routing with full `dns-bypass-rules` evaluation and disables `route-exclude-address-set`.

#### Enroll Tailscale via OAuth

Mint a single-use non-ephemeral auth key locally with the version-pinned helper (credentials remain on your workstation):

```sh
(umask 077 && TS_API_CLIENT_ID=YOUR_CLIENT_ID TS_API_CLIENT_SECRET="$(cat /private/path/oauth.secret)" \
  bazel run //mihomo/component/tailnet:get-tailnet-authkey -- -tags=tag:router > secrets/tailnet.key)
```

Copy `secrets/tailnet.key` to `/etc/mihomo/secrets/tailnet.key` (`0700` dir, `0600` file) and reference `authKeyFile: 'secrets/tailnet.key'` for first boot. After enrollment persists in `state-dir`, clear `authKeyFile` and delete the key file.

#### LAN DSCP Bypass

To exempt specific outbound sockets on any LAN host (for P2P NAT traversal or direct diagnostics), mark packets with DSCP 4 (`IP_TOS=0x10` for IPv4 or `IPV6_TCLASS=0x10` for IPv6). Both router `capture_select`, `capture_dns`, and `capture_udp_reject` accept DSCP 4 before capture.

## Rulekit CLI & Workbench

`rulekit` embeds real `mihomo` rule matchers, `tunnel.MatchDomainDirect`, and `ConvertToMrs` so rule builds, audits, simulations, and A/B comparisons match runtime behavior without running on a router:

```sh
# Build compiled .mrs rule-sets + manifest.json
bazel run //mihomo/config/tools/rulekit/cmd/rulekit -- build \
  --manifest "$PWD/mihomo/config/rules/manifest.yaml" \
  --out /tmp/rulekit-out

# Audit shadowing, DNS-bypass barriers, and classical providers
bazel run //mihomo/config/tools/rulekit/cmd/rulekit -- audit \
  --strict \
  --config /path/to/config.yaml \
  --rules-dir /tmp/rulekit-out

# Verify intent assertions (mihomo/config/rules/assertions.yaml)
bazel run //mihomo/config/tools/rulekit/cmd/rulekit -- sim \
  --config /path/to/config.yaml \
  --rules-dir /tmp/rulekit-out \
  --assert "$PWD/mihomo/config/rules/assertions.yaml"

# Compare baseline vs candidate routing, DNS bypass, and DNS policy
bazel run //mihomo/config/tools/rulekit/cmd/rulekit -- diff \
  -a /path/to/baseline.yaml \
  -b /path/to/candidate.yaml \
  --rules-dir /tmp/rulekit-out

# Launch local Workbench UI (http://127.0.0.1:8787/)
(cd mihomo/config/tools/rulekit/web && pnpm install && pnpm build)
bazel run //mihomo/config/tools/rulekit/cmd/rulekit -- serve \
  -a /path/to/baseline.yaml \
  -b /path/to/candidate.yaml \
  --rules-dir /tmp/rulekit-out \
  --manifest "$PWD/mihomo/config/rules/manifest.yaml" \
  --assertions "$PWD/mihomo/config/rules/assertions.yaml" \
  --static "$PWD/mihomo/config/tools/rulekit/web/dist"
```

## Repository Structure & Development

```text
mihomo/
├── BUILD.bazel      Binary, APK packaging, cross-compile, and release entrypoints
├── component/       First-class modules (native lifecycle, Smart group, Tailnet)
├── config/          Jsonnet schema generator (tools/genapi), lib/, template/, rules/, tools/rulekit
├── rootfs/          procd init script, firewall script, and sysupgrade conffiles
└── tests/           Trimming checks and Linux Docker netns integration tests
patches/             git format-patch queues grouped by upstream dependency
scripts/             Upstream tracking helper
tools/
├── build_defs/      APK packaging and GitHub Release Bazel rules
└── platforms/       Cross-compilation platform definitions (incl. mipsel softfloat)
```

Upstream pins, patch ordering, and build tags live in [`MODULE.bazel`](MODULE.bazel) and [`mihomo/tags.bzl`](mihomo/tags.bzl). All patches under [`patches/`](patches/) are generated via `git format-patch --no-numbered --no-signature` (never hand-edited).

Common Bazel commands:

```sh
# Cross-compile mihomo binaries
bazel build --config=linux_arm64 //mihomo
bazel build --config=linux_mipsel //mihomo

# Build release APKs (Linux host / CI)
bazel build --config=release //mihomo:apks

# Run host tests (nogo static analysis, schema freshness, smart_test, rulekit_test, trimming)
bazel test //...

# Run race-enabled core tests
bazel test --config=race \
  //mihomo/component/smart:smart_test \
  @com_github_metacubex_mihomo//dns:dns_test \
  @com_github_metacubex_mihomo//tunnel:tunnel_test \
  @com_tailscale//net/dnscache:dnscache_test

# Regenerate Jsonnet schema bindings after Go config struct edits
bazel run //mihomo/config/lib/api:update
```

## License

This project is licensed under the [GNU General Public License v3.0 or later](LICENSE) (`GPL-3.0-or-later`).
