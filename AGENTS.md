# Agent Guidelines (`mihomo-openwrt`)

## Directory Ownership

Keep boundaries strict between repo-global build infrastructure and Mihomo domain code:

- `//tools/` — **Repo-global, domain-agnostic Bazel infrastructure only** (`build_defs/apk/`, `build_defs/release/`, `platforms/`). Do **not** place Mihomo-specific tools, rule manifests, or config helpers under `//tools/`.
- `//mihomo/` — **All Mihomo-specific runtime code, packaging, tests, and configuration**:
  - `//mihomo/component/` — First-class Go modules (`native/`, `smart/`, `tailnet/`), wired via Gazelle overrides in `MODULE.bazel`.
  - `//mihomo/config/lib/` — Generated schema bindings (`api/`) and declarative Jsonnet prototypes (`mihomo.libsonnet`).
  - `//mihomo/config/template/` — Opinionated profile skeletons (`profile.libsonnet`).
  - `//mihomo/config/rules/` — Declarative `.mrs` rule build manifest (`manifest.yaml`) and intent assertions (`assertions.yaml`).
  - `//mihomo/config/tools/` — Mihomo-specific config and rule tooling (`genapi/`, `rulekit/`).
  - `//mihomo/rootfs/` — OpenWrt `procd` init, `fw4` firewall, and `sysupgrade` conffiles.
  - `//mihomo/tests/` — Feature-trimming and Linux Docker netns integration tests.
- `//patches/<upstream>/` — `git format-patch` series for third-party dependencies (`mihomo`, `sing-tun`, `tailscale`, `wireguard`, `rules_go`, `gazelle`).
- `//scripts/` — Repo-level upstream tracking helpers.

## Engineering Invariants

- **Patch hygiene**: Never hand-edit `.patch` files. Replay onto a temporary upstream checkout and regenerate with `git format-patch --no-numbered --no-signature`.
- **Single source of truth for config schema**: After changing Go config structs in `mihomo`, `sing-tun`, or `mihomo/component/tailnet`, run `bazel run //mihomo/config/lib/api:update` (`*_schema_test` enforces freshness). Avoid `[]uint8` fields in config structs (Go marshals `[]uint8` as base64 in JSON; use `[]uint16` or `[]uint32`).
- **DNS bypass rule ordering**: `tunnel.MatchDomainDirect` stops conservatively at the first non-domain rule-set (`ipcidr`/`classical`) or `MATCH` barrier. Keep routing in two clean phases (`domain` -> `ipcidr` -> `MATCH`) and gate changes with `rulekit audit --strict` and `rulekit sim --assert mihomo/config/rules/assertions.yaml`.
- **Keep the router binary slim**: Offline build/analysis tooling belongs in `//mihomo/config/tools/`, not linked into `//mihomo`. Keep `//mihomo:no_gvisor_test` green.
- **No private data in this repository**: Never commit private domain overrides, subscription URLs, router hostnames/LAN IPs, or OAuth/Tailscale credentials.

## Verification

- All host tests (includes `nogo`, schema freshness, `smart_test`, `rulekit_test`, trimming checks):
  ```sh
  bazel test //...
  ```
- Router cross-compile:
  ```sh
  bazel build --config=linux_arm64 //mihomo
  ```
- Rule build, audit, and intent assertions:
  ```sh
  bazel build //mihomo/config/tools/rulekit/cmd/rulekit //mihomo/config:example
  bazel-bin/mihomo/config/tools/rulekit/cmd/rulekit/rulekit_/rulekit build --manifest mihomo/config/rules/manifest.yaml --out /tmp/rulekit-out
  bazel-bin/mihomo/config/tools/rulekit/cmd/rulekit/rulekit_/rulekit audit --strict --config bazel-bin/mihomo/config/native-mrs.yaml --rules-dir /tmp/rulekit-out
  bazel-bin/mihomo/config/tools/rulekit/cmd/rulekit/rulekit_/rulekit sim --config bazel-bin/mihomo/config/native-mrs.yaml --rules-dir /tmp/rulekit-out --assert mihomo/config/rules/assertions.yaml
  ```
