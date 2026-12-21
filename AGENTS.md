# Agent Guidelines (`mihomo-openwrt`)

## Directory Boundaries

- `//tools/` — **Repo-global, domain-agnostic Bazel infrastructure only**. Do not place Mihomo-specific tools, rule manifests, or config helpers under `//tools/`.
- `//mihomo/` — **All Mihomo-specific runtime code, config, offline tooling, packaging, and tests**. Keep offline build/analysis tooling separate from the router binary `//mihomo`.
- `//patches/` — Third-party dependency patch series (one subdirectory per upstream).
- `//scripts/` — Repo-level maintenance helpers.

## Invariants

- **Patch hygiene**: Never hand-edit `.patch` files. Replay onto a temporary upstream checkout and regenerate with `git format-patch --no-numbered --no-signature`.
- **Config schema SSOT**: After changing Go config structs, regenerate Jsonnet bindings with `bazel run //mihomo/config/lib/api:update`. Avoid `[]uint8` fields in config structs (Go JSON-marshals `[]uint8` as base64; use `[]uint16` or `[]uint32`).
- **DNS bypass rule ordering**: Keep routing rules ordered as `domain` -> `ipcidr` -> `MATCH`; DNS bypass stops conservatively at the first non-domain barrier.
- **No private data**: Never commit private domains, subscription URLs, router hostnames/LAN IPs, or credentials.

## Verification

```sh
bazel test //...
bazel build --config=linux_arm64 //mihomo
```
