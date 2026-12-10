"""Hermetic OpenWrt APK v3 packaging rule using static apk-tools."""

def _openwrt_apk_impl(ctx):
    out = ctx.actions.declare_file(ctx.attr.out or (ctx.attr.name + ".apk"))
    hooks = ctx.file._hooks
    firewall_uci = ctx.file._firewall_uci
    firewall_bin = ctx.file._firewall_bin
    init_script = ctx.file._init_script
    keep_file = ctx.file._keep_file
    binary = ctx.file.binary
    apk_arm64 = ctx.file._apk_arm64
    apk_amd64 = ctx.file._apk_amd64
    status = ctx.info_file

    script = """#!/usr/bin/env bash
set -euo pipefail

arch=$1
out=$2
binary=$3
status=$4
hooks=$5
firewall_uci=$6
firewall_bin=$7
init_script=$8
keep_file=$9
apk_arm64=${10}
apk_amd64=${11}

case "$(uname -m)" in
    aarch64|arm64) apk_bin="$apk_arm64" ;;
    x86_64|amd64) apk_bin="$apk_amd64" ;;
    *) echo "unsupported host architecture for apk.static: $(uname -m)" >&2; exit 1 ;;
esac

revision=$(awk '$1 == "STABLE_REPO_COMMIT" {print $2; exit}' "$status")
epoch=$(awk '$1 == "STABLE_BUILD_EPOCH" {print $2; exit}' "$status")
revision=${revision:-0000000000000000000000000000000000000000}
epoch=${epoch:-0}
version="0.${epoch}~$(printf '%.12s' "$revision")-r0"
export SOURCE_DATE_EPOCH="$epoch"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

stage="$work/stage"
fakeroot="$work/fakeroot"
mkdir -p \
    "$stage/usr/bin" \
    "$stage/usr/libexec" \
    "$stage/usr/share/mihomo" \
    "$stage/etc/init.d" \
    "$stage/lib/upgrade/keep.d" \
    "$stage/lib/apk/packages" \
    "$fakeroot/etc"

printf 'root:x:%s:%s:root:/root:/bin/sh\\n' "$(id -u)" "$(id -g)" > "$fakeroot/etc/passwd"
printf 'root:x:%s:\\n' "$(id -g)" > "$fakeroot/etc/group"

cp "$binary" "$stage/usr/bin/mihomo"
cp "$firewall_uci" "$stage/usr/share/mihomo/tailnet-firewall.uci"
cp "$firewall_bin" "$stage/usr/libexec/mihomo-firewall"
cp "$init_script" "$stage/etc/init.d/mihomo"
cp "$keep_file" "$stage/lib/upgrade/keep.d/mihomo"

chmod 755 "$stage/usr/bin/mihomo" "$stage/usr/libexec/mihomo-firewall" "$stage/etc/init.d/mihomo"
chmod 644 "$stage/usr/share/mihomo/tailnet-firewall.uci" "$stage/lib/upgrade/keep.d/mihomo"
(cd "$stage" && find . -type f | sed 's|^\\.||' | sort) > "$stage/lib/apk/packages/mihomo-native.list"

script_args=()
for event in pre-install post-install pre-upgrade post-upgrade pre-deinstall; do
    { printf '#!/bin/sh\\nset -eu\\nset -- %s "$@"\\n' "$event"; cat "$hooks"; } > "$work/$event"
    script_args+=(--script "$event:$work/$event")
done

"$apk_bin" --root "$fakeroot" mkpkg \
    --compat 3.0.0 \
    --no-xattrs \
    --compression deflate:9 \
    --info name:mihomo-native \
    --info "version:$version" \
    --info "arch:$arch" \
    --info 'description:Mihomo with native Tailscale subnet routing and scoped interception' \
    --info license:GPL-3.0-or-later \
    --info origin:mihomo-openwrt \
    --info url:https://github.com/ashi009/mihomo-openwrt \
    --info "repo-commit:$revision" \
    --info "build-time:$epoch" \
    --info 'depends:busybox uci procd kmod-tun nftables firewall4 ip-full ca-bundle !mihomo !tailscale' \
    "${script_args[@]}" \
    --files "$stage" \
    --output "$out"
"""
    runner = ctx.actions.declare_file(ctx.attr.name + "_mkpkg.sh")
    ctx.actions.write(runner, script, is_executable = True)

    ctx.actions.run(
        executable = runner,
        arguments = [
            ctx.attr.arch,
            out.path,
            binary.path,
            status.path,
            hooks.path,
            firewall_uci.path,
            firewall_bin.path,
            init_script.path,
            keep_file.path,
            apk_arm64.path,
            apk_amd64.path,
        ],
        inputs = [
            binary,
            status,
            hooks,
            firewall_uci,
            firewall_bin,
            init_script,
            keep_file,
        ],
        tools = [apk_arm64, apk_amd64],
        outputs = [out],
        mnemonic = "OpenWrtMkpkg",
        progress_message = "Packaging OpenWrt APK %s (%s)" % (out.short_path, ctx.attr.arch),
    )
    return [DefaultInfo(files = depset([out]))]

openwrt_apk = rule(
    implementation = _openwrt_apk_impl,
    attrs = {
        "arch": attr.string(mandatory = True),
        "binary": attr.label(
            allow_single_file = True,
            mandatory = True,
        ),
        "out": attr.string(),
        "_apk_amd64": attr.label(
            allow_single_file = True,
            cfg = "exec",
            default = Label("@apk_tools_linux_amd64//:sbin/apk.static"),
            executable = True,
        ),
        "_apk_arm64": attr.label(
            allow_single_file = True,
            cfg = "exec",
            default = Label("@apk_tools_linux_arm64//:sbin/apk.static"),
            executable = True,
        ),
        "_firewall_bin": attr.label(
            allow_single_file = True,
            default = Label("//openwrt:mihomo-firewall"),
        ),
        "_firewall_uci": attr.label(
            allow_single_file = True,
            default = Label("//openwrt:tailnet-firewall.uci"),
        ),
        "_hooks": attr.label(
            allow_single_file = True,
            default = Label("//openwrt:apk-hooks.sh"),
        ),
        "_init_script": attr.label(
            allow_single_file = True,
            default = Label("//openwrt:mihomo.init"),
        ),
        "_keep_file": attr.label(
            allow_single_file = True,
            default = Label("//openwrt:mihomo.keep"),
        ),
    },
)
