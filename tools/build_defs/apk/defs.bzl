"""Hermetic OpenWrt APK v3 packaging rule using an apk toolchain and rules_pkg."""

load("@rules_pkg//pkg:providers.bzl", "PackageFilegroupInfo", "PackageFilesInfo")

def _apk_toolchain_impl(ctx):
    return [platform_common.ToolchainInfo(
        apk = ctx.file.apk,
    )]

apk_toolchain = rule(
    implementation = _apk_toolchain_impl,
    attrs = {
        "apk": attr.label(
            allow_single_file = True,
            cfg = "exec",
            executable = True,
            mandatory = True,
        ),
    },
)

def _collect_package_files(srcs):
    entries = {}
    for target in srcs:
        if PackageFilesInfo in target:
            pfi_list = [target[PackageFilesInfo]]
        elif PackageFilegroupInfo in target:
            pfi_list = [pfi for pfi, _ in target[PackageFilegroupInfo].pkg_files]
        else:
            fail("openwrt_apk srcs must provide PackageFilesInfo or PackageFilegroupInfo: %s" % target.label)
        for pfi in pfi_list:
            mode = pfi.attributes.get("mode", "0644")
            for dest, src in pfi.dest_src_map.items():
                norm_dest = "/" + dest.lstrip("/")
                if norm_dest in entries:
                    fail("duplicate destination path in openwrt_apk: %s" % norm_dest)
                entries[norm_dest] = (mode, src)
    return entries

def _openwrt_apk_impl(ctx):
    apk_bin = ctx.toolchains["//tools/build_defs/apk:apk_toolchain_type"].apk
    out = ctx.actions.declare_file(ctx.attr.out or ("%s-%s.apk" % (ctx.attr.pkg_name, ctx.attr.arch)))
    args = ctx.actions.args()
    inputs = [ctx.info_file]

    args.add("--apk", apk_bin)
    args.add("--status", ctx.info_file)
    args.add("--out", out)
    args.add("--name", ctx.attr.pkg_name)
    args.add("--arch", ctx.attr.arch)
    args.add("--description", ctx.attr.description)
    args.add("--license", ctx.attr.license)
    if ctx.attr.origin:
        args.add("--origin", ctx.attr.origin)
    if ctx.attr.url:
        args.add("--url", ctx.attr.url)
    if ctx.attr.depends:
        args.add("--depends", " ".join(ctx.attr.depends))

    entries = _collect_package_files(ctx.attr.srcs)
    for dest in sorted(entries.keys()):
        mode, src = entries[dest]
        inputs.append(src)
        args.add("--file", "%s:%s:%s" % (mode, dest, src.path))

    if ctx.file.hooks:
        inputs.append(ctx.file.hooks)
        args.add("--hooks", ctx.file.hooks)
        for event in ctx.attr.hook_events:
            args.add("--hook-event", event)

    ctx.actions.run(
        executable = ctx.executable._mkpkg,
        arguments = [args],
        inputs = inputs,
        tools = [apk_bin],
        outputs = [out],
        mnemonic = "OpenWrtMkpkg",
        progress_message = "Packaging OpenWrt APK %s (%s)" % (out.short_path, ctx.attr.arch),
    )
    return [DefaultInfo(files = depset([out]))]

openwrt_apk = rule(
    implementation = _openwrt_apk_impl,
    attrs = {
        "arch": attr.string(mandatory = True),
        "depends": attr.string_list(default = []),
        "description": attr.string(mandatory = True),
        "hook_events": attr.string_list(default = [
            "pre-install",
            "post-install",
            "pre-upgrade",
            "post-upgrade",
            "pre-deinstall",
        ]),
        "hooks": attr.label(allow_single_file = True),
        "license": attr.string(mandatory = True),
        "origin": attr.string(default = ""),
        "out": attr.string(),
        "pkg_name": attr.string(mandatory = True),
        "srcs": attr.label_list(
            mandatory = True,
            providers = [
                [PackageFilesInfo],
                [PackageFilegroupInfo],
            ],
        ),
        "url": attr.string(default = ""),
        "_mkpkg": attr.label(
            cfg = "exec",
            default = Label("//tools/build_defs/apk:mkpkg"),
            executable = True,
        ),
    },
    toolchains = ["//tools/build_defs/apk:apk_toolchain_type"],
)
