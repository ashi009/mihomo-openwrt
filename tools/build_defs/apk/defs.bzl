"""Hermetic OpenWrt APK v3 packaging macro and rule using pkg_tar."""

load("@rules_pkg//pkg:tar.bzl", "pkg_tar")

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

def _openwrt_apk_impl(ctx):
    if not ctx.attr.arch:
        fail("openwrt_apk arch must be non-empty")
    apk_bin = ctx.toolchains["//tools/build_defs/apk:apk_toolchain_type"].apk
    out = ctx.actions.declare_file(ctx.attr.out or ("%s-%s.apk" % (ctx.attr.pkg_name, ctx.attr.arch)))
    args = ctx.actions.args()
    inputs = [ctx.info_file, ctx.file.data]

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
    args.add("--data", ctx.file.data)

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

_openwrt_apk = rule(
    implementation = _openwrt_apk_impl,
    attrs = {
        "arch": attr.string(mandatory = True),
        "data": attr.label(
            allow_single_file = [
                ".tar",
                ".tar.gz",
                ".tgz",
            ],
            mandatory = True,
        ),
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
        "url": attr.string(default = ""),
        "_mkpkg": attr.label(
            cfg = "exec",
            default = Label("//tools/build_defs/apk:mkpkg"),
            executable = True,
        ),
    },
    toolchains = ["//tools/build_defs/apk:apk_toolchain_type"],
)

def openwrt_apk(
        name,
        srcs = [],
        deps = [],
        tags = None,
        target_compatible_with = None,
        **kwargs):
    """Packages files and tar layers into a hermetic OpenWrt APK v3 archive."""
    data_name = "_%s_data" % name
    pkg_tar(
        name = data_name,
        srcs = srcs,
        mode = "",
        tags = tags,
        target_compatible_with = target_compatible_with,
        visibility = ["//visibility:private"],
        deps = deps,
    )
    _openwrt_apk(
        name = name,
        data = ":%s" % data_name,
        tags = tags,
        target_compatible_with = target_compatible_with,
        **kwargs
    )
