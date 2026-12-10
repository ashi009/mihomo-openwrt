"""Hermetic OpenWrt APK v3 packaging rule using static apk-tools."""

def _openwrt_apk_impl(ctx):
    out = ctx.actions.declare_file(ctx.attr.out or (ctx.attr.name + ".apk"))
    args = ctx.actions.args()
    inputs = [ctx.info_file]

    args.add("--apk-arm64", ctx.file._apk_arm64)
    args.add("--apk-amd64", ctx.file._apk_amd64)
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

    for target, spec in sorted(ctx.attr.files.items(), key = lambda item: item[1]):
        files = target.files.to_list()
        if len(files) != 1:
            fail("openwrt_apk files entries must produce exactly one file: %s" % target.label)
        src = files[0]
        inputs.append(src)
        args.add("--file", "%s:%s" % (spec, src.path))

    if ctx.file.hooks:
        inputs.append(ctx.file.hooks)
        args.add("--hooks", ctx.file.hooks)
        for event in ctx.attr.hook_events:
            args.add("--hook-event", event)

    ctx.actions.run(
        executable = ctx.executable._mkpkg,
        arguments = [args],
        inputs = inputs,
        tools = [ctx.file._apk_arm64, ctx.file._apk_amd64],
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
        "files": attr.label_keyed_string_dict(
            allow_files = True,
            mandatory = True,
        ),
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
        "_mkpkg": attr.label(
            cfg = "exec",
            default = Label("//openwrt:mkpkg"),
            executable = True,
        ),
    },
)
