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

def _rel_to_pkg(file):
    owner = file.owner
    if owner == None:
        fail("File %s (%s) has no owner" % (file, file.path))
    prefix = ("../" + owner.workspace_name + "/") if owner.workspace_name else ""
    if owner.package:
        prefix += owner.package + "/"
    if prefix:
        if not file.short_path.startswith(prefix):
            fail("Could not determine package-relative path for %s (prefix=%s)" % (file.short_path, prefix))
        return file.short_path[len(prefix):]
    return file.short_path

def _collect_package_files(ctx):
    entries = {}
    strip_prefix = ctx.attr.strip_prefix.strip("/")
    for target in ctx.attr.srcs:
        if PackageFilesInfo in target or PackageFilegroupInfo in target:
            pfi_list = [target[PackageFilesInfo]] if PackageFilesInfo in target else [
                pfi
                for pfi, _ in target[PackageFilegroupInfo].pkg_files
            ]
            for pfi in pfi_list:
                mode = pfi.attributes.get("mode", "")
                for dest, src in pfi.dest_src_map.items():
                    norm_dest = "/" + dest.lstrip("/")
                    if norm_dest in entries:
                        fail("duplicate destination path in openwrt_apk: %s" % norm_dest)
                    entries[norm_dest] = (mode, src)
        else:
            for src in target[DefaultInfo].files.to_list():
                rel_path = _rel_to_pkg(src)
                if strip_prefix:
                    if not rel_path.startswith(strip_prefix + "/"):
                        fail("Could not strip prefix '%s' from file %s (%s)" % (
                            ctx.attr.strip_prefix,
                            rel_path,
                            src.owner,
                        ))
                    dest = rel_path[len(strip_prefix) + 1:]
                else:
                    dest = rel_path
                norm_dest = "/" + dest.lstrip("/")
                if norm_dest in entries:
                    fail("duplicate destination path in openwrt_apk: %s" % norm_dest)
                entries[norm_dest] = ("", src)
    return entries

def _openwrt_apk_impl(ctx):
    if not ctx.attr.arch:
        fail("openwrt_apk arch must be non-empty")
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

    entries = _collect_package_files(ctx)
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
            allow_files = True,
            mandatory = True,
        ),
        "strip_prefix": attr.string(default = ""),
        "url": attr.string(default = ""),
        "_mkpkg": attr.label(
            cfg = "exec",
            default = Label("//tools/build_defs/apk:mkpkg"),
            executable = True,
        ),
    },
    toolchains = ["//tools/build_defs/apk:apk_toolchain_type"],
)
