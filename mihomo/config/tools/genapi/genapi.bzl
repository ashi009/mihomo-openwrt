"""Rule generating Jsonnet schema files directly from Go struct definitions."""

load("@rules_go//go:def.bzl", "GoInfo")

def _linux_go_transition_impl(settings, attr):
    _ = settings, attr
    return {"//command_line_option:platforms": "//tools/platforms:linux_arm64"}

_linux_go_transition = transition(
    implementation = _linux_go_transition_impl,
    inputs = [],
    outputs = ["//command_line_option:platforms"],
)

def _genapi_schema_impl(ctx):
    out = ctx.actions.declare_file(ctx.attr.out)
    go_srcs = [
        f
        for lib in ctx.attr.go_libs
        for f in lib[GoInfo].srcs
        if f.extension == "go"
    ]
    args = ctx.actions.args()
    args.add("-spec", ctx.file.spec)
    args.add("-out", out)
    args.add_all(go_srcs)

    ctx.actions.run(
        executable = ctx.executable._genapi,
        arguments = [args],
        inputs = [ctx.file.spec] + go_srcs,
        outputs = [out],
        mnemonic = "GenApiSchema",
        progress_message = "Generating Jsonnet schema %s" % out.short_path,
    )
    return [DefaultInfo(files = depset([out]))]

genapi_schema = rule(
    implementation = _genapi_schema_impl,
    attrs = {
        "go_libs": attr.label_list(
            cfg = _linux_go_transition,
            mandatory = True,
            providers = [GoInfo],
        ),
        "out": attr.string(mandatory = True),
        "spec": attr.label(
            allow_single_file = [".json"],
            mandatory = True,
        ),
        "_genapi": attr.label(
            cfg = "exec",
            default = Label("//mihomo/config/tools/genapi:genapi"),
            executable = True,
        ),
    },
)
