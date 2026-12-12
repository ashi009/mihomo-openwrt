"""Reusable GitHub Release publisher rule backed by Bazel stamping."""

load("@bazel_lib//lib:expand_template.bzl", "expand_template")
load("@rules_shell//shell:sh_binary.bzl", "sh_binary")

def github_release(name, assets, target_compatible_with = None, **kwargs):
    """Generates an executable `bazel run` target that publishes release assets.

    Args:
        name: Name of the generated `sh_binary` target.
        assets: Label list of release asset targets.
        target_compatible_with: Optional platform compatibility constraints.
        **kwargs: Additional keyword arguments forwarded to `sh_binary`.
    """
    script = "%s.sh" % name

    expand_template(
        name = "%s_script" % name,
        data = assets,
        is_executable = True,
        out = script,
        stamp_substitutions = {
            "{{COMMIT}}": "{{STABLE_REPO_COMMIT}}",
            "{{EPOCH}}": "{{STABLE_REPO_COMMIT_EPOCH}}",
        },
        substitutions = {
            "{{ASSETS}}": " ".join(["$(rootpaths %s)" % a for a in assets]),
            "{{COMMIT}}": "0000000000000000000000000000000000000000",
            "{{EPOCH}}": "0",
        },
        target_compatible_with = target_compatible_with,
        template = Label("//tools/build_defs/release:publish.sh.tpl"),
    )

    sh_binary(
        name = name,
        srcs = [script],
        data = assets,
        target_compatible_with = target_compatible_with,
        **kwargs
    )
