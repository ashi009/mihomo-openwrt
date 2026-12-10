"""Release packaging rule emitting APK, SHA256SUMS, size.json, and size.md."""

def _release_bundle_impl(ctx):
    out_dir = ctx.actions.declare_directory(ctx.attr.name)
    binary = ctx.file.binary
    apk = ctx.file.apk

    script = """#!/usr/bin/env bash
set -euo pipefail

out_dir=$1
binary=$2
apk=$3
apk_name=$4
heading=$5

mkdir -p "$out_dir"
cp "$apk" "$out_dir/$apk_name"

python3 - "$out_dir" "$binary" "$apk_name" "$heading" <<'PY'
import gzip, hashlib, json, pathlib, sys

work, bin_path, apk_name, heading = (
    pathlib.Path(sys.argv[1]),
    pathlib.Path(sys.argv[2]),
    sys.argv[3],
    sys.argv[4],
)
apk_data = (work / apk_name).read_bytes()
apk_sha = hashlib.sha256(apk_data).hexdigest()

raw_bytes = bin_path.read_bytes()
gz_len = len(gzip.compress(raw_bytes, compresslevel=9, mtime=0))
files = [
    {'file': apk_name, 'bytes': len(apk_data), 'mib': round(len(apk_data) / 2**20, 3), 'sha256': apk_sha},
]
summary_rows = [
    {'file': 'mihomo (ELF)', 'bytes': len(raw_bytes), 'mib': round(len(raw_bytes) / 2**20, 3)},
    {'file': 'mihomo.gz (gzip -9)', 'bytes': gz_len, 'mib': round(gz_len / 2**20, 3)},
    {'file': apk_name, 'bytes': len(apk_data), 'mib': round(len(apk_data) / 2**20, 3)},
]

(work / 'size.json').write_text(json.dumps(files, indent=2) + '\\n')
rows = ['| Artifact | Bytes | MiB |', '|---|---:|---:|']
rows += [f'| {f["file"]} | {f["bytes"]:,} | {f["mib"]:.3f} |' for f in summary_rows]
(work / 'size.md').write_text(f'{heading}\\n\\n' + '\\n'.join(rows) + '\\n')
(work / 'SHA256SUMS').write_text(f'{apk_sha}  {apk_name}\\n')
PY
"""
    runner = ctx.actions.declare_file(ctx.attr.name + "_bundle.sh")
    ctx.actions.write(runner, script, is_executable = True)

    ctx.actions.run(
        executable = runner,
        arguments = [
            out_dir.path,
            binary.path,
            apk.path,
            apk.basename,
            ctx.attr.heading,
        ],
        inputs = [binary, apk],
        outputs = [out_dir],
        mnemonic = "ReleaseBundle",
        progress_message = "Bundling release artifacts for %s" % ctx.attr.name,
    )
    return [DefaultInfo(files = depset([out_dir]))]

release_bundle = rule(
    implementation = _release_bundle_impl,
    attrs = {
        "apk": attr.label(
            allow_single_file = True,
            mandatory = True,
        ),
        "binary": attr.label(
            allow_single_file = True,
            mandatory = True,
        ),
        "heading": attr.string(mandatory = True),
    },
)
