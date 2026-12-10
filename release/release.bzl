"""Release packaging rule emitting binary, gzip, APK, SHA256SUMS, size.json, and size.md."""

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
cp "$binary" "$out_dir/mihomo"
chmod 755 "$out_dir/mihomo"
gzip -n -9 -c "$out_dir/mihomo" > "$out_dir/mihomo.gz"
cp "$apk" "$out_dir/$apk_name"

python3 - "$out_dir" "$apk_name" "$heading" <<'PY'
import hashlib, json, pathlib, sys

work, apk_name, heading = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3]
files = []
for name in ['mihomo', 'mihomo.gz', apk_name]:
    data = (work / name).read_bytes()
    files.append({
        'file': name,
        'bytes': len(data),
        'mib': round(len(data) / 2**20, 3),
        'sha256': hashlib.sha256(data).hexdigest(),
    })

(work / 'size.json').write_text(json.dumps(files, indent=2) + '\\n')
rows = ['| Artifact | Bytes | MiB |', '|---|---:|---:|']
rows += [f'| {f["file"]} | {f["bytes"]:,} | {f["mib"]:.3f} |' for f in files]
(work / 'size.md').write_text(f'{heading}\\n\\n' + '\\n'.join(rows) + '\\n')
(work / 'SHA256SUMS').write_text(''.join(f'{f["sha256"]}  {f["file"]}\\n' for f in files))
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
