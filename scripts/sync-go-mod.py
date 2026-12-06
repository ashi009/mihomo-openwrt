#!/usr/bin/env python3
"""Synthesize root go.mod and go.sum from MODULE.bazel, go.mod, and the local patch queues."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import urllib.request


def run(cmd, cwd=None, check=True):
    return subprocess.run(cmd, cwd=cwd, check=check, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def read_module_pin(module_text: str) -> tuple[str, str]:
    block = re.search(
        r'go_deps\.archive_override\((.*?)\n\)',
        module_text,
        re.S,
    )
    if not block:
        raise ValueError('github.com/metacubex/mihomo archive_override not found in MODULE.bazel')
    body = block[1]
    rev_match = re.search(r'https://github\.com/vernesong/mihomo/archive/([0-9a-f]{40})\.tar\.gz', body)
    sha_match = re.search(r'sha256\s*=\s*"([0-9a-f]{64})"', body)
    if not rev_match or not sha_match:
        raise ValueError('mihomo archive revision or sha256 not found in MODULE.bazel')
    return rev_match[1], sha_match[1]


def read_gomod_versions(go_mod_text: str, modules: tuple[str, ...]) -> dict[str, str]:
    result = {}
    for mod in modules:
        m = re.search(r'^\s*' + re.escape(mod) + r'\s+(v[0-9A-Za-z.+-]+)(?:\s|$)', go_mod_text, re.M)
        if not m:
            raise ValueError(f'{mod} version not found in go.mod')
        result[mod] = m[1]
    return result


def download_upstream(repo_root: Path, rev: str, expected_sha256: str, work: Path) -> Path:
    tarball = work / 'mihomo.tar.gz'
    url = f'https://github.com/vernesong/mihomo/archive/{rev}.tar.gz'
    urllib.request.urlretrieve(url, tarball)
    digest = hashlib.sha256(tarball.read_bytes()).hexdigest()
    if expected_sha256 and digest != expected_sha256:
        raise ValueError(f'upstream sha256 mismatch: expected {expected_sha256}, got {digest}')
    run(['tar', '-xzf', str(tarball), '-C', str(work)])
    src = work / f'mihomo-{rev}'
    for patch_dir in ('mihomo-portable', 'mihomo'):
        for patch_file in sorted((repo_root / 'patches' / patch_dir).glob('*.patch')):
            subprocess.run(
                ['patch', '-d', str(src), '-p1', '--batch', '--no-backup-if-mismatch', '-s'],
                stdin=patch_file.open('rb'),
                check=True,
            )
    shutil.copytree(repo_root / 'native' / 'component', src / 'component', dirs_exist_ok=True)
    return src


def prepare_dep(module: str, version: str, work: Path, dirname: str, patches: list[Path], overlay: Path | None = None) -> tuple[Path, list[str]]:
    res = run(['go', 'mod', 'download', '-json', f'{module}@{version}'], cwd=work)
    info = json.loads(res.stdout)
    mod_dir = Path(info['Dir'])
    dest = work / dirname
    shutil.copytree(mod_dir, dest)
    for root, dirs, files in os.walk(dest):
        os.chmod(root, 0o755)
        for f in files:
            os.chmod(os.path.join(root, f), 0o644)
    for patch_file in patches:
        subprocess.run(
            ['patch', '-d', str(dest), '-p1', '--batch', '--no-backup-if-mismatch', '-s'],
            stdin=patch_file.open('rb'),
            check=True,
        )
    if overlay is not None:
        for f in sorted(overlay.glob('*.go')):
            shutil.copy2(f, dest / f.name)
    go_sum = dest / 'go.sum'
    sum_lines = go_sum.read_text().splitlines() if go_sum.exists() else []
    # Also record module's own hash + go.mod hash from GOMODCACHE .ziphash/.mod
    mod_cache_ziphash = Path(info['Zip'] + 'hash')
    if mod_cache_ziphash.exists():
        sum_lines.append(f'{module} {version} {mod_cache_ziphash.read_text().strip()}')
    gomod_bytes = Path(info['GoMod']).read_bytes()
    # Read go.mod h1 hash from parent directory or compute via dirhash if needed; fallback handled below.
    return dest, sum_lines


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--revision', help='Override mihomo revision SHA read from MODULE.bazel')
    parser.add_argument('--sha256', help='Override mihomo archive SHA-256 read from MODULE.bazel')
    args = parser.parse_args()
    repo = args.root.resolve()
    rev, sha256 = read_module_pin((repo / 'MODULE.bazel').read_text())
    if args.revision:
        rev = args.revision
        sha256 = args.sha256 or ''
    pinned_deps = read_gomod_versions(
        (repo / 'go.mod').read_text(),
        ('github.com/metacubex/sing-tun', 'tailscale.com', 'github.com/tailscale/wireguard-go'),
    )

    with tempfile.TemporaryDirectory(prefix='mihomo-sync-') as tmp:
        work = Path(tmp)
        src = download_upstream(repo, rev, sha256, work)

        sing_tun_ver = pinned_deps['github.com/metacubex/sing-tun']
        ts_ver = pinned_deps['tailscale.com']
        wg_ver = pinned_deps['github.com/tailscale/wireguard-go']

        extra_sums: list[str] = []
        sing_tun_dir, sums = prepare_dep(
            'github.com/metacubex/sing-tun',
            sing_tun_ver,
            work,
            'sing-tun',
            sorted((repo / 'patches' / 'sing-tun').glob('*.patch')),
            overlay=repo / 'native' / 'sing-tun',
        )
        extra_sums.extend(sums)

        ts_dir, sums = prepare_dep(
            'tailscale.com',
            ts_ver,
            work,
            'tailscale',
            sorted((repo / 'patches' / 'tailscale').glob('*.patch')),
        )
        extra_sums.extend(sums)

        wg_dir, sums = prepare_dep(
            'github.com/tailscale/wireguard-go',
            wg_ver,
            work,
            'wireguard',
            sorted((repo / 'patches' / 'wireguard').glob('*.patch')),
        )
        extra_sums.extend(sums)

        # Anchor go.mod hashes via `go get` in an isolated dummy module so go.sum has go.mod h1 entries too.
        anchor = work / 'anchor'
        anchor.mkdir()
        (anchor / 'go.mod').write_text('module example.com/anchor\n\ngo 1.26.10\n')
        run(
            [
                'go', 'get',
                f'github.com/metacubex/sing-tun@{sing_tun_ver}',
                f'tailscale.com@{ts_ver}',
                f'github.com/tailscale/wireguard-go@{wg_ver}',
            ],
            cwd=anchor,
        )
        extra_sums.extend((anchor / 'go.sum').read_text().splitlines())

        # Wire temporary local replacements in src and run go mod tidy.
        run(
            [
                'go', 'mod', 'edit',
                '-go=1.26.10',
                f'-require=tailscale.com@{ts_ver}',
                f'-require=github.com/metacubex/sing-tun@{sing_tun_ver}',
                f'-require=github.com/tailscale/wireguard-go@{wg_ver}',
                f'-replace=github.com/metacubex/sing-tun={sing_tun_dir}',
                f'-replace=tailscale.com={ts_dir}',
                f'-replace=github.com/tailscale/wireguard-go={wg_dir}',
            ],
            cwd=src,
        )
        run(['go', 'mod', 'tidy'], cwd=src)

        go_mod_json = json.loads(run(['go', 'mod', 'edit', '-json'], cwd=src).stdout)
        reqs = []
        seen_paths = set()
        for r in go_mod_json.get('Require') or []:
            reqs.append((r['Path'], r['Version'], bool(r.get('Indirect'))))
            seen_paths.add(r['Path'])

        # Ensure mihomo itself and our 3 overridden modules are explicit direct requires.
        mihomo_ver = f'v0.0.0-00010101000000-{rev[:12]}'
        direct_pins = [
            ('github.com/metacubex/mihomo', mihomo_ver),
            ('github.com/metacubex/sing-tun', sing_tun_ver),
            ('tailscale.com', ts_ver),
            ('github.com/tailscale/wireguard-go', wg_ver),
        ]
        filtered = []
        pin_map = dict(direct_pins)
        for path, ver, indirect in reqs:
            if path in pin_map:
                continue
            filtered.append((path, ver, indirect))
        direct = [(p, v) for p, v in direct_pins] + [(p, v) for p, v, ind in filtered if not ind]
        indirect = [(p, v) for p, v, ind in filtered if ind]

        lines = [
            '// Code generated by scripts/sync-go-mod.py from MODULE.bazel and go.mod; DO NOT EDIT.',
            'module github.com/ashi009/mihomo-nogvisor',
            '',
            'go 1.26.10',
            '',
            'require (',
        ]
        for p, v in sorted(direct):
            lines.append(f'\t{p} {v}')
        lines.append(')')
        lines.append('')
        if indirect:
            lines.append('require (')
            for p, v in sorted(indirect):
                lines.append(f'\t{p} {v} // indirect')
            lines.append(')')
            lines.append('')

        # Preserve upstream non-local replace directives (e.g. protobuf-go).
        replaces = []
        for rep in go_mod_json.get('Replace') or []:
            new_path = rep['New']['Path']
            if new_path.startswith('/') or new_path.startswith('.'):
                continue
            old = rep['Old']['Path'] + (f" {rep['Old']['Version']}" if rep['Old'].get('Version') else '')
            new = new_path + (f" {rep['New']['Version']}" if rep['New'].get('Version') else '')
            replaces.append(f'replace {old} => {new}')
        if replaces:
            lines.extend(sorted(replaces))
            lines.append('')

        (repo / 'go.mod').write_text('\n'.join(lines))

        sum_set = set((src / 'go.sum').read_text().splitlines())
        for s in extra_sums:
            if s.strip():
                sum_set.add(s.strip())
        (repo / 'go.sum').write_text('\n'.join(sorted(sum_set)) + '\n')
        print(f'Wrote {repo / "go.mod"} ({len(direct)} direct, {len(indirect)} indirect) and go.sum ({len(sum_set)} lines)')


if __name__ == '__main__':
    main()
