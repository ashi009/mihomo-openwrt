#!/usr/bin/env python3
"""Resolve Alpha, update pins, and write a linked changelog; never execute upstream text."""
import argparse
import base64
import hashlib
import html
import json
import os
from pathlib import Path
import re
import subprocess
from urllib.parse import quote
import urllib.request

UPSTREAM_REPO = 'MetaCubeX/mihomo'
UPSTREAM_BRANCH = 'Alpha'
TRACKED_DEPS = ('github.com/metacubex/sing-tun',)


def api(endpoint):
    return json.loads(subprocess.check_output(['gh', 'api', endpoint], text=True))


def comparison(repo, old, new, fetch=api):
    endpoint = f'repos/{repo}/compare/{old}...{new}'
    first = fetch(endpoint + '?per_page=100&page=1')
    if first['status'] != 'ahead':
        raise ValueError('upstream is not a descendant of our pin; review the branch rewrite manually')
    commits = list(first['commits'])
    page = 2
    while len(commits) < first['total_commits']:
        more = fetch(endpoint + f'?per_page=100&page={page}')['commits']
        if not more:
            raise ValueError('incomplete upstream commit history')
        commits.extend(more)
        page += 1
    if len({c['sha'] for c in commits}) != first['total_commits']:
        raise ValueError('duplicate or inconsistent upstream history')
    return first, commits


def text(value):
    value = html.escape(' '.join(value.split()), quote=False).replace('@', '&#64;')
    return re.sub(r'([\\`*\[\]_])', r'\\\1', value)


def commit_line(repo, commit):
    title = text(commit['commit']['message'].splitlines()[0])
    sha = commit['sha']
    return f'{title} ([{sha[:8]}](https://github.com/{repo}/commit/{sha}))'


def highlights(repo, commits):
    categories = [
        ('Smart policy', r'smart|lightgbm|policy.priority'),
        ('Security and reliability', r'cve[- ]|secur|vulnerab|panic|crash|deadlock|race|leak'),
        ('DNS and routing', r'\bdns\b|\btun\b|route|routing|nft|netlink|redirect'),
        ('Protocols', r'wireguard|tailscale|quic|snell|vless|vmess|trojan|shadowsocks|sudoku|easytier|zerotier'),
    ]
    selected = set()
    lines = []
    candidates = [c for c in reversed(commits) if not c['commit']['message'].lower().startswith('merge ')]
    for label, pattern in categories:
        matches = [c for c in candidates if c['sha'] not in selected and re.search(pattern, c['commit']['message'].splitlines()[0], re.I)][:3]
        for c in matches:
            selected.add(c['sha'])
            lines.append(f'- {label}: {commit_line(repo, c)}')
    if not lines:
        lines = ['- ' + commit_line(repo, c) for c in candidates[:5]]
    return '\n'.join(lines)


def dependencies(go_mod, previous):
    result = {}
    for module in previous:
        match = re.search(r'^\s*' + re.escape(module) + r'\s+(v[0-9A-Za-z.+-]+)(?:\s|$)', go_mod, re.M)
        if not match:
            raise ValueError(f'upstream removed {module}; its patch queue needs manual review')
        result[module] = match[1]
    return result


def mihomo_patch_paths(root):
    paths = set()
    for directory in ('mihomo', 'mihomo-portable'):
        for patch in (root / 'patches' / directory).glob('*.patch'):
            paths.update(re.findall(r'^\+\+\+ b/(.+)$', patch.read_text(), re.M))
    return paths


def render(pin, head, summary, commits, go_mod, patch_paths, destination):
    repo, old, new = pin['repository'], pin['revision'], head['sha']
    updated = dict(pin, revision=new, dependencies=dependencies(go_mod, pin['dependencies']))
    branch = 'upstream/mihomo-' + new[:12]
    report_path = f'updates/{new[:12]}.md'
    compare_url = f'https://github.com/{repo}/compare/{old}...{new}'
    intro = f'Update {repo} {pin["branch"]} from `{old[:12]}` to `{new[:12]}` ({len(commits)} commits).'
    selected = highlights(repo, commits)
    files = {f['filename'] for f in summary.get('files', [])}
    touched = sorted(files & patch_paths)
    impact = []
    for module, version in updated['dependencies'].items():
        previous = pin['dependencies'][module]
        if previous != version:
            impact.append(f'- Dependency: `{module}` changes from `{previous}` to `{version}`; recheck its independent patch queue.')
    if touched:
        impact.append('- Upstream changed our Mihomo hook files: ' + ', '.join(f'`{p}`' for p in touched) + '.')
    if len(summary.get('files', [])) >= 300:
        impact.append('- GitHub capped the changed-file list at 300; the comparison may contain additional patch overlaps.')
    impact_text = '\n'.join(impact)
    report = (f'# Upstream {new[:12]}\n\n{intro}\n\n[Full comparison]({compare_url})\n\n'
              f'## Highlights\n\nSelected upstream commit subjects; these are changes to review, not verified behavior.\n\n{selected}\n\n'
              f'## Integration impact\n\n{impact_text or "No pinned dependency or listed hook-file changes."}\n\n'
              '## All commits\n\n' + '\n'.join('- ' + commit_line(repo, c) for c in reversed(commits)) + '\n')
    body = (intro + '\n\n' + selected + '\n\n' + impact_text + '\n\n'
            f'[Complete changelog](https://github.com/{destination}/blob/{branch}/{report_path}) · '
            f'[Upstream comparison]({compare_url})\n\n'
            'The updater keeps this PR draft until native Linux checks pass. Conflicting patches remain for review; '
            'the updater does not rewrite them. Merging does not deploy to routers.\n')
    return updated, report_path, report, body, branch


def read_module_pin(module_text):
    block = re.search(r'go_deps\.archive_override\((.*?)\n\)', module_text, re.S)
    if not block:
        raise ValueError('mihomo archive_override not found in MODULE.bazel')
    rev_match = re.search(r'https://github\.com/MetaCubeX/mihomo/archive/([0-9a-f]{40})\.tar\.gz', block[1])
    sha_match = re.search(r'sha256\s*=\s*"([0-9a-f]{64})"', block[1])
    if not rev_match or not sha_match:
        raise ValueError('mihomo revision or sha256 not found in MODULE.bazel')
    return rev_match[1], sha_match[1]


def read_gomod_deps(go_mod_text, tracked=TRACKED_DEPS):
    return dependencies(go_mod_text, tracked)


def load_pin(root):
    module_text = (root / 'MODULE.bazel').read_text()
    go_mod_text = (root / 'go.mod').read_text()
    rev, sha256 = read_module_pin(module_text)
    return {
        'repository': UPSTREAM_REPO,
        'branch': UPSTREAM_BRANCH,
        'revision': rev,
        'sha256': sha256,
        'dependencies': read_gomod_deps(go_mod_text),
    }


def update_module_and_gomod(module_text, go_mod_text, old_rev, new_rev, new_sha256, updated_deps):
    block_match = re.search(r'go_deps\.archive_override\((.*?)\n\)', module_text, re.S)
    if not block_match:
        raise ValueError('mihomo archive_override not found in MODULE.bazel')
    old_block = block_match[0]
    new_block = old_block.replace(old_rev, new_rev)
    new_block = re.sub(r'(sha256\s*=\s*")[0-9a-f]{64}(")', rf'\g<1>{new_sha256}\2', new_block, count=1)
    updated_module = module_text[:block_match.start()] + new_block + module_text[block_match.end():]

    updated_gomod = re.sub(
        r'^(\s*github\.com/metacubex/mihomo\s+)v0\.0\.0-00010101000000-[0-9a-f]{12}(\s|$)',
        rf'\g<1>v0.0.0-00010101000000-{new_rev[:12]}\2',
        go_mod_text,
        count=1,
        flags=re.M,
    )
    for mod, version in updated_deps.items():
        updated_gomod = re.sub(
            r'^(\s*' + re.escape(mod) + r'\s+)v[0-9A-Za-z.+-]+(\s|$)',
            rf'\g<1>{version}\2',
            updated_gomod,
            count=1,
            flags=re.M,
        )
    return updated_module, updated_gomod


def archive_sha256(repo, rev):
    url = f'https://github.com/{repo}/archive/{rev}.tar.gz'
    with urllib.request.urlopen(url, timeout=120) as resp:
        return hashlib.sha256(resp.read()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    module_path = args.root / 'MODULE.bazel'
    go_mod_path = args.root / 'go.mod'
    pin = load_pin(args.root)
    repo = pin['repository']
    if repo != UPSTREAM_REPO or pin['branch'] != UPSTREAM_BRANCH or not re.fullmatch('[0-9a-f]{40}', pin['revision']):
        raise ValueError('invalid upstream pin')
    head = api(f'repos/{repo}/commits/' + quote(pin['branch'], safe=''))
    if not re.fullmatch('[0-9a-f]{40}', head['sha']):
        raise ValueError('invalid upstream SHA')
    args.output.mkdir(parents=True, exist_ok=True)
    result = {'changed': False}
    if head['sha'] != pin['revision']:
        summary, commits = comparison(repo, pin['revision'], head['sha'])
        module = api(f'repos/{repo}/contents/go.mod?ref={head["sha"]}')
        upstream_go_mod = base64.b64decode(module['content']).decode()
        patch_paths = mihomo_patch_paths(args.root)
        updated, report_path, report, body, branch = render(
            pin, head, summary, commits, upstream_go_mod, patch_paths,
            os.environ.get('GITHUB_REPOSITORY', 'ashi009/mihomo-openwrt'),
        )
        new_sha256 = archive_sha256(repo, head['sha'])
        new_module, new_gomod = update_module_and_gomod(
            module_path.read_text(),
            go_mod_path.read_text(),
            pin['revision'],
            head['sha'],
            new_sha256,
            updated['dependencies'],
        )
        module_path.write_text(new_module)
        go_mod_path.write_text(new_gomod)
        target = args.root / report_path
        target.parent.mkdir(exist_ok=True)
        target.write_text(report)
        (args.output / 'body.md').write_text(body)
        result = {'changed': True, 'branch': branch, 'revision': head['sha'], 'report': report_path,
                  'title': 'build: update mihomo to ' + head['sha'][:12]}
    (args.output / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    if os.environ.get('GITHUB_OUTPUT'):
        with open(os.environ['GITHUB_OUTPUT'], 'a') as output:
            for key, value in result.items():
                output.write(f'{key}={str(value).lower() if isinstance(value, bool) else value}\n')
    print(json.dumps(result))


if __name__ == '__main__':
    main()
