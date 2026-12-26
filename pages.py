"""publish a verified distribution on the gh-pages branch.

the root holds the latest build of the release in VERSION, nightly/ the latest one of any other version. every engine also gets a directory that never changes,
and the branch keeps all of them because deployed sites pin one.
"""
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

from package_runtime import LATER_FOLDER, LICENSES, ROOT, digest
from plugin_kit import KIT
from verify_runtime import FILES, INVENTORY, later_files, verify

ENGINE = ('rizin.js', 'rizin.wasm', 'manifest.json', LICENSES)
BRANCH = 'refs/heads/gh-pages'
# the largest site that github pages serves.
LIMIT = 1_000_000_000


def is_release(dist):
    return json.loads((dist / 'manifest.json').read_bytes())['version'] == (ROOT / 'VERSION').read_text().strip()


def stage(dist, site, limit):
    """add a distribution to an unpacked site."""
    verify(lambda name: (dist / name).read_bytes())
    engine = site / 'engine' / digest(dist / 'manifest.json')[:16]
    channel = site if is_release(dist) else site / 'nightly'
    channel.mkdir(exist_ok=True)
    manifest = json.loads((dist / 'manifest.json').read_bytes())
    later, kit = later_files(manifest), [KIT] * ('kit' in manifest)
    # these are the same in many engines, so all share one folder beside them. a digest never gets other bytes.
    shared = engine.parent / LATER_FOLDER
    for folder in (channel / LATER_FOLDER, shared) if later else ():
        folder.mkdir(parents=True, exist_ok=True)
    for name in FILES + kit + later:
        shutil.copyfile(dist / name, channel / name)
    for name in later:
        shutil.copyfile(dist / name, shared / Path(name).name)
    new = not engine.exists()
    engine.mkdir(parents=True, exist_ok=True)
    for name in [*ENGINE, *kit]:
        if new:
            shutil.copyfile(dist / name, engine / name)
        elif digest(engine / name) != digest(dist / name):
            raise ValueError(f'published engine has another {name}: {engine.name}')
    # the first comparison of an engine stays, because a page names the digest of the one it was built with.
    report = dist / INVENTORY
    if report.exists():
        kept = engine / INVENTORY
        if not kept.exists():
            shutil.copyfile(report, kept)
        shutil.copyfile(kept, channel / INVENTORY)
    size = sum(path.stat().st_size for path in site.rglob('*') if path.is_file() and '.git' not in path.parts)
    if size > limit:
        kept = ', '.join(f'engine/{path.name}' for path in sorted(engine.parent.iterdir()) if path != shared)
        raise ValueError(f'The site would have {size} bytes, more than {limit}. '
                         f'Delete an engine that no deployed site pins from gh-pages: {kept}')


def publish(dist, remote, limit=LIMIT):
    with TemporaryDirectory() as folder:
        def git(*args):
            return subprocess.run(['git', *args], cwd=folder, check=True, stdout=subprocess.PIPE, text=True).stdout

        git('init', '--quiet')
        previous = git('ls-remote', remote, BRANCH).partition('\t')[0]
        if previous:
            git('fetch', '--quiet', '--depth', '1', remote, BRANCH)
            replaced = '' if is_release(dist) else 'nightly'
            for name in git('ls-tree', '--name-only', 'FETCH_HEAD').split('\n'):
                if name in ('engine', 'nightly') if not replaced else name not in ('', replaced):
                    git('checkout', '--quiet', 'FETCH_HEAD', '--', name)
        stage(dist, Path(folder), limit)
        git('add', '.')
        git('-c', 'user.name=GitHub Actions', '-c', 'user.email=actions@github.com',
            'commit', '--quiet', '-m', 'Deploy WASM files to gh-pages')
        git('push', '--quiet', f'--force-with-lease={BRANCH}:{previous}', remote, f'HEAD:{BRANCH}')
    pin = digest(dist / 'manifest.json')
    print(f'published engine/{pin[:16]}. pin it with the manifest digest {pin}')


if __name__ == '__main__':
    publish(Path(sys.argv[1]), sys.argv[2])
