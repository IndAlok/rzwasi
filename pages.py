"""publish a verified distribution on the gh-pages branch.

the root always holds the latest build. every engine also gets a directory that never changes,
and the branch keeps all of them because deployed sites pin one.
"""
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

from package_runtime import LICENSES, digest
from verify_runtime import FILES, verify

ENGINE = ('rizin.js', 'rizin.wasm', 'manifest.json', LICENSES)
BRANCH = 'refs/heads/gh-pages'
# the largest site that github pages serves.
LIMIT = 1_000_000_000


def stage(dist, site, limit):
    """add a distribution to an unpacked site."""
    verify(lambda name: (dist / name).read_bytes())
    engine = site / 'engine' / digest(dist / 'manifest.json')[:16]
    for name in FILES:
        shutil.copyfile(dist / name, site / name)
    new = not engine.exists()
    engine.mkdir(parents=True, exist_ok=True)
    for name in ENGINE:
        if new:
            shutil.copyfile(dist / name, engine / name)
        elif digest(engine / name) != digest(dist / name):
            raise ValueError(f'published engine has another {name}: {engine.name}')
    size = sum(path.stat().st_size for path in site.rglob('*') if path.is_file() and '.git' not in path.parts)
    if size > limit:
        kept = ', '.join(f'engine/{path.name}' for path in sorted(engine.parent.iterdir()))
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
            if git('ls-tree', 'FETCH_HEAD', 'engine'):
                git('checkout', '--quiet', 'FETCH_HEAD', '--', 'engine')
        stage(dist, Path(folder), limit)
        git('add', '.')
        git('-c', 'user.name=GitHub Actions', '-c', 'user.email=actions@github.com',
            'commit', '--quiet', '-m', 'Deploy WASM files to gh-pages')
        git('push', '--quiet', f'--force-with-lease={BRANCH}:{previous}', remote, f'HEAD:{BRANCH}')
    pin = digest(dist / 'manifest.json')
    print(f'published engine/{pin[:16]}. pin it with the manifest digest {pin}')


if __name__ == '__main__':
    publish(Path(sys.argv[1]), sys.argv[2])
