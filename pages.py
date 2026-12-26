"""publish a verified distribution on the gh-pages branch.

the root holds the latest build of the release in VERSION, nightly/ the latest one of any other version. every engine also gets a directory that never changes,
because deployed sites pin one. engine/newest.json names the one that rzweb tries next.
"""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from package_runtime import LATER_FOLDER, LICENSES, ROOT, digest
from plugin_kit import KIT
from verify_runtime import FILES, INVENTORY, later_files, verify

ENGINE = ('rizin.js', 'rizin.wasm', 'manifest.json', LICENSES)
BRANCH = 'refs/heads/gh-pages'
# the largest site that github pages serves.
LIMIT = 1_000_000_000
NEWEST = 'newest.json'
# engines that were the newest one before and that no release pins.
OTHERS = 3


def is_release(dist):
    return json.loads((dist / 'manifest.json').read_bytes())['version'] == (ROOT / 'VERSION').read_text().strip()


def size(site):
    return sum(path.stat().st_size for path in site.rglob('*') if path.is_file() and '.git' not in path.parts)


def pinned(rzweb):
    """the engines that the releases and the present state of a clone of rzweb pin."""
    def git(*args, check=True):
        return subprocess.run(['git', *args], cwd=rzweb, check=check, stdout=subprocess.PIPE, text=True).stdout

    found = set()
    for commit in ['HEAD', *git('tag').split()]:
        # releases from before have no pin.
        if git('ls-tree', '--name-only', commit, 'engine.json'):
            found.add(json.loads(git('show', f'{commit}:engine.json'))['manifest'][:16])
    return found


def name_newest(engine, dist):
    """newest.json, with the engines that were the newest one before."""
    listed = engine.parent / NEWEST
    last = json.loads(listed.read_text()) if listed.exists() else None
    manifest = json.loads((dist / 'manifest.json').read_bytes())
    before = [name for name in ([last['id'], *last['before']] if last else []) if name != engine.name]
    commit = subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=ROOT, check=True, stdout=subprocess.PIPE, text=True).stdout.strip()
    # commit is the one of this repository that builds the engine.
    entry = {'id': engine.name, 'manifest': digest(dist / 'manifest.json'), 'version': manifest['version'], 'commit': commit,
             'rizin': manifest['source']}
    if 'sourceDate' in manifest:
        entry['date'] = manifest['sourceDate']
    listed.write_text(json.dumps(entry | {'before': before}, indent=2) + '\n')


def tidy(engines, pins, others):
    """remove engines that were the newest one once, except the last ones and those that somebody pins."""
    listed = engines / NEWEST
    newest = json.loads(listed.read_text())
    free = [name for name in newest['before'] if name not in pins]
    gone = free[others:]
    for name in gone:
        shutil.rmtree(engines / name)
    listed.write_text(json.dumps(newest | {'before': [name for name in newest['before'] if name not in gone]}, indent=2) + '\n')
    used = {Path(name).name for path in engines.glob('*/manifest.json') for name in later_files(json.loads(path.read_bytes()))}
    for path in (engines / LATER_FOLDER).glob('*') if gone else ():
        if path.name not in used:
            path.unlink()


def stage(dist, site, limit, pins=None):
    """add a distribution to an unpacked site. with pins only its engine, and engines that nobody needs any more go."""
    verify(lambda name: (dist / name).read_bytes())
    engine = site / 'engine' / digest(dist / 'manifest.json')[:16]
    release = is_release(dist)
    channels = [] if pins is not None else [site if release else site / 'nightly']
    manifest = json.loads((dist / 'manifest.json').read_bytes())
    later, kit = later_files(manifest), [KIT] * ('kit' in manifest)
    # these are the same in many engines, so all share one folder beside them. a digest never gets other bytes.
    shared = engine.parent / LATER_FOLDER
    for channel in channels:
        channel.mkdir(exist_ok=True)
        if later:
            (channel / LATER_FOLDER).mkdir(parents=True, exist_ok=True)
        for name in FILES + kit + later:
            shutil.copyfile(dist / name, channel / name)
    if later:
        shared.mkdir(parents=True, exist_ok=True)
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
        for channel in channels:
            shutil.copyfile(kept, channel / INVENTORY)
    if release:
        name_newest(engine, dist)
    if pins is not None:
        for others in range(OTHERS, -1, -1):
            tidy(engine.parent, pins, others)
            if size(site) <= limit:
                break
    if (total := size(site)) > limit:
        kept = ', '.join(f'engine/{path.name}' for path in sorted(engine.parent.iterdir()) if path.is_dir() and path != shared)
        raise ValueError(f'The site would have {total} bytes, more than {limit}. '
                         f'Delete an engine that no deployed site pins from gh-pages: {kept}')


def publish(dist, remote, limit=LIMIT, rzweb=None):
    with TemporaryDirectory() as folder:
        def git(*args):
            return subprocess.run(['git', *args], cwd=folder, check=True, stdout=subprocess.PIPE, text=True).stdout

        git('init', '--quiet')
        previous = git('ls-remote', remote, BRANCH).partition('\t')[0]
        if previous:
            git('fetch', '--quiet', '--depth', '1', remote, BRANCH)
            release = is_release(dist)
            for name in git('ls-tree', '--name-only', 'FETCH_HEAD').split('\n'):
                if name and (rzweb or (name in ('engine', 'nightly') if release else name != 'nightly')):
                    git('checkout', '--quiet', 'FETCH_HEAD', '--', name)
        stage(dist, Path(folder), limit, pinned(rzweb) if rzweb else None)
        git('add', '.')
        git('-c', 'user.name=GitHub Actions', '-c', 'user.email=actions@github.com',
            'commit', '--quiet', '-m', 'Deploy WASM files to gh-pages')
        git('push', '--quiet', f'--force-with-lease={BRANCH}:{previous}', remote, f'HEAD:{BRANCH}')
    pin = digest(dist / 'manifest.json')
    print(f'published engine/{pin[:16]}. pin it with the manifest digest {pin}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('dist', type=Path)
    parser.add_argument('remote')
    parser.add_argument('--weekly', type=Path, metavar='RZWEB',
                        help='publish only the engine, and drop engines that no release in this clone of rzweb pins and that are not among the last three')
    args = parser.parse_args()
    publish(args.dist, args.remote, rzweb=args.weekly)
