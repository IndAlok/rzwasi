#!/usr/bin/env python3
"""move COMMIT to the newest state of rizin's dev branch that passes every check.

the patches are carried over with a three-way merge, then the package and the native reference are built and compared in
.follow/tree. only when everything passes, COMMIT and patches/ change here, in one commit, and .follow/passed holds the package.
when the newest state fails, a newer one than the present is searched between the two. .follow/report.md says what stopped it. a
second start goes on where the first one ended, and a state that failed is only built again after something here has changed.

ends with 0 when the newest state that passes was looked for, with 2 when nothing could be tried.
"""
import argparse
import configparser
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent
RIZIN = 'https://github.com/rizinorg/rizin.git'
# each runs in a copy of this repository with the new source. the first one alone needs the network.
STEPS = {
    'sources': './build.sh --sources',
    'scripts': 'python3 -m unittest',
    'package': './build.sh -o dist',
    'inputs': 'python3 verify_runtime.py dist --check-sources',
    'reference': './build.sh --native -o reference && CC=musl-gcc ./build-native-session.sh reference',
    'comparison': './test-profile.sh reference/bin/rizin dist reports && python3 verify_runtime.py dist --inventory reports/inventory.json',
    'without-plugins': './build.sh --stock -o dist-stock && python3 verify_runtime.py dist-stock --check-sources'
                       ' && ./test-profile.sh reference/bin/rizin dist-stock reports-stock',
}
HOURS = 2
TELLING = re.compile(r'error:|Error|^FAIL|^failed |does not apply|\bfailed after\b|"status": "different"|regression|^lost ')


class Offline(Exception):
    """nothing was judged, because something could not be fetched."""


class Clash(Exception):
    def __init__(self, patch, files):
        super().__init__(patch)
        self.patch, self.files = patch, files


def run(folder, *args, check=True):
    done = subprocess.run(args, cwd=folder, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if check and done.returncode:
        raise subprocess.CalledProcessError(done.returncode, args, done.stdout, done.stderr)
    return done


class Rizin:
    """rizin's history, with the patches of this repository as commits on the pinned one."""

    def __init__(self, folder, pinned):
        self.folder, self.pinned, self.wraps = folder, pinned, []
        try:
            if not (folder / '.git').is_dir():
                run(folder.parent, 'git', 'clone', '--quiet', '--no-checkout', '--filter=blob:none', '--single-branch',
                    '--branch', 'dev', RIZIN, str(folder))
            self.git('fetch', '--quiet', 'origin', 'dev')
        except subprocess.CalledProcessError as error:
            raise Offline(error.stderr.decode(errors='replace').strip()) from None
        if self.git('merge-base', '--is-ancestor', pinned, 'origin/dev', check=False).returncode:
            raise SystemExit(f'{pinned} is not part of the dev branch, so there is nothing to follow from.')

    def git(self, *args, check=True):
        # settings of the person must not change a patch or stop a merge.
        return run(self.folder, 'git', '-c', 'user.name=follow', '-c', 'user.email=follow@localhost', '-c', 'commit.gpgsign=false',
                   '-c', 'core.hooksPath=/dev/null', '-c', 'core.autocrlf=false', '-c', 'advice.detachedHead=false', *args, check=check)

    def text(self, *args):
        return self.git(*args).stdout.decode().strip()

    def newer(self):
        """commits after the pinned one, the newest first."""
        return self.text('rev-list', '--first-parent', f'{self.pinned}..origin/dev').split()

    def about(self, commit):
        return self.text('log', '-1', '--format=%h of %cs, %s', commit)

    def unpacked(self, commit, wrap):
        """the folder that a wrap file fills."""
        settings = configparser.ConfigParser(interpolation=None)
        settings.read_string(self.text('show', f'{commit}:{wrap}'))
        return settings[settings.sections()[0]].get('directory', Path(wrap).stem)

    def checkout(self, commit):
        """a commit, with the sources that patches change and rizin only names in a wrap file."""
        self.git('checkout', '--quiet', '--detach', commit)
        for wrap in self.wraps:
            if self.git('cat-file', '-e', f'{commit}:{wrap}', check=False).returncode:
                continue
            place = f'subprojects/{self.unpacked(commit, wrap)}'
            pinned = self.text('ls-tree', commit, wrap, 'subprojects/packagefiles')
            kept = f'refs/unpacked/{hashlib.sha256(pinned.encode()).hexdigest()}'
            if self.git('rev-parse', '--quiet', '--verify', kept, check=False).returncode:
                got = run(self.folder, 'meson', 'subprojects', 'download', Path(wrap).stem, check=False)
                if got.returncode or not (self.folder / place).is_dir():
                    raise Offline((got.stdout + got.stderr).decode(errors='replace').strip())
                subprocess.run(['rm', '-rf', str(self.folder / place / '.git')], check=True)
                self.git('add', '--force', place)
                self.git('update-ref', kept, self.text('write-tree', f'--prefix={place}/'))
            else:
                self.git('read-tree', f'--prefix={place}/', '-u', kept)
        self.git('commit', '--quiet', '--allow-empty', '-m', 'unpacked sources')

    def series(self, patches):
        """one commit for each patch, on the pinned source."""
        self.git('reset', '--quiet', '--hard')
        self.git('clean', '--quiet', '-dffx')
        names = (patches / 'series').read_text().split()
        changed = {folder for name in names for folder in re.findall(r'(?m)^\+\+\+ b/subprojects/([^/\n]+)/', (patches / name).read_text(errors='replace'))}
        listed = self.text('ls-tree', '--name-only', self.pinned, 'subprojects/').split('\n')
        self.wraps = [path for path in listed if path.endswith('.wrap') and self.unpacked(self.pinned, path) in changed]
        self.checkout(self.pinned)
        commits = []
        for name in names:
            self.git('apply', '--index', str(patches / name))
            self.git('commit', '--quiet', '--allow-empty', '-m', name)
            commits.append((name, self.text('rev-parse', 'HEAD')))
        return commits

    def carry(self, series, commit):
        """the patches as they fit another commit. an empty one means that rizin has the change now."""
        self.checkout(commit)
        carried = {}
        for name, patch in series:
            picked = self.git('cherry-pick', '--allow-empty', '--keep-redundant-commits', patch, check=False)
            if picked.returncode:
                files = sorted({line.split('\t')[1] for line in self.text('ls-files', '--unmerged').split('\n') if line})
                self.git('reset', '--quiet', '--hard')
                if not files:  # old files are only fetched when a merge needs them
                    raise Offline(picked.stderr.decode(errors='replace').strip())
                raise Clash(name, files)
            carried[name] = self.git('diff-tree', '-p', '-M', '--abbrev=7', 'HEAD~1', 'HEAD').stdout
        return carried

    def changed(self, commit, files):
        """the newest commit up to this one that touches the files or the wrap file they come from."""
        wraps = [wrap for wrap in self.wraps if any(file.startswith(wrap.removesuffix('.wrap')) for file in files)]
        return self.text('rev-list', '-1', '--first-parent', f'{self.pinned}..{commit}', '--', *files, *wraps)


def write_source(root, rizin, commit, carried):
    """COMMIT, VERSION and patches/ for another source. returns the patches that rizin made unnecessary."""
    plain = lambda text: re.sub(rb'(?m)^index .*\n', b'', text)
    patches = root / 'patches'
    dropped = [name for name, text in carried.items() if not text]
    for name, text in carried.items():
        old = (patches / name).read_bytes()
        head, mark, _ = old.partition(b'diff --git')
        if not text:
            (patches / name).unlink()
        elif plain(head * bool(mark) + text) != plain(old):
            (patches / name).write_bytes(head * bool(mark) + text)
    for listed in (patches / 'series', patches / 'reference'):
        kept = [name for name in listed.read_text().split() if name not in dropped]
        listed.write_text(''.join(f'{name}\n' for name in kept))
    notes = (patches / 'README.md').read_text().split('\n')
    (patches / 'README.md').write_text('\n'.join(line for line in notes if not any(line.startswith(f'| `{name}` |') for name in dropped)))
    (root / 'COMMIT').write_text(f'{commit}\n')
    version = re.search(r"(?m)^\s*version: 'v?([^']+)'", rizin.text('show', f'{commit}:meson.build'))
    (root / 'VERSION').write_text(f'{version[1]}\n')
    return dropped


def stopped_at(log):
    """the lines that tell a person most."""
    lines = [line.strip()[:300] for line in log.read_text(errors='replace').split('\n') if line.strip()]
    return [line for line in lines if TELLING.search(line)][:6] or lines[-6:]


class Follow:
    def __init__(self, work, builds, rows=None):
        self.work, self.builds, self.rows = work, builds, rows
        work.mkdir(exist_ok=True)
        self.pinned = (ROOT / 'COMMIT').read_text().strip()
        self.rizin = Rizin(work / 'rizin', self.pinned)
        self.memory = work / 'state.json'
        state = json.loads(self.memory.read_text()) if self.memory.exists() else {}
        here = self.here()
        self.state = state if state.get('here') == here else {'here': here, 'failed': {}, 'passed': None, 'commands': {}, 'current': None, 'steps': []}
        self.package = work / 'passed'
        if not self.package.is_dir():
            self.state['passed'] = None
        self.lines = []

    @staticmethod
    def here():
        return run(ROOT, 'git', 'rev-parse', 'HEAD^{tree}').stdout.decode().strip()

    def remember(self):
        part = self.memory.with_suffix('.part')
        part.write_text(json.dumps(self.state, indent=1) + '\n')
        part.replace(self.memory)

    def say(self, line):
        self.lines.append(line)
        print(line, flush=True)

    def tree(self, commit, carried):
        """a copy of this repository with the other source. downloads and finished steps stay in it."""
        tree = self.work / 'tree'
        if not (tree / '.git').is_dir():
            run(self.work, 'git', 'clone', '--quiet', str(ROOT), str(tree))
            self.state['current'] = None
        run(tree, 'git', 'fetch', '--quiet', str(ROOT), 'HEAD')
        run(tree, 'git', 'reset', '--quiet', '--hard', 'FETCH_HEAD')
        if self.state['current'] != commit:
            for folder in ('dist', 'dist-stock', 'reference', 'reports', 'reports-stock', *(path.name for path in tree.glob('.rizin-build-*'))):
                subprocess.run(['rm', '-rf', str(tree / folder)], check=True)
            self.state.update(current=commit, steps=[])
        write_source(tree, self.rizin, commit, carried)
        self.remember()
        return tree

    def step(self, tree, name, command):
        """run one step in a group of its own, so that nothing of it stays when it takes too long or is interrupted."""
        log = self.work / f'{name}.log'
        with log.open('wb') as output:
            process = subprocess.Popen(['bash', '-c', command], cwd=tree, stdin=subprocess.DEVNULL, stdout=output,
                                       stderr=subprocess.STDOUT, start_new_session=True)
            try:
                code = process.wait(HOURS * 3600)
            except subprocess.TimeoutExpired:
                output.write(f'\nError: no end after {HOURS} hours\n'.encode())
                code = 1
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
        return code, log

    def good(self, commit, carried):
        """whether a source passes every step."""
        if commit == self.state['passed']:
            return True
        tree = self.tree(commit, carried)
        for name, command in STEPS.items():
            if name in self.state['steps']:
                continue
            start = time.monotonic()
            code, log = self.step(tree, name, command)
            if code and name == 'sources':
                raise Offline('\n'.join(stopped_at(log)))
            if code:
                self.failed(commit, name, stopped_at(log))
                return False
            print(f'{commit[:8]}: {name} passed after {time.monotonic() - start:.0f} s', flush=True)
            self.state['steps'].append(name)
            self.remember()
        items = json.loads((tree / 'reports/inventory.json').read_text())['items']
        self.state['commands'][commit] = [key.partition('/')[2].strip() for key in items if key.startswith('command/')]
        self.state['passed'] = None
        self.remember()
        subprocess.run(['rm', '-rf', str(self.package)], check=True)
        shutil.copytree(tree / 'dist', self.package)
        self.state['passed'] = commit
        self.remember()
        return True

    def failed(self, commit, step, details):
        # a compiler names the file, so the change that broke it can be named too.
        files = sorted({found for line in details for found in re.findall(r'\b((?:librz|binrz|subprojects)/[\w./-]+\.[ch])\b', line)})
        self.state['failed'][commit] = dict(step=step, details=details, files=files)
        self.remember()

    def tell(self, commit):
        failure = self.state['failed'][commit]
        self.say(f'\n## {self.rizin.about(commit)}\n')
        self.say(f'stopped at the step `{failure["step"]}`' + (f', `.follow/{failure["step"]}.log`' if failure['step'] in STEPS else '') + ':\n')
        for line in failure['details']:
            self.say(f'    {line}')
        for name in failure['files']:
            cause = self.rizin.changed(commit, [name])
            self.say(f'- `{name}`' + (f' was last changed by {self.rizin.about(cause)}' if cause else ' did not change since the present source'))

    def fitting(self, commits, at, end):
        """the first commit from here on that takes the patches. all states between a clash and the change that made it clash too."""
        while at < end:
            commit = commits[at]
            if self.state['failed'].get(commit, {}).get('step') == 'patches':
                files = self.state['failed'][commit]['files']
            else:
                try:
                    return at, self.rizin.carry(self.patches, commit)
                except Clash as clash:
                    files = clash.files
                    self.state['failed'][commit] = dict(step='patches', details=[f'{clash.patch} does not fit'], files=files)
                    self.remember()
            at = max(at, commits.index(self.rizin.changed(commit, files) or commit)) + 1
        return None

    def search(self, commits):
        """(place, patches) of the newest commit that passes, or None. commits are sorted from the newest to the oldest."""
        newest = found = self.fitting(commits, 0, len(commits))
        best, bad, end = None, -1, len(commits)
        while found:
            at, carried = found
            known = commits[at] == self.state['passed'] or commits[at] in self.state['failed']
            if not known and not self.builds:
                self.say('\nthe limit of builds is reached, so a newer state than the one below may pass too.')
                break
            self.builds -= not known
            if commits[at] not in self.state['failed'] and self.good(commits[at], carried):
                best = found
                if found == newest:
                    break
                end = at
            else:
                bad = at
            found = self.fitting(commits, (bad + end) // 2, end) if end - bad > 1 else None
            if found is None and end - bad > 1:
                # nothing in the older half takes the patches.
                found = self.fitting(commits, bad + 1, (bad + end) // 2)
        return best

    def follow(self):
        commits = self.rizin.newer()
        if not commits:
            self.say(f'rizin has nothing newer than {self.rizin.about(self.pinned)}.')
            return
        self.patches = self.rizin.series(ROOT / 'patches')
        best = self.search(commits)
        if best:
            self.move(commits[best[0]], best[1], len(commits) - best[0])
            self.untried(commits[best[0]])
        else:
            self.say(f'the source stays at {self.rizin.about(self.pinned)}. nothing newer passed.')
        for commit in commits:
            if commit in self.state['failed']:
                self.tell(commit)

    def untried(self, commit):
        """name the commands that the tests of rzweb do not type yet. it stops nothing here, those tests fail until each has a row."""
        if not self.rows:
            return
        if not self.rows.is_file():
            self.say(f'\n{self.rows} is missing, so nobody looked whether the tests of rzweb know every command.')
            return
        known = {row['command'] for row in json.loads(self.rows.read_text())}
        if new := [name for name in self.state['commands'][commit] if name not in known]:
            self.say('\nthese commands have no row in `mcp/test/commands.json` of rzweb: ' + ', '.join(f'`{name}`' for name in new))

    def move(self, commit, carried, count):
        dropped = write_source(ROOT, self.rizin, commit, carried)
        run(ROOT, 'git', 'add', '--all', 'COMMIT', 'VERSION', 'patches')
        run(ROOT, 'git', 'commit', '--quiet', '-m', f'engine: rizin dev {self.rizin.text("log", "-1", "--format=%h of %cs", commit)}')
        self.say(f'the source is {self.rizin.about(commit)} now, {count} commits after the last one.')
        if dropped:
            self.say('rizin has these changes itself, so they are no patches any more: ' + ', '.join(dropped))
        # nothing but the source changed, so what failed after it fails again.
        self.state['here'] = self.here()
        self.remember()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--builds', type=int, default=3, help='how many states are built at most (3)')
    parser.add_argument('--rows', type=Path, help='mcp/test/commands.json of rzweb. the report names the commands that have no row there')
    args = parser.parse_args()
    changed = run(ROOT, 'git', 'status', '--porcelain', '--untracked-files=no').stdout.decode()
    if changed:
        raise SystemExit(f'Commit your changes first, the new source gets a commit of its own:\n{changed}')
    work = ROOT / '.follow'
    try:
        follow = Follow(work, args.builds, args.rows)
        follow.follow()
        code, lines = 0, follow.lines
    except (Offline, subprocess.CalledProcessError) as error:
        said = error.stderr.decode(errors='replace').strip() if isinstance(error, subprocess.CalledProcessError) else error
        code, lines = 2, [f'Could not fetch or prepare the sources, so nothing was judged or changed. Try again later.\n\n{said}']
        print(lines[0], file=sys.stderr)
    (work / 'report.md').write_text('\n'.join(lines) + '\n')
    return code


if __name__ == '__main__':
    sys.exit(main())
