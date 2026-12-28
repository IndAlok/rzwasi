"""follow.py with a small repository in the place of rizin."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest import mock

import follow

LINES = [f'line {number}' for number in range(40)]
SCRIPT = '''#!/bin/bash
echo "$0 $*" >> "$STEPS_RUN"
source=$(git -C "$UPSTREAM" show "$(cat COMMIT):librz/a.c")
case "$0 $*" in
  *--sources) [ ! -e "$UPSTREAM/offline" ] || { echo "fatal: unable to access github"; exit 1; } ;;
  *build.sh*"-o dist") [[ $source != *BROKEN* ]] || { echo "../librz/a.c:3:1: error: unknown type name"; exit 1; }
    [[ $source != *PLUGIN* ]] || { echo "jsdec/c/jsdec.c:9:1: error: too few arguments"; exit 1; }
    mkdir -p dist; cat COMMIT > dist/manifest.json ;;
  *test-profile*) [[ $source != *WRONG* ]] || { echo '{"cmd": "aflj", "status": "different"}'; exit 1; }
    mkdir -p "$3"; echo '{"items": {"command/pd": {}, "command/new ": {}, "setting/other": {}}}' > "$3/inventory.json" ;;
  *test-plugins*) [[ $source != *DECOMPILES* ]] || { echo "regression in pdg"; exit 1; } ;;
esac
'''


class FollowTest(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.upstream, self.root, self.ran = Path(folder.name, 'rizin'), Path(folder.name, 'rzwasi'), Path(folder.name, 'ran')
        self.ran.touch()
        settings = {'UPSTREAM': str(self.upstream), 'STEPS_RUN': str(self.ran), 'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_CONFIG_NOSYSTEM': '1',
                    **{f'GIT_{who}_{what}': value for who in ('AUTHOR', 'COMMITTER') for what, value in (('NAME', 'Owner'), ('EMAIL', 'owner@example.org'))}}
        for patch in (mock.patch.dict(os.environ, settings), mock.patch.object(follow, 'ROOT', self.root),
                      mock.patch.object(follow, 'RIZIN', self.upstream.as_uri())):
            patch.start()
            self.addCleanup(patch.stop)
        self.upstream.mkdir()
        self.git(self.upstream, 'init', '--quiet', '--initial-branch=dev')
        self.source = {number: line for number, line in enumerate(LINES)}
        first = self.upstreams('start')
        patches = self.root / 'patches'
        patches.mkdir(parents=True)
        for name, at in ('early', 5), ('late', 30):
            self.write({**self.source, at: f'patched {name}'})
            text = self.git(self.upstream, 'diff')
            (patches / f'{name}.patch').write_text(f'why {name}\n{text}')
            self.git(self.upstream, 'checkout', '--quiet', '.')
        (patches / 'series').write_text('early.patch\nlate.patch\n')
        (patches / 'reference').write_text('early.patch\n')
        (patches / 'README.md').write_text('| patch |\n| `early.patch` | a | open |\n| `late.patch` | b | open |\n')
        (self.root / 'COMMIT').write_text(first + '\n')
        (self.root / 'VERSION').write_text('0.10.0\n')
        (self.root / '.gitignore').write_text('.follow/\n')
        shutil.copy(follow.__file__, self.root)
        for name in ('build.sh', 'test-profile.sh', 'test-plugins.sh', 'build-native-session.sh'):
            (self.root / name).write_text(SCRIPT)
            (self.root / name).chmod(0o755)
        (self.root / 'verify_runtime.py').write_text('')
        (self.root / 'test_nothing.py').write_text('import unittest\nclass T(unittest.TestCase):\n    def test(self): pass\n')
        self.git(self.root, 'init', '--quiet')
        self.git(self.root, 'add', '-A')
        self.git(self.root, 'commit', '--quiet', '-m', 'start')

    def git(self, folder, *args):
        return subprocess.run(['git', *args], cwd=folder, check=True, stdout=subprocess.PIPE, text=True).stdout

    def write(self, source):
        (self.upstream / 'librz').mkdir(exist_ok=True)
        (self.upstream / 'librz/a.c').write_text(''.join(f'{source[at]}\n' for at in sorted(source)))
        (self.upstream / 'meson.build').write_text("project('rizin',\n  version: 'v0.11.0',\n)\n")

    def upstreams(self, message, **lines):
        """a commit of rizin that changes some lines: at_5='text'."""
        self.source.update({float(name[3:].replace('_', '.')): text for name, text in lines.items()})
        self.write(self.source)
        self.git(self.upstream, 'add', 'librz', 'meson.build')
        self.git(self.upstream, 'commit', '--quiet', '--allow-empty', '-m', message)
        return self.git(self.upstream, 'rev-parse', 'HEAD').strip()

    def follow(self, *args):
        self.ran.write_text('')
        with mock.patch('sys.argv', ['follow.py', *args]), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            code = follow.main()
        report = self.root / '.follow/report.md'
        return code, report.read_text(), self.ran.read_text().count('-o dist\n')

    def package(self):
        return (self.root / '.follow/passed/manifest.json').read_text().strip()

    def pinned(self):
        self.assertEqual(self.git(self.root, 'status', '--porcelain'), '')
        return (self.root / 'COMMIT').read_text().strip()

    def test_newest(self):
        code, report, _ = self.follow()
        self.assertEqual((code, report[:26]), (0, 'rizin has nothing newer th'))
        self.upstreams('more in front', at_0_5='new')
        newest = self.upstreams('the late one', at_30='patched late')
        code, report, builds = self.follow()
        self.assertEqual((code, builds, self.pinned()), (0, 1, newest), report)
        self.assertIn('2 commits after', report)
        self.assertIn('no patches any more: late.patch', report)
        self.assertEqual((self.root / 'patches/series').read_text(), 'early.patch\n')
        self.assertNotIn('late.patch', (self.root / 'patches/README.md').read_text())
        self.assertFalse((self.root / 'patches/late.patch').exists())
        self.assertTrue((self.root / 'patches/early.patch').read_text().startswith('why early\ndiff --git'))
        self.assertEqual((self.root / 'VERSION').read_text(), '0.11.0\n')
        self.assertEqual(self.package(), newest)
        self.git(self.upstream, 'apply', '--check', str(self.root / 'patches/early.patch'))
        said = self.git(self.root, 'log', '-1', '--format=%an %ae|%B')
        self.assertRegex(said, r'^Owner owner@example.org\|engine: rizin dev \w+ of [\d-]+\n+$')

    def test_package(self):
        # the newest state fails after an older one was built, and the package has to be the one of the source.
        for at in range(2):
            self.upstreams(f'good {at}', at_20=str(at))
        good = self.upstreams('good', at_20='x')
        self.upstreams('breaks it', at_10='WRONG')
        self.upstreams('later', at_21='y')
        report = self.follow('--builds', '9')[1]
        self.assertEqual((self.pinned(), self.package()), (good, good), report)
        # a machine that only kept the memory builds it again.
        newest = self.upstreams('repaired', at_10='fine')
        with mock.patch.object(follow.Follow, 'move'):
            self.assertEqual(self.follow()[2], 1)
        for folder in 'passed', 'tree':
            shutil.rmtree(self.root / '.follow' / folder)
        self.assertEqual(self.follow()[::2], (0, 1))
        self.assertEqual((self.pinned(), self.package()), (newest, newest))

    def test_untried_commands(self):
        rows = self.root.parent / 'commands.json'
        self.upstreams('more in front', at_0_5='new')
        code, report, _ = self.follow('--rows', str(rows))
        self.assertEqual(code, 0, report)
        self.assertIn('commands.json is missing', report)
        rows.write_text('[{"command": "pd", "verdict": "works"}]')
        self.upstreams('more behind', at_38_5='new')
        code, report, _ = self.follow('--rows', str(rows))
        self.assertEqual((code, report.splitlines()[-1]), (0, 'these commands have no row in `mcp/test/commands.json` of rzweb: `new`'), report)

    def test_clash(self):
        good = self.upstreams('harmless', at_20='x')
        clash = self.upstreams('rewrites the place', at_5='other')
        self.upstreams('later', at_21='y')
        code, report, builds = self.follow()
        self.assertEqual((code, builds, self.pinned()), (0, 1, good), report)
        for part in ('early.patch does not fit', f'`librz/a.c` was last changed by', clash[:7]):
            self.assertIn(part, report)
        self.assertEqual(self.follow()[::2], (0, 0))
        self.assertEqual(self.pinned(), good)

    def test_broken_build(self):
        good = [self.upstreams(f'good {at}', at_20=str(at)) for at in range(3)][-1]
        bad = self.upstreams('breaks it', at_10='BROKEN')
        self.upstreams('later', at_21='y')
        code, report, _ = self.follow('--builds', '9')
        self.assertEqual((code, self.pinned()), (0, good), report)
        self.assertIn('../librz/a.c:3:1: error: unknown type name', report)
        self.assertIn(f'## {bad[:7]}', report)
        code, report, builds = self.follow()
        self.assertEqual((code, builds, self.pinned()), (0, 0, good), report)

    def test_plugin(self):
        good = self.upstreams('harmless', at_20='x')
        self.upstreams('changes a function of the plug-ins', at_10='PLUGIN')
        code, report, _ = self.follow()
        self.assertEqual((code, self.pinned()), (0, good), report)
        self.assertIn('the step `package`', report)
        self.assertIn('jsdec/c/jsdec.c:9:1: error: too few arguments', report)
        self.upstreams('changes an answer of the decompiler', at_10='DECOMPILES')
        code, report, _ = self.follow()
        self.assertEqual((code, self.pinned()), (0, good), report)
        self.assertIn('the step `plugins`', report)

    def test_limit(self):
        for at in range(6):
            self.upstreams(f'good {at}', at_20=str(at))
        self.upstreams('wrong answer', at_10='WRONG')
        start = self.pinned()
        code, report, builds = self.follow('--builds', '1')
        self.assertEqual((code, builds, self.pinned()), (0, 1, start), report)
        self.assertIn('limit of builds', report)
        self.assertIn('"status": "different"', report)
        self.assertIn('the step `comparison`', report)

    def test_offline(self):
        start = self.pinned()
        self.upstreams('more', at_20='x')
        (self.upstream / 'offline').touch()
        code, report, builds = self.follow()
        self.assertEqual((code, builds, self.pinned()), (2, 0, start))
        self.assertIn('unable to access github', report)
        self.upstream.rename(self.upstream.with_name('away'))
        self.assertEqual(self.follow()[0], 2)
        self.upstream.with_name('away').rename(self.upstream)
        (self.upstream / 'offline').unlink()
        self.assertEqual(self.follow()[0], 0)

    def test_interrupted(self):
        newest = self.upstreams('more', at_20='x')
        step = follow.Follow.step

        def stopped(self, tree, name, command):
            if name == 'reference':
                raise KeyboardInterrupt
            return step(self, tree, name, command)

        with mock.patch.object(follow.Follow, 'step', stopped), self.assertRaises(KeyboardInterrupt):
            self.follow()
        self.assertEqual(json.loads((self.root / '.follow/state.json').read_text())['steps'], ['sources', 'scripts', 'package', 'inputs'])
        code, report, builds = self.follow()
        self.assertEqual((code, builds, self.pinned()), (0, 0, newest), report)

    @unittest.skipUnless(shutil.which('meson'), 'meson unpacks the library')
    def test_unpacked_sources(self):
        # rizin has only a wrap file of a library that a patch changes. a new version comes in a folder with another name.
        library = self.upstream.with_name('library')
        library.mkdir()
        self.git(library, 'init', '--quiet')

        def version(number, *lines):
            (library / 'b.c').write_text('\n'.join([*lines, *LINES]) + '\n')
            (library / 'meson.build').write_text("project('library')\n")
            self.git(library, 'add', '-A')
            self.git(library, 'commit', '--quiet', '-m', str(number))
            (self.upstream / 'subprojects').mkdir(exist_ok=True)
            (self.upstream / 'subprojects/library.wrap').write_text(
                f'[wrap-git]\nurl = {library.as_uri()}\nrevision = {self.git(library, "rev-parse", "HEAD").strip()}\ndirectory = library-{number}\n')
            self.git(self.upstream, 'add', 'subprojects')
            return self.upstreams(f'library {number}')

        (self.root / 'COMMIT').write_text(version(1) + '\n')
        (library / 'b.c').write_text((library / 'b.c').read_text().replace(LINES[20], 'patched'))
        text = self.git(library, 'diff', '--src-prefix=a/subprojects/library-1/', '--dst-prefix=b/subprojects/library-1/')
        self.git(library, 'checkout', '--quiet', '.')
        (self.root / 'patches/library.patch').write_text(text)
        (self.root / 'patches/series').write_text('early.patch\nlibrary.patch\nlate.patch\n')
        self.git(self.root, 'add', '-A')
        self.git(self.root, 'commit', '--quiet', '-m', 'library')
        newest = version(2, 'new in front')
        code, report, builds = self.follow()
        self.assertEqual((code, builds, self.pinned()), (0, 1, newest), report)
        moved = (self.root / 'patches/library.patch').read_text()
        self.assertIn('+++ b/subprojects/library-2/b.c\n@@ -19,7 +19,7 @@', moved)
        clash = version(3, *['other'] * 3, *[line.replace(LINES[20], 'rewritten') for line in LINES])
        code, report, _ = self.follow()
        self.assertEqual((code, self.pinned()), (0, newest), report)
        self.assertIn('library.patch does not fit', report)
        self.assertIn(f'was last changed by {clash[:7]}', report)

    def test_own_changes(self):
        (self.root / 'build.sh').write_text('changed')
        with self.assertRaisesRegex(SystemExit, 'Commit your changes first'):
            self.follow()


if __name__ == '__main__':
    unittest.main()
