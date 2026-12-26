import gzip
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest import mock

import pages
from test_verify_runtime import FILES
import test_verify_runtime
import verify_runtime
from verify_runtime import add_inventory


class PagesTest(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.remote = self.root / 'remote.git'
        (self.root / 'VERSION').write_text('1\n')
        release = mock.patch('pages.ROOT', self.root)
        release.start()
        self.addCleanup(release.stop)
        subprocess.run(['git', 'init', '--quiet', '--bare', self.remote], check=True)
        subprocess.run(['git', 'init', '--quiet', self.root], check=True)
        subprocess.run(['git', '-c', 'user.name=a', '-c', 'user.email=a@localhost', 'commit', '--quiet', '--allow-empty', '-m', 'start'],
                       cwd=self.root, check=True)
        self.first, self.second = (self.package(source * 40) for source in 'ab')

    def package(self, source, version=None):
        case = test_verify_runtime.RuntimePackageTest()
        case.setUp()
        case.manifest['source'] = source
        if version:
            case.manifest['version'] = version
            case.files['VERSION'] = version.encode()
        case.files['manifest.json'] = json.dumps(case.manifest).encode()
        dist = self.root / source
        dist.mkdir()
        for name, data in case.files.items():
            (dist / name).parent.mkdir(exist_ok=True)
            (dist / name).write_bytes(data)
        return dist

    def later(self, dist):
        return verify_runtime.later_files(json.loads((dist / 'manifest.json').read_bytes()))

    def shared(self, *dists):
        return {f'engine/{name}': (dist / name).read_bytes().strip() for dist in dists for name in self.later(dist)}

    def git(self, *args):
        return subprocess.check_output(['git', *args], cwd=self.remote).strip()

    def published(self):
        names = self.git('ls-tree', '-r', '--name-only', 'gh-pages').decode().split()
        return {name: self.git('show', f'gh-pages:{name}') for name in names if name != 'engine/newest.json'}

    def newest(self):
        return json.loads(self.git('show', 'gh-pages:engine/newest.json'))

    def engine(self, dist):
        return f'engine/{pages.digest(dist / "manifest.json")[:16]}'

    def test_earlier_engines_stay(self):
        for dists in ([self.first], [self.first, self.second], [self.first, self.second]):
            latest = dists[-1]
            pages.publish(latest, self.remote)
            expected = {name: (latest / name).read_bytes().strip() for name in FILES + self.later(latest)} | self.shared(*dists)
            for dist in dists:
                expected.update({f'{self.engine(dist)}/{name}': (dist / name).read_bytes().strip() for name in pages.ENGINE})
            self.assertEqual(self.published(), expected)
            self.assertEqual(self.git('rev-list', '--count', 'gh-pages'), b'1')

    def test_channels(self):
        nightly = self.package('c' * 40, 'nightly')
        contents = lambda dist, folder, names: {f'{folder}{name}': (dist / name).read_bytes().strip() for name in names}
        expected = {}
        for dist, folder in ((self.first, ''), (nightly, 'nightly/'), (self.second, '')):
            pages.publish(dist, self.remote)
            expected |= contents(dist, folder, FILES + self.later(dist)) | self.shared(dist) | contents(dist, f'{self.engine(dist)}/', pages.ENGINE)
            self.assertEqual(self.published(), expected)

    def test_more_files(self):
        case = test_verify_runtime.RuntimePackageTest()
        case.setUp()
        case.current()
        case.check()
        dist = self.root / 'signatures'
        for name, data in case.files.items():
            (dist / name).parent.mkdir(parents=True, exist_ok=True)
            (dist / name).write_bytes(data)
        pages.publish(dist, self.remote)
        pages.publish(self.first, self.remote)
        published = self.published()
        [name] = self.later(dist)
        # an engine of another version is on the nightly channel, which has a package of its own.
        for place in ('nightly/', 'engine/'):
            self.assertEqual(published[place + name], (dist / name).read_bytes())
        self.assertNotIn(name, published)
        # a plugin has to be compiled for the very engine.
        for place in ('nightly', self.engine(dist)):
            self.assertEqual(published[f'{place}/plugin-kit.zip'], b'headers')

    def test_published_engine_never_changes(self):
        pages.publish(self.first, self.remote)
        site = self.root / 'site'
        subprocess.run(['git', 'clone', '--quiet', '-b', 'gh-pages', self.remote, site], check=True)
        (site / self.engine(self.first) / 'rizin.js').write_text('other')
        with self.assertRaisesRegex(ValueError, 'rizin.js'):
            pages.stage(self.first, site, pages.LIMIT)

    def test_the_first_comparison_of_an_engine_stays(self):
        site = self.root / 'site'
        site.mkdir()
        engine = site / self.engine(self.first)
        pages.stage(self.first, site, pages.LIMIT)
        self.assertFalse((engine / pages.INVENTORY).exists())
        for items in ({'command/ij': dict(status='verified')}, {'command/ij': dict(status='partial')}):
            report = self.root / 'inventory.json'
            report.write_text(json.dumps(dict(schema=1, version='1', source='a' * 40, variant='stock', items=items,
                                              build=pages.digest(self.first / 'manifest.json'))))
            add_inventory(self.first, report)
            pages.stage(self.first, site, pages.LIMIT)
            self.assertIn('verified', gzip.decompress((engine / pages.INVENTORY).read_bytes()).decode())
            self.assertEqual((engine / pages.INVENTORY).read_bytes(), (site / pages.INVENTORY).read_bytes())

    def source(self):
        return subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=self.root, text=True).strip()

    def rzweb(self, *releases, now=''):
        clone = self.root / 'rzweb'
        clone.mkdir()
        git = lambda *args: subprocess.run(['git', '-c', 'user.name=a', '-c', 'user.email=a@localhost', *args], cwd=clone, check=True)
        git('init', '--quiet')
        git('commit', '--quiet', '--allow-empty', '-m', 'from before the pin')
        git('tag', 'v0')
        for at, pin in enumerate((*releases, now), 1):
            (clone / 'engine.json').write_text(json.dumps(dict(url='', manifest=pin)))
            git('add', '.')
            git('commit', '--quiet', '--allow-empty', '-m', str(at))
            if at <= len(releases):
                git('tag', f'v{at}')
        return clone

    def test_weekly(self):
        # an engine from before newest.json is nobody's to remove.
        pages.publish(self.first, self.remote)
        site = self.root / 'site'
        subprocess.run(['git', 'clone', '--quiet', '-b', 'gh-pages', self.remote, site], check=True)
        (site / 'engine/newest.json').unlink()
        subprocess.run(['git', '-c', 'user.name=a', '-c', 'user.email=a@localhost', 'commit', '--quiet', '-am', 'before'], cwd=site, check=True)
        subprocess.run(['git', 'push', '--quiet'], cwd=site, check=True)
        dists = [self.package(source * 40) for source in 'cdef']
        dists += [self.package(source * 20) for source in ('12', '34', '56')]
        name = lambda dist: self.engine(dist).removeprefix('engine/')
        rzweb = self.rzweb(pages.digest(dists[1] / 'manifest.json'))
        root = {name: data for name, data in self.published().items() if not name.startswith('engine/')}
        for dist in dists:
            pages.publish(dist, self.remote, rzweb=rzweb)
        last = dists[-1]
        self.assertEqual(self.newest(), dict(id=name(last), manifest=pages.digest(last / 'manifest.json'), version='1',
                                             commit=self.source(), rizin='56' * 20,
                                             before=[name(dist) for dist in dists[-2:-5:-1] + [dists[1]]]))
        published = self.published()
        self.assertEqual({place.split('/')[1] for place in published if place.startswith('engine/')} - {'data'},
                         {name(dist) for dist in (self.first, dists[1], *dists[3:])})
        self.assertEqual({name: data for name, data in published.items() if not name.startswith('engine/')}, root)

    def test_weekly_below_the_limit(self):
        dists = [self.first, self.second] + [self.package(source * 40) for source in 'cd']
        rzweb = self.rzweb(now=pages.digest(self.first / 'manifest.json'))
        for dist in dists[:3]:
            pages.publish(dist, self.remote, rzweb=rzweb)
        size = sum(len(self.git('show', f'gh-pages:{name}')) for name in self.git('ls-tree', '-r', '--name-only', 'gh-pages').decode().split())
        pages.publish(dists[3], self.remote, limit=size + 200, rzweb=rzweb)
        self.assertEqual(self.newest()['before'], [self.engine(dist).removeprefix('engine/') for dist in (dists[2], self.first)])
        before = self.git('rev-parse', 'gh-pages')
        with self.assertRaisesRegex(ValueError, 'more than 100'):
            pages.publish(self.second, self.remote, limit=100, rzweb=rzweb)
        self.assertEqual(self.git('rev-parse', 'gh-pages'), before)

    def test_damaged_package(self):
        (self.first / 'rizin.js').write_text('damaged')
        with self.assertRaisesRegex(ValueError, 'rizin.js'):
            pages.publish(self.first, self.remote)
        self.assertEqual(self.git('branch'), b'')

    def test_size_limit(self):
        pages.publish(self.first, self.remote)
        before = self.git('rev-parse', 'gh-pages')
        with self.assertRaises(ValueError) as failure:
            pages.publish(self.second, self.remote, limit=100)
        for dist in (self.first, self.second):
            self.assertIn(self.engine(dist), str(failure.exception))
        self.assertEqual(self.git('rev-parse', 'gh-pages'), before)

    def test_concurrent_publish(self):
        stage = pages.stage

        def interrupted(dist, site, *rest):
            with mock.patch('pages.stage', stage):
                pages.publish(self.second, self.remote)
            return stage(dist, site, *rest)

        with mock.patch('pages.stage', interrupted), self.assertRaises(subprocess.CalledProcessError):
            pages.publish(self.first, self.remote)
        self.assertIn(f'{self.engine(self.second)}/rizin.wasm', self.published())


if __name__ == '__main__':
    unittest.main()
