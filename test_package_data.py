from contextlib import redirect_stderr, redirect_stdout
import hashlib
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import zipfile

import package_data


class PackageDataTest(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.output = self.root / 'own.zip'
        self.files = {'sigdb/elf/x86/64/libc++-10.sig': b'one' * 100, 'sigdb/pe/x86/32/crt.pat': b'two', 'format/own': b'pfn own "x a"\n'}
        for name, data in self.files.items():
            path = self.root / 'share' / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)

    def build(self, *paths, **changes):
        options = {'name': 'own', 'version': '1.0', 'license': 'CC0-1.0', **changes}
        errors = StringIO()
        with redirect_stdout(StringIO()), redirect_stderr(errors):
            try:
                package_data.main([str(self.output), str(self.root / 'share'), *paths, *(f'--{key}={value}' for key, value in options.items())])
            except SystemExit as stop:
                self.assertTrue(stop.code)
        return errors.getvalue()

    def test_the_manifest_describes_every_file(self):
        self.assertEqual(self.build('sigdb', 'format/own', source='a folder'), '')
        with zipfile.ZipFile(self.output) as pack:
            manifest = json.loads(pack.read('manifest.json'))
            self.assertEqual({name: pack.read(name) for name in pack.namelist() if name != 'manifest.json'}, self.files)
        self.assertEqual(manifest.pop('files'), {
            name: {'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()} for name, data in self.files.items()})
        self.assertEqual(manifest, {'format': 'rzweb-data', 'schema': 1, 'name': 'own', 'version': '1.0',
                                    'engine': (package_data.ROOT / 'VERSION').read_text().strip(), 'license': 'CC0-1.0', 'source': 'a folder'})

    def test_only_the_chosen_paths_are_packed_and_twice_the_same(self):
        self.build('sigdb/elf')
        first = self.output.read_bytes()
        with zipfile.ZipFile(self.output) as pack:
            self.assertEqual(pack.namelist(), ['manifest.json', 'sigdb/elf/x86/64/libc++-10.sig'])
        self.build('sigdb/elf/x86/64/libc++-10.sig', 'sigdb/elf')
        self.assertEqual(self.output.read_bytes(), first)

    def test_what_rzweb_would_refuse_is_not_written(self):
        (self.root / 'share/sigdb/elf/notes.txt').write_text('notes')
        (self.root / 'share/empty').mkdir()
        for paths, changes, reason in (
                (['sigdb'], {}, 'notes.txt is in the wrong place'), (['empty'], {}, 'between 1 and'),
                (['missing'], {}, 'does not exist'), (['format'], {'license': ' '}, '--license needs')):
            with self.subTest(reason):
                self.assertIn(reason, self.build(*paths, **changes))
                self.assertFalse(self.output.exists())


if __name__ == '__main__':
    unittest.main()
