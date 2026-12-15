import gzip
import hashlib
import base64
import copy
from package_runtime import (
    DATA_SECTION, LIBRARIES, LICENSES, MOUNT, TOOL_DATA, abi_manifest, abi_table, between_releases, build_folder, build_inputs, data_section, digest, leb,
    license_text, mounted, without_zeros)
import json
import os
from pathlib import Path
import unittest
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import mock
from zipfile import ZipFile

from build_plugins import pins, plugins
from documents import sdb
from plugin_kit import KIT
from verify_runtime import (
    ASSETS, FILES, INVENTORY, PACK_START, PINS, WASM_TYPES, add_inventory, archive, compare_builds, compare_data, exported_functions, read_section, verify,
    verify_archive)

ROOT = Path(__file__).resolve().parent
sys.path.append(str(ROOT / 'patches'))
import edit_sources  # noqa: E402
ABI = json.loads((ROOT / 'session-abi.json').read_text())


def vector(items):
    return leb(len(items)) + b''.join(items)


def named(text):
    return leb(len(text)) + text.encode()


def wasm_module(functions):
    """A module that exports functions with the declared types after one of each import kind."""
    types = [b'\x60' + vector([bytes([WASM_TYPES[kind]]) for _, kind in function['parameters']])
             + vector([bytes([WASM_TYPES[function['result']]])]) for function in functions.values()]
    imports = [named('env') + named('f') + b'\0' + leb(0), named('env') + named('t') + b'\1\x70\0\1',
               named('env') + named('m') + b'\2\1\1\x80\2', named('env') + named('g') + b'\3\x7f\0']
    exports = [named(name) + b'\0' + leb(i + 1) for i, name in enumerate(functions)] + [named('memory') + b'\2\0']
    sections = {1: vector(types), 2: vector(imports), 3: vector([leb(i) for i in range(len(types))]),
                5: b'\1\0\1', 7: vector(exports), 10: b'\0'}
    return b'\0asm\1\0\0\0' + b''.join(bytes([kind]) + leb(len(body)) + body for kind, body in sections.items())


def data_pack(files):
    return (PACK_START + '\n})(Module, ' + json.dumps(files, separators=(',', ':')) + ');\n').encode() + b'var glue;'


class SessionAbiTest(unittest.TestCase):
    def test_module_reader(self):
        found = exported_functions(wasm_module(ABI['functions']))
        self.assertEqual(found.keys(), ABI['functions'].keys())
        self.assertEqual(found['rzweb_map_raw'], ((0x7f, 0x7c, 0x7c, 0x7c), (0x7f,)))
        self.assertEqual(found['rzweb_abi_version'], ((), (0x7f,)))

    def test_declared_exports(self):
        abi = ABI
        self.assertEqual(abi['version'], 2)
        types = {'utf8': 'const char *', 'i32': 'int ', 'f64': 'double ', 'bytes': 'const unsigned char *'}
        expected = set()
        for name, function in abi['functions'].items():
            params = ', '.join(types[kind] + arg for arg, kind in function['parameters'])
            result = types[function['result']]
            expected.add(f"{result}{name}({params or 'void'})")
        source = (ROOT / 'patches/rzweb_session_api.c').read_text()
        declarations = re.findall(r'^EMSCRIPTEN_KEEPALIVE ([^{]+?)\s*\{', source, re.MULTILINE)
        self.assertCountEqual(declarations, expected)


class LicenseTest(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.source, self.emscripten = Path(folder.name) / 'rizin', Path(folder.name) / 'emscripten'
        for name, text in {
            'COPYING': 'gpl text', 'COPYING.LESSER': 'lesser text', 'REUSE.toml': 'annotations', 'LICENSES/MIT.txt': 'mit text',
            'librz/a.c': '// SPDX-FileCopyrightText: 2020 first holder\n// SPDX-License-Identifier: MIT\n',
            'subprojects/xz.wrap': '[wrap-file]\ndirectory = xz-5\nsource_url = x\n',
            'subprojects/xz-5/COPYING': 'xz text\r\n', 'subprojects/xz-5/empty/LICENSE': '',
            'subprojects/xz-5/xz.c': '// SPDX-FileCopyrightText: 2022 third holder\n',
            'subprojects/lz.wrap': '[wrap-git]\nurl = x\n', 'subprojects/lz/lib/LICENSE': 'xz text\n',
            'subprojects/zy.wrap': '[wrap-file]\nsource_url = x\n',
            'subprojects/own.wrap': '[wrap-file]\ndirectory = own\n',
            'subprojects/zy/zy.h': '/* zy, by its author. Permission is hereby granted */ int zy; /* other */',
            'subprojects/own/own.h': '/* SPDX-FileCopyrightText: 2021 second holder */',
        }.items():
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        for name in ('LICENSE', 'system/lib/libc/musl/COPYRIGHT', *(f'system/lib/{part}/LICENSE.TXT' for part in LIBRARIES)):
            path = self.emscripten / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f'emscripten {name}')

    def collect(self, *names, plugins=()):
        return license_text(self.source, names, dict(plugins), self.emscripten)

    def test_every_linked_project(self):
        text = self.collect('xz', 'lz', 'zy', 'own')
        for part in ('gpl text', 'lesser text', 'annotations', 'mit text', '2020 first holder', '2021 second holder',
                     'zy, by its author', 'emscripten system/lib/libc/musl/COPYRIGHT', 'emscripten LICENSE'):
            self.assertIn(part, text)
        self.assertEqual(text.count('xz text'), 1)
        self.assertIn('lz: lib/LICENSE\nxz: COPYING\n', text)
        self.assertRegex(text, r'xz: copyright holders named in its sources\n=+\n\n2022 third holder\n')
        self.assertNotIn('empty/LICENSE', text)
        self.assertNotIn('other', text)
        self.assertEqual(text, self.collect('own', 'zy', 'lz', 'xz'))

    def test_missing_text(self):
        (self.source / 'subprojects/zy/zy.h').write_text('int zy;')
        with self.assertRaisesRegex(SystemExit, 'zy'):
            self.collect('xz', 'own', 'zy')
        with self.assertRaisesRegex(SystemExit, 'jsdec'):
            self.collect('xz', plugins={'jsdec': self.source / 'librz'})

    # a finished program stays beside the downloads, so its build does not run every time.
    def test_the_same_texts_with_a_finished_program(self):
        top = self.source.parent / 'retdec'
        for name in ('llvm/LICENSE.TXT', 'made-wasm/deps/llvm/LICENSE.TXT'):
            (top / name).parent.mkdir(parents=True)
            (top / name).write_text('llvm text')
        built = self.collect('xz', plugins={'retdec': top})
        shutil.rmtree(top / 'made-wasm')
        self.assertEqual(built, self.collect('xz', plugins={'retdec': top}))

    def test_the_modules_of_go(self):
        top, tools = self.source.parent / 'goresym', self.source.parent / 'tools'
        module = tools / 'module'
        for path, text in ((top / 'GoReSym/LICENSE', 'mandiant text'), (tools / 'LICENSE', 'go text'), (module / 'LICENSE.md', 'module text')):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        (tools / 'go').write_text(f'#!/bin/sh\ncase "$1" in env) echo {tools};; list) echo example.org/one {module};; *) exit 1;; esac\n')
        (tools / 'go').chmod(0o755)
        subprocess.run(['git', 'init', '-q', top / 'GoReSym'], check=True)
        subprocess.run(['git', '-C', top / 'GoReSym', 'remote', 'add', 'origin', tools], check=True)
        for line in next(plugin for plugin in plugins() if plugin['name'] == 'goresym').get('generate', []):
            subprocess.run(['bash', '-ec', line], cwd=top, check=True, env={**os.environ, 'PATH': f"{tools}:{os.environ['PATH']}", 'PATCHES': str(ROOT / 'patches')})
        text = self.collect('xz', plugins={'goresym': top})
        for part in ('mandiant text', 'go text', 'module text'):
            self.assertIn(part, text)


class RuntimePackageTest(unittest.TestCase):
    def setUp(self):
        self.files = {name: b'\0asm\1\0\0\0' if name.endswith('.wasm') else b'var Module;'
                      for name in ASSETS}
        databases = {'types/cc-x86-64.sdb': 'AQ==', 'types/types-atomic.sdb': 'Ag=='}
        self.databases = databases
        self.files['rizin.js'] = data_pack(databases)
        self.manifest = {
            'version': '1', 'source': 'a' * 40, 'variant': 'stock', 'databases': sorted(databases),
            'assets': {name: {'sha256': hashlib.sha256(data).hexdigest(), 'bytes': len(data)}
                       for name, data in self.files.items()},
        }
        self.files['VERSION'] = b'1\n'
        self.files[LICENSES] = b'terms'
        self.manifest['licenses'] = {'sha256': hashlib.sha256(b'terms').hexdigest(), 'bytes': 5}
        self.files['manifest.json'] = json.dumps(self.manifest).encode()

    def current(self):
        """give the package everything a build of this checkout records."""
        source = next(iter(PINS.values()))['source']
        self.data = {'types/cc-x86-64.sdb': b'\1', 'types/types-atomic.sdb': b'\2', 'magic/magic.sdb': b'\3',
                     'cons/theme': b'\4', 'gittip': source.encode(), 'sigdb/elf/x86/64/own.sig': b's' * 1000}
        signature = self.data['sigdb/elf/x86/64/own.sig']
        entry = {'sha256': hashlib.sha256(signature).hexdigest(), 'bytes': len(signature)}
        self.files['data/' + entry['sha256']] = signature
        self.manifest['later'] = {'sigdb/elf/x86/64/own.sig': entry}
        self.files[KIT] = b'headers'
        self.manifest['kit'] = {'sha256': hashlib.sha256(b'headers').hexdigest(), 'bytes': 7}
        for tool in TOOL_DATA:
            self.files[tool + '.js'] = MOUNT.encode() + b'var glue;'
            self.mount(tool)
        self.files['VERSION'] = b'0.10.0\n'
        self.manifest.update(
            schema=2, version=next(iter(PINS)), source=source, sessionAbi=abi_manifest(),
            databases=sorted(self.data), dataSection=DATA_SECTION, toolData={tool: sorted(groups) for tool, groups in TOOL_DATA.items()},
            databaseHashes={k: hashlib.sha256(v).hexdigest() for k, v in self.data.items()},
            provenance={'compiler': {'id': 'emscripten', 'version': '3.1.50'}, 'meson': '1.7.0', 'plugins': {},
                        'subprojects': {'zlib': '1.3.2'}, 'dependencies': {'zlib': 'c' * 64}, 'tree': 'd' * 40,
                        'inputs': {name: digest(ROOT / name) for name in build_inputs()}})

    def mount(self, tool, data=None, functions=ABI['functions']):
        if data is None:
            data = {name: content for name, content in self.data.items() if name.split('/')[0] in TOOL_DATA[tool]}
        module = wasm_module(functions) if tool == 'rizin' else b'\0asm\1\0\0\0'
        self.files[tool + '.wasm'] = module + data_section(data)

    def check(self, manifest=None, check_sources=True, **options):
        manifest = copy.deepcopy(manifest or self.manifest)
        manifest['assets'] = {name: {'sha256': hashlib.sha256(self.files[name]).hexdigest(), 'bytes': len(self.files[name])}
                              for name in ASSETS}
        self.files['manifest.json'] = json.dumps(manifest).encode()
        verify(self.files.__getitem__, check_sources=check_sources, **options)

    def test_build_provenance(self):
        self.current()
        self.check()
        jsdec = dict(next(iter(PINS.values()))['plugins'])
        for path, value, reason in [
                (('schema',), 3, 'schema'),
                (('source',), 'b' * 40, 'pinned release'),
                (('sessionAbi', 'version'), 1, 'ABI'),
                (('sessionAbi', 'functions'), [], 'ABI'),
                (('provenance', 'compiler', 'version'), '3.1.51', 'pinned release'),
                (('provenance', 'inputs', 'build.sh'), '0' * 64, 'input mismatch'),
                (('provenance', 'inputs', '../file'), '0' * 64, 'build input'),
                (('provenance', 'tree'), None, 'source identity'),
                (('provenance', 'dependencies'), {'zlib': 'main'}, 'source identity'),
                (('provenance', 'plugins'), {'jsdec': 'b' * 40}, 'plugin'),
                (('variant',), 'full', 'plugin'),
                (('licenses',), None, 'licenses'),
                (('toolData', 'rz-find'), [], 'tool data'),
                (('dataSection',), None, 'data section'),
                (('databaseHashes',), {}, 'database hashes'),
                (('databaseHashes', 'types/types-atomic.sdb'), 'a' * 64, 'hash mismatch')]:
            with self.subTest(path=path):
                manifest = copy.deepcopy(self.manifest)
                target = manifest
                for name in path[:-1]:
                    target = target[name]
                target[path[-1]] = value
                with self.assertRaisesRegex(ValueError, reason):
                    self.check(manifest)
        self.manifest['variant'] = 'full'
        self.manifest['provenance']['plugins'] = jsdec
        self.check()
        jsdec['jsdec'] = 'b' * 40
        with self.assertRaisesRegex(ValueError, 'pinned release'):
            self.check()
        self.check(pinned=False)

    def test_every_patch_recorded(self):
        self.current()
        inputs = self.manifest['provenance']['inputs']
        for name in [name for name in inputs if name.endswith('.patch')]:
            with self.subTest(name=name):
                value = inputs.pop(name)
                with self.assertRaisesRegex(ValueError, 'inputs differ'):
                    self.check()
                inputs[name] = value

    def test_module_matches_abi(self):
        self.current()
        missing = {name: value for name, value in ABI['functions'].items() if name != 'rzweb_file_changed'}
        changed = {**ABI['functions'], 'rzweb_open_file': {**ABI['functions']['rzweb_open_file'], 'result': 'f64'}}
        for functions, name in ((missing, 'rzweb_file_changed'), (changed, 'rzweb_open_file')):
            with self.subTest(name=name):
                self.mount('rizin', functions=functions)
                with self.assertRaisesRegex(ValueError, name):
                    self.check()

    def test_tool_data(self):
        self.current()
        for pack in ({}, {'magic/magic.sdb': b'\5'}, {'magic/magic.sdb': b'\3', 'cons/theme': b'\4'}):
            with self.subTest(pack=pack):
                self.mount('rz-find', pack)
                with self.assertRaisesRegex(ValueError, 'inventory mismatch: rz-find'):
                    self.check()
        self.mount('rz-find')
        complete = self.files['rz-find.wasm']
        for module, reason in [(complete[:8], 'missing'), (complete + complete[8:], 'missing'),
                               (complete[:8] + b'\0' + leb(complete[9] + 1) + complete[10:] + b'x', 'damaged')]:
            self.files['rz-find.wasm'] = module
            with self.assertRaisesRegex(ValueError, reason + ' database pack: rz-find'):
                self.check()
        self.files['rz-find.wasm'] = complete
        self.files['rz-find.js'] = b'var glue;'
        with self.assertRaisesRegex(ValueError, 'does not mount its data: rz-find'):
            self.check()

    def test_files_for_later(self):
        self.current()
        [entry] = self.manifest['later'].values()
        place = 'data/' + entry['sha256']
        self.assertLess(len(self.files['rizin.wasm']) - len(wasm_module(ABI['functions'])), 1000)
        for content in (b's' * 999, b't' * 1000):
            self.files[place] = content
            with self.assertRaisesRegex(ValueError, 'asset mismatch: sigdb/elf/x86/64/own.sig'):
                self.check()
        del self.files[place]
        with self.assertRaises(KeyError):
            self.check()
        del self.manifest['later']
        with self.assertRaisesRegex(ValueError, 'signatures missing'):
            self.check()

    def test_kit(self):
        self.current()
        self.check()
        self.files[KIT] = b'header'
        with self.assertRaisesRegex(ValueError, 'kit for plugins missing or changed'):
            self.check()
        del self.files[KIT]
        with self.assertRaises(KeyError):
            self.check()
        del self.manifest['kit']
        self.check()

    def test_data_section(self):
        files = {'types/a.sdb': b'a' * 300, 'cons/empty': b'', 'magic/é': bytes(range(256)) * 80}
        module = wasm_module(ABI['functions']) + data_section(files)
        self.assertEqual(read_section(module, 'rizin'), files)
        self.assertEqual(exported_functions(module).keys(), ABI['functions'].keys())
        glue = "function receiveInstance(instance, module) {}\nreceiveInstance(result['instance']);"
        for script in (glue, glue.replace("'", '"')):
            script = mounted(script)
            self.assertTrue(script.startswith(MOUNT))
            self.assertIn("receiveInstance(result['instance'], result['module']);", script)
        with self.assertRaisesRegex(SystemExit, 'glue'):
            mounted(glue + glue)

    def test_zeros_stay_out_of_the_file(self):
        parts = {0: b'a', 64: b'b' + bytes(127) + b'c', 8192: b'd' * 300 + bytes(500) + b'e', 70000: bytes(200), 70200: b'f' + bytes(9)}
        places = {0: b'\0', 64: b'\xc0\0', 8192: b'\x80\xc0\0', 70000: b'\xf0\xa2\4', 70200: b'\xb8\xa4\4'}
        sections = [(5, b'\1\0\2'), (7, vector([named('memory') + b'\2\0'])), (12, leb(len(parts))),
                    (11, vector([b'\0\x41' + places[place] + b'\x0b' + leb(len(data)) + data for place, data in parts.items()]))]
        module = b'\0asm\1\0\0\0' + b''.join(bytes([kind]) + leb(len(body)) + body for kind, body in sections)
        small = without_zeros(module)
        self.assertLess(len(small), len(module) - 600)
        self.assertEqual(without_zeros(small), small)
        memory = """const { exports } = new WebAssembly.Instance(new WebAssembly.Module(require('fs').readFileSync(0)));
            process.stdout.write(new Uint8Array(exports.memory.buffer))"""
        before, after = (subprocess.run(['node', '-e', memory], input=data, stdout=subprocess.PIPE, check=True).stdout for data in (module, small))
        self.assertEqual(before, after)
        self.assertEqual(after[8191:8193] + after[8992:8993] + after[70200:70201], b'\0def')
        bare = wasm_module(ABI['functions'])
        self.assertEqual(without_zeros(bare), bare)

    def test_older_tool_data(self):
        self.current()
        for tool, groups in TOOL_DATA.items():
            self.files[tool + '.js'] = data_pack({
                name: base64.b64encode(content).decode() for name, content in self.data.items() if name.split('/')[0] in groups})
            self.files[tool + '.wasm'] = wasm_module(ABI['functions'])
        del self.manifest['dataSection']
        with self.assertRaisesRegex(ValueError, 'data section'):
            self.check()
        self.check(check_sources=False)
        self.files['rz-find.js'] = b'var glue;'
        with self.assertRaisesRegex(ValueError, 'missing database pack: rz-find'):
            self.check(check_sources=False)

    def test_contract(self):
        contract = ABI['contract']
        self.assertEqual(list(contract['functions']), list(ABI['functions']))
        hooks = set(re.findall(r"Module\['(\w+)'\]\(\w*\)", (ROOT / 'patches/rzweb_session_api.c').read_text()))
        self.assertEqual({f'Module.{name}' for name in hooks}, set(contract['hooks']))
        for name, entry in (contract['functions'] | contract['hooks']).items():
            self.assertTrue(entry['about'] and entry['returns'] and entry['since'] in (1, 2), name)
        self.assertIn(abi_table(), (ROOT / 'docs/session-api.md').read_text())

    def test_date_of_a_source_without_a_release(self):
        with TemporaryDirectory() as folder:
            git = lambda *args: subprocess.run(['git', '-c', 'user.name=t', '-c', 'user.email=t@localhost', *args], cwd=folder, check=True)
            git('init', '--quiet')
            with mock.patch.dict('os.environ', GIT_COMMITTER_DATE='2026-12-23T10:00:00Z'):
                git('commit', '--quiet', '--allow-empty', '-m', 'state')
            self.assertEqual(between_releases(folder), {'sourceDate': '2026-12-23'})
            git('tag', 'v0.10.0')
            self.assertEqual(between_releases(folder), {})

    def test_build_folder(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            for name in build_inputs():
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / name, root / name)
            with mock.patch('package_runtime.ROOT', root):
                names = [build_folder('0.10.0', variant, tool) for variant in ('stock', 'full') for tool in ('3.1.50', '4.0.0')]
                self.assertEqual(names[0], build_folder('0.10.0', 'stock', '3.1.50'))
                with (root / 'patches/wasm32.patch').open('a') as patch:
                    patch.write('\n')
                names.append(build_folder('0.10.0', 'stock', '3.1.50'))
        self.assertEqual(len(set(names)), 5)

    def test_troubleshooting(self):
        section = (ROOT / 'docs/building.md').read_text().split('## When something fails')[1].split('\n## ')[0]
        sources = ''.join((ROOT / name).read_text() for name in (
            'build.sh', 'verify_runtime.py', 'test-profile.sh', 'patches/edit_sources.py')).replace('${EMSDK_VERSION}', '3.1.50')
        quoted = re.findall(r'^\| `([^`]+)`(?: or `([^`]+)`)?', section, re.M)
        self.assertGreater(len(quoted), 5)
        for message in filter(None, (text for row in quoted for text in row)):
            self.assertIn(message, sources)

    def test_documented_facts(self):
        readme, guide = (ROOT / 'README.md').read_text(), (ROOT / 'CONTRIBUTING.md').read_text()
        version = (ROOT / 'VERSION').read_text().strip()
        build = (ROOT / 'build.sh').read_text()
        self.assertEqual(set(re.findall(r'rizin-(\d[\d.]*\d)-', readme)), {version})
        self.assertIn('compare every packaged file', readme)
        programs, contents = re.search(r'It has the (\w+) programs, (.+?) when the comparison was added\.', readme).groups()
        self.assertEqual(programs, {7: 'seven'}[sum(name.endswith('.wasm') for name in FILES)])
        fixed = [name for name in FILES if not name.endswith(('.js', '.wasm'))]
        for name in [*fixed, 'data/', 'plugin-kit.zip', INVENTORY]:
            self.assertIn(f'`{name}`', contents)
        sdk = re.search(r'EMSDK_VERSION:-([\d.]+)', build)[1]
        self.assertIn(f'Emscripten SDK {sdk}, exactly', readme)
        self.assertIn(f'Emscripten SDK **{sdk}**', guide)
        self.assertIn('jsdec, commit ' + pins()['jsdec'][:7], readme)
        for page in ('README.md', 'CONTRIBUTING.md', 'CHANGELOG.md', 'patches/README.md', 'docs/building.md', 'docs/session-api.md'):
            text = (ROOT / page).read_text()
            for link in re.findall(r'\]\((?!https?:|#)([^)#\s]+)', text):
                self.assertTrue((ROOT / page).parent.joinpath(link).exists(), f'{page}: {link}')
            anchors = {re.sub(r'[^\w\s-]', '', title.lower()).strip().replace(' ', '-') for title in re.findall(r'^#+ (.+)$', text, re.M)}
            self.assertLessEqual(set(re.findall(r'\]\(#([^)]+)\)', text)), anchors)
            for name in re.findall(r'(?:python3|node|\./)\s?([\w-]+\.(?:py|cjs|sh))', text):
                self.assertTrue((ROOT / name).is_file(), f'{page}: {name}')

    def test_lost_edit(self):
        with TemporaryDirectory() as folder:
            target = Path(folder, 'librz/io/p/io_default.c')
            target.parent.mkdir(parents=True)
            edits = {name: edit_sources.EDITS[name] for name in ('file-buffer', 'short-reads')}
            target.write_text(''.join(pairs[0][0] + '\n' for _, pairs in edits.values()))
            edit_sources.apply(folder, edits)
            self.assertIn('MEMFS file buffer', target.read_text())
            with self.assertRaisesRegex(SystemExit, 'edit file-buffer: io_default.c has no'):
                edit_sources.apply(folder, edits)
            target.unlink()
            with self.assertRaisesRegex(SystemExit, 'edit file-buffer: 0 files match'):
                edit_sources.apply(folder, edits)

    def test_patch_inventory(self):
        listed = (ROOT / 'patches/series').read_text().split()
        self.assertEqual(len(listed), len(set(listed)))
        reference = (ROOT / 'patches/reference').read_text().split()
        self.assertEqual(listed[:len(reference)], reference)
        for name in listed:
            self.assertTrue((ROOT / 'patches' / name).is_file(), name)
        notes = (ROOT / 'patches/README.md').read_text()
        for path in (ROOT / 'patches').iterdir():
            if path.is_file() and path.name not in ('README.md', 'series', 'reference'):
                self.assertIn(f'`{path.name}`', notes)
                if path.name.endswith('.patch'):
                    self.assertIn(path.name, listed)
                    self.assertRegex(notes, rf'\| `{re.escape(path.name)}` \|.*\| (open|fixed by [^|]+) \|')
        for plugin in plugins():
            for patch in plugin.get('patches', []):
                self.assertTrue((ROOT / 'patches/plugins' / plugin['name'] / patch).is_file(), patch)
                self.assertRegex(notes, rf"\| `{plugin['name']}/{re.escape(patch)}` \|.*\| (open|fixed by [^|]+) \|")
        edits = re.findall(r'^\| `([a-z0-9-]+)` \|', notes.split('## edits')[1], re.M)
        self.assertEqual(edits, [*edit_sources.EDITS, *edit_sources.GENERATED])
        self.assertNotIn("sed -i 's", (ROOT / 'build.sh').read_text())

    def test_native_data(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'types').mkdir()
            atomic = root / 'types/types-atomic.sdb'
            (root / 'types/cc-x86-64.sdb').write_bytes(bytes([1]))
            with self.assertRaisesRegex(ValueError, 'inventory differs'):
                verify(self.files.__getitem__, root)
            atomic.write_bytes(bytes([3]))
            with self.assertRaisesRegex(ValueError, 'content differs'):
                verify(self.files.__getitem__, root)
            atomic.write_bytes(bytes([2]))
            verify(self.files.__getitem__, root)
            (root / 'ghidra').mkdir()
            (root / 'ghidra/x86.sla').touch()
            verify(self.files.__getitem__, root)
            (root / 'types/extra.sdb').touch()
            with self.assertRaisesRegex(ValueError, 'inventory differs'):
                verify(self.files.__getitem__, root)

    def test_a_corrected_file_differs_only_where_it_says(self):
        name = 'types/cc-arm-16.sdb'
        release = {'default.cc': 'arm16', 'cc.arm16.maxargs': '3', 'cc.arm32.ret': 'r0'}
        with TemporaryDirectory() as folder:
            (Path(folder) / 'types').mkdir()
            (Path(folder) / name).write_bytes(sdb(**release))
            corrected = release | {'cc.arm32.arg3': 'r3', 'cc.arm32.maxargs': '4', 'cc.arm16.maxargs': '4'}
            for content in (release, corrected):
                compare_data({name: sdb(**content)}, Path(folder), ['types'])
            for content in (corrected | {'cc.arm32.ret': 'r1'}, corrected | {'cc.arm32.maxargs': '2'}, release | {'cc.arm16.maxargs': '4'}):
                with self.assertRaisesRegex(ValueError, 'content differs: ' + name):
                    compare_data({name: sdb(**content)}, Path(folder), ['types'])

    def test_every_asset_checked(self):
        for name in ASSETS:
            with self.subTest(name=name):
                altered = {**self.files, name: self.files[name] + b'x'}
                with self.assertRaisesRegex(ValueError, 'asset mismatch'):
                    verify(altered.__getitem__)

    def test_licenses(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'test.zip'

            def pack():
                with ZipFile(path, 'w') as output:
                    for name, data in self.files.items():
                        output.writestr(name, data)
            pack()
            verify_archive(path)
            self.files[LICENSES] = b'other'
            pack()
            with self.assertRaisesRegex(ValueError, 'licenses'):
                verify_archive(path)
            del self.manifest['licenses']
            self.files['manifest.json'] = json.dumps(self.manifest).encode()
            pack()
            with self.assertRaisesRegex(ValueError, 'unexpected'):
                verify_archive(path)
            del self.files[LICENSES]
            pack()
            verify_archive(path)

    def test_database_list(self):
        self.manifest['databases'].pop()
        self.files['manifest.json'] = json.dumps(self.manifest).encode()
        with self.assertRaisesRegex(ValueError, 'database inventory'):
            verify(self.files.__getitem__)

    def test_unexpected_zip_member(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'test.zip'
            with ZipFile(path, 'w') as output:
                for name, data in self.files.items():
                    output.writestr(name, data)
                output.writestr('stale', b'x')
            with self.assertRaisesRegex(ValueError, 'unexpected'):
                verify_archive(path)

    def test_native_comparison(self):
        with TemporaryDirectory() as folder:
            root, target = Path(folder, 'dist'), Path(folder, 'release.zip')
            root.mkdir()
            for name, content in self.files.items():
                (root / name).write_bytes(content)
            report = dict(schema=1, version='1', source='a' * 40, variant='stock', build=digest(root / 'manifest.json'),
                          items={'command/ij': dict(status='verified')})
            path = Path(folder, 'inventory.json')
            for change in (dict(build='b' * 64), dict(variant='full'), dict(items={'command/ij': dict(status='regression')})):
                path.write_text(json.dumps({**report, **change}))
                with self.assertRaisesRegex(ValueError, 'native comparison'):
                    add_inventory(root, path)
                self.assertFalse((root / INVENTORY).exists())
            path.write_text(json.dumps(report))
            add_inventory(root, path)
            packed = (root / INVENTORY).read_bytes()
            self.assertEqual(json.loads(gzip.decompress(packed)), report)
            archive(root, target)
            with ZipFile(target) as release:
                self.assertEqual(release.read(INVENTORY), packed)
            self.manifest['source'] = 'b' * 40
            (root / 'manifest.json').write_text(json.dumps(self.manifest))
            with self.assertRaisesRegex(ValueError, 'another package'):
                verify(lambda name: (root / name).read_bytes())

    def test_independent_builds(self):
        with TemporaryDirectory() as folder:
            first, second = Path(folder) / 'a', Path(folder) / 'b'
            for root in (first, second):
                root.mkdir()
                for name, content in self.files.items():
                    (root / name).write_bytes(content)
            compare_builds(first, second)
            with self.assertRaisesRegex(ValueError, 'distinct'):
                compare_builds(first, first)
            import os
            time = (second / 'manifest.json').stat().st_mtime_ns
            self.manifest['source'] = 'b' * 40
            (second / 'manifest.json').write_text(json.dumps(self.manifest))
            os.utime(second / 'manifest.json', ns=(time, time))
            with self.assertRaisesRegex(ValueError, 'manifest.json'):
                compare_builds(first, second)

    def test_atomic_archive(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, data in self.files.items():
                (root / name).write_bytes(data)
            target = root / 'release.zip'
            with ZipFile(target, 'w') as old:
                old.writestr('stale', b'old')
            archive(root, target)
            with ZipFile(target) as release:
                self.assertEqual(release.namelist(), FILES)
            previous = target.read_bytes()
            import os
            for name in FILES:
                os.utime(root / name, (1234567890, 1234567890))
                (root / name).chmod(0o755)
            archive(root, target)
            self.assertEqual(previous, target.read_bytes())
            (root / 'rizin.wasm').write_bytes(b'broken')
            with self.assertRaisesRegex(ValueError, 'asset mismatch'):
                archive(root, target)
            self.assertEqual(previous, target.read_bytes())


if __name__ == '__main__':
    unittest.main()
