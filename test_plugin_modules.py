import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import build_plugins
from plugin_modules import dialed, forwarders, members, Module, seated, settled, table


def sized(data):
    return bytes([len(data)]) + data


def name(text):
    return sized(text.encode())


# an object with a function `own` of its own that calls `other(int, long long) -> double`, and an object `kept`.
OBJECT = b'\0asm\1\0\0\0' + b''.join(bytes([kind]) + sized(body) for kind, body in (
    (1, b'\1\x60' + sized(b'\x7f\x7e') + sized(b'\x7c')),
    (2, b'\2' + name('env') + name('__linear_memory') + b'\2\0\0' + name('env') + name('other') + b'\0\0'),
    (0, name('linking') + b'\2\x08' + sized(b'\4' + b'\0\0\1' + name('own') + b'\0\x10\0' + b'\1\0' + name('kept') + b'\0\0\4' + b'\0\4\2' + name('hidden'))),
))


class PluginModules(unittest.TestCase):
    def test_names_of_an_object(self):
        module = Module(OBJECT)
        self.assertEqual(module.needs, {'other': ((0x7f, 0x7e), (0x7c,))})
        self.assertEqual(module.defines, {'own': True, 'kept': False})

    def test_types_of_functions(self):
        # `own` is the function behind the imported one, a local symbol with the name of a global one says nothing.
        types = b'\2\x60' + sized(b'\x7f\x7e') + sized(b'\x7c') + b'\x60' + sized(b'\x7d') + b'\0'
        symbols = b'\2' + b'\0\2\1' + name('own') + b'\0\0\2' + name('own')
        module = b'\0asm\1\0\0\0' + b''.join(bytes([kind]) + sized(body) for kind, body in (
            (1, types), (2, b'\1' + name('env') + name('other') + b'\0\0'), (3, b'\2\0\1'), (0, name('linking') + b'\2\x08' + sized(symbols))))
        self.assertEqual(Module(module).kinds, {'own': ((0x7d,), ())})

    def test_places_in_the_table(self):
        # `list` names other, own and `again`, which is another name of `here`. kinds 5 and 3 have one number more.
        symbols = b'\x07' + b'\0\0\1' + name('here') + b'\0\2\2' + name('own') + b'\0\0\1' + name('again') + b'\0\x10\0' + b'\0\0\3' + name('called') \
            + b'\1\0' + name('kept') + b'\0\0\4' + b'\0\0\4' + name('direct')
        module = OBJECT[:OBJECT.index(sized(b'linking')) - 2] + b''.join(b'\0' + sized(body) for body in (
            name('linking') + b'\2\x08' + sized(symbols),
            name('reloc.CODE') + b'\3\3' + b'\0\1\4' + b'\3\2\5\7' + b'\1\3\1',
            name('reloc.DATA') + b'\4\3' + b'\5\0\5\0' + b'\2\4\3' + b'\2\x08\2'))
        self.assertEqual(seated([Module(module)]), {'other', 'here', 'again'})

    def test_archives(self):
        def entry(field, size):
            return field.encode().ljust(16) + b'0'.ljust(12) + b'0'.ljust(6) * 2 + b'644'.ljust(8) + str(size).encode().ljust(10) + b'`\n'
        names = b'/folder/a-rather-long-name.o/\n'[1:]
        with TemporaryDirectory() as folder:
            (Path(folder) / 'folder').mkdir()
            (Path(folder) / 'folder/a-rather-long-name.o').write_bytes(b'one')
            for field in ('/0', '/0'.ljust(15) + '/'):
                path = Path(folder) / 'thin.a'
                path.write_bytes(b'!<thin>\n' + entry('//', len(names)) + names + b'\n' * (len(names) & 1) + entry(field, 3))
                self.assertEqual(list(members(path)), [b'one'])
            path.write_bytes(b'!<arch>\n' + entry('one.o/', 3) + b'one\n' + entry('two.o/', 2) + b'22')
            self.assertEqual(list(members(path)), [b'one', b'22'])

    def test_a_call_into_a_file(self):
        text = forwarders('large', Module(OBJECT).needs)
        self.assertIn('double other(int a0, long long a1) {', text)
        self.assertIn('rzweb_later("large", "other")', text)
        self.assertIn('\treturn real(a0, a1);', text)
        self.assertIn('void stop(void) {', forwarders('large', {'stop': ((), ())}))

    def test_offered_names(self):
        text = table(Module(OBJECT).defines, {})
        self.assertIn('extern void own(void);\nextern char kept[];', text)
        self.assertIn('\t(void *)own,\n\tkept,\n', text)
        self.assertIn('rzweb_plugin_names[] =\n\t"own\\n"\n\t"kept";', text)

    def test_functions_with_a_number(self):
        one, two, wide = ((0x7f,), (0x7c,)), ((), ()), ((0x7f,) * 16, ())
        # `one` has a place in the table, sixteen values leave no room for the number, and nobody knows the type of `none`.
        library = Module(OBJECT)
        library.kinds, library.seated = {'one': one, 'first': one, 'second': two, 'third': one, 'wide': wide}, {'one'}
        names = dict(first=True, kept=False, none=True, one=True, second=True, third=True, wide=True)
        with patch('plugin_modules.system', return_value=[]), patch('plugin_modules.read', return_value=[library]):
            groups = dialed(names, ['librz.a'])
        self.assertEqual(groups, {one: ['first', 'third'], two: ['second']})
        text = table(names, groups)
        self.assertIn('extern double third(int);', text)
        # both have the type of a call through the table.
        values = ', '.join(['long long at', *(f'long long v{i}' for i in range(15))])
        self.assertIn(f'static long long dial0({values}) {{\n\tint a0;\n\t__builtin_memcpy(&a0, &v0, sizeof(a0));\n\tdouble given;', text)
        self.assertIn('\tswitch ((int)at) {\n\tcase 0: given = first(a0); break;\n\tcase 1: given = third(a0); break;\n', text)
        self.assertIn('\t__builtin_memcpy(&result, &given, sizeof(given));\n\treturn result;\n}', text)
        self.assertIn(f'static long long dial1({values}) {{\n\tswitch ((int)at) {{\n\tcase 0: second(); break;\n', text)
        self.assertIn('\tkept,\n\t(void *)none,\n\t(void *)one,\n\t(void *)wide,\n\t(void *)dial0,\n\t(void *)dial1,\n};', text)
        self.assertIn('"wide\\n"\n\t"\\n"\n\t"first\\n"\n\t"third\\n"\n\t"\\n"\n\t"second";', text)

    def test_patched_sources_name_no_folder(self):
        with TemporaryDirectory() as folder, patch.dict(os.environ, CC='emcc'):
            places = [Path(folder) / 'binrz' / program / 'meson.build' for program in build_plugins.linked()]
            for place in places:
                place.parent.mkdir(parents=True)
                place.write_text(f"executable('{place.parent.name}', 'main.c',\n  install: true,\n)\n")
            build_plugins.link(folder)
            for place in places:
                text = place.read_text()
                self.assertIn(f"meson.project_build_root() / 'plugins/{place.parent.name}.o'", text)
                self.assertNotRegex(text, r"['=]/")

    def test_the_whole_list(self):
        """every plugin with its own sources, libraries and programs. the compiler and the lines of a build only write what they are asked for."""
        # python 3.12.3 takes no option behind the command of embuilder.
        tool = '''#!/bin/sh -e
            case $0:$2 in *embuilder:--*) exit 2 ;; esac
            for word; do
                case $last in -c) test -f "$word" ;; -o) cp "$STAND_IN/object" "$word" ;; esac
                case $word in -print-file-name=*) echo "$STAND_IN/${word#*=}" ;; --version | CACHE | BINARYEN_ROOT) echo "$STAND_IN" ;; esac
                last=$word
            done'''

        def listed(folder):
            plugins = json.loads(json.dumps(build_plugins.plugins()))
            for plugin in plugins:
                for one in plugin.get('libraries', []):
                    one['build'] = [f"echo {one['file']} >> {folder}/runs", f"cp {folder}/object {one['file']}.o", f"ar rcs {one['file']} {one['file']}.o"]
                for one in plugin.get('programs', []):
                    one['build'] = [f"echo {one['name']} > {one['file']}"]
                    if 'native' in one:
                        one['native'] = [f"echo native {one['name']} > {one['name']}"]
            return plugins

        def prepare(plugin, top):
            for one in [*plugin['sources'], *plugin.get('libraries', []), *plugin.get('programs', [])]:
                for name in one.get('files', ['.']):
                    path = top / one.get('folder', '.') / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.mkdir(exist_ok=True) if name == '.' else path.touch()

        for compiler in ('emcc', 'cc'):
            with self.subTest(compiler), TemporaryDirectory() as folder:
                folder = Path(folder).resolve()
                build, plugins = folder / 'build', listed(folder)
                build.mkdir()
                (folder / 'object').write_bytes(OBJECT)
                for name in ('emcc', 'em++', 'embuilder', 'em-config', 'cc', 'c++', 'bin/wasm-merge'):
                    (folder / name).parent.mkdir(exist_ok=True)
                    (folder / name).write_text(tool)
                    (folder / name).chmod(0o755)
                for name in ('libstdc++.a', 'libgcc_eh.a'):
                    subprocess.run(['ar', 'rcs', name, 'object'], cwd=folder, check=True)
                (build / 'compile_commands.json').write_text(json.dumps([{'directory': str(build), 'file': '/rizin/librz/core/core.c', 'command': 'cc -Iinclude -c core.c'}]))
                tools = {'PATH': f"{folder}:{os.environ['PATH']}", 'STAND_IN': str(folder), 'CC': compiler, 'CXX': {'emcc': 'em++', 'cc': 'c++'}[compiler], 'AR': 'ar'}
                with patch.dict(os.environ, tools), patch.multiple(build_plugins, CACHE=folder / 'downloads', plugins=lambda: plugins, prepare=prepare):
                    build_plugins.compile_all(build, 2)
                    later = build_plugins.modules(build)
                libraries = [(one['file'], bool(one.get('later'))) for plugin in plugins for one in plugin.get('libraries', [])]
                programs = [one for plugin in plugins for one in plugin.get('programs', [])]
                kept = subprocess.check_output(['ar', 't', build / 'plugins/librz_plugins.a'], text=True).split()
                built = (folder / 'runs').read_text().split()
                if compiler == 'emcc':
                    self.assertEqual(built, [name for name, needed in libraries if needed])
                    self.assertEqual({name for name in later if name.endswith('.wasm')}, {f"plugins/{one['name']}.wasm" for one in programs})
                    self.assertEqual({name for name in later if name.endswith('.so') and not name.endswith('-js.so')},
                                     {f"plugins/{plugin['name']}.so" for plugin in plugins if any(group.get('later') for group in plugin['sources'])})
                    self.assertFalse({f'{name}.o' for name, _ in libraries} & set(kept))
                else:
                    self.assertEqual(built, [name for name, _ in libraries])
                    self.assertEqual([kept.count(f'{name}.o') for name, _ in libraries], [1] * len(libraries))
                    self.assertEqual({path.name: path.read_text() for path in (build / 'plugins/programs').iterdir()},
                                     {one['name']: f"native {one['name']}\n" for one in programs if 'native' in one})

    def test_blocks_of_calls_that_leave_elsewhere(self):
        call, block = lambda index: b'\x41\x2a\x10' + bytes([index]), b'\6\x40'
        def module(*code):
            return b'\0asm\1\0\0\0' + b'\x0a' + sized(b'\1' + sized(b'\1\2\x7f' + b''.join(code) + b'\x0b')) + b'\0' + sized(name('last') + block * 2)
        apart = block, call(1), b'\x18\3', block, call(2), b'\x18\2'
        self.assertEqual(settled(module(block, block, call(1), b'\x18\4', call(2), b'\x18\2')), module(*apart))
        self.assertEqual(settled(module(*apart)), module(*apart))
        three = module(block, call(1), b'\x18\5', block, call(2), b'\x18\4', block, call(3), b'\x18\2')
        for nested in ((block * 3, call(1), b'\x18\7', call(2), b'\x18\5', call(3), b'\x18\2'),
                       (block * 2, call(1), b'\x18\6', block, call(2), b'\x18\5', call(3), b'\x18\2')):
            self.assertEqual(settled(module(*nested)), three)
        for kept in ((block * 2, call(1), b'\x18\4', call(2), b'\x19', b'\x0b'), (block * 2, call(1), b'\x18\0', call(2), b'\x18\2'),
                     (block, call(2), block, call(1), b'\x18\4', b'\x18\2'), (block * 2, b'\x0c\1', b'\x18\4', call(2), b'\x18\2')):
            self.assertEqual(settled(module(*kept)), module(*kept))

    def test_a_finished_program_is_not_built_again(self):
        with TemporaryDirectory() as folder, patch.multiple(build_plugins, ROOT=Path(folder), CACHE=Path(folder) / 'downloads'):
            top, change = Path(folder) / 'top', Path(folder) / 'patches/plugins/one/one.patch'
            top.mkdir()
            change.parent.mkdir(parents=True)
            change.write_text('first')

            def build(lines):
                (top / 'one').unlink(missing_ok=True)
                made = build_plugins.built_program({'name': 'one'}, top, {'name': 'one'}, top, lines, 'one')
                return made.read_text(), len((top / 'runs').read_text())

            lines = ['printf . >> runs; wc -c < runs > one']
            self.assertEqual([build(lines), build(lines)], [('1\n', 1)] * 2)
            change.write_text('second')
            self.assertEqual([build(lines), build(lines)], [('2\n', 2)] * 2)
            self.assertEqual(build([*lines, 'true']), ('3\n', 3))
            with self.assertRaises(Exception):
                build([*lines, 'false'])
            self.assertEqual(build(lines), ('2\n', 4))

    # safari 14 and chrome 80 read the glue as it is.
    def test_old_browsers(self):
        for path in Path(__file__).parent.glob('patches/*.js'):
            for number, line in enumerate(path.read_text().split('\n'), 1):
                self.assertNotRegex(line, r'(\|\||\?\?|&&)=|Object\.hasOwn\(|\.at\(|replaceAll\(', f'{path.name}:{number}')


if __name__ == '__main__':
    unittest.main()
