from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from base64 import b64encode
import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory, TemporaryFile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from commands import BYTES, GIVEN, LATE, MARKS, SETUP, SKIP, SKIPPED, byte_lines, calls, compare, leftover, plan
from compare import all_ended, edits as compare_edits, ended, REGISTER, SETTINGS, STAGES, Answer, Engines, Step, compare_projects, complete, debug, digest, expected, facts, frames, hollow, idle, judge, modelled
from compare import PLUGINS, Engines, NoJson, as_list, as_released, as_saved, by_text, changed_texts, cut_notes, filling, kinds, listed_texts, of_plugins, on_purpose, open_ended, opened, parsed, read_here, reports, renamed, rows, run, schedule, settings, settle, spread, summed, texts_beside, through_project, untyped, widened, with_cut_notes, with_four, with_left, with_members, with_notes, with_offsets, with_whole, without_data, written, with_width
from fixtures import FACTS, MADE_BY, NAMES, STARTED
from package_runtime import data_section
from kinds import REFUSED, WRITTEN
from matrix import accept, answered, cause, changes, count, gaps, load, owners, resolve, side_by_side, stale, strays, summary, write_differences, write_tables

HERE = Path(__file__).resolve().parent


def verdict(native, browser, statuses=(None, None)):
    return judge(Answer(statuses[0], native.encode()), Answer(statuses[1], browser.encode()))


def official(_, commands):
    for command in commands:
        if command.startswith('Ps '):
            Path(command[3:]).write_text(PROJECT)
    return [Answer(None, {'tfj': TYPES, 'tf': LISTED}.get(command, b'')) for command in commands]


class JudgeTests(unittest.TestCase):
    def test_every_byte_counts(self):
        self.assertEqual(verdict('猫\x00 ', '猫\x00 '), ('equal', None))
        self.assertEqual(verdict('x\na   b ', 'x\na b '), ('different', ['line 2', 'a   b ', 'a b ']))
        for native, browser in [('[1,2]', '[2,1]'), ('[true]', '[1]'), ('{"a":1}', '{"a": 1}'), ('[1]', ''),
                                ('[9007199254740993]', '[9007199254740992]'), ('[9007199254740993]', '["9007199254740993"]')]:
            with self.subTest(browser=browser):
                self.assertEqual(verdict(native, browser)[0], 'different')
        self.assertEqual(verdict('[{"a":1,"b":[2,3]}]', '[{"a":1,"b":[2,4]}]')[1], ['/0/b/1', '3', '4'])

    def test_command_status_counts_without_an_answer(self):
        self.assertEqual(verdict('', '', (2, 2))[0], 'unavailable')
        self.assertEqual(verdict('', '', (2, 4)), ('different', ['command status', 2, 4]))
        # the command line program does not tell its status.
        self.assertEqual(verdict('nop', 'nop', (None, 0))[0], 'equal')
        self.assertEqual(judge(Answer(0, b'nop'), None)[0], 'different')

    def test_only_the_last_digit_of_a_number_may_differ(self):
        self.assertEqual(verdict('[{"value":0.12200376874054462}]', '[{"value":0.12200376874054461}]'), ('equal', None))
        self.assertEqual(verdict('[0.12200376874054462]', '[0.12200376874064462]')[0], 'different')
        self.assertEqual(verdict('[0.12200376874054462]', '[ 0.12200376874054462]')[0], 'different')

    def test_answers_without_data_are_not_equal(self):
        table = 'addr size name \n----------------\n'
        for text, status in [
                (table, 'empty'), (table + '0x10 4    data \n', 'equal'), ('[]', 'empty'), ('{}\n', 'empty'),
                ('[{"methods":[],"fields":{}}]', 'empty'), ('[{"methods":[1]}]', 'equal'), ('0\n', 'equal'),
                # some json reports of the pinned release are not json, but they do hold data.
                ('["6502":{"bits":"8"}]', 'equal'), ('No source info available.\n\n', 'unavailable'), (' \n', 'unavailable')]:
            with self.subTest(text=text):
                self.assertEqual(verdict(text, text)[0], status)
        self.assertFalse(hollow([0]))

    def test_frames_are_complete(self):
        class Stream:
            def __init__(self, data):
                self.data = data

            def readline(self):
                line, _, self.data = self.data.partition(b'\n')
                return line + b'\n'

            def read(self, size):
                text, self.data = self.data[:size], self.data[size:]
                return text
        self.assertEqual(frames(Stream(b'0 2\n\xc3\xa92 0\n'), 2), [(0, '\u00e9'.encode()), (2, b'')])
        for data in (b'', b'0 2\na', b'0 -1\na', b'crash\n'):
            with self.subTest(data=data):
                self.assertEqual(frames(Stream(data), 1), [])

    def test_one_row_for_all_functions(self):
        steps = [Step('aa', 'aa', 'aa'), *(Step('aa', 'pdfj @ functions', f'pdfj @ {at}') for at in (1, 2, 3))]
        answers = lambda *texts: [Answer(None, text.encode()) for text in ('', *texts)]
        found = list(rows('matrix', steps, answers('[1]', '[]', '[3]'), answers('[1]', '[]', '[3]')))
        self.assertEqual([row['status'] for row in found], ['unavailable', 'equal'])
        self.assertEqual((found[1]['functions'], found[1]['populated']), (3, 2))
        # one wrong function decides, and an engine that stops loses the rest.
        self.assertEqual(list(rows('matrix', steps, answers('[1]', '[2]', '[3]'), answers('[1]', '[0]', '[3]')))[1]['first'],
                         ['pdfj @ 2', '/0', '2', '0'])
        self.assertEqual(list(rows('matrix', steps, answers('[1]', '[2]', '[3]'), answers('[1]')))[1]['first'],
                         ['pdfj @ 2', 'engine', 'answers', 'stopped'])

    def test_recorded_answers_have_to_match(self):
        steps, native = [Step('aa', 'afl', 'afl')], [Answer(None, b'one')]
        row = lambda browser, known: next(rows('matrix', steps, native, [Answer(0, browser)], known))
        known = {('aa', 'afl'): ('two', 'ends elsewhere')}
        self.assertEqual((row(b'two', known)['status'], row(b'two', known)['reason']), ('expected', 'ends elsewhere'))
        for browser in (b'three', b'one', b''):
            with self.subTest(browser=browser):
                self.assertEqual(row(browser, known)['status'], 'different')
        # the message says what was recorded, not only how the native answer differs.
        self.assertEqual(row(b'three', known)['first'], ['recorded answer', 'two', 'afl', 'line 1', 'one', 'three'])
        self.assertEqual(row(b'one', known)['first'], ['recorded answer', 'two', 'equal'])
        self.assertEqual(row(b'two', {})['answer'], 'two')
        self.assertRegex(row(b'two' * 99, {})['answer'], '^[0-9a-f]{64}$')
        # a command that ends in another way is never on purpose.
        native, known = [Answer(2, b'one')], {('aa', 'afl'): ('two', 'ends elsewhere')}
        self.assertEqual((row(b'two', known)['status'], row(b'two', {})['answer']), ('different', None))
        # only a report that asks for it records the other status with the answer.
        ends = [ended(Answer(2, b'one'), Answer(0, b'')), ended(Answer(0, b'x'), Answer(None, b'x')), ended(Answer(2, b''), None)]
        self.assertEqual(ends, [(Answer(None, b'2\none'), Answer(None, b'0\n')), (Answer(0, b'x'), Answer(None, b'x')), (Answer(2, b''), None)])
        known, both = {('aa', 'afl'): ('0\ntwo', 'the release fails')}, all_ended(native, [Answer(0, b'two')])
        self.assertEqual([next(rows('edits', steps, *both, some))['status'] for some in ({}, known)], ['different', 'expected'])
        self.assertEqual(all_ended(native, []), (native, [None]))

    def test_a_repaired_model_is_the_only_difference(self):
        steps = [Step('aa', 'aoj 8', 'aoj 8'), Step('aa', 'pdj 8', 'pdj 8')]
        code = lambda model, size=1: Answer(0, json.dumps([dict(opcode='nop', size=size, rzil=model)]).encode())
        native, own = ([code(model), Answer(0, b'[]')] for model in ({'opcode': 'empty'}, None))
        found = modelled(steps, native, own, 'x86')
        self.assertEqual([row['status'] for row in rows('matrix', steps, native, own, found)], ['expected', 'empty'])
        self.assertIn(found['aa', 'aoj 8'][1], REGISTER)
        self.assertEqual(modelled(steps, native, native, 'x86'), {})
        self.assertEqual(modelled(steps, native, own, 'riscv'), {})
        for damaged in (code(None, 2), Answer(0, b''), Answer(0, own[0].text[:-1]), Answer(0, b'[]')):
            self.assertEqual(modelled(steps, native, [damaged, own[1]], 'x86'), {})
        self.assertEqual([row['status'] for row in rows('matrix', steps, native, [own[0]._replace(status=1), own[1]], found)], ['different', 'empty'])
        # code of every architecture has it in front of the label.
        steps = [Step('open', f'{arch} 32 little', f'e asm.arch={arch}; {report}') for arch in ('mips', 'z80') for report in ('pdj 48', 'aoj 24')]
        self.assertEqual([*modelled(steps, [native[1], native[0]] * 2, [own[1], own[0]] * 2)], [('open', 'mips 32 little')])

    def test_a_model_is_compared_beside_a_text_that_is_found_whole(self):
        native = lambda name, model: Answer(0, json.dumps([dict(disasm='lea rax, ' + name, rzil=model)]).encode())
        class Asked:
            patched, plugins = False, ()
            official = lambda self, sample, commands, options=(): [
                Answer(0, b'x86') if command == 'e asm.arch' else Answer(0, b'[]') if command == 'aflj' else native('str.caf_' if options else 'str.caf', None)
                if command == 'aoj 8' else Answer(0, b'') for command in commands]
            adapter = lambda self, sample, commands: self.official(sample, commands)
            browser = program = lambda self, sample, commands: [native(self.named, {'opcode': 'nop'}) if command == 'aoj 8' else Answer(0, b'') for command in commands]
        steps = [Step('aa', 'aoj 8', 'aoj 8')]
        with TemporaryDirectory() as folder, patch('compare.schedule', lambda *_: steps), patch('compare.facts', lambda *_: []), patch('compare.extensions', lambda *_: []), \
                patch('compare.named', lambda *_: {}):
            sample = Path(folder, 'libexample.so')
            sample.write_bytes(b'\0')
            for Asked.named, status in (('str.caf_', 'expected'), ('str.other', 'different')):
                found = [row['status'] for row in reports(Asked(), sample, {}) if row['suite'] in ('matrix', 'session')]
                self.assertEqual(found, [status] * 2, Asked.named)

    def test_an_instruction_without_effect_has_a_model(self):
        for native, own, same in (('0x40 empty', '0x40 nop', True), ('|  empty   |', '|  nop     |', True), ('0x40 empty', '0x44 nop', False), ('0x40 nop', '0x40 empty', False), ('nop', 'nop', False)):
            self.assertEqual(idle(Answer(0, native.encode()), Answer(0, own.encode())), same, native)


class StopTests(unittest.TestCase):
    # answers echo, and stops in the middle of three other commands.
    program = '''
import sys, time
for arg in sys.argv:
    if arg.startswith('echo '):
        print(arg[5:], flush=True)
    if arg in ('ihj', 'crash', 'hang'):
        print('some of ' + arg, flush=True)
        time.sleep(60 * (arg == 'hang'))
        sys.exit(139)
'''

    def answers(self, *commands, macho=False):
        engines = Engines.__new__(Engines)
        engines.folder = TemporaryDirectory()
        self.addCleanup(engines.folder.cleanup)
        with patch('compare.LIMIT', 5):
            return [text for _, text in engines.split([sys.executable, '-c', self.program], 'sample', list(commands), macho=macho)]

    def test_an_answer_that_was_cut_does_not_count(self):
        self.assertEqual(self.answers('echo a', 'echo b'), [b'a\n', b'b\n'])
        for stop in ('crash', 'hang'):
            with self.subTest(stop=stop):
                self.assertEqual(self.answers('echo a', stop, 'echo b'), [b'a\n'])

    def test_mach_o_header_fields_are_complete(self):
        self.assertEqual(self.answers('echo a', 'ihj', 'echo b', 'ihj', macho=True), [b'a\n', b'some of ihj\n', b'b\n', b'some of ihj\n'])
        self.assertEqual(self.answers('echo a', 'crash', 'ihj', macho=True), [b'a\n'])
        self.assertEqual(self.answers('echo a', 'ihj', 'echo b'), [b'a\n'])
        engines = Engines.__new__(Engines)
        engines.native, engines.rizin, engines.dist = [], 'rizin', 'dist'
        engines.command_line = lambda _, __, commands, *___: ([Answer(None, b'')] * len(commands), 139 * ('ihj' in commands))
        with patch('compare.is_macho', return_value=True):
            self.assertEqual([len(ask('mac.o', ['ihj', 'ih'])) for ask in (engines.official, engines.program)], [2, 1])

    # an engine that answers with the command itself. what it hears last decides how the session closes.
    package = '''
let said;
const mod = module.exports = {
  calledRun: true,
  FS: { mkdirTree() {}, writeFile() {} },
  ccall(name, result, types, args) {
    if (name !== 'rzweb_cmd_checked') return 1;
    said = args[1];
    if (said === 'trap') throw Error(said);
    mod.HEAPU8 = Buffer.from(' ' + said);
    return 1;
  },
  _rzweb_create_session: () => 1,
  _rzweb_get_output_size: () => said.length,
  _rzweb_get_command_status: () => 0,
  _rzweb_close_session() {
    if (said === 'trap later') throw Error(said);
    return Number(said !== 'stay');
  },
};
'''

    def test_a_browser_session_answers_and_closes(self):
        engines = Engines.__new__(Engines)
        engines.worker, engines.log = None, TemporaryFile()
        self.addCleanup(engines.log.close)
        ask = lambda *commands: [text.decode() for _, text in engines.browser(HERE / 'VERSION', commands)]
        with TemporaryDirectory() as folder, redirect_stderr(StringIO()) as messages:
            engines.dist = Path(folder)
            Path(folder, 'rizin.js').write_text(self.package)
            self.assertEqual(ask('a', 'b'), ['a', 'b'])
            self.assertEqual(ask('a', 'trap', 'b'), ['a'])
            self.assertIn("the browser engine stopped at 'trap'", messages.getvalue())
            for last in ('stay', 'trap later'):
                with self.subTest(last=last), self.assertRaisesRegex(ValueError, 'did not close'):
                    ask('a', last)
                self.assertEqual(ask('a'), ['a'])
            engines.close()

    def test_the_adapter_ends_well(self):
        engines = Engines.__new__(Engines)
        # argv is driver, version, sample, --status, the first setting and the commands.
        engines.native = [sys.executable, '-c', 'import sys\nfor _ in sys.argv[5:]: print(0, 0)\nsys.exit("fail" in sys.argv)']
        engines.driver, engines.manifest, engines.folder = 'driver', dict(version='0.9.1'), TemporaryDirectory()
        self.addCleanup(engines.folder.cleanup)
        self.assertEqual(engines.adapter(HERE / 'VERSION', ['a', 'b']), [Answer(0, b''), Answer(0, b'')])
        with self.assertRaisesRegex(ValueError, 'native adapter'):
            engines.adapter(HERE / 'VERSION', ['a', 'fail'])

    def test_a_project_that_is_not_saved_fails(self):
        engines = SimpleNamespace(patched=False, many_scripts=lambda _: False, whole_names=lambda _: [], plugins=[], official=official, refusal=lambda *_: None, browser=lambda *_: [Answer(0, b'')],
                                  with_status=lambda answers, _, commands: answers[:len(commands)])
        with self.assertRaisesRegex(ValueError, 'did not save'):
            list(through_project(engines, 'resume', HERE / 'VERSION', [Step('aa', 'aa', 'aa')], [], {}))


class ReleaseTests(unittest.TestCase):
    def test_a_missing_file_is_named_with_what_builds_it(self):
        with TemporaryDirectory() as name:
            folder = Path(name).resolve()
            for program in (folder / 'bin/rizin', folder / 'full/bin/rizin'):
                program.parent.mkdir(parents=True)
                program.write_text('#!/bin/sh\necho "rizin 0.10.0 @ linux-x86-64"\necho "commit: c3a9"\n')
                program.chmod(0o755)
            dist = folder / 'dist'
            dist.mkdir()
            for asset in ('rizin.js', 'rizin.wasm'):
                (dist / asset).touch()
            manifest = dict(version='0.10.0', source='c3a9', plugins=[dict(name='jsdec', settings={})],
                            assets=dict.fromkeys(('rizin.js', 'rizin.wasm'), dict(sha256=digest(b''))))
            (dist / 'manifest.json').write_text(json.dumps(manifest))
            for rizin, package, wanted in [
                    ('bin/rizin', 'dist', [f'{folder}/full/bin/rzweb-native-session is missing', f'build-native-session.sh {folder}`']),
                    ('full/bin/rizin', 'dist', [f'{folder}/full/full/bin/rzweb-native-session is missing', f'without plugins, {folder}/bin/rizin']),
                    ('gone', 'dist', [f'{folder}/gone is missing', 'build.sh --native']), ('bin/rizin', 'other', [f'{folder}/other/manifest.json is missing', 'build.sh'])]:
                with self.subTest(rizin=rizin, package=package):
                    ran = subprocess.run([sys.executable, HERE / 'compare.py', folder / rizin, folder / package, HERE / 'VERSION'], capture_output=True, text=True)
                    self.assertEqual((ran.returncode, ran.stdout, ran.stderr.count('\n')), (1, '', 1), ran.stderr)
                    for part in wanted:
                        self.assertIn(part, ran.stderr)
            ran = subprocess.run([sys.executable, HERE / 'compare.py', folder / 'bin/rizin', dist, folder / 'own'], capture_output=True, text=True)
            self.assertEqual((ran.returncode, ran.stderr), (1, f'No such file: {folder}/own\n'))

    def test_only_the_official_program_is_the_reference(self):
        with TemporaryDirectory() as folder:
            dist, program = Path(folder), Path(folder, 'rizin')
            program.write_text('#!/bin/sh\necho "rizin 0.9.1 @ linux-x86-64"\necho "commit: c3a9"\n')
            program.chmod(0o755)
            for name in ('rizin.js', 'rizin.wasm'):
                Path(folder, name).touch()
            assets = dict.fromkeys(('rizin.js', 'rizin.wasm'), dict(sha256=digest(b'')))
            manifest = dict(version='0.9.1', source='c3a9', variant='stock', assets=assets)
            for release, patched, wrong, message in [
                    ('0' * 64, False, {}, 'not the program of the official'), (digest(program.read_bytes()), True, {}, 'is the program of the official'),
                    ('0' * 64, True, dict(source='d4'), 'different sources'), (digest(program.read_bytes()), False, dict(source='d4'), 'different sources'),
                    (digest(program.read_bytes()), False, dict(version='0.9.0'), 'different sources')]:
                Path(dist, 'manifest.json').write_text(json.dumps(dict(manifest, **wrong)))
                with self.subTest(message=message), patch('compare.RELEASE', release), self.assertRaisesRegex(ValueError, message):
                    Engines(program, dist, patched)


class RunTests(unittest.TestCase):
    def test_a_recorded_answer_needs_its_report(self):
        engines = SimpleNamespace(plugins=[], build='b', official=lambda *_: [Answer(None, b'No source info available.\n')], close=lambda: None)
        suite = lambda *_: rows('own', [Step('open', 'fl', 'fl')], [Answer(0, b'1')], [Answer(0, b'1')])
        for known, failed in [({}, False), ({('open', 'fl='): ('1', 'why')}, True)]:
            said = StringIO()
            with (self.subTest(known=known), patch('compare.Engines', return_value=engines), patch('compare.expected', return_value=known),
                  redirect_stdout(StringIO()), redirect_stderr(said)):
                self.assertEqual(run('rizin', 'dist', [('own', suite, HERE / 'README.md')]), failed)
            self.assertEqual('README.md: no report for the recorded answer to open, fl=' in said.getvalue(), failed)

    def test_a_package_without_plugins_is_not_asked_for_their_answers(self):
        self.assertEqual([(reason, suite, sample, cmd) for reason, entry in REGISTER.items() for suite, samples in entry['answers'].items() if not suite.endswith(' with plugins')
                          for sample, stages in samples.items() for answers in stages.values() for cmd in answers if cmd.startswith(('core jsdec ', 'core yara '))], [])
        asked = ('open', 'core jsdec pdd')
        self.assertNotIn(asked, expected('reports', Path('avr.o')))
        self.assertIn(asked, expected('reports', Path('avr.o'), ['jsdec']))

    def test_a_suite_without_reports_fails(self):
        engines, said = SimpleNamespace(plugins=[], build='b', close=lambda: None), StringIO()
        with (patch('compare.Engines', return_value=engines), patch('compare.expected', return_value={}),
              redirect_stdout(StringIO()), redirect_stderr(said)):
            self.assertTrue(run('rizin', 'dist', [('own', lambda *_: [], HERE / 'README.md')]))
        self.assertIn('no reports', said.getvalue())


    def test_an_answer_that_is_no_json_is_a_row(self):
        self.assertEqual([parsed('ixfj', Answer(None, text)) for text in (b'', b'No source info available.\n', b'No file loaded.\n', b'["a"]')], [None, None, None, ['a']])
        with self.assertRaisesRegex(NoJson, '^aflj, no json: Cannot'):
            parsed('aflj', Answer(None, b'Cannot list\n'))
        for ask, stage in [(reports, 'aa'), (compare_edits, 'open')]:
            answers = lambda _, commands: [Answer(None, b'Cannot list\n' if cmd == 'aflj' else b'') for cmd in commands]
            engines, said, printed = SimpleNamespace(plugins=[], patched=False, build='b', official=answers, close=lambda: None), StringIO(), StringIO()
            engines.adapter = engines.program = engines.browser = answers
            with patch('compare.Engines', return_value=engines), redirect_stdout(printed), redirect_stderr(said):
                self.assertTrue(run('rizin', 'dist', [('own', ask, HERE / 'README.md')]))
            found = [json.loads(line) for line in printed.getvalue().splitlines()[1:]]
            self.assertIn((stage, 'aflj', ['no json', 'Cannot list']), [(row['stage'], row['cmd'], row.get('first')) for row in found])
            self.assertNotIn('Traceback', said.getvalue())

    def test_the_package_gets_the_sources_that_native_finds(self):
        source, asked = str(HERE / 'compare.py'), []
        with TemporaryDirectory() as folder:
            Path(folder, 'session.cjs').write_text("""
                require('node:readline').createInterface({ input: process.stdin }).on('line', (line) => {
                  const { steps, files } = JSON.parse(line);
                  for (const text of steps.map((_, at) => at ? '' : JSON.stringify(files ?? null))) {
                    process.stdout.write(`0 ${Buffer.byteLength(text)}\\n${text}`);
                  }
                });""")
            engines = Engines.__new__(Engines)
            engines.dist, engines.worker, engines.log, engines.sources = folder, None, TemporaryFile(), []
            engines.official = lambda *_: [Answer(None, json.dumps([source, '/no/such.c', 'compare.py']).encode())]
            with patch('compare.HERE', Path(folder)):
                asked.append(engines.browser(HERE / 'README.md', ['i'])[0].text)
                engines.sources = read_here(engines, HERE / 'README.md')
                asked.append(engines.browser(HERE / 'README.md', ['i'], files={'/other': '/x'})[0].text)
                engines.close()
            engines.split = lambda program, *_: program[4:]
            self.assertEqual(engines.program('own', ['i']), ['own', '--keep', source, '--'])
        self.assertEqual([json.loads(text) for text in asked], [None, {source: source, '/other': '/x'}])

    def test_a_file_without_debug_information_ends_with_the_totals(self):
        engines, said = SimpleNamespace(plugins=[], build='b', close=lambda: None), StringIO()
        engines.official = lambda *_: [Answer(None, b'No source info available.\n')]
        self.assertEqual(read_here(engines, HERE / 'README.md'), [])
        suite = lambda *_: [*rows('own', [Step('open', 'fl', 'fl'), Step('open', 'i', 'i')], [Answer(0, b'1')] * 2, [Answer(0, b'1'), Answer(0, b'2')]),
                            dict(suite='own', stage='aa', cmd='Ps', status='equal', settings={PLUGINS: ['a=1']})]
        with (patch('compare.Engines', return_value=engines), patch('compare.expected', return_value={}), redirect_stdout(StringIO()), redirect_stderr(said)):
            self.assertTrue(run('rizin', 'dist', [('own', suite, HERE / 'README.md'), ('writes', lambda *_: [], HERE / 'README.md')]))
        line, *_, last = said.getvalue().splitlines()
        self.assertEqual(line.split(' s: ')[1], f'compared own 3. 1 different, 2 equal. on purpose: {PLUGINS} (1). without a reason: own open i. only for samples: writes')
        self.assertEqual(last, 'all: 1 different, 2 equal')

    def test_a_file_that_only_a_named_reader_opens_is_asked_with_it(self):
        asked = []
        def official(sample, commands, options=()):
            asked.append(options)
            return [Answer(None, b'{"core":{"format":"elf"}}')] * len(commands)
        engines = SimpleNamespace(official=official, program=lambda sample, commands, options=(): official(sample, commands), browser=lambda *_: official(*_))
        self.assertEqual({row['status'] for row in kinds(engines, Path('modem.bin'), {})}, {'equal'})
        self.assertEqual(asked[0], ['-F', 'elf'])

    def test_a_program_with_too_many_functions_says_how_many_were_asked(self):
        functions = [dict(offset=at, nbbs=1) for at in range(1673)]
        chosen = spread(functions)
        self.assertEqual((len(chosen), chosen[0], chosen[-1]), (30, functions[0], functions[1617]))
        self.assertIs(spread(chosen), chosen)
        steps = [step for step in schedule('own', dict.fromkeys(STAGES, chosen)) if step.label in ('afi @ functions', 'aflj', 'afsj @ functions')]
        found = [*with_left(rows('session', steps, [Answer(0, b'1')] * len(steps), [Answer(0, b'1')] * len(steps)), dict(aaa=1443, aaaa=1643))]
        self.assertEqual({(row['stage'], row['cmd']): row['left'] for row in found if 'left' in row},
                         {('aaa', 'afi @ functions'): 1443, ('aaaa', 'afi @ functions'): 1643, ('again', 'afsj @ functions'): 1643})
        self.assertIn('30 of 1673 functions, spread over the file, were asked one by one', summed(found, []))


class SettingTests(unittest.TestCase):
    listed = {'asm.bits': ('integer', '64', []), 'asm.cc': ('string', '', []), 'asm.lines': ('bool', 'true', []),
              'asm.syntax': ('string,bind', 'intel', ['intel', 'att']), 'scr.pager': ('string', '', []), 'dir.source': ('string', '/', [])}

    def answers(self, commands, ignored=()):
        values, answers = {name: value for name, (_, value, _) in self.listed.items()}, []
        for name, sign, new in (command[2:].partition('=') for command in commands):
            if sign and name not in ignored:
                values[name] = new
            answers.append(Answer(0, b'' if sign else values[name].encode() + b'\n'))
        return answers

    def outcomes(self, *ignored):
        names = json.dumps([dict(name=name, flags=flags, options=options) for name, (flags, _, options) in self.listed.items()])
        engines = SimpleNamespace(patched=False, with_status=lambda answers, *_: answers, browser=lambda _, commands: self.answers(commands, ignored),
                                  official=lambda _, commands: [Answer(None, names.encode())] if commands == ['elJ'] else self.answers(commands))
        return {(row['stage'], row['cmd'][2:]): row['status'] for row in settings(engines, Path('tiny'), {})}

    def test_first_values_and_changes(self):
        found = self.outcomes()
        changed = ('asm.bits', 'asm.cc', 'asm.lines', 'asm.syntax')
        rows = [*(('open', name) for name in (*changed, 'scr.pager', 'dir.source')), *(('changed', name) for name in changed)]
        self.assertEqual(found, dict.fromkeys(rows, 'equal'))
        self.assertEqual({key for key, status in self.outcomes('asm.cc').items() if status == 'different'}, {('changed', 'asm.cc')})


class DebugTests(unittest.TestCase):
    def different(self, path, name):
        """the reports that fail if the browser prints this source path, and calls the function this at another base."""
        def answers(commands, path, at, name):
            texts = {'ix': f'{at:#010x}\t/src/area.c\t5\n', 'ixj': f'[{{"file":"{path}","addr":{at}}}]\n',
                     'aflj': f'[{{"name":"{name}","offset":{at}}}]\n'}
            return [Answer(None, texts.get(command, f'{name} at {at:#x}\n').encode()) for command in commands]
        engines = SimpleNamespace(
            patched=False,
            official=lambda _, commands, options=(): answers(commands, 'area.c', *((0x901106, 'sym.area') if options else (0x401106, 'dbg.area'))),
            browser=lambda _, commands, base=None: answers(commands, *(('area.c', 0x901106, name) if base else (path, 0x401106, 'dbg.area'))))
        return [(row['stage'], row['cmd']) for row in debug(engines, Path('dwarf4'), {}) if row['status'] == 'different']

    def test_debug_information_follows_the_file(self):
        self.assertEqual(self.different('/src/area.c', 'dbg.area'), [])
        self.assertEqual(self.different('area.c', 'dbg.area'), [('paths', 'ixj')])
        self.assertIn(('moved', 'pdf @ area'), self.different('/src/area.c', 'sym.area'))


PROJECT = '''/core/config
cfg.user=me
asm.arch=x86
/core/analysis/functions
0x10={"name":"main","bits":64,"bbs":[16]}
0x20={"name":"sym.inc","bbs":[32],"vars":[{"name":"count","type":"int"}]}
0x30={"name":"dbg.sum","bits":64,"bbs":[48]}
0x40={"name":"sym.max","bbs":[64],"vars":[{"name":"n","origin":"DWARF"}]}
/core/analysis/meta
0x10=[{"type":"C","str":"first note"}]
/core/analysis/xrefs
0x10=[{"to":32,"type":"CALL"}]
/core/analysis/typedb
func.f=func
func.f.arg.0=int,_b
func.f.args=2
'''
TYPES = b'[{"name":"f","ret":"int","args":[{"type":"int","name":"a"},{"type":"int","name":"*b"}]}]'
LISTED = b'int f(int a, int *b);\n'
# the browser also saves which functions have debug information, and every argument.
SAVED = PROJECT.replace('0=int,_b\n', '0=int,a\nfunc.f.arg.1=int,*b\n').replace(',"bbs":[48]', ',"debuginfo":true,"bbs":[48]').replace(
    ',"bbs":[64]', ',"debuginfo":true,"bbs":[64]')


class ProjectTests(unittest.TestCase):
    def test_known_additions_only(self):
        self.assertEqual(complete(PROJECT, TYPES), SAVED)
        # a project has its keys in the order of their text.
        many = [dict(name='g', ret='int', args=[dict(type='int', name=f'a{at}') for at in range(11)])]
        lines = complete('func.g.arg.0=int,a10\n', json.dumps(many)).split()
        self.assertEqual(lines[:4], ['func.g.arg.0=int,a0', 'func.g.arg.1=int,a1', 'func.g.arg.10=int,a10', 'func.g.arg.2=int,a2'])
        saved = SAVED.replace('cfg.user=me', 'cfg.user=' + SETTINGS['cfg.user'][0])
        self.assertEqual(compare_projects(SAVED, saved, []), dict(status='equal'))
        marked = (saved.replace('"name":"main",', '"name":"main","manual_name":true,')
                  .replace('"type":"int"}', '"type":"int","manual_type":true}'))
        self.assertEqual(compare_projects(SAVED, marked, [('main', 'manual_name'), ('sym.inc', 'manual_type')])['status'], 'equal')
        self.assertEqual(compare_projects(SAVED, marked, [])['first'][0], 'marks')

    def test_a_saved_function_keeps_its_variable_arguments(self):
        called = SAVED.replace('"name":"main","bits":64', '"name":"main","bits":64,"variadic":true')
        row = compare_projects(SAVED, called, [])
        self.assertEqual(row['status'], 'expected')
        self.assertIn(row['reason'], REGISTER)
        self.assertEqual(compare_projects(called, called, [])['status'], 'equal')
        self.assertEqual(compare_projects(SAVED, called, [], ['main'])['status'], 'expected')
        self.assertEqual(compare_projects(SAVED, SAVED, [], ['main'])['first'][0], 'variadic')
        self.assertEqual(compare_projects(SAVED, called.replace('[48]', '[52]'), [])['status'], 'different')

    def test_a_thumb_function_has_four_arguments_in_registers(self):
        listed = b'[{"name":"arm16","ret":"r0","args":["r0","r1","r2"%s]},{"name":"arm32","ret":"r0","args":[%s]}]\n'
        three, four = listed % (b'', b''), listed % (b',"r3"', b'"r0","r1","r2","r3"')
        steps = [Step('aaa', 'tccj', 'tccj'), Step('open', 'tccj', 'tccj'), Step('aaa', 'tcc', 'tcc')]
        self.assertEqual({key: answer for key, (answer, _) in with_four(steps, [Answer(0, text) for text in (three, four, three)]).items()},
                         {('aaa', 'tccj'): four.decode()})
        text = SAVED + 'cc.arm16.maxargs=%d\ncc.arm16.ret=r0\n%scc.arm32.argn=stack\n%scc.arm32.ret=r0\n'
        three, four = text % (3, '', ''), text % (4, 'cc.arm32.arg3=r3\n', 'cc.arm32.maxargs=4\n')
        row = compare_projects(three, four, [])
        self.assertEqual(row['status'], 'expected')
        self.assertIn(row['reason'], REGISTER)
        self.assertEqual([compare_projects(both, both, [])['status'] for both in (three, four)], ['equal'] * 2)
        self.assertEqual(compare_projects(three, text % (4, '', ''), [])['status'], 'different')
        self.assertEqual(compare_projects(three, four + 'flirt=s\n', [])['answer'], '+flirt=s')

    def test_an_argument_of_thumb_is_as_wide_as_its_register(self):
        narrow = [b'f(int16_t arg1 @ r0, int16_t *arg2 @ r1); // int16_t var_4h', b'[{"name":"arg1","type":"int16_t"}]', b'nothing', b'[{"type":"int16_t"}]']
        wide = [b'f(int32_t arg1 @ r0, int32_t *arg2 @ r1); // int16_t var_4h', b'[{"name":"arg1","type":"int32_t"}]', b'nothing']
        steps = [Step('aa', label, label) for label in ('pdf', 'pdf', 'pd', 'tj')]
        found = lambda name: {key: answer for key, (answer, _) in with_width(Path(name), steps, [Answer(0, text) for text in narrow]).items()}
        self.assertEqual(found('thumb.o'), {('aa', 'pdf'): b'\0'.join(wide[:2]).decode()})
        self.assertEqual(found('com-x86-16'), {})
        text = SAVED + 'int16_t=type\n0x10={"name":"f","cc":"%s","vars":[{"name":"arg1","type":"%s","storage":{"type":"reg"}}]}\n0x12=[{"str":"%s arg1"}]\n'
        narrow, wide = (text % ('arm16', kind, kind) for kind in ('int16_t', 'int32_t'))
        row = compare_projects(narrow, wide, [])
        self.assertEqual(row['status'], 'expected')
        self.assertIn(row['reason'], REGISTER)
        self.assertEqual(compare_projects(narrow, narrow, [])['status'], 'equal')
        self.assertEqual(compare_projects(*(line.replace('arm16', 'arm32') for line in (narrow, wide)), [])['status'], 'different')

    def test_an_arm_function_has_four_arguments_in_registers(self):
        listed = b'[{"name":"arm16","ret":"r0","args":["r0","r1","r2","r3"]},{"name":"arm32","ret":"r0","args":["r0","r1"%s]},{"name":"swift","self":%s}]\n'
        two, four = listed % (b'', b'"r8"'), listed % (b',"r2","r3"', b'"r10","error":"r8"')
        steps = [Step('aaa', 'tccj', 'tccj'), Step('open', 'tccj', 'tccj')]
        found = with_four(steps, [Answer(0, text) for text in (two, four)])
        self.assertEqual({key: answer for key, (answer, _) in found.items()}, {('aaa', 'tccj'): four.decode()})
        self.assertIn(found['aaa', 'tccj'][1], REGISTER)
        text = SAVED + 'cc.arm32.arg1=r1\n%scc.arm32.ret=r0\ncc.swift.argn=stack\n%scc.swift.maxargs=4\ncc.swift.ret=r0\ncc.swift.self=%s\n'
        two = text % ('cc.arm32.maxargs=2\n', '', 'r8')
        rest = 'cc.arm32.arg2=r2\ncc.arm32.arg3=r3\ncc.arm32.argn=stack\ncc.arm32.maxargs=4\n'
        four = text % (rest, 'cc.swift.error=r8\n', 'r10')
        row = compare_projects(two, four, [])
        self.assertEqual(row['status'], 'expected')
        self.assertIn(row['reason'], REGISTER)
        self.assertEqual([compare_projects(both, both, [])['status'] for both in (two, four)], ['equal'] * 2)
        self.assertEqual(compare_projects(two, text % (rest, '', 'r8'), [])['status'], 'different')
        self.assertEqual(compare_projects(two, four + 'flirt=s\n', [])['answer'], '+flirt=s')

    def test_a_number_of_debug_information_has_its_class(self):
        kinds = {'int': 'Signed Integral', 'long unsigned int': 'Unsigned Integral', '_Bool': 'Unsigned Integral', 'long double': 'Floating'}
        text = lambda kinds: SAVED + ''.join(f'type.{name}.typeclass={kind}\n' for name, kind in kinds.items())
        none = text(dict.fromkeys(kinds, 'None'))
        row = compare_projects(none, text(kinds), [])
        self.assertEqual((row['status'], row['reason'] in REGISTER), ('expected', True))
        self.assertEqual(compare_projects(none, none, [])['status'], 'equal')
        self.assertEqual(compare_projects(none, text(kinds) + 'flirt=s\n', [])['answer'], '+flirt=s')
        self.assertEqual(compare_projects(none, text({**kinds, 'int': 'Floating'}), [])['status'], 'different')
        self.assertEqual(compare_projects(text({'own': 'None'}), text({'own': 'Floating'}), [])['status'], 'different')
        self.assertEqual(compare_projects(text(kinds), none, [])['status'], 'different')

    def test_a_pointer_to_a_const_struct_stays_const(self):
        const, lost = ('func.f.arg.0=' + kind + 'struct item *,a\n' for kind in ('const ', ''))
        before, native = (SAVED.replace('func.f.arg.0=int,a\n', line) for line in (const, lost))
        row = compare_projects(native, before, [], None, before)
        self.assertEqual((row['status'], row['reason'] in REGISTER), ('expected', True))
        for browser, opened_one in [(before, native), (before.replace('[48]', '[52]'), before), (native.replace('struct item', 'const struct other'), before)]:
            self.assertEqual(compare_projects(native, browser, [], None, opened_one)['status'], 'different')

    def test_the_ellipsis_of_a_function_type_is_the_one_that_the_official_program_shows(self):
        self.assertEqual(open_ended(Answer(None, b'[{"name":"f","args":[]},{"name":"a.b","args":[]}]'), Answer(None, b'int f(int (*b)(char, ...));\nint a.b(char *c, ...);\n')), ['a_b'])
        with self.assertRaisesRegex(ValueError, 'tf lists 1 functions and tfj 2'):
            open_ended(Answer(None, b'[{"name":"f"},{"name":"g"}]'), Answer(None, b'int f();\n'))
        kept = SAVED.replace('func.f.args=2\n', 'func.f.args=2\nfunc.f.variadic=true\n')
        row = compare_projects(SAVED, kept, [], opens=['f'])
        self.assertEqual((row['status'], row['reason'] in REGISTER), ('expected', True))
        self.assertEqual(compare_projects(SAVED, kept, [], opens=['g'])['onlyPackage'], ['func.f.variadic=true'])
        const, lost = (text.replace('func.f.arg.0=int,a\n', f'func.f.arg.0={kind}struct item *,a\n') for text, kind in ((kept, 'const '), (SAVED, '')))
        row = compare_projects(lost, const, [], None, const, ['f'])
        self.assertEqual((row['status'], [*row['settings'].values()]), ('expected', [['+func.f.variadic=true']]))
        self.assertEqual(len(compare_projects(lost, const.replace('[48]', '[52]'), [], None, const, ['f'])['onlyPackage']), 1)

    def test_damage_shows(self):
        for old, new in [('sym.inc', 'sym.dec'), ('"str":"first note"', '"str":"another"'), ('0x10=[{"to":32,"type":"CALL"}]\n', ''),
                         ('cfg.user=me', 'cfg.user=you'), ('func.f.args=2', 'func.f.args=1'), ('func.f.arg.0=int,a\n', ''),
                         ('func.f.arg.1=int,*b\n', ''), ('int,*b', 'int,c'), ('int,a', 'char,a'), ('int,a', 'int,c'),
                         ('"debuginfo":true,"bbs":[48]', '"bbs":[48]'), ('"debuginfo":true,"bbs":[64]', '"bbs":[64]'),
                         ('"bbs":[16]', '"debuginfo":true,"bbs":[16]')]:
            with self.subTest(old=old, new=new):
                self.assertIn(old, SAVED)
                self.assertEqual(compare_projects(SAVED, SAVED.replace(old, new), [])['status'], 'different')
        self.assertEqual(compare_projects(SAVED, SAVED.replace('"main","bits":64', '"main","bits":32'), [])['answer'],
                         '-0x10={"name":"main","bits":64,"bbs":[16]}\n+0x10={"name":"main","bits":32,"bbs":[16]}')

    def test_every_line_behind_the_first_is_compared(self):
        row = compare_projects(SAVED, SAVED.replace('cfg.user=me', 'cfg.other=me').replace('first note', 'other'), [])
        self.assertEqual([len(row[side]) for side in ('onlyNative', 'onlyPackage')], [2, 2])
        self.assertIn('cfg.user=me', row['onlyNative'])
        self.assertIn('cfg.other=me', row['onlyPackage'])
        many = compare_projects('a=0\n', ''.join(f'a={at}\n' for at in range(1, 51)), [])
        self.assertEqual((len(many['onlyPackage']), many['onlyPackage'][-1]), (41, 'and 10 more'))

    def test_the_settings_of_plugins_are_those_of_the_native_reference_with_them(self):
        engines = SimpleNamespace(plugins=[dict(name='ghidra', settings={'ghidra.home': '/usr/local/g', 'ghidra.lang': '', 'ghidra.raw': 'true'})])
        native = 'cfg.user=me\ndir.prefix=/ref\nscr.color=0\n'
        driver = 'cfg.user=you\ndir.prefix=/ref/full\nghidra.home=/ref/full/g\nghidra.raw=true\nscr.color=0\n'
        package = 'cfg.user=pid42\ndir.prefix=/usr/local\nghidra.home=/usr/local/g\nghidra.raw=true\nscr.color=0\n'
        own = ['ghidra.home=/usr/local/g', 'ghidra.raw=true']
        self.assertEqual(of_plugins(engines, native, driver, package), (own, []))
        self.assertEqual(on_purpose(native, package), {'There is no host user': ['cfg.user=pid42'], 'A path in the file system of the browser': ['dir.prefix=/usr/local']})
        for theirs, mine, wrong in [(driver, package.replace('raw=true', 'raw=false'), ['-ghidra.raw=true', '+ghidra.raw=false']),
                                    (driver, package.replace('ghidra.raw=true\n', ''), ['-ghidra.raw=true']),
                                    (driver.replace('color=0', 'color=1'), package, ['-scr.color=0', '+scr.color=1']),
                                    (driver, package.replace('/usr/local/g', '/usr/g'), ['-ghidra.home=/usr/local/g', '+ghidra.home=/usr/g'])]:
            with self.subTest(wrong=wrong):
                self.assertEqual(of_plugins(engines, native, theirs, mine)[1], wrong)

    def test_offsets_that_the_release_reads_from_freed_memory(self):
        line = lambda name, *offsets: f'0x10={{"name":"{name}","vars":[' + ','.join(
            f'{{"name":"{var}","storage":{{"type":"stack","stack":{at}}},"origin":"DWARF","dw_var":{offset}}}' for var, at, offset in offsets) + ']}'
        before = 'a=1\n' + line('f', ('v', -8, 402), ('w', -16, 417), ('w', -24, 432)) + '\n'
        self.assertEqual(with_offsets(before, before), (before, []))
        self.assertEqual(with_offsets(before.replace('417', '139919006509536').replace('432', '0'), before), (before, ['f']))
        for old, new in (('417', '432'), ('"stack":-16},"origin":"DWARF","dw_var":417', '"stack":-32},"origin":"DWARF","dw_var":7')):
            changed = before.replace(old, new, 1)
            self.assertEqual(with_offsets(changed, before), (changed, []))

    def test_what_opening_a_project_keeps(self):
        step, names = Step('restored', 'afs', 'afs'), untyped('f=func\nmain=func\nfunc.main.ret=int\n')
        self.assertEqual((names, untyped('')), ('f', '(?!)'))
        for theirs, before, mine, known in [
                ('void f(int b);', 'f();', 'f(int b);', True), ('"x\\nvoid f();"', '', '"x\\nf();"', True),
                ('sum(int64_t arg1);', 'int sum(int n);', 'int sum(int n);', True), ('void f();', 'void f();', 'void f();', False),
                ('void main();', 'int main();', 'main();', False), ('void f();', 'f();', 'g();', False)]:
            with self.subTest(theirs=theirs, mine=mine):
                texts = [[Answer(0, text.encode())] for text in (theirs, before, mine)]
                self.assertEqual(opened(names, [step], *texts).get(step[:2], [None])[0], mine if known else None)

    def test_flags_at_one_address_keep_their_order(self):
        flags = [{'name': name, 'offset': at} for name, at in (('sym.inc', 16), ('section..text', 16), ('main', 32), ('loc.end', 32))]
        steps = [Step('aaa', 'flj', 'flj'), Step('aaa', 'pd 8', 'pd 8')]
        for theirs, before, mine, known in [
                (';-- sym.inc:\n;-- section..text:', ';-- section..text:\n;-- sym.inc:\nnop', ';-- section..text:\n;-- sym.inc:', True),
                ('  sym.inc+4 -> main', 'section..text', 'section..text+4 -> main', True), ('  sym.inc+4 -> 0x8', 'section..text', 'section..text+4 -> 0x8', True),
                ('[{"title":"sym.inc","size":4}]', '[{"title":"section..text","size":8}]', '[{"title":"section..text","size":4}]', True),
                ('[{"title":"sym.inc","size":4}]', '[{"title":"section..text","size":8}]', '[{"title":"section..text","size":8}]', False),
                ('call sym.inc', 'call main', 'call main', False), ('call sym.inc', 'call sym.inc', 'call section..text', False),
                ('call sym.incline', 'call section..text', 'call section..textline', False)]:
            with self.subTest(theirs=theirs, mine=mine):
                texts = [[Answer(0, json.dumps(flags).encode()), Answer(0, text.encode())] for text in (theirs, before, mine)]
                found = opened('(?!)', steps, *texts).get(steps[1][:2])
                self.assertEqual(bool(found) and found[1].startswith('Flags at one address'), known)

    def test_a_whole_text_and_the_order_of_flags_are_accepted_together(self):
        flags = [{'name': name, 'offset': 16} for name in ('sym.inc', 'section..text')]
        whole = lambda *names: b';-- ' + b':\n;-- '.join(names) + b':\n"whole"'
        turned, kept = whole(b'sym.inc', b'section..text'), whole(b'section..text', b'sym.inc')
        steps = [Step('restored', 'flj', 'flj'), Step('restored', 'pd 8', 'pd 8')]
        for mine, status in [(kept, 'expected'), (turned, 'expected'), (kept.replace(b'whole', b'half'), 'different'), (kept[:-7], 'different')]:
            def official(_, commands, options=(), messages=False):
                # the release turns the flags around when it opens a project, and cuts the text unless it is asked for the whole one.
                shown = turned if commands[0].startswith('Poo') else kept
                for command in commands:
                    if command.startswith('Ps '):
                        Path(command[3:]).write_text(PROJECT.replace('/core/config\n', '/core/config\nsearch.str.check_ascii_freq=true\n', 1))
                return [Answer(0, {'flj': json.dumps(flags).encode(), 'pd 8': shown if options else shown[:-7], 'tfj': TYPES, 'tf': LISTED}.get(command, b'')) for command in commands]
            answers = {'flj': json.dumps(flags).encode(), 'pd 8': mine}
            engines = SimpleNamespace(patched=False, plugins=[], official=official, refusal=lambda *_: None, project=lambda answer: answer.text.decode(),
                                      browser=lambda _, commands: [Answer(0, SAVED.encode() if cmd.startswith('@project') else answers.get(cmd, b'')) for cmd in commands],
                                      with_status=lambda answers, _, commands, *options: answers[:len(commands)])
            with self.subTest(mine=mine), TemporaryDirectory() as folder:
                sample = Path(folder, 'libexample.so')
                sample.write_bytes(b'')
                found = list(through_project(engines, 'resume', sample, [Step('aa', 'aa', 'aa')], steps, {}))
                self.assertEqual([row['status'] for row in found if row['cmd'] == 'pd 8'], [status])

    def test_a_list_of_flags_keeps_their_order_at_one_address(self):
        line = lambda at, size, name: f'{at:#010x} {size} {name}\n'
        body, entry, new, late = line(42, 44, 'sym._module'), line(42, 2, 'entry0'), line(42, 1, 'other'), line(64, 1, 'late')
        as_json = lambda text: json.dumps([dict(offset=int(at, 16), size=int(size), name=name) for at, size, name in map(str.split, text.splitlines())])
        for theirs, before, mine, known in [(entry + body + late, body + entry, body + entry + late, True), (new + entry + body, body + entry, body + entry + new, True),
                                            (body + entry, body + entry, entry + body, False), (entry + body, body + entry, body + line(42, 3, 'entry0'), False),
                                            (entry + body, body + entry, body, False), (entry + late, late, late + entry, False)]:
            for label, form in (('fl', str), ('flj', as_json)):
                with self.subTest(theirs=theirs, mine=mine, label=label):
                    step = Step('restored', label, label)
                    found = opened('(?!)', [step], *([Answer(0, form(text).encode())] for text in (theirs, before, mine)))
                    self.assertEqual([reason for _, reason in found.values()], ['Flags at one address keep their order in a saved project'] * known)

    def test_a_restored_project_keeps_its_marks(self):
        marked = SAVED.replace('"main",', '"main","manual_name":true,')
        for again, status in [(marked, 'equal'), (SAVED, 'different')]:
            projects = [Answer(0, text.encode()) for text in (marked, again)]
            engines = SimpleNamespace(patched=False, many_scripts=lambda _: False, whole_names=lambda _: [], plugins=[], official=official, refusal=lambda *_: None, project=lambda answer: answer.text.decode(),
                                      browser=lambda _, commands: [projects.pop(0) if cmd.startswith('@project') else Answer(0, b'') for cmd in commands],
                                      with_status=lambda answers, _, commands, *options: answers[:len(commands)])
            found = list(through_project(engines, 'edits', HERE / 'VERSION', [Step('aa', 'aa', 'aa')], [], {}, [('main', 'manual_name')]))
            self.assertEqual([row['status'] for row in found if row['cmd'] == 'Ps'], ['equal', status])

    def test_a_project_the_release_refuses_is_compared_with_the_answers_before(self):
        for shown, status in [(b'one', 'equal'), (b'two', 'different')]:
            engines = SimpleNamespace(patched=False, many_scripts=lambda _: False, whole_names=lambda _: [], plugins=[], official=lambda *args: [answer._replace(text=answer.text or b'one') for answer in official(*args)],
                                      project=lambda answer: answer.text.decode(), refusal=lambda *_: b'exit status -11',
                                      browser=lambda _, commands: [Answer(0, SAVED.encode() if cmd.startswith('@project') else shown) for cmd in commands],
                                      with_status=lambda answers, _, commands, *options: answers[:len(commands)])
            found = list(through_project(engines, 'resume', HERE / 'VERSION', [Step('aa', 'aa', 'aa')], [Step('restored', 'afl', 'afl')],
                                         {('restored', 'Poo'): ('exit status -11', 'The release crashes')}))
            self.assertEqual([(row['cmd'], row['status']) for row in found if row['stage'] == 'restored'],
                             [('Poo', 'expected'), ('Ps', 'equal'), ('afl', status)])

    def test_a_refusal_has_a_reason_when_the_release_refuses_its_own_project_too(self):
        graph = lambda *nodes: json.dumps(dict(nodes=[dict(id=at, title=title, offset=offset, out_nodes=to) for at, (title, offset, to) in enumerate(nodes)])).encode()
        shown, turned, other = graph(('a', 1, [1]), ('b', 2, [])), graph(('b', 2, []), ('a', 1, [0])), graph(('b', 2, [1]), ('a', 1, []))
        for own, answer, status in [(b'exit status -11', turned, ['expected', 'equal', 'expected']), (None, turned, ['different', 'equal', 'expected']),
                                    (b'exit status -11', other, ['expected', 'equal', 'different'])]:
            saved = lambda text: text.replace('asm.arch=x86\n', 'asm.arch=x86\nio.va=%s\n')
            def native(sample, commands, *options):
                answers = official(sample, commands)
                for command in commands:
                    if command.startswith('Ps '):
                        Path(command[3:]).write_text(saved(PROJECT) % 0)
                return [answer._replace(text=shown) if command == 'agCj' else answer for command, answer in zip(commands, answers)]
            projects = [Answer(0, (saved(SAVED) % value).encode()) for value in ('0', 'true')]
            engines = SimpleNamespace(patched=False, many_scripts=lambda _: False, whole_names=lambda _: [], plugins=[], official=native, project=lambda answer: answer.text.decode(),
                                      refusal=lambda _, path: own if path.name == 'own.rzdb' else b'exit status -11',
                                      browser=lambda _, commands: [projects.pop(0) if cmd.startswith('@project') else Answer(0, answer if cmd == 'agCj' else b'') for cmd in commands],
                                      with_status=lambda answers, _, commands, *options: answers[:len(commands)])
            found = list(through_project(engines, 'resume', HERE / 'VERSION', [Step('aa', 'aa', 'aa')], [Step('restored', 'agC json', 'agCj')], {}))
            with self.subTest(own=own, answer=answer):
                self.assertEqual([row['status'] for row in found if row['stage'] == 'restored'], status)

    def test_flag_spaces_on_the_stack_are_those_of_the_official_program(self):
        known = as_list([Step('open', 'fss', 'fss'), Step('open', 'fsslj', 'fsslj')], [Answer(0, b'*\n'), Answer(0, b'{"name":"*"},{"name":"symbols"}\n')])
        self.assertEqual({key: answer for key, (answer, _) in known.items()}, {('open', 'fsslj'): '[{"name":"*"},{"name":"symbols"}]\n'})
        self.assertLess({reason for _, reason in known.values()}, REGISTER.keys())

    def test_the_encoding_of_ps_is_that_of_the_text_alone(self):
        def asked(data, whole):
            answers = {'p8 256': data.hex().encode() + b'\n'}
            engines = SimpleNamespace(official=lambda _, commands: [Answer(0, answers.get(command, b'by ' + command.encode())) for command in commands])
            return {key: answer for key, (answer, _) in by_text(engines, None, [Step('open', 'ps', 'ps'), Step('open', 'p8 32', 'p8 32')], [Answer(0, whole), Answer(0, b'')]).items()}
        self.assertEqual(asked(b'!<arch>\n/ 0\0\0\1', b'wide'), {('open', 'ps'): 'by ps @! 11'})
        self.assertEqual(asked(b'!<arch>\n/ 0\0\0\1', b'by ps @! 11'), {})
        for data in (b'\x7fELF\0', b'M\0Z\0', b'\xff\xfea\0', b'no zero', b'\0\0'):
            self.assertEqual(asked(data, b'wide'), {}, data)

    def test_a_text_that_ends_with_the_file_is_asked_with_more_behind_it(self):
        with TemporaryDirectory() as folder:
            def asked(data):
                sample = Path(folder, 'sample')
                sample.write_bytes(data)
                # the release loses the last sign of a text that has no line break behind it.
                def official(path, commands, _):
                    text = path.read_bytes().rstrip(b'\1')
                    text = text.removesuffix(b'\n') if text.endswith(b'\n') or path != sample else text[:-1]
                    lists = [json.dumps([dict(paddr=0, string=line.decode())] if line else []).encode() for line in (text.rpartition(b'\n')[2],)]
                    return [Answer(0, lists[0] if at == len(commands) - 1 else path.read_bytes()) for at in range(len(commands))]
                engines = SimpleNamespace(folder=SimpleNamespace(name=folder), official=official)
                return filling(engines, sample, [Step('open', cmd, cmd) for cmd in ('i', 'iz', 'izzj')], [Answer(0, b'cut')] * 3)
            known = asked(b'one text')
            self.assertEqual({key: answer for key, (answer, _) in known.items()}, dict.fromkeys([('open', 'iz'), ('open', 'izzj')], 'one text' + '\1' * 4))
            self.assertLess({reason for _, reason in known.values()}, REGISTER.keys())
            for data in (b'', b'a zero\0', b'a line\n'):
                self.assertEqual(asked(data), {}, data)

    def test_a_note_that_an_analysis_takes_away_is_completed_before_it(self):
        text = '\xc4"' * 3 + 'end'
        note = json.dumps([dict(size=9, type='s', subtype=99, str=text.encode()[:9].decode())], separators=(',', ':')).replace('\\', '\\\\')
        lists = {'C': b'0x00000010 ibm037[9] "' + b'\\xc3\\x84"' * 3 + b'"\n'}

        def official(_, commands, options=()):
            analysed = False
            for command in commands:
                analysed |= command == 'aaa'
                if command.startswith('Ps '):
                    Path(command[3:]).write_text('' if analysed else f'0x10={note}\n0x20=[{{"type":"s","subtype":56,"str":"a"}}]\n')
            return [Answer(0, text.encode() + b'\n' if command.startswith('ps @! 9 ') else b'a\n' if command.startswith('ps @! 1 ') else lists.get(command, b'')) for command in commands]
        steps = [Step('open', 'C', 'C'), Step('aaa', 'aaa', 'aaa')]
        answers, notes = with_cut_notes(SimpleNamespace(official=official, patched=False), None, [step.command for step in steps])
        self.assertEqual(with_notes(steps, answers, notes), {('open', 'C'): ('0x00000010 ibm037[9] "' + '\\xc3\\x84"' * 3 + 'end"\n', 'A note keeps the whole text')})

    def test_a_text_beside_an_instruction_has_to_be_in_the_file(self):
        cyrillic, long = 'Привет', 'я' * 80
        line = lambda text: b'lea rdi, qword str.1 ; 0x20' + (b' ; "%s"' % text if text else b'') + b' ; const char *s\n'
        steps = [Step('aa', 'aa', 'aa'), Step('aa', 'pdf @ functions', 'pdf @ 0x1'), Step('aa', 'agf @ functions', 'agf @ 0x1')]

        def explained(theirs, mine, ascii=(b'same', b'same')):
            answer = lambda commands, listing, plain: [Answer(0, plain if command.endswith('ascii') else listing if command != 'aa' else b'') for command in commands]
            engines = SimpleNamespace(patched=False, many_scripts=lambda _: False, whole_names=lambda _: [],
                                      official=lambda _, commands, options=(): answer(commands, theirs, ascii[0]), browser=lambda _, commands: answer(commands, mine, ascii[1]))
            return sorted(cmd for _, cmd in texts_beside(engines, sample, steps, *(side(sample, [step.command for step in steps]) for side in (engines.official, engines.browser)), {}))
        with TemporaryDirectory() as folder:
            sample = Path(folder, 'program')
            sample.write_bytes(b'\x90' + cyrillic.encode() + b'\0' + ('a' + long).encode() + b'\0')
            cut = ('a' + long).encode()[:128]
            both = ['agf @ functions', 'pdf @ functions']
            self.assertEqual(explained(line(b''), line(cyrillic.encode())), both)
            self.assertEqual(explained(line(cut), line(cut[:127])), both)
            self.assertEqual(explained(line(b''), line('Прощай'.encode())), ['agf @ functions'], 'no such text in the file')
            self.assertEqual(explained(line(cyrillic.encode()), line(b'')), ['agf @ functions'], 'the package lost a text')
            self.assertEqual(explained(line(b''), line(cyrillic.encode()).replace(b'rdi', b'rsi')), ['agf @ functions'], 'another instruction')
            self.assertEqual(explained(line(b''), line(cyrillic.encode()), (b'same', b'other')), [])

    def test_the_flag_of_a_cut_text_gets_the_whole_name(self):
        def names(before, after, text='größer als', size=12, encoding='8'):
            note = json.dumps([dict(size=size, type='s', subtype=ord(encoding), str=text.encode()[:len(text)].decode(errors='ignore'))], ensure_ascii=False, separators=(',', ':'))

            def split(_, sample, commands):
                Path(commands[-1][3:]).write_text('0x10=' + note.replace('\\', '\\\\') + '\n')
                return [Answer(0, text.encode()) for text in (json.dumps([dict(offset=16, name=before, size=size)]), '', json.dumps([dict(offset=16, name=after, size=size)]), '')]
            engines = SimpleNamespace(names={}, native=[], rizin='rizin', folder=SimpleNamespace(name=folder), split=split,
                                      official=lambda _, commands: [Answer(0, text.replace('\\', '\\\\').encode() + b'\n') for _ in commands])
            return Engines.whole_names(engines, 'program')
        with TemporaryDirectory() as folder:
            self.assertEqual(names('str.gr____er_als', 'str.gr____er_a')[0], 'fr str.gr____er_a str.gr____er_als')
            self.assertEqual(names('str.other', 'str.other'), [])
            # the flag that the file has from the beginning is the same in the package.
            self.assertEqual(names('str.gr____er_a', 'str.gr____er_a'), [])
            # a name has as many bytes as the text in the file, where an old code page takes one for each sign.
            self.assertEqual(names('str.other', 'str.m_SY5_Xa', 'm)SY5+XaöÍ6', 11, 'c'), [])
            # the blanks around a text do not count, and a dash or an escaped sign is an underscore.
            for text, cut, whole in ((' )SY5+XaöÍ6', 'SY5_Xa', 'SY5_Xa____6'), ('m-SY[+Xaöab', 'm_SY__Xa__a', 'm_SY__Xa__ab'), ('m\\nY5+Xaöab', 'm__Y5_Xa__a', 'm__Y5_Xa__ab'),
                                     ('öäüößäöüab6', '00000010', None)):
                self.assertEqual(names('str.other', f'str.{cut}', text, 11, 'c')[:1], [f'fr str.{cut} str.{whole}'] if whole else [])

    def test_a_text_that_only_the_package_finds_has_to_be_in_the_file(self):
        text = lambda at, size, kind, string: dict(paddr=at, size=size, type=kind, string=string)
        data = b'\x90\0' + 'größe — more'.encode() + b'\0\x01'
        cut, whole = text(6, 5, 'utf8', 'e — '), text(2, 17, 'utf8', 'größe — more')
        self.assertEqual(changed_texts(data, [cut], [whole])[2], 'A text with signs of several scripts is found whole')
        for reason, theirs, found in (
                ('other bytes', [cut], [dict(whole, string='größe — less')]),
                ('it goes on behind the end', [cut], [text(2, 12, 'utf8', 'größe — ')]),
                ('a text elsewhere is gone', [cut, text(30, 5, 'ascii', 'other')], [whole]),
                ('nothing is new', [cut], [])):
            self.assertIsNone(changed_texts(data, theirs, found)[2], reason)
        table = b''.join(bytes([sign, 0, 0, 0]) for sign in b'n\xady\xe9')
        late, first = text(8, 8, 'utf32le', 'yé'), text(0, 16, 'utf32le', 'n\xadyé')
        self.assertEqual(changed_texts(table, [late], [first])[2], 'A text in utf-16 or utf-32 is found from its first sign to its last')
        self.assertIsNone(changed_texts(table, [], [first])[2], 'the release has no text there')

    def test_the_lists_of_texts_differ_in_these_lines_only(self):
        with TemporaryDirectory() as folder:
            sample = Path(folder, 'program')
            sample.write_bytes(b'plain\0' + 'größe'.encode() + b'\0')
            steps = [Step('open', cmd, cmd) for cmd in ('iz', 'izzj', 'izzq', 'izz')]
            row = lambda at, size, kind, string: dict(paddr=at, size=size, type=kind, string=string)
            answers = lambda texts, *lists: [Answer(0, text.encode()) for text in ('kept', json.dumps(texts), *lists)]
            theirs = answers([row(0, 6, 'ascii', 'plain'), row(9, 5, 'utf8', 'ße')], '0x0 6 5 plain\n0x9 5 2 ße\n', '0x0 plain   \n0x9 ße\n')
            mine = answers([row(0, 6, 'ascii', 'plain'), row(6, 8, 'utf8', 'größe')], '0x0 6 5 plain\n0x6 8 5 größe\n', '0x0 plain\n0x6 größe\n')
            self.assertEqual(sorted(cmd for _, cmd in listed_texts(sample, steps, theirs, mine)), ['izz', 'izzj', 'izzq'])
            mine[2] = Answer(0, mine[2].text.replace(b'plain', b'other'))
            self.assertEqual(sorted(cmd for _, cmd in listed_texts(sample, steps, theirs, mine)), ['izz', 'izzj'])

    def test_the_texts_that_the_release_cuts_are_whole(self):
        texts = {'12': (9, 'ABCDEFG', 'ABCDEFGÁ'), '15': (9, 'Á&ut\\}"*', 'Á&ut\\}"*\f'), '32': (5, 'whole', 'whole')}
        line = lambda at, size, text: f'{int(at):#x}=' + json.dumps([dict(size=size, type='s', subtype=ord('c'), str=text)], ensure_ascii=False, separators=(',', ':')).replace('\\', '\\\\') + '\n'
        project = ''.join(line(at, size, cut) for at, (size, cut, _) in texts.items())
        answers = {f'ps @! {size} @ {int(at):#x} @e:str.encoding=ibm037': whole.replace('\\', r'\\').replace('\f', r'\x0c').encode() + b'\n' for at, (size, _, whole) in texts.items()}
        notes = cut_notes(SimpleNamespace(official=lambda _, commands: [Answer(0, answers[command]) for command in commands]), None, project)
        self.assertEqual([(at, cut) for at, cut, _ in notes], [(12, b'ABCDEFG\xc3'), (15, 'Á&ut\\}"*'.encode())])
        self.assertEqual(with_whole(project, notes), ''.join(line(at, size, whole) for at, (size, _, whole) in texts.items()))
        shown = rb'0x0000000f     .string "\xc3\x81&ut\\}\"*%s" ; len=9' + b'\n' + rb'0x00000010 "\xc3\x81&ut\\}\"*"' + b'\n'
        steps = [Step('aaa', 'pd 8', 'pd 8'), Step('aaa', 'px', 'px')]
        known = with_notes(steps, [Answer(0, shown % b'')] * 2, notes)
        self.assertEqual({key: answer for key, (answer, _) in known.items()}, {('aaa', 'pd 8'): written([shown % rb'\f'])})
        # the lists of notes escape neither quotes nor backslashes.
        listed = lambda cut, more: rb'0x0000000c ibm037[9] "ABCDEFG\xc3%s"' % cut + b'\n' + rb'0x0000000f ibm037[9] "\xc3\x81&ut\}"*%s"' % more + b'\n'
        coded = lambda text: json.dumps([dict(offset=12, type='Cs', name=b64encode(text).decode(), enc='ibm037')], separators=(',', ':')).encode()
        steps = [Step('open', name, name) for name in ('C', 'Cslj')]
        known = with_notes(steps, [Answer(0, listed(b'', b'')), Answer(0, coded(b'ABCDEFG\xc3'))], notes)
        self.assertEqual([answer for answer, _ in known.values()], [written([listed(rb'\x81', rb'\f')]), written([coded('ABCDEFGÁ'.encode())])])
        source = lambda cut: rb's ("ABCDEFG\xc3%s");' % cut + b'\n'
        known = with_notes([Step('open', 'core jsdec pdd', 'pdd @@F')], [Answer(0, source(b''))], notes)
        self.assertEqual([answer for answer, _ in known.values()], [written([source(rb'\x81')])])
        # a box of a graph has the width of its longest line, json has a graph as one text.
        steps = [Step('aa', 'agf @ functions', 'agf @ 0xc'), Step('aa', 'agf json', 'agf json')]
        box = lambda cut, space: rb'|     .string "ABCDEFG\xc3%s" ; len=9%s |' % (cut, b' ' * space) + b'\n'
        body = lambda cut: json.dumps([dict(body=rf'.string "ABCDEFG\xc3{cut}" ; len=9')]).encode()
        known = with_notes(steps, [Answer(0, box(b'', 5)), Answer(0, body(''))], notes)
        self.assertEqual([answer for answer, _ in known.values()], [written([box(rb'\x81', 1)]), written([body(r'\x81')])])
        self.assertEqual(list(with_notes(steps, [Answer(0, box(b'', 3)), Answer(0, body(''))], notes)), [('aa', 'agf json')])
        self.assertLess({reason for _, reason in known.values()}, REGISTER.keys())

    def test_imports_are_no_functions_without_an_answer(self):
        functions = [dict(offset=1, nbbs=0), dict(offset=2, nbbs=1)]
        steps = [step for step in schedule('tiny', dict.fromkeys(STAGES, functions)) if step.command.startswith('pdfj @') and step.stage == 'aa']
        self.assertEqual([step[1:] for step in steps], [('pdfj @ functions', 'pdfj @ 0x2'), ('pdfj @ imports', 'pdfj @ 0x1')])

    def test_a_renamed_function_keeps_its_debug_information(self):
        placed = renamed('sum', 'int sum(int n, char **v)', [Step('renamed', 'pdf', 'pdf')], [
            Answer(0, b'/ renamed(int n @ rdi, char **v @ stack - 0x10);\n')], 'sum=func\n')[0]
        self.assertEqual(placed[0].text, b'/ int renamed(int n @ rdi, char **v @ stack - 0x10);\n')
        # the name of a library function has a signature too, with an argument that the function never reads.
        main = 'main=func\nfunc.main.args=2\nfunc.main.ret=int\n'
        shown, known = renamed('main', 'int main(int argc, char **argv);', [Step('variable', 'pdf', 'pdf'), Step('variable', 'aflj', 'aflj')], [
            Answer(0, b'/ renamed(unsigned int count @ rdi, char **argv @ rsi);\n'), Answer(0, b'"renamed(unsigned int count, char **argv);"')], main)
        self.assertEqual([answer.text for answer in shown], [
            b'/ int renamed(int argc, char **argv @ rsi);\n|           ; arg unsigned int count @ rdi\n', b'"int renamed(int argc, char **argv);"'])
        self.assertEqual(known['variable', 'Ps'][0], '+func.renamed.args=2\n+func.renamed.ret=int\n+renamed=func')
        self.assertIn('+func.renamed.ret=int', renamed('sym.imp.main', 'int sym.imp.main()', [Step('a', 'pd', 'pd')], [Answer(0, b'')], main)[1]['a', 'Ps'][0])
        steps = [Step('renamed', 'afl', 'afl'), Step('linked', 'pdf', 'pdf')]
        native = [Answer(0, b'0x10 renamed'), Answer(0, b'/ renamed(int count @ rdi);\n')]
        shown, known = renamed('sum', 'int sum(int n)', steps, native, 'sum=func\nsummary=func\nfunc.sum.args=1\nfunc.sum.ret=int\nsum={}\n')
        self.assertEqual([answer.text for answer in shown], [b'0x10 renamed', b'/ int renamed(int n);\n|           ; arg int count @ rdi\n'])
        self.assertEqual({key: answer for key, (answer, _) in known.items()}, {
            ('linked', 'pdf'): '/ int renamed(int n);\n|           ; arg int count @ rdi\n', ('linked', 'Ps'): '+func.renamed.args=1\n+func.renamed.ret=int\n+renamed=func'})

    def test_an_enum_with_a_large_value_is_wide(self):
        steps = [Step('typed', 'tj', 'tj'), Step('typed', 'tej', 'tej')]
        native = [Answer(0, b'[{"type":"char","kind":"atomic","size":8},{"type":"hue_e","kind":"enum","size":32}]'), Answer(0, b'[{"name":"hue_e"}]')]
        self.assertEqual({key: answer for key, (answer, _) in widened(steps, native).items()},
                         {('typed', 'tj'): '[{"type":"char","kind":"atomic","size":8},{"type":"hue_e","kind":"enum","size":64}]'})

    def test_a_project_keeps_the_types_of_cplusplus(self):
        steps = [Step('restored', 'tj', 'tj')]
        first, after = (b'[{"type":"Shape","size":%d},{"type":"main","at":%d}]' % sizes for sizes in ((96, 1), (64, 2)))
        for own, kept in [(b'[{"type":"Shape","size":96},{"type":"main","at":2}]', True), (b'[{"type":"Shape","size":32},{"type":"main","at":2}]', False),
                          (b'[{"type":"Shape","size":96}]', False), (b'Shape', False), (after, False)]:
            self.assertEqual(bool(as_saved(steps, [Answer(0, after)], [Answer(0, first)], [Answer(0, own)])), kept, own)
        self.assertEqual(with_members('func.call_0x1.args=0\nfunc.call_0x1.ret=int\nfunc.puts.ret=int\nstruct.Shape=_vptr.Shape,id\nstruct.Shape._vptr_Shape=int (**call_0x1)(...),0,0\n'),
                         'func.call_0x1.args=0\nfunc.call_0x1.ret=int\nfunc.call_0x1.variadic=true\nfunc.puts.ret=int\nstruct.Shape=_vptr.Shape,id\nstruct.Shape._vptr.Shape=int (**call_0x1)(...),0,0\n')

    def test_a_command_that_ends_the_official_program_is_named(self):
        engines = SimpleNamespace(native=[], rizin='rizin')
        until = lambda commands, *fatal: [Answer(None, b'')] * next((at for at, cmd in enumerate(commands) if cmd in fatal), len(commands))
        engines.split = lambda _, sample, commands: until(commands, 'aflj', 'afvlj')
        engines.adapted = lambda sample, commands, *options: until(commands, 'aflj', *['tfj'] * (options == ('--resume', 'a')))
        self.assertEqual(Engines.fatal(engines, 'templates', ['Poo a'], ['aflj', 'tj', 'afvlj', 'fl']), ['aflj', 'afvlj'])
        self.assertEqual(Engines.fatal(engines, 'templates', ['Poo a'], ['fl', 'tfj', 'aflj'], '--resume', 'a'), ['aflj', 'tfj'])
        with self.assertRaisesRegex(ValueError, "stopped at 'aflj'"):
            Engines.fatal(engines, 'templates', ['aflj'], ['tj'])

    def test_silent_commands(self):
        before, after, named = ((text, '90') for text in (SAVED, SAVED.replace('first note', 'other'), SAVED.replace('sym.inc', 'inc')))
        for native, browser, status in [(before, before, 'unavailable'), (after, after, 'equal'), (after, before, 'different'),
                                        ((SAVED, 'cc'), (SAVED, 'cc'), 'equal'), ((SAVED, 'cc'), before, 'different')]:
            self.assertEqual(leftover(native, browser, before, before)['status'], status)
        for name, status in [('inc', 'expected'), ('main', 'different')]:
            marked = named[0].replace(f'"{name}",', f'"{name}","manual_name":true,'), '90'
            self.assertEqual(settle(leftover(named, marked, before, before), 'inc manual_name', 'named')['status'], status)
            self.assertEqual(leftover(named, marked, named, named)['status'], 'different')

    def test_written_bytes_are_an_answer_without_the_program_around_them(self):
        answers = [leftover(*map(byte_lines, [(SAVED, code + '3930'), (SAVED, code + '9090'), *[(SAVED, code + '0000')] * 2]))['answer']
                   for code in ('5548', '31c0')]
        self.assertEqual(answers, ['-2: 39\n-3: 30\n+2: 90\n+3: 90'] * 2)

    def test_a_native_program_with_the_patches_has_the_marks_too(self):
        text = SAVED.replace('"main",', '"main","manual_name":true,')
        plain, marked = (SAVED, '90'), (text, '90')
        self.assertEqual((as_released(text, SAVED), as_released(text, text)), (SAVED, text))
        for native, browser, status in [(marked, marked, 'equal'), (marked, plain, 'different'), (plain, marked, 'different')]:
            self.assertEqual(leftover(native, browser, plain, plain, True)['status'], status)
        self.assertEqual(leftover(plain, plain, marked, marked, True)['status'], 'equal')


class ExampleTests(unittest.TestCase):
    records = {
        'afn': dict(args=[dict(name='new name', type='string', required=True), dict(name='addr', type='expression')]),
        'afn-': dict(args=[]), 'wxf': dict(args=[dict(name='file', type='file', required=True)]), '!': dict(args=[]), '/m': dict(args=[]),
    }

    def test_shortest_call_and_first_option(self):
        self.assertEqual(calls('afn', self.records['afn']), ['afn foo', 'afn foo entry0'])
        self.assertEqual(calls('wxf', self.records['wxf']), [])
        self.assertEqual(calls('fr', dict(args=[])), ['fr flag_one flag_new'])
        self.assertFalse([name for name in [*GIVEN, *LATE] if SKIP.match(name)])

    def test_removals_go_last(self):
        names = ['C-', 'C-*', 'CC', 'CC-', 'CC-*', 'Cd+', 'Cf', 'o--', 'om-', 'oma', 'omr']
        self.assertEqual([[name for _, name in group] for group in plan(dict.fromkeys(names, dict(args=[])))],
                         [['CC', 'Cf', 'Cd+', 'CC-', 'C-', 'CC-*', 'C-*'], ['omr', 'oma', 'om-', 'o--']])

    def test_plan(self):
        self.assertEqual(plan(self.records), [[('/m', '/m')], [('afn foo', 'afn'), ('afn foo entry0', 'afn'), ('afn-', 'afn-')]])
        self.assertEqual(plan(self.records, {'/m', 'afn foo'}.__contains__), [[('afn foo entry0', 'afn'), ('afn-', 'afn-')]])
        # nothing here may reach the host natively.
        for name in ('!', '!!', 'R', '#!', '.', 'cat', 'cp', 'env', 'dc', 'ood', 'oo+', 'wff', 'yf', 'toe', 'H+', 'L', 'Rh', 'aeli', 'agw', 'idpd',
                     'idpdj', 'vl', 'vs', 'wfs'):
            with self.subTest(name=name):
                self.assertTrue(SKIP.match(name))
        for name in ('diff', 'date'):
            self.assertFalse(re.match(SKIPPED['live process control'], name))
        for name in ('Lh', 'cc', 'ol', 'oblj', 'pp', 'sh', 'wc'):
            with self.subTest(name=name):
                self.assertFalse(SKIP.match(name))

    def outcomes(self, *calls, ignored=(), said=({}, {}, {}), plugins=(), failed=(), recorded={}):
        def answers(commands, said, ignored=(), failed=()):
            marks, named = [], ''
            for command in commands:
                word, _, path = command.partition(' ')
                project = ''.join([named, *(f'mark={mark}\n' for mark in marks)]).encode()
                if word in ('Ps', '@project'):
                    # only the next project knows this file.
                    named = f'prj.file={path}\n'
                if word == 'Ps':
                    Path(path).write_bytes(project)
                elif word not in ('@project', *ignored) and command not in (SETUP, BYTES):
                    marks = [] if word == 'clear' else marks + [word] * word.startswith('m')
                text = project if word == '@project' else {BYTES: b'90\n', 'tfj': b'[]'}.get(command) or said.get(command, b'')
                yield Answer(2 * (command in failed), text)
        official, driver, browser = said
        engines = SimpleNamespace(patched=False, official=lambda _, commands: list(answers(commands, official)), plugins=plugins,
                                  adapter=lambda _, commands: list(answers(commands, driver)),
                                  browser=lambda _, commands: list(answers(commands, browser, ignored, failed)),
                                  project=lambda answer: answer.text.decode())
        return [row['status'] for row in compare([(call, call) for call in calls], True, engines, HERE / 'README.md', recorded)]

    def test_a_call_without_an_answer_is_judged_by_the_project(self):
        self.assertEqual(self.outcomes('nothing', 'mark', 'nothing', 'more'), ['unavailable', 'equal', 'unavailable', 'equal'])
        self.assertEqual(self.outcomes('mark', 'nothing', 'more', 'mark', 'clear', ignored=('mark',)),
                         ['different', 'unavailable', 'equal', 'different', 'equal'])
        for answer, status in [('-mark=mark', 'expected'), ('-mark=more', 'different')]:
            self.assertEqual(self.outcomes('mark', ignored=('mark',), recorded={('aaa', 'mark'): (answer, 'left out')}), [status])

    def test_a_recorded_answer_has_the_status_that_differs(self):
        outcome = lambda known, *failed: self.outcomes('wrong', failed=failed, recorded={('aaa', 'wrong'): (known, 'refused')})
        self.assertEqual((outcome('2\0', 'wrong'), outcome('2\0'), outcome(written([b'']), 'wrong')), (['expected'], ['different'], ['different']))

    def test_only_the_full_package_has_plugins(self):
        jsdec = [dict(name='jsdec', settings={'jsdec.il': 'false', 'jsdec.paddr': 'false'})]
        short, long = b'dex\n', b'dex\njsdec\n'
        for plugins, official, driver, browser, status in [
                (jsdec, short, long, long, 'expected'), (jsdec, short, long, short, 'different'), (jsdec, short, short, long, 'different'),
                ([], short, short, long, 'different'), (jsdec, long, short, short, 'different')]:
            with self.subTest(plugins=plugins, official=official, driver=driver, browser=browser):
                self.assertEqual(self.outcomes('Lcq', said=[{'Lcq': text} for text in (official, driver, browser)], plugins=plugins), [status])
        saved = 'cfg.wseek=false\njsdec.il=false\njsdec.paddr=false\nscr.color=0\n'
        for plugins, text, left in [(jsdec, saved, 'cfg.wseek=false\nscr.color=0\n'), ([], saved, saved),
                                  (jsdec, saved.replace('paddr=false', 'paddr=true'), 'cfg.wseek=false\njsdec.paddr=true\nscr.color=0\n'),
                                  (jsdec, saved + 'jsdec.il=false\n', 'cfg.wseek=false\nscr.color=0\njsdec.il=false\n')]:
            self.assertEqual(Engines.project(SimpleNamespace(plugins=plugins), Answer(0, text.encode())), left)
        stock, own = (expected('commands', Path('functions.elf'), plugins) for plugins in ([], jsdec))
        self.assertEqual(stock.keys(), own.keys())
        self.assertNotEqual(stock['aaa', 'elJ'][0], own['aaa', 'elJ'][0])


def lines(cells, build='b', sha256='1', plugins=()):
    names = dict.fromkeys(cell[0] for cell in cells)
    return [json.dumps(dict(name=name, sha256=sha256, build=build, plugins=plugins)) for name in names] + [
        json.dumps(dict(name=name, suite=suite, stage=stage, cmd=cmd, status=status, **dict(zip(('functions', 'populated'), rest))))
        for name, suite, stage, cmd, status, *rest in cells]


CELLS = [('tiny', suite, 'aa', cmd, status) for suite in ('matrix', 'session', 'adapter')
         for cmd, status in [('aflj', 'equal'), ('iMj', 'unavailable'), ('icj', 'empty')]]
CELLS += [('raw.bin', suite, 'aa', 'aflj', 'equal') for suite in ('matrix', 'session', 'adapter')]
CELLS += [('tiny', 'matrix', 'aaaa', 'pdfj @ functions', 'equal', 3, 3)]


class BaselineTests(unittest.TestCase):
    manifest = dict(tools=dict(cc='gcc 14', llvm='19'), fixtures=[
        dict(name='tiny', sha256='1', madeBy=['cc']), dict(name='raw.bin', sha256='2', madeBy=[])])

    def compare(self, cells, manifest=None):
        baseline = json.loads(json.dumps(summary(load(lines(CELLS))[0], self.manifest)))
        return changes(load(lines(cells))[0], manifest or self.manifest, baseline, [])

    def test_rows_are_checked(self):
        found, samples = load(lines(CELLS))
        self.assertEqual(count(found)['matrix'], dict(equal=3, unavailable=1, empty=1))
        self.assertEqual(samples['tiny']['sha256'], '1')
        for bad in [[], lines(CELLS)[:2], lines(CELLS + CELLS[:1]), lines(CELLS) + lines(CELLS[:1], build='c')[:1],
                    lines(CELLS) + lines(CELLS[:1], sha256='3')[:1], lines([('tiny', 'matrix', 'aa', 'afl', 'fine')]), lines(CELLS)[2:]]:
            with self.subTest(bad=bad[-1:]), self.assertRaises(ValueError):
                load(bad)
        self.assertEqual(load(lines(CELLS), {'tiny': '1', 'raw.bin': '1', 'elf32': '2'})[0], found)
        for digests in ({'tiny': '1', 'raw.bin': '2'}, {'tiny': '1'}):
            with self.assertRaises(ValueError):
                load(lines(CELLS), digests)

    def test_a_wrong_file_is_named_instead_of_a_traceback(self):
        with TemporaryDirectory() as folder:
            rows, other = Path(folder, 'rows.jsonl'), Path(folder, 'other.json')
            other.write_text('{"fixtures": [')
            for text, more, said in [('\n'.join([*lines(CELLS), 'Killed']), [], f'{rows}, line {len(lines(CELLS)) + 1} is no json: Killed'),
                                     ('["a"]', [], f'{rows}, line 1 is no row of compare.py or commands.py: ["a"]'),
                                     ('{"name": "tiny"}', [], f'{rows}, line 1 is no row of compare.py or commands.py: {{"name": "tiny"}}'),
                                     ('', [], 'Empty comparison'), ('\n'.join(lines(CELLS)), ['--manifest', other], f'{other} is no json: ')]:
                rows.write_text(text)
                ended = subprocess.run([sys.executable, HERE / 'matrix.py', rows, *more], capture_output=True, text=True)
                self.assertEqual((ended.returncode, ended.stderr[:len(said)], ended.stderr.count('\n')), (1, said, 1))

    def test_nothing_lost(self):
        self.assertEqual(self.compare(CELLS), ([], []))
        gained = [(*cell[:4], 'equal') if cell[3] == 'icj' else cell for cell in CELLS]
        self.assertEqual(self.compare(gained + [('raw.bin', 'own', 'open', 'te', 'equal')]),
                         ([], ['reports, aa, icj: tiny', 'own, open, te: all']))

    def test_every_loss_shows(self):
        change = lambda at, status: [(*cell[:4], status, *cell[5:]) if i == at else cell for i, cell in enumerate(CELLS)]
        for cells, message in [
                (change(0, 'empty'), 'reports, aa, aflj: no data for tiny'), (change(0, 'unavailable'), 'reports, aa, aflj: no data for tiny'),
                (change(3, 'empty'), 'reports, aa, aflj: no data for tiny'), (CELLS[1:], 'reports, aa, aflj: no data for tiny'),
                ([cell for cell in CELLS if cell[1:4] != ('session', 'aa', 'aflj')], 'reports, aa, aflj: no data for all'),
                ([cell for cell in CELLS if cell[1] != 'session'], 'session: no rows for raw.bin tiny'),
                ([cell for cell in CELLS if cell[0] != 'raw.bin'], 'matrix: no rows for raw.bin'),
                (CELLS[:-1] + [(*CELLS[-1][:-2], 2, 2)], 'tiny: 2 functions instead of 3')]:
            with self.subTest(message=message):
                self.assertIn(message, self.compare(cells)[0])
        self.assertEqual(self.compare(change(0, 'different'))[0], [])

    def test_a_package_without_plugins_loses_their_rows_only(self):
        own = [('tiny', 'plugins', 'open', 'core jsdec pdd', 'equal'), ('raw.bin', 'plugins', 'open', 'processor x86.ks 64 little', 'equal')]
        others = [('raw.bin', 'plugins', 'open', 'processor x86.nz 64 little', 'equal'), ('raw.bin', 'plugins', 'open', 'io zip list', 'equal')]
        baseline = json.loads(json.dumps(summary(load(lines(CELLS + own + others))[0], self.manifest)))
        lost = lambda cells, plugins: changes(load(lines(cells, plugins=plugins))[0], self.manifest, baseline, plugins)[0]
        self.assertEqual(lost(CELLS + others, []), [])
        self.assertEqual(lost(CELLS + others[1:], []), ['plugins, open, processor x86.nz 64 little: no data for raw.bin'])
        self.assertEqual(lost(CELLS, []), ['plugins: no rows for raw.bin', *(f'plugins, open, {cell[3]}: no data for raw.bin' for cell in others)])
        self.assertEqual(lost(CELLS + own[:1] + others, ['jsdec']), ['plugins, open, processor x86.ks 64 little: no data for raw.bin'])

    def test_a_refusal_counts(self):
        refused = json.dumps(dict(name='tiny', suite='commands', stage='open', cmd='dc', status='unavailable', reason='no debugger'))
        self.assertEqual(answered(load(lines(CELLS) + [refused])[0])['commands', 'open', 'dc'], {'tiny'})

    def test_digests_count_for_the_same_tools_only(self):
        other = [dict(self.manifest['fixtures'][0], sha256='9'), self.manifest['fixtures'][1]]
        self.assertEqual(self.compare(CELLS, dict(self.manifest, fixtures=other))[0], ['tiny: the same tools made other bytes'])
        self.assertEqual(self.compare(CELLS, dict(tools=dict(cc='gcc 13', llvm='19'), fixtures=other))[0], [])
        # the ones written by hand are the same everywhere.
        other = [self.manifest['fixtures'][0], dict(self.manifest['fixtures'][1], sha256='9')]
        self.assertEqual(self.compare(CELLS, dict(tools=dict(cc='gcc 13', llvm='18'), fixtures=other))[0],
                         ['raw.bin: the same tools made other bytes'])
        self.assertEqual(self.compare(CELLS, dict(self.manifest, fixtures=other[:1]))[0], ['raw.bin: the sample is missing'])

    def test_every_function_answers(self):
        self.assertEqual(list(gaps(load(lines(CELLS))[0])), [])
        short = CELLS[:-1] + [(*CELLS[-1][:-2], 3, 2)]
        self.assertEqual(list(gaps(load(lines(short))[0])), ['matrix, aaaa, pdfj @ functions: 2 of 3 functions answered in tiny'])
        silent = CELLS[:-1] + [(*CELLS[-1][:-3], 'unavailable', 3, 0)]
        self.assertEqual(list(gaps(load(lines(silent))[0])), ['matrix, aaaa, pdfj @ functions: 0 of 3 functions answered in tiny'])

    def test_accept_records_written_samples(self):
        found = lines(CELLS) + [json.dumps(dict(name=name, suite='session', stage='aa', cmd='pd 8', status='different', answer='nop'))
                                for name in ('tiny', 'raw.bin')]
        with TemporaryDirectory() as folder:
            path = Path(folder, 'expected.json')
            entry = dict(owner='wasm32', review='0.9.2')
            path.write_text(json.dumps({'another opcode': dict(entry, answers={})}))
            accept(load(found)[0], self.manifest, 'another opcode', '^raw.bin, session', path)
            self.assertEqual(json.loads(path.read_text()), {'another opcode': dict(entry, answers={'reports': {'raw.bin': {'aa': {'pd 8': 'nop'}}}})})
            self.assertRaisesRegex(ValueError, 'owner, review', accept, load(found)[0], self.manifest, 'more', '.', path)
            accept(load(found)[0], self.manifest, 'another opcode', '.', path)
            self.assertNotIn('tiny', path.read_text())

    def test_accepted_differences_come_up_for_review(self):
        rows, _ = load(lines(CELLS) + [json.dumps(dict(name='tiny', suite='own', stage='open', cmd='te', status='expected', reason='half an enum',
                                                       first=['te sum', 'line 2', 'one', 'two']))])
        entry = lambda review, answers={}: dict(owner='report-text', review=review, answers=answers)
        register = {'half an enum': entry('0.10.0'), 'gone': entry('0.9.2'), 'decompiler': entry('0.9.2', {'commands with plugins': {}}),
                    'refused': entry('0.9.2', {'kinds': {}})}
        self.assertEqual(list(stale(rows, register, '0.9.1')), ['no report differs any more, report-text: gone'])
        self.assertEqual([line[:20] for line in stale(rows, register, '0.10.0')], ['due for review since'] * 4)
        with TemporaryDirectory() as folder:
            path = Path(folder, 'differences.csv')
            write_differences(rows, register, path)
            self.assertEqual(path.read_text().splitlines()[1:], ['half an enum,report-text,0.10.0,,tiny,own,open,te,te sum line 2,one,two'])

    def test_a_native_program_with_the_patches_shows_the_cause(self):
        fact = json.dumps(dict(name='tiny', suite='facts', stage='native', cmd='entry', status='expected', reason='both wrong', first=['stated and read', '1', '2']))
        row = lambda cmd, status, **more: json.dumps(dict(name='tiny', suite='own', stage='open', cmd=cmd, status=status, **more))
        rows, _ = load(lines(CELLS) + [fact, row('te', 'expected', reason='half an enum'), row('e', 'expected', reason='another user'), row('fl', 'equal')])
        register = {reason: dict(owner=owner, review='0.10.0', answers={}) for reason, owner in
                    [('half an enum', 'report-text'), ('another user', 'browser'), ('both wrong', 'release')]}
        same = load(lines(CELLS) + [row('te', 'equal'), row('e', 'different'), row('fl', 'equal')])[0]
        other = load(lines(CELLS) + [row('te', 'different'), row('e', 'equal'), row('fl', 'different', first=['line 1', 'a', 'b'])])[0]
        self.assertEqual((list(strays(rows, same)), list(owners(rows, register, same))), ([], []))
        self.assertEqual(list(strays(rows, other)), ["tiny, own, open, fl: only the native program with the patches differs, ['line 1', 'a', 'b']"])
        self.assertEqual(list(owners(rows, register, other)), ['the cause is not browser but patch: another user', 'the cause is not report-text but browser: half an enum'])
        # the patched program opens the project that the release refuses.
        refused = dict(name='tiny', suite='own', stage='restored', cmd='Poo')
        self.assertEqual([cause(row, same) for row in (refused, dict(refused, name='raw.bin'))], ['patch', ''])
        with TemporaryDirectory() as folder:
            path = Path(folder, 'differences.csv')
            write_differences(rows, register, path, same)
            self.assertEqual([line.split(',')[:4] for line in path.read_text().splitlines()[1:]],
                             [['both wrong', 'release', '0.10.0', 'release'], ['half an enum', 'report-text', '0.10.0', 'patch'],
                              ['another user', 'browser', '0.10.0', 'browser']])

    def test_the_package_with_and_without_its_databases(self):
        row = lambda cmd, status, **more: json.dumps(dict(name='tiny', suite='own', stage='open', cmd=cmd, status=status, **more))
        rows, _ = load(lines(CELLS) + [row('te', 'expected', reason='half an enum'), row('fl', 'equal'), row('s', 'equal'), row('ts', 'empty')])
        bare, _ = load(lines(CELLS)[:1] + [row('te', 'different'), row('fl', 'different'), row('s', 'equal'), row('ts', 'empty')])
        self.assertEqual(list(side_by_side(rows, bare)), [
            ['own', 'all', 2, 1, 0, 1, 0, 2], ['own', 'te', 0, 1, 0, 0, 0, 1], ['own', 'fl', 1, 0, 0, 0, 0, 1]])

    def test_a_package_without_its_databases(self):
        with TemporaryDirectory() as folder:
            dist = Path(folder)
            module, code, empty = b'\0asm\1\0\0\0', b'\x0a\1\0', data_section({})
            Path(dist, 'rizin.js').write_bytes(b'var glue;')
            Path(dist, 'rizin.wasm').write_bytes(module + data_section({'types/a.sdb': b'a'}) + code)
            copy = without_data(dist, dict(version='0.10.0', assets={'rizin.js': dict(sha256='1'), 'rz-ax.js': {}}), dist / 'bare')
            self.assertEqual((Path(copy, 'rizin.js').read_bytes(), Path(copy, 'rizin.wasm').read_bytes()), (b'var glue;', module + code + empty))
            self.assertEqual(Path(copy, 'rizin.js').resolve().parent, copy.resolve())
            self.assertEqual(json.loads(Path(copy, 'manifest.json').read_text())['assets'],
                             {'rizin.js': dict(sha256='1'), 'rizin.wasm': dict(bytes=len(module + code + empty), sha256=digest(module + code + empty))})

    def test_tables(self):
        with TemporaryDirectory() as folder:
            write_tables(*load(lines(CELLS)), Path(folder))
            self.assertEqual(Path(folder, 'matrix.csv').read_text(), 'name,sha256,stage,aflj,iMj,icj,pdfj @ functions\n'
                             'tiny,1,aa,equal,unavailable,empty,\nraw.bin,1,aa,equal,,,\ntiny,1,aaaa,,,,equal\n')
            write_tables(*load(lines([('random.bin', 'targets', 'open', 'arm 16 little v8', 'equal'), ('random.bin', 'targets', 'open', 'bf 8 big', 'equal')])), Path(folder))
            self.assertEqual(Path(folder, 'targets.csv').read_text(), 'architecture,bits,byte order,processor,status\n'
                             'arm,16,little,v8,equal\nbf,8,big,,equal\n')


class CommittedTests(unittest.TestCase):
    baseline = json.loads((HERE / 'baseline.json').read_text())

    def test_samples(self):
        self.assertEqual(self.baseline['fixtures'].keys(), NAMES)
        for name, fixture in self.baseline['fixtures'].items():
            self.assertEqual(fixture['madeBy'], list(MADE_BY.get(name, ('cc', 'binutils'))))
        self.assertEqual(set(self.baseline['samples']['matrix'].split()), NAMES)

    def test_every_sample_states_its_facts(self):
        self.assertEqual(FACTS.keys(), NAMES)
        self.assertLessEqual(STARTED, NAMES - {name for name, made in MADE_BY.items() if not made})

    def test_nobody_states_facts_about_a_file_of_ones_own(self):
        engines = SimpleNamespace(official=None, browser=None)
        self.assertEqual(list(facts(engines, Path('own-program'), {})), [])

    def test_facts_are_checked_in_both_engines(self):
        names = FACTS['parts.elf'][4]
        texts = lambda bits: [Answer(0, json.dumps(value).encode()) for value in
                              (dict(arch='x86', bits=bits, endian='LE'), [dict(vaddr=0x400200)],
                               [dict(name=name, type='FUNC') for name in names])]
        engines = lambda bits: SimpleNamespace(patched=False, official=lambda *_: texts(64), browser=lambda *_: texts(bits))
        outcome = lambda bits: [(row['stage'], row['cmd']) for row in facts(engines(bits), Path('parts.elf'), {}) if row['status'] == 'different']
        self.assertEqual((outcome(64), outcome(32)), ([], [('package', 'bits')]))
        with patch.dict('compare.FACTS', {'parts.elf': (*FACTS['parts.elf'][:4], ('gone',))}):
            self.assertEqual(outcome(64), [('native', 'functions'), ('package', 'functions')])

    def test_loader_reports_have_data(self):
        opened = self.baseline['answers']['reports']['open']
        for sample, command in [('answer.class', 'icj'), ('answer.class', 'icft'), ('fixture.nes', 'imj'), ('fixture.nes', 'imt'),
                                ('records-pe64.exe', 'iRj'), ('records-pe64.exe', 'iRt'), ('records-pe64.exe', 'iwj'),
                                ('imports.exe', 'iij')]:
            with self.subTest(command=command):
                self.assertIn(sample, resolve(opened[command], NAMES))

    def test_recorded_answers_belong_to_written_samples(self):
        self.assertIn(MARKS, REGISTER)
        patches = {re.sub(r'^rizin-[\d.]+-|\.patch$', '', name) for name in (HERE / 'patches/series').read_text().split()}
        patches |= {f'{path.parent.name}/{path.stem}' for path in (HERE / 'patches/plugins').glob('*/*.patch')}
        # `universal` is mac.o and machintel.o behind a header.
        written = {'universal', *REFUSED, *(name for name, _ in WRITTEN.values()), *(name for name, made in MADE_BY.items() if not made)}
        for reason, entry in REGISTER.items():
            self.assertTrue(reason and not reason.endswith('.'))
            self.assertLessEqual(set(entry['owner'].split(', ')), patches | {'browser', 'release'}, reason)
            self.assertRegex(entry['review'], r'^\d+\.\d+\.\d+$')
            for suite, samples in entry['answers'].items():
                for name, stages in samples.items():
                    # the facts of a compiled sample follow from its source, the names of commands from none. what has an answer for all samples depends on no compiler. the tests of a plugin bring their programs.
                    shared = {stage: answers.keys() for stage, answers in samples.get('*', {}).items()}
                    self.assertTrue(suite == 'completion' or name == '*' or name in written or stages.keys() <= {'native', 'package'}
                                    or all(answers.keys() <= shared.get(stage, {'wanted'}) for stage, answers in stages.items()), name)
                    self.assertTrue(all(answers and all(isinstance(text, str) for text in answers.values()) for answers in stages.values()))


if __name__ == '__main__':
    unittest.main()
