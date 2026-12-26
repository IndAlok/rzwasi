"""check how answers are judged, recorded and compared with the baseline."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory, TemporaryFile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from commands import BYTES, GIVEN, LATE, MARKS, SETUP, SKIP, SKIPPED, byte_lines, calls, compare, leftover, plan
from compare import ended, REGISTER, SETTINGS, STAGES, Answer, Engines, Step, compare_projects, complete, debug, digest, expected, facts, frames, hollow, idle, judge, modelled
from compare import as_released, as_saved, opened, renamed, rows, run, schedule, settings, settle, through_project, untyped, widened, with_members, without_data, written
from fixtures import FACTS, MADE_BY, NAMES, STARTED
from package_runtime import data_section
from kinds import REFUSED, WRITTEN
from matrix import accept, answered, cause, changes, count, gaps, load, owners, resolve, side_by_side, stale, strays, summary, write_differences, write_tables

HERE = Path(__file__).resolve().parent


def verdict(native, browser, statuses=(None, None)):
    return judge(Answer(statuses[0], native.encode()), Answer(statuses[1], browser.encode()))


def official(_, commands):
    """a native program that always has the same project."""
    for command in commands:
        if command.startswith('Ps '):
            Path(command[3:]).write_text(PROJECT)
    return [Answer(None, TYPES if command == 'tfj' else b'') for command in commands]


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
        # the package has no excuse.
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
        engines = SimpleNamespace(patched=False, official=official, refusal=lambda *_: None, browser=lambda *_: [Answer(0, b'')],
                                  with_status=lambda answers, _, commands: answers[:len(commands)])
        with self.assertRaisesRegex(ValueError, 'did not save'):
            list(through_project(engines, 'resume', HERE / 'VERSION', [Step('aa', 'aa', 'aa')], [], {}))


class ReleaseTests(unittest.TestCase):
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
        engines = SimpleNamespace(plugins=[], build='b', close=lambda: None)
        suite = lambda *_: rows('own', [Step('open', 'fl', 'fl')], [Answer(0, b'1')], [Answer(0, b'1')])
        for known, failed in [({}, False), ({('open', 'fl='): ('1', 'why')}, True)]:
            said = StringIO()
            with (self.subTest(known=known), patch('compare.Engines', return_value=engines), patch('compare.expected', return_value=known),
                  redirect_stdout(StringIO()), redirect_stderr(said)):
                self.assertEqual(run('rizin', 'dist', [('own', suite, HERE / 'README.md')]), failed)
            self.assertEqual('README.md: no report for the recorded answer to open, fl=' in said.getvalue(), failed)

    def test_a_suite_without_reports_fails(self):
        engines, said = SimpleNamespace(plugins=[], build='b', close=lambda: None), StringIO()
        with (patch('compare.Engines', return_value=engines), patch('compare.expected', return_value={}),
              redirect_stdout(StringIO()), redirect_stderr(said)):
            self.assertTrue(run('rizin', 'dist', [('own', lambda *_: [], HERE / 'README.md')]))
        self.assertIn('no reports', said.getvalue())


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

    def test_a_restored_project_keeps_its_marks(self):
        marked = SAVED.replace('"main",', '"main","manual_name":true,')
        for again, status in [(marked, 'equal'), (SAVED, 'different')]:
            projects = [Answer(0, text.encode()) for text in (marked, again)]
            engines = SimpleNamespace(patched=False, official=official, refusal=lambda *_: None, project=lambda answer: answer.text.decode(),
                                      browser=lambda _, commands: [projects.pop(0) if cmd.startswith('@project') else Answer(0, b'') for cmd in commands],
                                      with_status=lambda answers, _, commands, *options: answers[:len(commands)])
            found = list(through_project(engines, 'edits', HERE / 'VERSION', [Step('aa', 'aa', 'aa')], [], {}, [('main', 'manual_name')]))
            self.assertEqual([row['status'] for row in found if row['cmd'] == 'Ps'], ['equal', status])

    def test_a_project_the_release_refuses_is_compared_with_the_answers_before(self):
        for shown, status in [(b'one', 'equal'), (b'two', 'different')]:
            engines = SimpleNamespace(patched=False, official=lambda *args: [answer._replace(text=answer.text or b'one') for answer in official(*args)],
                                      project=lambda answer: answer.text.decode(), refusal=lambda *_: b'exit status -11',
                                      browser=lambda _, commands: [Answer(0, SAVED.encode() if cmd.startswith('@project') else shown) for cmd in commands],
                                      with_status=lambda answers, _, commands, *options: answers[:len(commands)])
            found = list(through_project(engines, 'resume', HERE / 'VERSION', [Step('aa', 'aa', 'aa')], [Step('restored', 'afl', 'afl')],
                                         {('restored', 'Poo'): ('exit status -11', 'The release crashes')}))
            self.assertEqual([(row['cmd'], row['status']) for row in found if row['stage'] == 'restored'],
                             [('Poo', 'expected'), ('Ps', 'equal'), ('afl', status)])

    def test_imports_are_no_functions_without_an_answer(self):
        functions = [dict(offset=1, nbbs=0), dict(offset=2, nbbs=1)]
        steps = [step for step in schedule('tiny', dict.fromkeys(STAGES, functions)) if step.command.startswith('pdfj @') and step.stage == 'aa']
        self.assertEqual([step[1:] for step in steps], [('pdfj @ functions', 'pdfj @ 0x2'), ('pdfj @ imports', 'pdfj @ 0x1')])

    def test_a_renamed_function_keeps_its_debug_information(self):
        placed = renamed('sum', 'int sum(int n, char **v)', [Step('renamed', 'pdf', 'pdf')], [
            Answer(0, b'/ renamed(int n @ rdi, char **v @ stack - 0x10);\n')], 'sum=func\n')[0]
        self.assertEqual(placed[0].text, b'/ int renamed(int n @ rdi, char **v @ stack - 0x10);\n')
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
        # a mark is a difference with a recorded answer, so it has to be on the right function.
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
        # these only look like one of them.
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
        # a difference counts for the call that made it, and can be recorded.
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
                                  (jsdec, saved.replace('paddr=false', 'paddr=true'), saved.replace('paddr=false', 'paddr=true'))]:
            self.assertEqual(Engines.project(SimpleNamespace(plugins=plugins), Answer(0, text.encode())), left)
        stock, own = (expected('commands', Path('functions.elf'), plugins) for plugins in ([], jsdec))
        self.assertEqual(stock.keys(), own.keys())
        self.assertNotEqual(stock['aaa', 'elJ'][0], own['aaa', 'elJ'][0])


def lines(cells, build='b', sha256='1'):
    names = dict.fromkeys(cell[0] for cell in cells)
    return [json.dumps(dict(name=name, sha256=sha256, build=build)) for name in names] + [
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
        return changes(load(lines(cells))[0], manifest or self.manifest, baseline)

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

    def test_nothing_lost(self):
        self.assertEqual(self.compare(CELLS), ([], []))
        gained = [(*cell[:4], 'equal') if cell[3] == 'icj' else cell for cell in CELLS]
        self.assertEqual(self.compare(gained + [('raw.bin', 'own', 'open', 'te', 'equal')]),
                         ([], ['reports, aa, icj: tiny', 'own, open, te: all']))

    def test_every_loss_shows(self):
        change = lambda at, status: [(*cell[:4], status, *cell[5:]) if i == at else cell for i, cell in enumerate(CELLS)]
        for cells, message in [
                (change(0, 'empty'), 'reports, aa, aflj: no data for tiny'), (change(0, 'unavailable'), 'reports, aa, aflj: no data for tiny'),
                # both the program and the session have to answer.
                (change(3, 'empty'), 'reports, aa, aflj: no data for tiny'), (CELLS[1:], 'reports, aa, aflj: no data for tiny'),
                ([cell for cell in CELLS if cell[1:4] != ('session', 'aa', 'aflj')], 'reports, aa, aflj: no data for all'),
                ([cell for cell in CELLS if cell[1] != 'session'], 'session: no rows for raw.bin tiny'),
                ([cell for cell in CELLS if cell[0] != 'raw.bin'], 'matrix: no rows for raw.bin'),
                (CELLS[:-1] + [(*CELLS[-1][:-2], 2, 2)], 'tiny: 2 functions instead of 3')]:
            with self.subTest(message=message):
                self.assertIn(message, self.compare(cells)[0])
        self.assertEqual(self.compare(change(0, 'different'))[0], [])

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
        # both engines can agree on nothing.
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
            # who looks at it again is written by hand.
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
        written = {*REFUSED, *(name for name, _ in WRITTEN.values()), *(name for name, made in MADE_BY.items() if not made)}
        for reason, entry in REGISTER.items():
            self.assertTrue(reason and not reason.endswith('.'))
            self.assertLessEqual(set(entry['owner'].split(', ')), patches | {'browser', 'release'}, reason)
            self.assertRegex(entry['review'], r'^\d+\.\d+\.\d+$')
            for suite, samples in entry['answers'].items():
                for name, stages in samples.items():
                    # the facts of a compiled sample follow from its source, the names of commands from none. what has an answer for all samples depends on no compiler.
                    shared = {stage: answers.keys() for stage, answers in samples.get('*', {}).items()}
                    self.assertTrue(suite == 'completion' or name == '*' or name in written or stages.keys() <= {'native', 'package'}
                                    or all(answers.keys() <= shared.get(stage, set()) for stage, answers in stages.items()), name)
                    self.assertTrue(all(answers and all(isinstance(text, str) for text in answers.values()) for answers in stages.values()))


if __name__ == '__main__':
    unittest.main()
