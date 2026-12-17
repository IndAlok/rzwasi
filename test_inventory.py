import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from commands import with_plain_names
from compare import REGISTER, Answer
import released
from inventory import (HOST, KNOWN, NETWORK, subject, architecture_records, ask, assertions, assign, classify, compare_previous, comparisons, coverage, declarations,
                       records, totals)
from verify_runtime import TOOLS


def check(status, command='ij', fixture='tiny', stage='open', **more):
    return dict(status=status, command=command, fixture=fixture, stage=stage, suite='session', **more)


def lines(*cells, build='id', sha256='1'):
    names = dict.fromkeys(cell['name'] for cell in cells)
    return [json.dumps(row) for row in [*(dict(name=name, sha256=sha256, build=build, plugins=[]) for name in names), *cells]]


def cell(suite, stage, cmd, status='equal', name='tiny', **more):
    return dict(name=name, suite=suite, stage=stage, cmd=cmd, status=status, **more)


class InventoryTests(unittest.TestCase):
    def test_architecture_catalog(self):
        base = {'Laq': 'a\n', 'Laj': '["a":{"bits":"16 32","features":""}]',
                'Lacj a': '["z","a"]'}
        arch = dict(architecture_records(base))['a']
        self.assertEqual(arch['bits'], [16, 32])
        self.assertEqual(arch['cpus'], ['a', 'z'])
        for bad in [{'Laq': 'a b'}, {'Laq': 'a a'}, {'Lacj a': '[1]'}, {'Laj': '[]'}]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                list(architecture_records({**base, **bad}))

    def test_plain_names_of_output_modes(self):
        row = lambda name, summary: dict(cmd=name, summary=summary, args_str=' [<n>]', description='')
        listed = {name: row(name, summary) for name, summary in [
            ('iIj', 'Show binary info (JSON mode)'), ('iIq', 'Show binary info (quiet mode)'), ('fl', 'List flags'),
            ('flj', 'List flags (JSON mode)'), ('afl=', 'Show ranges'), ('s-', 'Undo a seek')]}
        found = with_plain_names(listed)
        self.assertEqual(found.keys() - listed.keys(), {'iI'})
        self.assertEqual(found['iI'], row('iI', 'Show binary info'))
        reports = {'?*j': json.dumps(listed), 'elJ': '[]', **dict.fromkeys(('Llj', 'LCj', 'Lcj', 'Ldj', 'Lhj', 'Lij', 'Loj', 'Lpj', 'LDj'), '[]'),
                   'Laj': '{"a":{"bits":"8","features":""}}', 'Laq': 'a', 'Lacj a': '[]'}
        self.assertEqual(declarations(reports)['command/iI'], dict(summary='Show binary info', args=' [<n>]', description=''))

    def test_a_list_that_is_no_json_names_the_engine_and_the_command(self):
        lists = {'Laj': b'{"a":{"bits":"8","features":""}}', 'Laq': b'a', '?*j': b'{}'}
        answers = lambda changed: lambda sample, commands: [Answer(0, {**lists, **changed}.get(command, b'[]')) for command in commands]
        self.assertEqual([*ask('the package', answers({}), 'tiny')], ['architecture/a'])
        for command, text in [('elJ', b'ERROR: no such command'), ('Lhj', b'[{"name":'), ('Lacj a', b'gone'), ('?*j', b'')]:
            with self.subTest(command=command), self.assertRaises(ValueError) as raised:
                ask('the package', answers({command: text}), 'tiny')
            self.assertEqual(str(raised.exception), f'the package: {command}, no json: {text.decode()}')
        with self.assertRaisesRegex(ValueError, '^the package stopped at elJ$'):
            ask('the package', lambda sample, commands: answers({})(sample, commands)[:1], 'tiny')

    def test_catalog_match_is_not_enough(self):
        for status, wasm, native, results in [
                ('unverified', {}, {}, []), ('unverified', {}, None, []), ('unverified', {}, {}, ['unavailable']),
                ('unsupported', None, {}, []), ('partial', {'a': 1}, {}, ['equal']),
                ('verified', {}, {}, ['equal', 'unavailable', 'empty']), ('partial', {}, {}, ['empty', 'unavailable']),
                ('partial', {}, {}, ['equal', 'expected']), ('regression', {}, {}, ['equal', 'expected', 'different']),
                ('verified', {}, {}, ['equal'])]:
            with self.subTest(status=status, results=results):
                checks = [check(result, **dict(reason='on purpose') if result == 'expected' else {}) for result in results]
                self.assertEqual(classify('command/ij', wasm, native, checks)[0], status)

    def test_reasons_name_what_was_tested(self):
        forms = [check('equal', cmd, name) for cmd in ('agf', 'agf json', 'agf json @ functions') for name in ('tiny', 'raw.bin')]
        self.assertEqual(classify('command/agf', {}, {}, forms)[1], 'Matches native in 2 of the samples: agf, agf json')
        self.assertEqual(classify('command/aflj', {}, {}, [check('equal'), check('expected', fixture='flow.wasm', reason='Ends elsewhere')])[1],
                         'Differs on purpose. Ends elsewhere (flow.wasm)')
        self.assertEqual(classify('setting/scr.interactive', {'flags': 'readonly'}, {}, [check('equal'), check('expected', reason='Nobody presses a key')])[1],
                         'The declaration differs from native. Differs on purpose. Nobody presses a key (tiny)')
        self.assertEqual(classify('plugin.io/debug', {}, {'license': 'LGPL3'}, []),
                         ('unsupported', 'It attaches to a program that runs, which a browser cannot do'))
        self.assertEqual(classify('setting/asm.arch', {}, {}, [check('equal'), check('equal', stage='changed')])[1],
                         'The first value and a changed one match native')
        self.assertEqual(classify('setting/asm.arch', {}, {}, [check('equal')])[1], 'The first value matches native')
        nz = [check('equal', command='assembler x86.nz 16 little'), check('equal', command='assembler x86.nz 16 big')]
        self.assertEqual(classify('architecture/x86.nz', {}, {}, nz)[1], 'Its instructions are assembled as in native with bits and byte order 16 little, 16 big')
        self.assertEqual(classify('architecture/avr', {}, {}, [check('equal', command='avr 8 little'), check('equal', command='assembler avr 8 little')])[1],
                         'Random bytes are decoded as in native in 1 combinations of bits, byte order and processor: 8 little. '
                         'Its instructions are assembled as in native with bits and byte order 8 little')
        self.assertEqual(classify('architecture/x86.as', {}, {}, [])[0], 'unsupported')
        self.assertEqual(classify('command/R!', {}, {}, []), ('unsupported', NETWORK))
        self.assertEqual(classify('command/dc', {}, {}, [check('unavailable', reason='No process.')]), ('unsupported', 'No process.'))
        for key in ('command/!', 'command/L', 'command/..', 'plugin.debugger/native'):
            self.assertEqual(classify(key, {}, {}, []), ('unsupported', HOST))

    def test_a_command_that_nothing_shows_has_its_reason(self):
        nothing = [check('unavailable', 'flush')]
        self.assertEqual(classify('command/flush', {}, {}, nothing), ('unverified', 'Only empties the output buffer'))
        self.assertEqual(classify('command/fe', {}, {}, nothing)[1], 'No example prints or changes anything in either engine')

    def test_rows_by_item(self):
        rows = [cell('matrix', 'open', 'pd 8'), cell('session', 'aa', 'pd 8'), cell('session', 'open', 'pd 8'),
                cell('adapter', 'open', 'pd 8', 'different'), cell('session', 'aaa', 'pd 8', 'empty'),
                # these are checked against the file, not against the official program.
                cell('known', 'aaa', 'aflj (every function)'),
                cell('settings', 'changed', 'e asm.bits'), cell('completion', 'aa', 'completion of "a"'),
                cell('own', 'open', 'aa; afs', 'expected', command='afs', reason='kept')]
        found = comparisons(lines(*rows), {'tiny': '1'}, 'id')
        self.assertEqual(found['command/pd'], [
            dict(fixture='tiny', command='pd 8', suite='matrix, session', stage='open, aa', status='equal'),
            dict(fixture='tiny', command='pd 8', suite='session', stage='aaa', status='empty')])
        self.assertEqual(found.keys(), {'command/pd', 'command/afs', 'setting/asm.bits', 'abi/rzweb_autocomplete'})
        self.assertEqual(found['command/afs'][0]['reason'], 'kept')
        for bad in [lines(*rows, build='other'), lines(*rows, sha256='2')]:
            with self.assertRaises(ValueError):
                comparisons(bad, {'tiny': '1'}, 'id')

    def test_a_file_speaks_for_its_reader(self):
        found = comparisons(lines(cell('program', 'open', 'iIj', name='answer.luac'), cell('opened', 'open', 'iIj', name='answer.luac'),
                                  cell('known', 'open', 'the reader', name='answer.luac')), {'answer.luac': '1'}, 'id')
        self.assertEqual(list(found), ['plugin.binary/luac'])
        self.assertEqual(classify('plugin.binary/luac', {}, {}, found['plugin.binary/luac']),
                         ('verified', 'Opens answer.luac and says the same as native: iIj'))

    def test_a_question_speaks_for_its_plugin(self):
        self.assertEqual(subject('plugins', 'hash md5 of the file', {}), 'plugin.hash/md5')
        self.assertEqual(subject('plugins', 'demangler c++ long names', {}), 'plugin.demangler/c++')
        self.assertEqual(subject('plugins', 'parser x86.pseudo 32 little', {}), 'plugin.parser/x86.pseudo')

    def test_a_linked_plugin_speaks_for_its_commands(self):
        found = comparisons(lines(cell('plugins', 'open', 'core rz-svd svd registers', name='random.bin'),
                                  cell('plugins', 'open', 'core jsdec pddA', name='functions.elf'),
                                  cell('plugins', 'changed', 'core jsdec jsdec.asm', name='functions.elf'),
                                  cell('plugins', 'open', 'processor zpu 32 little', name='random.bin'),
                                  cell('plugins', 'open', 'binary mc7 a block', name='random.bin')),
                            {'random.bin': '1', 'functions.elf': '1'}, 'id')
        self.assertEqual(found.keys(), {'plugin.core/rz-svd', 'command/svd', 'plugin.core/jsdec', 'command/pddA', 'setting/jsdec.asm',
                                        'architecture/zpu', 'plugin.binary/mc7'})
        says = {key: classify(key, {}, {}, checks) for key, checks in found.items()}
        self.assertEqual({status for status, _ in says.values()}, {'verified'})
        self.assertEqual(says['setting/jsdec.asm'][1], 'The first value and a changed one match native')
        self.assertEqual(says['plugin.binary/mc7'][1], 'Matches native in 1 of the samples: binary mc7 a block')

    def test_each_item_has_an_owner(self):
        reason, entry = next(item for item in REGISTER.items() if item[1]['owner'] == 'signatures')
        rows = {'a': dict(status='verified'), 'b': dict(status='unverified'), 'c': dict(status='unsupported'),
                'd': dict(status='partial', checks=[check('equal'), check('different', reason=reason)])}
        assign(rows)
        later = max((each['review'] for each in REGISTER.values()), key=lambda text: [*map(int, text.split('.'))])
        self.assertEqual([(row['owner'], row.get('review')) for row in rows.values()],
                         [('rzwasi', None), ('rzwasi', later), ('browser', later), ('signatures', entry['review'])])

    def test_items_use_known_outcomes(self):
        proofs = {'command/a': [check('equal'), check('unavailable'), check('empty')], 'command/b': [check('empty')],
                  'command/c': [check('equal'), check('expected', reason='on purpose')]}
        names = dict.fromkeys(proofs, {})
        rows = records(names, names, proofs, {'databases': ['types/x']}, 'id', [])
        self.assertEqual([check['status'] for check in rows['command/a']['checks']], ['equal'])
        self.assertEqual([check['status'] for check in rows['command/b']['checks']], ['unavailable'])
        self.assertEqual([check['status'] for check in rows['command/c']['checks']], ['equal', 'different'])
        self.assertEqual((rows['command/c']['status'], rows['command/c']['deliberate']), ('partial', True))
        self.assertEqual(rows['data/types/x']['status'], 'verified')
        self.assertEqual(totals(rows)['data'], dict(verified=1))
        self.assertEqual(totals(rows)['command'], dict(verified=1, partial=2))

    def test_previous_regression_remains_until_verified(self):
        previous = {'schema': 1, 'variant': 'stock', 'build': 'A', 'items': {
            'command/ij': dict(status='verified', family='command.i', interface='session', checks=[{}])}}
        with self.assertRaises(ValueError):
            compare_previous(previous, 'full', {})
        absent = {}
        self.assertEqual(compare_previous(previous, 'stock', absent), {'command/ij': 'removed'})
        self.assertNotIn('checks', absent['command/ij'])
        self.assertEqual(absent['command/ij']['status'], 'regression')
        next_build = dict(previous, build='B', items=absent)
        rows = {'command/ij': dict(status='unverified', reason='', family='command.i', interface='session')}
        compare_previous(next_build, 'stock', rows)
        self.assertEqual(rows['command/ij']['lastPassingBuild'], 'A')
        self.assertEqual(coverage(rows)['session/command.i']['regression'], 1)
        for now in (dict(status='verified'), dict(status='partial', deliberate=True)):
            recovered = {'command/ij': dict(now, family='command.i', interface='session')}
            compare_previous(next_build, 'stock', recovered)
            self.assertEqual(recovered['command/ij']['status'], now['status'])

    def test_a_loss_needs_its_reason(self):
        row = lambda key, status, **more: {key: dict(family='command.i', interface='session', status=status, reason='', **more)}
        old = {**row('command/ij', 'partial'), **row('command/il', 'unverified'), **row('command/iq', 'verified')}
        previous = dict(schema=1, variant='stock', build='A', items=old)
        now = lambda: {**row('command/ij', 'unverified', present=True), **row('command/iq', 'verified', present=True), **row('command/new', 'unverified', present=True)}
        rows = now()
        changes = compare_previous(previous, 'stock', rows, {})
        self.assertEqual(changes, {'command/ij': 'partial -> unverified', 'command/il': 'removed', 'command/new': 'added'})
        self.assertEqual([key for key in rows if rows[key]['status'] == 'regression'], ['command/ij', 'command/il'])
        rows, known = now(), {'command/ij': 'It prints nothing now', 'command/il': 'It has another name'}
        self.assertEqual(compare_previous(previous, 'stock', rows, known)['command/il'], 'removed, It has another name')
        self.assertEqual((rows['command/ij']['status'], rows['command/ij']['reason']), ('unverified', 'It prints nothing now'))
        self.assertEqual((rows['command/il']['status'], rows['command/il']['present']), ('unsupported', False))
        with self.assertRaisesRegex(ValueError, 'command/iq'):
            compare_previous(previous, 'stock', now(), {**known, 'command/iq': 'nothing'})
        compare_previous(previous, 'stock', now(), {**known, 'setting/jsdec': 'nothing'})
        # an inventory of this line has the reason already.
        later = dict(previous, build='B', items=rows)
        self.assertEqual(compare_previous(later, 'stock', now(), known), {'command/il': 'removed'})
        with self.assertRaisesRegex(ValueError, 'command/iq'):
            compare_previous(later, 'stock', now(), {**known, 'command/iq': 'nothing'})

    def test_a_release_is_kept_in_short(self):
        declared = dict(summary='a')
        rows = {'command/ij': dict(family='command.i', interface='session', status='verified', present=True, declaration=declared),
                'data/types/x': dict(family='data.types', interface='distribution', status='verified'),
                'tool/rz-ax': dict(family='tools', interface='cli', status='unsupported'),
                'plugin.io/gone': dict(family='plugin.io', interface='session', status='unsupported', present=False)}
        inventory = dict(schema=1, version='1', source='s', variant='stock', build='A', items=rows)
        with TemporaryDirectory() as folder:
            path = Path(folder, 'released.json')
            path.write_text(json.dumps(dict(stock=released.keep(inventory))))
            before = released.load(path, 'stock')
            with self.assertRaisesRegex(ValueError, 'full'):
                released.load(path, 'full')
        self.assertEqual((before['variant'], before['build'], list(before['items'])), ('stock', 'A', ['command/ij', 'data/types/x', 'tool/rz-ax']))
        for key, row in before['items'].items():
            self.assertEqual((row['family'], row['interface'], row['status']), tuple(rows[key][name] for name in ('family', 'interface', 'status')))
        del rows['plugin.io/gone']
        self.assertEqual(compare_previous(before, 'stock', dict(rows), {}), {})
        changed = {**rows, 'command/ij': dict(rows['command/ij'], declaration=dict(summary='b'))}
        self.assertEqual(compare_previous(before, 'stock', changed, {}), {'command/ij': 'declaration changed'})
        with self.assertRaisesRegex(ValueError, 'command/ij'):
            released.keep(dict(inventory, items={'command/ij': dict(rows['command/ij'], status='regression')}))

    def test_named_losses_are_in_the_last_release(self):
        kept = json.loads(released.FILE.read_text())
        self.assertEqual(sorted(KNOWN.keys() - set().union(*(kept[variant]['items'] for variant in kept))), [])

    def test_evidence_requires_same_build_fixture_and_coverage(self):
        with TemporaryDirectory() as name:
            directory = Path(name)
            funcs = ['rzweb_save_project', 'rzweb_apply_project', 'rzweb_load_project']
            common = dict(build='id', tiny='1')
            smoke = dict(common, suite='smoke', variant='stock', checks=dict.fromkeys(funcs, 'saved'))
            runs = [dict(args=['-a', 'x'], covers='one case', sha256='2'), dict(args=['y'], covers='another', sha256='3')]
            tools = dict(common, suite='tools', checks=dict.fromkeys(TOOLS, runs))

            def run(smoke_report=smoke, tools_report=tools, variant='stock'):
                (directory / 'smoke.json').write_text(json.dumps(smoke_report))
                (directory / 'tools.json').write_text(json.dumps(tools_report))
                return assertions(directory, {'tiny': '1'}, 'id', funcs, variant)

            rows = records({}, {}, run(), {'databases': []}, 'id', funcs)
            self.assertEqual((rows['project/rzdb']['status'], rows['project/rzdb']['reason']), ('verified', 'saved'))
            self.assertEqual(coverage(rows)['cli/tools']['verified'], 7)
            programs = 'rizin rz-ar rz-asm rz-ax rz-bin rz-diff rz-find rz-gg rz-hash rz-run rz-sign rz-test'.split()
            self.assertEqual(sorted(row for row in rows if row.startswith('tool/')), ['tool/' + program for program in programs])
            self.assertEqual(rows['tool/rz-run']['status'], 'unsupported')
            self.assertEqual(rows['tool/rz-ax']['reason'], 'one case, another')
            self.assertEqual(rows['tool/rz-ax']['checks'][0]['command'], 'rz-ax -a x')
            damaged = run()
            damaged['command/Ps'] = [dict(check('different', 'Ps'), suite='edits')]
            self.assertEqual(records({}, {}, damaged, {'databases': []}, 'id', funcs)['project/rzdb']['status'], 'regression')
            for bad in [dict(build='id2'), dict(tiny='old'), dict(variant='full'),
                        dict(suite='tools'), dict(checks={}), dict(checks=dict.fromkeys(funcs, ''))]:
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    run(dict(smoke, **bad))
            for bad in [dict(build='id2'), dict(checks=dict.fromkeys(TOOLS, [])), dict(checks={'rz-ax': runs})]:
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    run(tools_report=dict(tools, **bad))
            self.assertIn('command/pddj', run(dict(smoke, variant='full'), variant='full'))


if __name__ == '__main__':
    unittest.main()
