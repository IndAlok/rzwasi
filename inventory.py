"""list the commands, settings, plug-ins, tools and files of a package with the evidence that they act like the pinned
native release.
"""
import argparse
from collections import Counter, defaultdict
from contextlib import redirect_stdout
import json
from pathlib import Path
import re
import sys

from commands import SKIPPED, with_plain_names
from compare import REGISTER, Engines, architecture_records, digest
from kinds import READERS
from matrix import load, number
from plugins import OUTSIDE
import released
from scenes import silent
from verify_runtime import TOOLS, verify

PLUGINS = {'Llj': 'language', 'LCj': 'crypto', 'Lcj': 'core', 'Ldj': 'debugger', 'Lhj': 'hash',
           'Lij': 'binary', 'Loj': 'io', 'Lpj': 'parser', 'LDj': 'demangler'}
LISTS = ['?*j', 'elJ', 'Laj', 'Laq', *PLUGINS]
STATUSES = ('verified', 'partial', 'unverified', 'unsupported', 'regression')
HOST = 'Host programs and native plug-ins cannot run in this build'
PROGRAMS = re.compile(r'!!?|#!|\.[.-]|L-?|agw|ee|pkill|toe|which|ye')
NETWORK = 'There are no network connections in this build'
CONNECTIONS = re.compile(r'R.*|idpdj?|wfs')


def declarations(reports):
    items = {}

    def add(kind, name, data):
        if not isinstance(name, str) or not name:
            raise ValueError('Missing identifier in ' + kind)
        key = kind + '/' + name
        if key in items:
            raise ValueError('Duplicate inventory key ' + key)
        items[key] = data

    for name, row in with_plain_names(json.loads(reports['?*j'])).items():
        if name != row['cmd']:
            raise ValueError('Mismatched command name')
        add('command', name, dict(summary=row['summary'], args=row['args_str'], description=row['description']))
    for entry in json.loads(reports['elJ']):
        # values can name this machine, so only the kind of each setting is listed.
        add('setting', entry['name'], dict(flags=entry['flags'], options=sorted(entry['options'])))
    for report, family in PLUGINS.items():
        for entry in json.loads(reports[report]):
            name = entry.get('name') or entry.get('language')
            add('plugin.' + family, name, {key: entry[key] for key in ('license', 'version', 'bits', 'arch')
                                          if key in entry})
    for name, info in architecture_records(reports):
        add('architecture', name, info)
    return items


def ask(query):
    """the lists of one engine. query runs commands and returns their answers."""
    texts = lambda commands: dict(zip(commands, (answer.text.decode() for answer in query(commands)), strict=True))
    reports = texts(LISTS)
    return declarations({**reports, **texts(['Lacj ' + name for name in reports['Laq'].split()])})


def subject(suite, cmd, row, sample=None):
    """the inventory key that a compared report speaks for."""
    if suite == 'settings':
        return 'setting/' + cmd[2:]
    if suite == 'completion':
        return 'abi/rzweb_autocomplete'
    if suite == 'targets':
        return 'architecture/' + cmd.split()[0]
    if suite == 'plugins' and cmd.startswith(('assembler ', 'processor ')):
        return 'architecture/' + cmd.split()[1]
    if suite == 'plugins':
        return 'plugin.' + '/'.join(cmd.split()[:2])
    if suite in ('program', 'opened'):
        return 'plugin.binary/' + READERS[sample]
    return 'command/' + row.get('command', cmd.split()[0])


def subjects(suite, cmd, row, sample):
    """a plug-in of the core also speaks for its command or setting, the third word."""
    more = cmd.split()[2] if suite == 'plugins' and cmd.startswith('core ') else None
    return [subject(suite, cmd, row, sample)] + ([('setting/' if '.' in more else 'command/') + more] if more else [])


def comparisons(lines, fixtures, build):
    """the rows of compare.py and commands.py by inventory key, a report on one sample with all of its suites and stages."""
    rows, samples = load(lines, fixtures)
    if any(head['build'] != build for head in samples.values()):
        raise ValueError('Rows of another build')
    merged = {}
    for (suite, stage, cmd), cells in rows.items():
        # the adapter says nothing about the package, and the bytes of a file say nothing about the official program.
        if suite in ('adapter', 'known'):
            continue
        for name, row in cells.items():
            for key in subjects(suite, cmd, row, name):
                check = merged.setdefault((key, cmd, name, row['status'], row.get('reason')), ({}, {}))
                check[0][suite] = check[1][stage] = None
    proofs = defaultdict(list)
    for (key, cmd, name, status, reason), (suites, stages) in merged.items():
        proofs[key].append(dict(fixture=name, command=cmd, suite=', '.join(suites), stage=', '.join(stages), status=status,
                                **dict(reason=reason) if reason else {}))
    return proofs


def assertions(directory, fixtures, build, functions, variant):
    """what smoke.cjs and test-tools.cjs checked."""
    proofs = defaultdict(list)
    smoke, tools = (json.loads((directory / f'{suite}.json').read_bytes()) for suite in ('smoke', 'tools'))
    for suite, report, names in [('smoke', smoke, functions), ('tools', tools, TOOLS)]:
        if report['suite'] != suite or report['build'] != build or report['tiny'] != fixtures['tiny']:
            raise ValueError(f'The {suite} evidence belongs to another suite, build or sample')
        if report['checks'].keys() != set(names) or not all(report['checks'].values()):
            raise ValueError(f'Incomplete {suite} evidence')
    if smoke['variant'] != variant:
        raise ValueError('The smoke evidence belongs to another variant')
    for name, assertion in smoke['checks'].items():
        proofs['abi/' + name].append(dict(suite='smoke', fixture='tiny', assertion=assertion, status='equal'))
    for name, runs in tools['checks'].items():
        proofs['tool/' + name] = [dict(suite='tools', fixture='tiny', command=' '.join([name, *run['args']]), assertion=run['covers'],
                                       status='equal') for run in runs]
    if variant == 'full':
        proofs['command/pddj'].append(dict(suite='smoke', fixture='tiny', command='pddj @ main', status='equal',
                                           assertion='The line records match native jsdec before and after restoring a project'))
    return proofs


def listed(words, limit=8):
    words = list(dict.fromkeys(words))
    return ', '.join(words[:limit]) + (f' and {len(words) - limit} more' if len(words) > limit else '')


def classify(key, wasm, native, checks):
    kind, name = key.split('/', 1)
    by = defaultdict(list)
    for check in checks:
        by[check['status']].append(check)
    if by['different']:
        return 'regression', 'Native and browser results differ: ' + listed(check['command'] for check in by['different'])
    if wasm is None:
        return 'unsupported', 'Absent from the compiled browser profile'
    if kind in ('plugin.debugger', 'plugin.language') or kind == 'command' and PROGRAMS.fullmatch(name):
        return 'unsupported', HOST
    if kind == 'command' and CONNECTIONS.fullmatch(name):
        return 'unsupported', NETWORK
    if (kind, name) == ('plugin.io', 'debug'):
        return 'unsupported', 'It attaches to a program that runs, which a browser cannot do'
    if kind == 'architecture' and name in OUTSIDE:
        return 'unsupported', 'It starts an assembler of the computer, which a browser cannot do'
    if refusal := next((check['reason'] for check in by['unavailable'] if 'reason' in check), None):
        return 'unsupported', refusal
    if native is None:
        return 'unverified', 'No corresponding declaration in the native reference'
    differs = ['The declaration differs from native'] if native != wasm else []
    if by['expected']:
        reasons = defaultdict(list)
        for check in by['expected']:
            reasons[check['reason']].append(check['fixture'])
        return 'partial', '. '.join([*differs, 'Differs on purpose'] + [f'{reason} ({listed(names)})' for reason, names in reasons.items()])
    if differs:
        return 'partial', differs[0]
    if by['equal'] and kind == 'setting':
        changed = any('changed' in check['stage'] for check in by['equal'])
        return 'verified', 'The first value' + (' and a changed one match' if changed else ' matches') + ' native'
    if by['equal'] and kind == 'architecture':
        written, read = ([check['command'].split(name + ' ', 1)[1] for check in by['equal'] if check['command'].startswith('assembler ') is side]
                         for side in (True, False))
        said = [f'Random bytes are decoded as in native in {len(read)} combinations of bits, byte order and processor: {listed(read)}'] if read else []
        said += [f'Its instructions are assembled as in native with bits and byte order {listed(written)}'] if written else []
        return 'verified', '. '.join(said)
    if by['equal'] and kind == 'plugin.binary' and by['equal'][0]['suite'] != 'plugins':
        return 'verified', f"Opens {listed(check['fixture'] for check in by['equal'])} and says the same as native: {listed(check['command'] for check in by['equal'])}"
    if by['equal']:
        forms = listed(re.sub(' @ .*', '', check['command']) for check in by['equal'])
        return 'verified', f"Matches native in {len({check['fixture'] for check in by['equal']})} of the samples: {forms}"
    if by['empty']:
        return 'partial', 'Native has no rows for it in any sample either'
    if kind == 'command' and (reason := silent(name)):
        return 'unverified', reason
    if by['unavailable']:
        return 'unverified', 'No example prints or changes anything in either engine'
    if kind == 'command' and (skipped := next((why for why, pattern in SKIPPED.items() if re.match(pattern, name)), None)):
        return 'unverified', 'Not compared: ' + skipped
    return 'unverified', 'Matching declarations alone do not test behavior'


# the other programs of the native release, and why they are not in the package.
NOT_PACKAGED = {
    'rz-ar': 'Not packaged. The page and the MCP server open the members of archives themselves.',
    'rz-gg': 'Not packaged. It writes small programs for injection, which is outside of this port.',
    'rz-run': 'Not packaged. It starts programs of the computer, which a browser cannot do.',
    'rz-sign': 'Not packaged. The commands Fc, Fd and Fs of a session create, show and apply signatures.',
    'rz-test': 'Not packaged. It runs the tests of the rizin sources.',
}


def records(wasm, native, proofs, manifest, build, functions):
    rows = {}
    # these two plug-ins are nothing but their commands.
    for name in ('dex', 'java'):
        proofs['plugin.core/' + name] = [check for key in wasm if key.startswith('command/' + name) for check in proofs.get(key, [])
                                         if check['status'] != 'unavailable']
    for key in sorted(wasm.keys() | native.keys()):
        checks = proofs.get(key, [])
        status, reason = classify(key, wasm.get(key), native.get(key), checks)
        kind, name = key.split('/', 1)
        family, interface = released.place(key)
        row = dict(family=family, interface=interface, status=status, reason=reason,
                   present=key in wasm, reference=key in native)
        if status == 'verified':
            row.update(lastPassingBuild=build, checks=[check for check in checks if check['status'] == 'equal'])
        elif checks:
            # readers of this file know three outcomes. an expected difference is a difference, and an empty one no answer.
            outcome = dict(expected='different', empty='unavailable')
            row['checks'] = [dict(check, status=outcome.get(check['status'], check['status'])) for check in checks]
        if any(check['status'] == 'expected' for check in checks):
            row['deliberate'] = True
        if key in wasm:
            row['declaration'] = wasm[key]
        if native.get(key) != wasm.get(key):
            row['nativeDeclaration'] = native.get(key)
        rows[key] = row
    for path in manifest['databases']:
        family, interface = released.place('data/' + path)
        rows['data/' + path] = dict(family=family, interface=interface, status='verified',
                                    reason='Installed bytes match the native data tree', lastPassingBuild=build)
    # both ways to open a project, and the projects saved after an analysis, edits and examples.
    proofs['project/rzdb'] = [check for name in ('abi/rzweb_save_project', 'abi/rzweb_load_project', 'abi/rzweb_apply_project', 'command/Ps')
                              for check in proofs.get(name, [])]
    for prefix, family, interface, names in [('tool/', 'tools', 'cli', TOOLS), ('abi/', 'abi', 'session', functions),
                                             ('project/', 'project', 'session', ['rzdb'])]:
        for name in names:
            checks = proofs.get(prefix + name, [])
            wrong = [check for check in checks if check['status'] == 'different']
            passed = [check for check in checks if check['status'] == 'equal']
            row = dict(family=family, interface=interface, status='unverified', reason='Installed. Behavior requires a separate assertion.')
            if wrong:
                row.update(status='regression', reason='Native and browser results differ', checks=wrong)
            elif passed:
                row.update(status='verified', lastPassingBuild=build, checks=passed,
                           reason=listed(check['assertion'] for check in passed if 'assertion' in check))
            rows[prefix + name] = row
    for name, reason in NOT_PACKAGED.items():
        rows['tool/' + name] = dict(family='tools', interface='cli', status='unsupported', reason=reason)
    return rows


def assign(rows):
    """who looks after each item, and the Rizin version at which one that is not verified has to be looked at again."""
    # what has no entry is looked at with the entries that come up last.
    last = max((entry['review'] for entry in REGISTER.values()), key=number)
    for row in rows.values():
        entries = [REGISTER[reason] for reason in dict.fromkeys(check['reason'] for check in row.get('checks', []) if check.get('reason') in REGISTER)]
        row['owner'] = ', '.join(dict.fromkeys(entry['owner'] for entry in entries)) or ('browser' if row['status'] == 'unsupported' else 'rzwasi')
        if row['status'] != 'verified':
            row['review'] = min((entry['review'] for entry in entries), key=number, default=last)


def differences(previous, rows):
    changes = {}
    for key in sorted(rows.keys() | previous.keys()):
        before, after = previous.get(key), rows.get(key)
        if before is None:
            changes[key] = 'added'
        elif after is None:
            changes[key] = 'removed'
        elif before['status'] != after['status']:
            changes[key] = before['status'] + ' -> ' + after['status']
        elif released.stamp(before) != released.stamp(after):
            changes[key] = 'declaration changed'
    return changes


# items that are less than in the last release, each with its reason in expected.json.
KNOWN = {key: reason for reason, entry in REGISTER.items() for key in entry.get('items', ())}
# what an item is worth. one that was never compared has nothing to lose but itself.
WORTH = dict(verified=2, regression=2, partial=1)


def compare_previous(before, variant, rows, known=KNOWN):
    """what changed since an earlier inventory. an item that got worse is a regression until expected.json names it."""
    if before['variant'] != variant or before['schema'] != 1:
        raise ValueError('Choose an inventory from the same profile and schema')
    changes, needed = differences(before['items'], rows), set()
    for key, old in before['items'].items():
        now = rows.get(key, {})
        gone = old.get('present', True) and not now.get('present', bool(now))
        if not gone and WORTH.get(old['status'], 0) <= WORTH.get(now.get('status'), 0) or now.get('deliberate'):
            continue
        row = rows.setdefault(key, dict(family=old['family'], interface=old['interface'], present=False, status='unsupported'))
        if key in known:
            needed.add(key)
            row.update(reason=known[key] + ('. ' + now['reason'] if now.get('reason') else ''), deliberate=True)
            changes[key] += ', ' + known[key]
            continue
        # a regression stays open across releases until the original check passes.
        row.update(status='regression', reason=('No longer in the package. ' if gone else 'Previously ' + old['status'] + ' coverage lost. ') + now.get('reason', ''),
                   lastPassingBuild=old.get('lastPassingBuild', before['build']))
    # a name of the other variant is not in this one.
    if unused := sorted(known.keys() & before['items'].keys() - needed):
        raise ValueError('expected.json names items that did not get worse: ' + ', '.join(unused))
    return changes


def coverage(rows):
    counts = defaultdict(Counter)
    for row in rows.values():
        counts[row['interface'] + '/' + row['family']][row['status']] += 1
    return {name: {**{status: c[status] for status in STATUSES}, 'applicable': c.total() - c['unsupported']}
            for name, c in sorted(counts.items())}


def collect(directory, native, folder, reports, previous=None):
    engines = Engines(native, directory)
    manifest, build = engines.manifest, engines.build
    # what is printed here is the difference to the last release.
    with redirect_stdout(sys.stderr):
        verify(lambda name: (directory / name).read_bytes(), native.parent.parent / 'share/rizin')
    fixtures = {f.name: digest(f.read_bytes()) for f in sorted(folder.iterdir()) if f.is_file()}
    functions = manifest['sessionAbi']['functions']
    sample = folder / 'tiny'
    native_items = ask(lambda commands: engines.official(sample, commands))
    if engines.plugins:
        # only the driver has the plugins as well.
        native_items = {**ask(lambda commands: engines.adapter(sample, commands)), **native_items}
    wasm = ask(lambda commands: engines.browser(sample, commands))
    engines.close()
    proofs = assertions(reports, fixtures, build, functions, manifest['variant'])
    read = lambda *names: [line for name in names for line in (reports / f'{name}.jsonl').read_text().splitlines()]
    found = [comparisons(read('matrix', 'commands'), fixtures, build)]
    # the file for each reader is a sample of its own, and not every run opens them.
    if (reports / 'kinds.jsonl').exists():
        opened = read('kinds')
        fixtures = {**{row['name']: row['sha256'] for row in map(json.loads, opened) if 'build' in row}, **fixtures}
        found.append(comparisons(opened, fixtures, build))
    for key, checks in (item for proof in found for item in proof.items()):
        proofs[key] += checks
    rows = records(wasm, native_items, proofs, manifest, build, functions)
    changes = {}
    since = None
    if previous:
        before = released.load(previous, manifest['variant'])
        since = {name: before[name] for name in ('version', 'source', 'build')}
        changes = compare_previous(before, manifest['variant'], rows)
    assign(rows)
    return dict(schema=1, version=manifest['version'], source=manifest['source'], variant=manifest['variant'],
                build=build, owner='rzwasi', prerequisites='Pinned native release, generated fixtures and session driver',
                fixtures=fixtures, coverage=coverage(rows), previous=since, changes=changes, items=rows)


def totals(items):
    """how many items of each kind have which status. settings and data files are easy to verify, so they stand apart."""
    counts = defaultdict(Counter)
    for key, row in items.items():
        counts[key.split('/')[0].split('.')[0]][row['status']] += 1
    return counts


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('rizin', type=Path)
    parser.add_argument('dist', type=Path)
    parser.add_argument('fixtures', type=Path)
    parser.add_argument('reports', type=Path, help='the folder with matrix.jsonl, commands.jsonl, smoke.json and tools.json')
    parser.add_argument('output', type=Path)
    parser.add_argument('--previous', type=Path, default=released.FILE, help='an earlier inventory or released.json. fail if an item got worse and expected.json does not say why')
    args = parser.parse_args()
    result = collect(args.dist.resolve(), args.rizin.resolve(), args.fixtures.resolve(), args.reports, args.previous)
    args.output.write_text(json.dumps(result, sort_keys=True, separators=(',', ':')) + '\n')
    for key, change in result['changes'].items():
        print(f'{key}: {change}')
    if due := [key for key, row in result['items'].items() if number(row.get('review', '99')) <= number(result['version'])]:
        print('due for review:', listed(due))
    for kind, counts in totals(result['items']).items():
        print(f'{kind}:', ', '.join(f'{counts[status]} {status}' for status in STATUSES if counts[status]))
    sys.exit(int(any(row['status'] == 'regression' for row in result['items'].values())))
