"""summarize the json lines of compare.py and commands.py, and compare them with what baseline.json has.

a report counts as answered when it holds data. the check fails when one that was answered is missing or empty now,
even if both engines agree on that.
"""
import argparse
from collections import Counter, defaultdict
import csv
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
STATUSES = ('equal', 'expected', 'empty', 'unavailable', 'different')
ANSWERED = ('equal', 'expected', 'different')
ENGINES = ('matrix', 'session', 'adapter')
EVERY = ('afij @ functions', 'afbj @ functions', 'agf json @ functions', 'pdf @ functions', 'pdfj @ functions')
PLUGINS = re.compile(r'(core (jsdec|rz-svd|yara)|processor (ghidra|jaguar-gpu|kvx|mc7|zpu|\w+\.ks)|binary mc7) ')


def document(path):
    try:
        return json.loads(path.read_bytes())
    except ValueError as error:
        raise ValueError(f'{path} is no json: {error}') from None


def read_rows(paths, digests=None):
    def lines():
        for path in paths:
            for number, line in enumerate(path.read_text().splitlines(), 1):
                yield line, f'{path}, line {number}'
    return load(lines(), digests)


def load(lines, digests=None):
    """rows by (suite, stage, command) and sample, and the head line of each sample."""
    rows, samples = defaultdict(dict), {}
    for number, line in enumerate(lines, 1):
        line, place = line if isinstance(line, tuple) else (line, f'line {number}')
        try:
            row = json.loads(line)
        except ValueError:
            raise ValueError(f'{place} is no json: {line[:160]}') from None
        if not isinstance(row, dict) or not {'name', *(('sha256', 'plugins') if 'build' in row else ('suite', 'stage', 'cmd', 'status'))} <= row.keys():
            raise ValueError(f'{place} is no row of compare.py or commands.py: {line[:160]}')
        if 'build' in row:
            head = samples.setdefault(row['name'], row)
            if any(head[key] != row[key] for key in ('sha256', 'build', 'plugins')):
                raise ValueError('Rows of different files or builds: ' + row['name'])
            continue
        cells = rows[row['suite'], row['stage'], row['cmd']]
        if row['status'] not in STATUSES or row['name'] in cells or row['name'] not in samples:
            raise ValueError(f'Invalid or duplicate row {row}')
        cells[row['name']] = row
    if not rows:
        raise ValueError('Empty comparison')
    if digests is not None and (other := [name for name, head in samples.items() if head['sha256'] != digests.get(name)]):
        raise ValueError('Rows of other files: ' + ' '.join(other))
    return dict(rows), samples


def count(rows):
    totals = defaultdict(Counter)
    for (suite, *_), cells in rows.items():
        totals[suite].update(row['status'] for row in cells.values())
    return totals


def write_tables(rows, samples, folder):
    """one table for each suite, with a line for each sample and stage and a column for each report. the one of targets has a line
    for each combination that was decoded."""
    for suite in {key[0] for key in rows} - {'targets'}:
        columns = dict.fromkeys(cmd for name, _, cmd in rows if name == suite)
        lines = defaultdict(dict)
        for (name, stage, cmd), cells in rows.items():
            if name == suite:
                for sample, row in cells.items():
                    lines[sample, stage][cmd] = row['status']
        with open(folder / f'{suite}.csv', 'w', newline='') as output:
            writer = csv.writer(output, lineterminator='\n')
            writer.writerow(['name', 'sha256', 'stage', *columns])
            for (sample, stage), line in lines.items():
                writer.writerow([sample, samples[sample]['sha256'], stage, *(line.get(cmd, '') for cmd in columns)])
    if targets := [(cmd, row['status']) for (suite, _, cmd), cells in rows.items() if suite == 'targets' for row in cells.values()]:
        with open(folder / 'targets.csv', 'w', newline='') as output:
            writer = csv.writer(output, lineterminator='\n')
            writer.writerow(['architecture', 'bits', 'byte order', 'processor', 'status'])
            writer.writerows([*(cmd.split(' ', 3) + [''])[:4], status] for cmd, status in targets)


def answered(rows):
    """the samples that a report has data for. the three engines of a report run the same schedule, so it needs all of them."""
    found = {}
    for suite, stage, cmd in rows:
        # a command that the browser refuses for a known reason has to stay refused.
        names = [{name for name, row in rows.get((engine, stage, cmd), {}).items() if row['status'] in ANSWERED or 'reason' in row}
                 for engine in (ENGINES if suite in ENGINES else [suite])]
        found['reports' if suite in ENGINES else suite, stage, cmd] = set.intersection(*names)
    return found


def scopes(rows):
    samples = defaultdict(set)
    for (suite, *_), cells in rows.items():
        samples[suite] |= cells.keys()
    return samples


def describe(names, everything):
    rest = everything - names
    if not rest:
        return 'all'
    return ' '.join(sorted(names)) if len(names) <= len(rest) else 'all but ' + ' '.join(sorted(rest))


def resolve(text, everything):
    return everything - set(text.split()[2:]) if text.startswith('all') else set(text.split())


def summary(rows, manifest):
    samples = scopes(rows)
    answers = defaultdict(lambda: defaultdict(dict))
    for (suite, stage, cmd), names in answered(rows).items():
        if names:
            answers[suite][stage][cmd] = describe(names, samples['matrix' if suite == 'reports' else suite])
    functions = {name: row['functions'] for name, row in rows.get(('matrix', 'aaaa', 'pdfj @ functions'), {}).items()}
    fixtures = {f['name']: dict(sha256=f['sha256'], madeBy=f['madeBy'], functions=functions.get(f['name'], 0)) for f in manifest['fixtures']}
    return dict(tools=manifest['tools'], fixtures=fixtures, samples={suite: ' '.join(sorted(names)) for suite, names in samples.items()},
                answers=answers)


def changes(rows, manifest, baseline, plugins):
    """the baseline is from a package with every plugin."""
    lost, gained = [], []
    now, samples = answered(rows), scopes(rows)
    scope = lambda suite: set(baseline['samples'].get('matrix' if suite == 'reports' else suite, '').split())
    before = {(suite, stage, cmd): resolve(text, scope(suite)) for suite, stages in baseline['answers'].items()
              for stage, reports in stages.items() for cmd, text in reports.items()}
    needed = {suite: set(text.split()) for suite, text in baseline['samples'].items()}
    if not plugins:
        before = {key: names for key, names in before.items() if key[0] != 'plugins' or not PLUGINS.match(key[2])}
        needed['plugins'] = set().union(*(names for key, names in before.items() if key[0] == 'plugins'))
    for suite, names in needed.items():
        if gone := names - samples.get(suite, set()):
            lost.append(f'{suite}: no rows for {" ".join(sorted(gone))}')
    for key in [*before, *(key for key in now if key not in before)]:
        old, new = before.get(key, set()), now.get(key, set())
        if old - new:
            lost.append(f'{", ".join(key)}: no data for {describe(old - new, scope(key[0]))}')
        if new - old:
            gained.append(f'{", ".join(key)}: {describe(new - old, scope(key[0]) | new)}')
    found = summary(rows, manifest)
    for name, old in baseline['fixtures'].items():
        new = found['fixtures'].get(name)
        if new is None:
            lost.append(f'{name}: the sample is missing')
        # another compiler makes other bytes, so only the reports count then.
        elif all(baseline['tools'][tool] == found['tools'][tool] for tool in old['madeBy']):
            if new['sha256'] != old['sha256']:
                lost.append(f'{name}: the same tools made other bytes')
            if new['functions'] < old['functions']:
                lost.append(f"{name}: {new['functions']} functions instead of {old['functions']}")
    return lost, gained


def gaps(rows):
    for (suite, stage, cmd), cells in rows.items():
        for name, row in cells.items():
            if cmd in EVERY and row['status'] not in ('expected', 'different') and row['populated'] < row['functions']:
                yield f"{suite}, {stage}, {cmd}: {row['populated']} of {row['functions']} functions answered in {name}"


def accept(rows, manifest, reason, pattern, path):
    """record the answers that differ now. a sample that depends on a compiler has other answers on another machine."""
    fixed = {f['name'] for f in manifest['fixtures'] if not f['madeBy']}
    known = json.loads(path.read_text())
    if reason not in known:
        raise ValueError(f'Write an entry with owner, review and answers for "{reason}" first')
    for (suite, stage, cmd), cells in rows.items():
        for name, row in cells.items():
            chosen = re.search(pattern, f'{name}, {suite}, {stage}, {cmd}')
            if chosen and row['status'] == 'different' and row.get('answer') is not None and name in fixed:
                job = 'reports' if suite in (*ENGINES, 'targets', 'facts', 'plugins') else suite
                known[reason]['answers'].setdefault(job, {}).setdefault(name, {}).setdefault(stage, {})[cmd] = row['answer']
    path.write_text(json.dumps(known, indent=1, ensure_ascii=False) + '\n')


def number(version):
    return [int(part) for part in version.split('.')]


def stale(rows, register, version):
    """accepted differences to look at again: this release was their review point, or a complete run has none of their rows."""
    used = {row['reason'] for cells in rows.values() for row in cells.values() if row['status'] == 'expected'}
    for reason, entry in register.items():
        if number(entry['review']) <= number(version):
            yield f"due for review since {entry['review']}, {entry['owner']}: {reason}"
        # saved projects are compared without these settings, inventory.py looks after the items, the answers with plugins belong to the full package, and the rows of kinds.py, test-ghidra.py and test-programs.py stay in their own files.
        elif reason not in used and not entry.keys() & {'settings', 'items'} and not all('plugins' in suite or suite in ('kinds', 'ghidra', 'retdec') for suite in entry['answers'] or ['none']):
            yield f"no report differs any more, {entry['owner']}: {reason}"


def cause(row, patched):
    """what makes an accepted difference: a patch, when a native program with the patches answers like the package, else the browser."""
    # stated facts are compared with each engine alone.
    if row['suite'] == 'facts':
        return 'release'
    if other := patched.get((row['suite'], row['stage'], row['cmd']), {}).get(row['name']):
        return 'browser' if other['status'] == 'different' else 'patch'
    # only a program that refuses the project has this row.
    if row['cmd'] == 'Poo' and any(row['name'] in cells for (suite, *_), cells in patched.items() if suite == row['suite']):
        return 'patch'
    return ''


def strays(rows, patched):
    """answers like the ones of the release that the patches change natively, but not in the package."""
    for (suite, stage, cmd), cells in patched.items():
        for name, row in cells.items():
            released = rows.get((suite, stage, cmd), {}).get(name)
            if row['status'] == 'different' and released and released['status'] not in ('expected', 'different'):
                yield f"{name}, {suite}, {stage}, {cmd}: only the native program with the patches differs, {row.get('first')}"


def owners(rows, register, patched):
    for reason, found in sorted({(row['reason'], cause(row, patched)) for cells in rows.values() for row in cells.values() if row['status'] == 'expected'}):
        owner = register[reason]['owner']
        if found and found != (owner if owner in ('browser', 'release') else 'patch'):
            yield f'the cause is not {owner} but {found}: {reason}'


def side_by_side(rows, bare):
    """how the package answers the reports that hold data, with and without its databases: a line for each suite, then one for each command that is not the same everywhere."""
    totals = defaultdict(lambda: (Counter(), Counter()))
    for side, engine in enumerate((rows, bare)):
        for (suite, _, cmd), cells in engine.items():
            # these are answers of a native program.
            if suite != 'adapter':
                found = Counter(row['status'] for row in cells.values() if row['status'] in ANSWERED)
                totals[suite, ''][side].update(found)
                totals[suite, cmd][side].update(found)
    # suites that ran only once say nothing here.
    both = {suite for suite, *_ in rows} & {suite for suite, *_ in bare}
    order = list(dict.fromkeys(suite for suite, _ in totals))
    for (suite, cmd), sides in sorted(totals.items(), key=lambda item: (order.index(item[0][0]), item[0][1] != '')):
        if suite in both and (not cmd or any(side['equal'] != side.total() for side in sides)):
            yield [suite, cmd or 'all', *(side[status] for side in sides for status in ANSWERED)]


def write_side_by_side(rows, bare, build, path):
    with open(path, 'w', newline='') as output:
        writer = csv.writer(output, lineterminator='\n')
        writer.writerow(['suite', 'command', *(f'{side} {status}' for side in ('package', 'without databases') for status in ('same', 'on purpose', 'different')), 'manifest'])
        writer.writerows([*line, build] for line in side_by_side(rows, bare))


def write_differences(rows, register, path, patched={}):
    with open(path, 'w', newline='') as output:
        writer = csv.writer(output, lineterminator='\n')
        writer.writerow(['reason', 'owner', 'review', 'cause', 'sample', 'suite', 'stage', 'command', 'place', 'native', 'package'])
        for (suite, stage, cmd), cells in rows.items():
            for name, row in cells.items():
                if row['status'] == 'expected':
                    entry = register[row['reason']]
                    *place, native, package = row.get('first') or [None, None]
                    writer.writerow([row['reason'], entry['owner'], entry['review'], cause(row, patched), name, suite, stage, cmd, ' '.join(map(str, place)), native, package])


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('rows', type=Path, nargs='+', help='json lines of compare.py and commands.py')
    parser.add_argument('--manifest', type=Path, help='fixtures.json of the compared samples')
    parser.add_argument('--baseline', type=Path, help='fail if an answer of this file is gone')
    parser.add_argument('--write-baseline', type=Path)
    parser.add_argument('--tables', type=Path, help='write a csv file for each suite and one with the accepted differences to this folder')
    parser.add_argument('--patched', type=Path, nargs='+', help='rows of compare.py --patched and commands.py --patched, which show what a patch causes')
    parser.add_argument('--bare', type=Path, nargs='+', help='rows of compare.py --bare and commands.py --bare, for side-by-side.csv in the folder of --tables')
    parser.add_argument('--accept', nargs=2, metavar=('REASON', 'PATTERN'),
                        help='record differences of the written samples in expected.json. the pattern selects from "sample, suite, stage, command"')
    args = parser.parse_args()
    if not args.manifest and (args.baseline or args.write_baseline or args.accept):
        parser.error('This needs --manifest')
    manifest = args.manifest and document(args.manifest)
    digests = manifest and {f['name']: f['sha256'] for f in manifest['fixtures']}
    rows, samples = read_rows(args.rows, digests)
    patched, others = read_rows(args.patched, digests) if args.patched else ({}, {})
    bare, reduced = read_rows(args.bare, digests) if args.bare else ({}, {})
    if other := {head['build'] for head in [*others.values(), *reduced.values()]} - {head['build'] for head in samples.values()}:
        raise ValueError('Rows of another package: ' + ' '.join(other))
    register = document(HERE / 'expected.json')
    if args.tables:
        write_tables(rows, samples, args.tables)
        write_differences(rows, register, args.tables / 'differences.csv', patched)
        if bare:
            write_side_by_side(rows, bare, next(iter(samples.values()))['build'], args.tables / 'side-by-side.csv')
    if args.accept:
        accept(rows, manifest, *args.accept, HERE / 'expected.json')
    if args.write_baseline:
        args.write_baseline.write_text(json.dumps(summary(rows, manifest), indent=1) + '\n')
    problems = [*gaps(rows), *strays(rows, patched), *owners(rows, register, patched)]
    if args.baseline:
        lost, gained = changes(rows, manifest, document(args.baseline), next(iter(samples.values()))['plugins'])
        problems += lost
        for line in stale(rows, register, (HERE / 'VERSION').read_text().strip()):
            print(line)
        for line in gained:
            print('new data: ' + line)
    totals = count(rows)
    for suite, counts in totals.items():
        print(suite, dict(counts))
    print('all', dict(sum(totals.values(), Counter())))
    for line in problems:
        print(line, file=sys.stderr)
    return int(bool(problems or any(counts['different'] for counts in totals.values())))


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError) as error:
        sys.exit(str(error))
