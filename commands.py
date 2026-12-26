"""run the examples of the command help in the official program and in browser sessions. prints one json line for each call.

a call that prints nothing is judged by what it changes in a saved project and in the first bytes of the program. saving
is slow, so this happens for the first sample. on the others only what a whole session has changed is compared.
"""
import argparse
from collections import Counter, defaultdict
from functools import partial
import json
from pathlib import Path
import re
from shutil import copyfile
import sys
from tempfile import TemporaryDirectory

import scenes
from compare import MODELS, PLUGINS, Answer, Engines, as_released, expected, first_line, idle, judge, marked, run, same_status, settle, too_slow, unlike, whole, written

BYTES = 'p8 0x100 @ entry0'
# the native side runs on this machine, so nothing here may reach the host, a process or the network.
SKIPPED = {
    'host files, environment, shell or network':
        r'[!#.]|L-?$|P|R|(aeli|agw|cat|cd|cp|env|idpdj?|ls|mkdir|mv|pkill|pwd|rm|sort|uname|uniq|wfs|which)$',
    'live process control': r'd(?!ate$|iff$|ex)',
    'full screen views': r'V|v[ls]?$',
    'prompts, editors, the history and background tasks': r'[&<H]|(ee|ks|toe|ye)$',
    'leaves the program or repeats its last output': r'q|(exit|_)$',
    'undoes the settings of the comparison': r'e-$',
    'needs a java class, which the other reports have': r'java',
    'the help, which is compared entry by entry': r'[?]',
    'time, chance, addresses, process numbers or how the program was built':
        r'%[$]|(ad|ar[aA]|clippy|date|fortune|inittime|pt[.]|sleep|time|ver[jq]?|wr)$',
    'leaves what it emulates in the memory of the native release, the scenes have each form': r'/[CJR]',
    'payloads and overflow patterns are out of scope': r'g|ppd|wD',
    'ends the pinned native release': r'(abll|cu|fl=|pb)$',
    'opens or closes files': r'o([+acnoux]?$|[cdno]|b(?![.l])|p)',
    'takes another file': r'(F[cds]|afco|arp[go]|cfj?|diff|idpx|k[do]|tos?|w(af|ff|u|xf)|yfa?)$',
    'can run without end or for minutes': r'B|(/mb|aaaa)$|ae(c|s[os]?u|zsu)',
}
# the first two leave the pinned native release with broken lists and the next ones can give a function a wrong name, so
# commands after them would differ too, as they would after those that only the package carries out. then come one that
# leaves little of a function, an empty map over the program, and a mask for all writes.
ALONE = re.compile('(fa|afbet|afs.*|aad|aafe|aef|afbc|afbe|afu|om|wm)$')
# these take away or move what the others show.
LATE = ('afva', 'avgd', 'avgm', 'fR', 'oma', 'omm')
SKIP = re.compile('|'.join(f'(?:{pattern})' for pattern in SKIPPED.values()))
# the end of a summary that the help adds for an output mode.
MODE = re.compile(r' \((JSON|quiet|quietest|sdb|verbose|verbose JSON|table|graph) mode\)$')
# one line, so that its answer is one answer. the cache comes after aaa, because the pinned release leaves the writes of emulated
# code in it.
SETUP = '; '.join([
    'aaa', 'e io.cache=true', 'CC note one @ entry0', 'f+ flag_one 4 @ entry0', 'm+ mark_one entry0+8 note', 'ahi 10 @ entry0',
    'Cd 4 @ entry0+0x40', 'Ch 4 @ entry0+0x50', 'td "struct pair_s { int a; int b; };"', 'td "enum hue_e { red = 1 };"', 'pfn point dd',
    'fss+ search', 'fss+ extra', 'f flag_two 8 @ entry0+0x60', 'fss-', 'fss-', 's entry0'])
WORDS = [('instr', 'nop'), ('reg', 'rax'), ('hex', '9090'), ('type', 'int'), ('enum', 'hue_e'), ('var', 'var_ch'),
         ('comment', 'hello'), ('flag', 'flag_one'), ('size', '0x10'), ('len', '0x10'), ('bits', '32'), ('addr', 'entry0'),
         ('offset', 'entry0'), ('value', '0x10'), ('regex', 'main'), ('cc', 'amd64'), ('format', 'xx'), ('struct', 'pair_s'),
         ('esil', '1,2,+'), ('asm', 'nop')]
# arguments that depend on each other, or on what the program and the prepared session have. at the end of a block /ae of
# the pinned release decodes what lies behind it, which does not matter for a push of one byte.
GIVEN = {name: given for given, names in {
    'hello l ascii': '/z /zj /zq /zt', '5548': '/x /xj /xq /xt', 'U.': '/xr /xrj /xrq /xrt', '1 0x55': '/v /vj /vq /vt',
    '0 8 16': '/ce /cej /ceq /cet', '0 1 16': '/cef /cefj /cefq /ceft', 'push rbp': '/a /aj /aq /ao',
    'mov': '/aa /ac /ad /ad/ /ad/a /adj /am /amj /at /atj aho', 'cpu': '/af /afj', 'rbp,8,rsp,-': '/ae /aej',
    'entry0 @ entry0+0x50': 'ax axC axc axd axs', 'entry0+0x50': 'axm afm', 'entry0 entry0+0x50': 'ax-', 'entry0+8': 'afu',
    'other var_10h': 'afvn', 'var_ch ">0"': 'afvcs avgcs', 'rsi count int': 'afvr afvrj', '-0x20 count int': 'afvs afvsj',
    'rsi entry0': 'afvrg afvrs', 'count': 'afvr-', 'var_ch global_one': 'avgn', 'global_one': 'avgp avgm',
    'global_one "unsigned int"': 'avgt', 'foo foo bar': 'acmn', 'foo bar': 'acm- CSr', 'bar': 'CS-', 'arm': 'Lac Lacj aLc',
    'var_ch hello': 'Cv', 'text': 'CCF', 'more': 'CCu', '4 @ entry0+0x130': 'Cs', 'spot 4 @ entry0+0x70': 'f',
    'spot entry0+0x74 @ entry0+0x70': 'm', '0x210': '%P',
    '@ entry0+0x130': 'Cs- Cs. Cs.j Cs.l Cs.q psb psbq psi', 'flag_one hello': 'fC', 'flag_one Flag': 'fN', 'flag_t*': 'fO',
    'flag_one red': 'fc', 'main': 'fdw', 'flag_one flag_new': 'fr', 'flag_one': 'fx', 'mark_one hello': 'mC', 'mark_one Mark': 'mN',
    'mark_one red': 'mc', 'mark_one entry0 entry0+4': 'mm', 'mark_one mark_new': 'mr', '1 0x400001': 'omb', '0x400002': 'omb.',
    '1 0x210': 'omr', 'r-- 1': 'omf', 'r--': 'omfg', 'md5': 'ph', 'nop': 'pa pae', 'point': 'pf. pf.j pf.q',
    '"struct new_s { char c; };"': 'td', 'pair_s other_s': 'tr', 'strlen': 'tf-', 'exit': 'tn-', 'amd64': 'tcc-',
    'hue_e red': 'teb', 'red': 'ecHi', 'f0f0; wx 5a5a': 'wm', '0102030405060708': 'wb', 'entry0+0x21 0x10': 'wd',
    'entry0+0x22 0x10': 'wf', 'entry0+0x23 0x10': 'wfx', 'nop @ entry0+8': 'wai', 'nop @ entry0+11': 'wao', '1 200 3 1': 'woe',
    '03': 'woA', '02': 'wod wol wom wor', '0x11': 'wv1', '0x1122': 'wv2', '0x11223344': 'wv wv4', '0x1122334455667788': 'wv8',
    '0x10 entry0+0x20': 'yt', '@ entry0+0x20': 'yy', 'entry0+0x20': 'ccc', '9090': 'ywx',
}.items() for name in names.split()}
AMOUNT = re.compile(r'size|len|count|^n|bits|num|width|step|block|lines|cols|idx|index|depth|repeat|align|val')


def with_plain_names(records):
    """the help lists some commands only by their output modes, although the plain name works as well."""
    plain = {}
    for name, row in records.items():
        if name[:-1] and name[:-1] not in records and MODE.search(row['summary']):
            plain.setdefault(name[:-1], dict(row, cmd=name[:-1], summary=MODE.sub('', row['summary'])))
    return {**records, **plain}


def value(arg):
    name, kind = arg['name'].lower(), arg['type']
    if kind == 'choice':
        return (arg.get('choices') or [None])[0]
    fixed = {'command': 'pi 1', 'function': 'entry0', 'evaluable': 'asm.bits', 'evaluable_full': 'asm.bits'}
    if kind in fixed:
        return fixed[kind]
    if kind == 'expression':
        return '0x10' if AMOUNT.search(name) else 'entry0'
    if kind == 'number':
        return '32' if 'bit' in name else '1' if name == 'id' else '3' if name == 'fd' else '4'
    if kind in ('string', 'unknown'):
        return next((word for part, word in WORDS if part in name), 'foo')
    return None


def calls(name, record):
    """the shortest valid call, then the same call with its first optional argument."""
    if name in GIVEN:
        return [f'{name} {GIVEN[name]}']
    line, optional = name, None
    for arg in record['args']:
        word = value(arg)
        if not arg.get('required'):
            optional = optional or (arg, word)
        elif word is None:
            return []
        else:
            line += ('' if arg.get('nospace') else ' ') + word
    extra = optional and optional[1] and line + ('' if optional[0].get('nospace') else ' ') + optional[1]
    return [line, extra] if extra else [line]


def plan(records, skip=lambda call: False):
    """(call, command name) pairs that share a session. removals go last and the most general ones after the others, so that
    every command has something to show."""
    groups = defaultdict(list)
    for name in records:
        if not SKIP.match(name):
            shared = name[:2] if name[0] == '/' or name[0] in 'ap' and name[1:2] in tuple('fegsdx') else name[0]
            groups[name if ALONE.match(name) else shared].append(name)

    def order(name):
        removes = '-' in name
        turn = 1 if name in LATE else 2 * removes + ('-*' in name or '--' in name)
        return turn, bool(re.search('[+=]', name)), removes * -len(name), name

    pairs = [[(call, name) for name in sorted(names, key=order) for call in calls(name, records[name]) if not skip(call)]
             for _, names in sorted(groups.items())]
    return [group for group in pairs if group]


MARKS = 'What a person names or types is marked, so that another analysis keeps it'


def leftover(native, browser, native_before, browser_before, patched=False):
    """compare (project, bytes) after a call that printed nothing. a difference counts for the call that made it, and its lines
    are the answer. when only marks differ, the new ones are."""
    before, after = (Counter(unlike('\n'.join(theirs), '\n'.join([as_released(mine[0], theirs[0]), mine[1]])))
                     for theirs, mine in ((native_before, browser_before), (native, browser)))
    if new := [*(after - before).elements()]:
        theirs, mine = ('\n'.join(line[1:] for line in new if line[0] == side).encode() for side in '-+')
        return dict(status='different', first=first_line(theirs, mine), answer=written(['\n'.join(new).encode()]))
    before, after = (marked(text) for text, _ in (browser_before, browser))
    if before != after and not (patched and marked(native[0]) == after):
        return dict(status='different', first=['marks', before, after], answer=written(' '.join(mark).encode() for mark in after))
    return dict(status='unavailable' if native == native_before else 'equal')


def byte_lines(state):
    """(project, bytes) with a line for each byte, so that the answer holds only what was written and none of the program around it."""
    project, data = state
    return project, '\n'.join(f'{at}: {pair}' for at, pair in enumerate(re.findall('..', data)))


def compare(group, every, engines, sample, recorded):
    """one row for each call. without every, only the last project is saved and has a row of its own."""
    lines = [SETUP, *(call for call, _ in group)]
    with TemporaryDirectory() as folder:
        copy = Path(folder, sample.name)
        copyfile(sample, copy)
        listing = engines.adapter(copy, lines)
        quiet = [not answer.text.strip() for answer in listing]
        saves = [now or then for now, then in zip(quiet, [*quiet[1:], False])] if every else [True, *[False] * (len(group) - 1), True]
        steps = lambda save, *more: [step for at, line in enumerate(lines) for step in [line, *[f'{save} {folder}/{at}', *more, BYTES] * saves[at]]]
        # the folder has another name in every run, and every saved project has its own number.
        plain = lambda text: re.sub(rb'/input/\d+', b'/input/saved', text.replace(folder.encode(), b'/input'))
        settled = lambda answers: iter([Answer(status, plain(text)) for status, text in answers])
        # the first project does not name a file, the others do.
        unnamed = lambda project: re.sub(r'(?m)^prj\.file=.*\n', '', project)
        browser = engines.browser(copy, steps('@project'))
        if len(browser) != len(steps('@project')):
            raise ValueError(f"The browser engine stopped at {steps('@project')[len(browser)]!r}")
        official = engines.official(copy, steps('Ps', 'tfj'))
        theirs, ours, states = settled(official), settled(browser), {-1: (('', ''), ('', ''))}
        for at, (line, (status, _)) in enumerate(zip(lines, listing)):
            reference, answer = Answer(status, next(theirs).text), next(ours)
            if line == 'pfo':  # these come in the order of the files in a folder
                reference, answer = (Answer(item.status, b'\n'.join(sorted(item.text.split()))) for item in (reference, answer))
            if saves[at]:
                next(theirs)
                native = whole(engines, plain(Path(folder, str(at)).read_bytes()).decode(errors='replace'), next(theirs).text)
                states[at] = ((unnamed(native), next(theirs).text.decode()), (unnamed(engines.project(next(ours))), next(ours).text.decode()))
            outcome, first = judge(reference, answer)
            row = dict(status=outcome)
            if outcome == 'different':
                row.update(first=first, answer=written([b'%d' % answer.status] * (not same_status(reference, answer)) + [answer.text]))
            elif quiet[at] and {at - 1, at} <= states.keys():
                row = leftover(*states[at], *states[at - 1], engines.patched)
            if not at:
                # without the databases the analysis before the first call has other results.
                if row['status'] == 'different' and not engines.bare:
                    raise ValueError(f"The prepared sessions differ: {row['first']}")
                continue
            row = dict(suite='commands', stage='aaa', cmd=line, command=group[at - 1][1], **row)
            known = recorded.get(('aaa', line), (None, None))
            if not known[0] and any(plugin['name'].encode() in listing[at].text for plugin in engines.plugins):
                known = written([listing[at].text]), PLUGINS
            if not known[0] and idle(reference, answer):
                known = row.get('answer'), MODELS
            yield settle(row, *known)
        if not every:
            yield dict(suite='commands', stage='aaa', cmd='Ps after ' + line, command='Ps', **leftover(*map(byte_lines, (*states[at], *states[0])), engines.patched))


REFUSALS = ('Live debugging is not available in this build.', 'Visual mode requires scr.interactive=true.',
            'Panel mode requires scr.interactive=true.')


def refused(records, engines, sample, recorded):
    """debugger and full screen commands that the browser engine turns down. they do not run natively."""
    kinds = '|'.join([SKIPPED['live process control'], SKIPPED['full screen views'], 'ood'])
    names = [name for name in records if re.match(kinds, name)]
    # these want a file, and the examples name none.
    asked = {'dd': ['dd words'], 'dml': ['dml words']}
    pairs = [(asked.get(name) or calls(name, records[name])[:1] or [name], name) for name in names]
    steps = [step for (line,), _ in pairs for step in (line, '@error')]
    answers = engines.browser(sample, steps)
    if len(answers) != len(steps):
        raise ValueError(f'The browser engine stopped at {steps[len(answers)]!r}')
    for ((line,), name), answer, error in zip(pairs, answers[::2], answers[1::2]):
        if answer.status and error.text.decode() in REFUSALS:
            yield dict(suite='commands', stage='open', cmd=line, command=name, status='unavailable', reason=error.text.decode())


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--patched', action='store_true', help='rizin is the program of build.sh --patched')
    parser.add_argument('--bare', action='store_true', help='ask the package without its databases')
    parser.add_argument('rizin', type=Path)
    parser.add_argument('dist', type=Path)
    parser.add_argument('samples', type=Path, nargs='+')
    args = parser.parse_args()
    engines = Engines(args.rizin, args.dist, args.patched, args.bare)
    samples = [sample.resolve() for sample in args.samples]
    records = with_plain_names(json.loads(engines.official(samples[0], ['?*j'])[0].text))
    # answers that differ on purpose are only recorded for the sample that is the same on every machine. the others skip these
    # calls, but not the ones that only leave marks.
    known = {cmd for (_, cmd), (_, why) in expected('commands', Path('functions.elf'), engines.plugins).items() if why != MARKS}
    jobs = [('commands', partial(refused, records), samples[0])]
    jobs += [('commands', partial(scenes.compare, at, records), samples[0].with_name(name)) for at, (name, _) in enumerate(scenes.SCENES)]
    for sample in samples:
        skip = lambda call: too_slow(sample.name, call) or sample.name != 'functions.elf' and call in known
        jobs += [('commands', partial(compare, group, sample == samples[0]), sample) for group in plan(records, skip)]
    # the rows of a sample stand together.
    order = list(dict.fromkeys(sample for *_, sample in jobs))
    jobs.sort(key=lambda job: order.index(job[2]))
    sys.exit(run(args.rizin, args.dist, jobs, args.patched, args.bare))
