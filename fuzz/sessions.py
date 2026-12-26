"""sessions.py commands|limits|orders|kept … : sessions for answers.py, one json line for each: name, file, steps and, when a build that runs on this machine may see it, native.

commands <rizin> <seed>                 every command of the help with senseless arguments
limits <rizin>                          every number of every command at the edges of 32 and 64 bits
orders <rizin> <seed> <count> <length>  commands in random order, some with senseless arguments. every other session may write to its file
kept <folder of run.sh> <reader>…       the inputs that the readers kept
"""
import json
import random
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from commands import SETUP, SKIPPED, calls, value, with_plain_names

NUMBERS = ['0', '-1', '1', '-0x8000000000000000', '0x7fffffffffffffff', '0xffffffffffffffff', '0x10000000000000000', '4294967295', '2147483648', '-2147483649',
           '0x7fffffff', '65536', '1e400', '0x', '08', '1/0', '1+', '((1)', '$$-$$-1', '~0', '1.5', '-0', '0b2', "'a'", 'entry0-1', '-1+-1', '3000000000', '1000000']
# where a count, or a count times 2, 4, 8 or 16, no longer fits
LIMITS = ['-1', '-2147483648', '2147483647', '2147483649', '3000000000', '4294967295', '4294967297', '0x10000000', '0x10000001', '0x20000001', '0x40000001', '0x3200000',
          '0x7fffffffffffffff', '0x8000000000000000', '0x2000000000000001']
TEXTS = ['""', '" "', "''", '%s%n%x%99999d', '*', '**', '?', '\\', '\\x', '\\xzz', '\u00e9\u4e16', '\u202e\u200b', '\x01\x7f\x1b[31m', './x', '/', '.', ',', ',,,', ':', '=', '==', '[',
         ']', '{', '}', ')', '0;0', 'a=b', 'a:b:c', '+', '-', '--', '-*', '$', '$$', '%', '^', '&', '_', '0 0 0', 'nan', 'true', 'a b c d e f g h i j', '\udcff\udcfe', '\udcc3', '\udced\udca0\udc80']
SYNTAX = ['@', '@ ', '@@', '@@@', '@@@ ', '@ -1', '@ 0xffffffffffffffff', '@a:', '@a:zz', '@b:0', '@b:-1', '@b:0x7fffffff', '@{', '@{1', '@{0 0xffffffffffffffff}', '@(', '@!0', '@!-1',
          '@!0xffffffff', '@%', '@..', '@..1', '@x:', '@x:zz', '@x:9', '@s:', '@f:', '@f:x', '@r:', '@r:zz', '@o:99', '@o:-1', '@i:-1', '@i:0x7fffffff', '@k:', '@e:', '@e:x', '@e:x=', '@B:',
          '@v:', '@v:zz', '@@=', '@@=1 2 zz', '@@c:', '@@c:?', '@@/x', '@@/x 90', '@@b', '@@f:', '@@i', '@@s:', '@@s:0 1', '@@s:0 10 0', '@@s:1 0 1', '@@dbt', '@@k', '@@t', '@@@F', '@@@b', '@@@i',
          '@@@zz', '~', '~{', '~{}', '~{=}', '~{:', '~{zz}', '~[', '~[0', '~[0]', '~[-1]', '~[99999999999]', '~[1,2,3]', '~:', '~:-1', '~:0', '~:99999999999', '~:2..1', '~?', '~??', '~$', '~$$', '~!',
          '~^', '~$x', '~.', '~&', '~+', '~x&y', '~x,y', '~<', '~<1', '~"', '~\\', '~~', '`', '``', '"', "'", '(', '$(', '$()', '$(zz)', ';', ';;', '#', '\\', '; ;', ';?e a']
LONG = ['a' * 5000, 'A' * 70000, '9' * 400, '0x' + 'f' * 3000, ',' * 3000, '(' * 3000, '[' * 3000, '{' * 3000, '"' + 'b ' * 3000 + '"', '1+' * 3000 + '1', '-' * 3000, '\\' * 3001, '%s' * 2000, '.' * 5000, '/' * 5000,
        '*' * 3000, '$' * 3000, '\u00e9' * 3000, '1,' * 5000]
PIPES = ['|', '| x', '||', '> ', '>', '>>', '> /', '>? x', 'H> x', '>zz x', '!', '!!', '@@!']
# programs of this machine, processes, other hosts and people are no business of a native build here.
APART = ('host files, environment, shell or network', 'live process control', 'full screen views', 'prompts, editors, the history and background tasks',
         'leaves the program or repeats its last output')
ELSEWHERE = re.compile('|'.join([*(f'(?:{SKIPPED[why]})' for why in APART), 'ood']))
CHANGING = re.compile(SKIPPED['time, chance, addresses, process numbers or how the program was built'])
SAMPLE = 'functions.elf'
ALIVE = ['?e still here', 's entry0', 'pd 2', 'aflj~{}']


def absurd(name, record, rng):
    args = record['args'] or [dict(type='string', name='none')]
    words = [value(arg) or '0' for arg in args]
    first = '' if args[0].get('nospace') else ' '
    call = lambda given: name + first + ' '.join(given)
    lines = [name, name + '?', call(words), call(words * 12), name + ' ' + 'x' * 300]
    for word in [*rng.sample(NUMBERS, 6), *rng.sample(TEXTS, 8), *rng.sample(LONG, 2)]:
        given = list(words)
        at = rng.randrange(len(given))
        given[at] = word
        lines.append(call(given[:at + 1] if rng.randrange(2) else given))
    lines += [call(rng.choice(NUMBERS + TEXTS) for _ in args) for _ in range(3)]
    lines += [f'{call(words) if rng.randrange(2) else name} {ending}' for ending in rng.sample(SYNTAX, 6)]
    return lines


def ask(rizin):
    text = subprocess.run([rizin, '-N', '-qq', '-e', 'scr.color=0', '-c', '?*j', 'malloc://16'], stdin=subprocess.DEVNULL, capture_output=True, check=True).stdout
    return with_plain_names(json.loads(text))


def session(name, commands, native=True, file=SAMPLE, writes=False):
    """with writes the file itself is changed and compared at the end."""
    steps = [f'{"w" if writes else "o"}{file}', *(f':{command}' for command in [SETUP, *commands, *ALIVE])]
    return dict(name=name, file=file, native=native, steps=[*steps, f'f{file}'] if writes else steps)


def commands(rizin, seed):
    records, rng = ask(rizin), random.Random(int(seed))
    for native in (True, False):
        names = [name for name in records if bool(ELSEWHERE.match(name)) != native]
        for at in range(0, len(names), 6):
            yield session(f'{names[at]} …', [line for name in names[at:at + 6] for line in absurd(name, records[name], rng)], native)
    lines = [f'{name} {ending}' for name in ('px 8', 'afl', '?e a', 'pdj 2', 'x', '') for ending in [*SYNTAX, *PIPES]]
    yield session('endings', [line for line in lines if not re.search('[|!>]', line)])
    yield session('pipes', [line for line in lines if re.search('[|!>]', line)], False)


def limits(rizin):
    lines = []
    for name, record in ask(rizin).items():
        words = [value(arg) or '0' for arg in record['args']]
        if ELSEWHERE.match(name) or not words:
            continue
        first = '' if record['args'][0].get('nospace') else ' '
        lines += [name + first + ' '.join([*words[:at], limit, *words[at + 1:]]) for at, arg in enumerate(record['args']) if arg['type'] in ('expression', 'number') for limit in LIMITS]
    for at in range(0, len(lines), 90):
        yield session(f'limits {lines[at].split()[0]} {at // 90}', lines[at:at + 90])


def orders(rizin, seed, count, length):
    # what follows a random answer would be random too.
    records = {name: record for name, record in ask(rizin).items() if not ELSEWHERE.match(name) and not CHANGING.match(name)}
    names = list(records)
    for number in range(int(count)):
        rng = random.Random(f'{seed} {number}')
        lines = []
        while len(lines) < int(length):
            name = rng.choice(names)
            usual = calls(name, records[name])
            lines.append(rng.choice(usual) if usual and rng.randrange(10) < 7 else rng.choice(absurd(name, records[name], rng)))
        yield session(f'order {seed} {number}', lines, writes=number % 2 == 1)


OPENED = ['ij', 'iSj', 'iSSj', 'isj', 'iij', 'iEj', 'irj', 'izzj', 'icj', 'iMj', 'iVj', 'iRj', 'iTj', 'iCj', 'iH', 'iDj', 'ilj', 'iwj', 'idj', 'ixj', 'tl', 'aa', 'aflj', 'pdj 32', 'pd 32', 'px 256', 'pdfj @@F']


def kept(folder, *readers):
    """every input in a session of its own, then the small program again in the same one: it has to answer as if nothing had been."""
    after = [f'o{SAMPLE}', ':aa', ':aflj', ':pd 8 @ entry0', ':isj']
    plain = lambda data: data.decode('utf8', 'surrogateescape')
    asks = {
        'bin': lambda data: ['oinput', *(f':{command}' for command in OPENED)],
        'pdb': lambda data: [f'o{SAMPLE}', ':idpi input', ':idpij input', ':idp input', ':tl', ':flj'],
        'project': lambda data: ['pinput', ':aflj', ':pdfj @@F', ':tl', ':CLl', ':CClj', ':flj', ':axlj'],
        'signature': lambda data: [f'o{SAMPLE}', ':Fd input', ':aa', ':Fs input', ':aflj'],
        'magic': lambda data: [f'o{SAMPLE}', ':/m input', ':/mj input'],
        'contents': lambda data: ['oinput', *(f':{command} $s' for command in ('pFa', 'pFaj', 'pFb', 'pFo', 'pFoj', 'pFx', 'pFxj', 'pFA'))],
        'decode': lambda data: ['oinput', *(f':{command}' for command in ('e asm.arch', 'pdj 16', 'aoj 16', 'pi 16'))],
        'demangle': lambda data: [f'o{SAMPLE}', *(f':iD {language} "{plain(data)}"' for language in ('c++', 'java', 'rust', 'msvc', 'objc', 'dlang', 'swift', 'pascal'))],
        'regex': lambda data: [f'o{SAMPLE}', f':/z "{plain(data)}" e', f':izz~{plain(data)}'],
        'sdb': lambda data: [f'o{SAMPLE}', f':k {plain(data)}'],
        'type': lambda data: [f'o{SAMPLE}', f':td "{plain(data)}"', ':tl', ':tsj', ':tej', ':tuj', ':ttj', ':tfj'],
        'esil': lambda data: [f'o{SAMPLE}', ':aei', ':aeim', f':ae {plain(data)}', ':arj'],
        'format': lambda data: [f'o{SAMPLE}', f':pf {plain(data)}', f':pfj {plain(data)}'],
        'line': lambda data: [f'o{SAMPLE}', f':{plain(data)}'],
    }
    asks['file'] = asks['bin']
    for reader in readers:
        for path in sorted(Path(folder, reader, 'corpus').iterdir()):
            data = path.read_bytes()
            shown = data[:-1] if data[-1:] == b'\n' else data
            if reader in ('demangle', 'regex', 'sdb', 'type', 'esil', 'format', 'line') and re.search(rb'[\n\r\0]', shown):
                continue
            yield dict(name=f'{reader} {path.name}', file=SAMPLE, input=str(path), native=True, steps=[*asks[reader](shown), *after])


if __name__ == '__main__':
    for made in dict(commands=commands, limits=limits, orders=orders, kept=kept)[sys.argv[1]](*sys.argv[2:]):
        print(json.dumps(made))
