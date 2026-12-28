"""sessions.py commands|limits|nested|lists|orders|processors|kept … : sessions for answers.py, one json line for each: name, file, steps and, when a build that runs on this machine may see it, native.

commands <rizin> <seed> [part parts]    every command of the help with senseless arguments
limits <rizin> [part parts]             every number of every command at the edges of 32 and 64 bits
nested <rizin> [part parts]             every command inside of a loop, a search and emulated code, where it may remove what is being walked through
lists <rizin> <seed> <folder> [part parts]   what random words never name: every hash, cipher, demangler and setting, and the programs of languages.py, which are written into the folder
orders <rizin> <seed> <count> <length>  commands in random order, some with senseless arguments. every other session may write to its file
processors <rizin> <seed> [part parts]  random code for every processor with each of its models, sizes and byte orders, and its lines for the assembler
kept <folder of run.sh> <reader>…       the inputs that the readers kept
"""
import json
import random
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import languages
import processors as decoders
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
          '~^', '~$x', '~.', '~&', '~+', '~x&y', '~x,y', '~<', '~<1', '~"', '~\\', '~~', '`', '``', '"', "'", '(', '$(', '$()', '$(zz)', ';', ';;', '#', '\\', '; ;', ';echo a']
LONG = ['a' * 5000, 'A' * 70000, '9' * 400, '0x' + 'f' * 3000, ',' * 3000, '(' * 3000, '[' * 3000, '{' * 3000, '"' + 'b ' * 3000 + '"', '1+' * 3000 + '1', '-' * 3000, '\\' * 3001, '%s' * 2000, '.' * 5000, '/' * 5000,
        '*' * 3000, '$' * 3000, '\u00e9' * 3000, '1,' * 5000]
WITHIN = ['{} @@F', '{} @@f', '{} @@b', '{} @@i', '{} @@ii', '{} @@is', '{} @@iS', '{} @@iSS', '{} @@iz', '{} @@om', '{} @@r', '{} @@C', '{} @@s:0 8 4', '{} @@=entry0 1', '{} @@c:aflq', '{} @@@=`afl~[0,2]`',
          '{} @@/x 55', 'ae "#!{}"', 'e cmd.esil.step="{};#"; aeip; aes; e cmd.esil.step=', 'e cmd.hit="{};#"; /x 55; e cmd.hit=']
SIZES = [0, 1, 7, 8, 15, 16, 17, 63, 64, 65, 127, 128, 129, 1000, 70000]
KEYS = ['', '0', 'zz', 'text', '-1', *('5a' * size for size in (1, 5, 8, 16, 24, 32, 33, 56, 128, 256, 257, 3000))]
# settings of the machine itself: where files are, which programs start, what is asked over the network and what a terminal does.
OF_THE_HOST = re.compile(r'(dir|http|dbg|pdb|tcp|rap)[.]|(cfg[.](editor|plugins|fortunes[.]file)|bin[.]dbginfo[.](debug|dwo).*|flirt[.]sigdb.*|(log|prj)[.]file|file[.].*|scr[.](pager|tee|null|interactive|prompt.*))$')
# what a setting changes, besides the listing and the bytes.
SHOWN = {'analysis': ['af- @ entry0; af @ entry0; afij @ entry0', 'aa; afl'], 'asm': ['pdf @ entry0', 'pdj 4', 'pdr @ entry0', 'e asm.emu=true; pd 8'], 'bin': ['ob*; oo; ij', 'izj', 'isj~{}~:..20'],
         'cmd': ['aei; aeip; aes; /x 55', 'afn other @ entry0; afn entry0 @ entry0'], 'diff': ['px 16'], 'emu': ['e asm.emu=true; pd 8'], 'esil': ['aei; aeim; aeip; aes 3; ar', 'aef @ entry0'],
         'graph': ['agf @ entry0', 'agfd @ entry0', 'agc'], 'hex': ['pxw 48', 'pxr 48', 'pxa 48', 'pxd 48'], 'magic': ['/m'], 'rzil': ['aezi; aezs 3'], 'scr': ['afl', 'agf @ entry0', 'p=e', 'e'],
         'search': ['/x 55', '/ lib', '/v1 1', '/ad ret', '/z lib l'], 'str': ['ps', 'psj', 'izz~:..5', '/z lib l'], 'stack': ['aei; aeim; ad@rsp', 'pxr 32 @ rsp'], 'zoom': ['p=p', 'pz', 'p==e'], 'basefind': ['px 16'],
         'io': ['wx 90 @ entry0; pi 1 @ entry0', 'px 16 @ -8'], 'time': ['pt. ; pt 4'], 'flirt': ['Fl']}
RECOVERED = ['aa', 'aalg', 'aalos', 'aalor', 'avj', 'avraj', 'avrr', 'aclj', 'acl', 'acg', 'avD @@F', 'avxj area', 'aflj', 'pdf @@F', 'axlj', 'izzj']
PIPES = ['|', '| x', '||', '> ', '>', '>>', '> /', '>? x', 'H> x', '>zz x', '!', '!!', '@@!']
# programs of this machine, processes, other hosts and people are no business of a native build here.
APART = ('host files, environment, shell or network', 'live process control', 'full screen views', 'prompts, editors, the history and background tasks',
         'leaves the program or repeats its last output')
ELSEWHERE = re.compile('|'.join([*(f'(?:{SKIPPED[why]})' for why in APART), 'ood']))
CHANGING = re.compile(SKIPPED['time, chance, addresses, process numbers or how the program was built'])
SAMPLE = 'functions.elf'
ALIVE = ['echo still here', 's entry0', 'pd 2', 'aflj~{}']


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
    steps = [f'{"w" if writes else "o"}{file}', *(f':{command}' for command in ['e cfg.user=someone', SETUP, *commands, *ALIVE])]
    return dict(name=name, file=file, native=native, steps=[*steps, f'f{file}'] if writes else steps)


def commands(rizin, seed, part=1, parts=1):
    records, rng, made = ask(rizin), random.Random(int(seed)), []
    for native in (True, False):
        names = [name for name in records if bool(ELSEWHERE.match(name)) != native]
        for at in range(0, len(names), 6):
            made.append(session(f'{names[at]} …', [line for name in names[at:at + 6] for line in absurd(name, records[name], rng)], native))
    lines = [f'{name} {ending}' for name in ('px 8', 'afl', 'echo a', 'pdj 2', 'x', '') for ending in [*SYNTAX, *PIPES]]
    made.append(session('endings', [line for line in lines if not re.search('[|!>]', line)]))
    made.append(session('pipes', [line for line in lines if re.search('[|!>]', line)], False))
    return made[int(part) - 1::int(parts)]


def limits(rizin, part=1, parts=1):
    lines = []
    for name, record in ask(rizin).items():
        words = [value(arg) or '0' for arg in record['args']]
        if ELSEWHERE.match(name) or not words:
            continue
        first = '' if record['args'][0].get('nospace') else ' '
        lines += [name + first + ' '.join([*words[:at], limit, *words[at + 1:]]) for at, arg in enumerate(record['args']) if arg['type'] in ('expression', 'number') for limit in LIMITS]
    for at in range(0, len(lines), 90)[int(part) - 1::int(parts)]:
        yield session(f'limits {lines[at].split()[0]} {at // 90}', lines[at:at + 90])


def nested(rizin, part=1, parts=1):
    made = []
    for name, record in ask(rizin).items():
        usual = calls(name, record)
        if not usual:
            continue
        lines = [within.format(usual[0].replace('"', '\\"') if '"' in within else usual[0]) for within in WITHIN]
        # what is gone after the first of them would leave nothing to the others.
        again = [f'o{SAMPLE}', f':{SETUP}'] if re.search('-|^[oPez]', name) else []
        one = session(f'nested {name}', [], not ELSEWHERE.match(name))
        one['steps'][-len(ALIVE):-len(ALIVE)] = [step for line in lines for step in [*again, f':{line}']]
        made.append(one)
    return made[int(part) - 1::int(parts)]


def lists(rizin, seed, folder, part=1, parts=1):
    rng, made = random.Random(int(seed)), []
    listed = lambda command: decoders.ask(rizin, ['o malloc://16', command]).split()
    hashes = listed('phlq')
    for at in range(0, len(hashes), 8):
        made.append(session(f'hash {hashes[at]} …', [f'ph {name} @! {size}{place}' for name in hashes[at:at + 8] for size in SIZES for place in (' @ entry0', ' @ -8')]))
    for name in listed('LCq'):
        lines = []
        for key in KEYS:
            for iv in ('', *rng.sample(KEYS, 3)):
                size = rng.choice(SIZES)
                ready = 'wx ' + rng.randbytes(64).hex() if rng.randrange(2) else 'w ' + ''.join(rng.choices('ABCDEFGHabcdefgh234567=+/', k=64))
                lines += [f'{ready} @ entry0', *(f'{way} {name} "{key}" {iv} @! {size} @ entry0' for way in ('woE', 'woD')), 'p8 96 @ entry0']
        made.append(session(f'cipher {name}', lines))
    for name in listed('iDlq'):
        made.append(session(f'demangler {name}', [f'iD {name} "{word}"' for word in [*NUMBERS, *TEXTS, *LONG] if '"' not in word]))
    settings = sorted(json.loads(decoders.ask(rizin, ['o malloc://16', 'elJ'])), key=lambda setting: (bool(OF_THE_HOST.match(setting['name'])), setting['name']))
    for setting in settings:
        name, kind, options = setting['name'], setting['flags'].split(',')[0], setting['options']
        values = ['true', 'false'] if kind == 'bool' else [*rng.sample(NUMBERS, 6), *LIMITS[:8]] if kind == 'integer' else [*rng.sample(TEXTS, 6), *rng.sample(NUMBERS, 3), *rng.sample(LONG, 2)]
        lines = [f'e {name}=?', f'e? {name}', f'et {name}']
        for value in ['', 'zz', *rng.sample(options, min(len(options), 12)), *values]:
            lines += [f'e {name}={value}', f'e {name}', 'pd 8 @ entry0', 'px 48', *SHOWN.get(name.split('.')[0], [])]
        made.append(session(f'setting {name}', lines, not OF_THE_HOST.match(name)))
    Path(folder).mkdir(parents=True, exist_ok=True)
    for name, data in languages.generate().items():
        path = Path(folder, name).resolve()
        path.write_bytes(data)
        made.append(dict(name=f'program {name}', file=SAMPLE, input=str(path), native=True, steps=[
            step for abi in ('itanium', 'msvc') for step in ['oinput', f':e analysis.cpp.abi={abi}', *(f':{command}' for command in RECOVERED)]]))
    return made[int(part) - 1::int(parts)]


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


def processors(rizin, seed, part=1, parts=1):
    rng, at, made = random.Random(int(seed)), 0x10000, []
    opened = f'o malloc://{decoders.LENGTH} {at}'
    for name, features, _, model, _, bits, big in decoders.every(rizin)[1]:
        code = rng.randbytes(decoders.LENGTH)
        code = (decoders.packets(code, big) if name == 'hexagon' else code).hex()
        made.append((name, features, model, bits, big, [f'e asm.arch={name}', *([f'e asm.cpu={model}'] if model else []), f'e asm.bits={bits}', f'e cfg.bigendian={big}',
                                                       *(f'wx {code[first:first + 512]} @ {at + first // 2}' for first in range(0, len(code), 512))]))
    made = made[int(part) - 1::int(parts)]
    # x86.ks and x86.nz only assemble, their lines come from x86. some code ends a native build, so each is asked alone.
    listed = lambda item: decoders.ask(rizin, [opened, *item[-1], f'e asm.arch={item[0].split(".")[0]}', f'pi 100 @ {at}'])
    with ThreadPoolExecutor() as pool:
        texts = list(pool.map(listed, made))
    for (name, features, model, bits, big, ready), text in zip(made, texts):
        # those with as and nasm start a program.
        lines = [] if features[0] != 'a' or name.endswith(('.as', '.nasm')) else [line for line in dict.fromkeys(text.split('\n')) if line and 'invalid' not in line][:20]
        shown = [f'{command} @ {at}' for command in ('pi 200', 'pdj 200', 'aoj 200', 'pie 200', 'aoip 200', 'e asm.pseudo=true; pi 100')] if features[1] == 'd' else []
        yield session(f'processor {name} {model} {bits} {"big" if big else "little"}', [opened, *ready, *shown, *(f'pa {line}' for line in lines)], name not in decoders.ADDED)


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
    for made in dict(commands=commands, limits=limits, nested=nested, lists=lists, orders=orders, processors=processors, kept=kept)[sys.argv[1]](*sys.argv[2:]):
        print(json.dumps(made))
