"""options.py [--reference <programs>] [--package <dist>] [--sanitized <programs>] <output> <seed> <count> : the programs of the package with random options, a process for each run.

findings as in answers.py. each one is repeated with fewer words as long as it stays the same, and named after what is left.
"""
import argparse
import json
import os
import random
import re
import subprocess
import sys
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parent.parent)]
from answers import OPTIONS as SANITIZER, SMALL, ends
from compare import ENVIRONMENT, Answer, judge
from sessions import LONG, NUMBERS, TEXTS as ANY

LIMIT = 60
# node passes only whole characters on to a program.
TEXTS = [text for text in ANY if text.isprintable() or text.isascii()]
FILES = ('functions.elf', 'tiny', 'mac.o', 'pe32.exe', 'text', 'broken')
ARCH = ('x86', 'arm', 'mips', 'ppc', 'riscv', 'null', 'java', 'dalvik', '6502', 'x86_64', 'nosuch')
BITS = ('8', '16', '32', '64', '0', '-1', '7', '128', 'x')
HEX = ('90', '9090c3', '9', 'zz', '', '7f454c46', 'f' * 4001, '90 90', '0x90', '..90', '5589e5')
COMMANDS = ('ij', 'afl', 'aa;aflj', 'pd 3', 'px 16', 's 1;s', '?e a', 'nosuch', 'pd -3', '?v $$', 'iz~a', 'wx 90;px 1', '')
ALGORITHMS = ('md5', 'sha256', 'crc32', 'all', 'md5,sha1', 'entropy', 'aes-ecb', 'aes-cbc', 'rc4', 'rot', 'xor', 'base64', 'nosuch', '', 'ssdeep', 'blowfish', 'des-ecb')
SETTINGS = ('asm.bits=16', 'asm.arch=arm', 'bin.cache=true', 'io.va=false', 'cfg.bigendian=true', 'nosuch=1', '=', 'asm.bits=', 'scr.color=3', '')
ORDER = ('big', 'little', 'x', '')
# the options of each program with what they take, nothing for a flag. those that debug, start a program, load a library, run a script, connect or list the io plugins are left out.
TOOLS = {
    'rizin': dict.fromkeys(('-0', '-1', '-2', '-A', '-f', '-M', '-n', '-nn', '-NN', '-q', '-T', '-u', '-w', '-x', '-X', '-z', '-zz')) | {
        '-a': ARCH, '-b': BITS, '-B': NUMBERS, '-c': COMMANDS, '-e': SETTINGS, '-E': ORDER, '-F': ('elf', 'pe', 'any', 'nosuch', ''), '-k': ('linux', 'nosuch', ''), '-m': NUMBERS,
        '-p': FILES, '-s': NUMBERS},
    'rz-bin': dict.fromkeys(('-A', '-c', '-cc', '-d', '-e', '-ee', '-E', '-g', '-H', '-i', '-I', '-j', '-l', '-M', '-p', '-P', '-q', '-qq', '-r', '-R', '-s', '-S', '-SS', '-SSS',
                             '-T', '-u', '-U', '-V', '-w', '-x', '-Y', '-z', '-zz', '-zzz', '-Z')) | {
        '-@': NUMBERS, '-a': ARCH, '-b': BITS, '-B': NUMBERS, '-C': ('elf:90:41', 'mach0:90', 'pe:zz', ':', '', 'nosuch:90'), '-D': ('c++', 'all', 'nosuch', 'java', ''), '-f': TEXTS,
        '-F': ('elf', 'pe', 'nosuch', ''), '-G': NUMBERS, '-k': ('*', 'a=1', '', '['), '-K': ALGORITHMS, '-m': NUMBERS, '-n': ('main', 'nosuch', ''), '-N': ('4:9', '-1:0', ':', '9:4', 'x'),
        '-o': ('out', ''), '-O': ('help', 'd/s/1', 'p/.text/0', 'nosuch', '', 'e/0x10', 'C', 'a/l/x')},
    'rz-asm': dict.fromkeys(('-A', '-B', '-C', '-d', '-D', '-e', '-I', '-E', '-j', '-L', '-q', '-x', '-w')) | {
        '-a': ARCH, '-b': BITS, '-c': ('cortex', 'v8', 'nosuch', ''), '-f': FILES, '-F': ('x86.pseudo', 'att2intel:', ':', '', 'nosuch'), '-i': NUMBERS, '-k': ('linux', 'nosuch'),
        '-l': NUMBERS, '-m': ARCH, '-o': NUMBERS, '-O': ('out', ''), '-s': ('intel', 'masm', 'nosuch', '')},
    'rz-ax': dict.fromkeys(('-a', '-b', '-B', '-d', '-D', '-e', '-E', '-f', '-F', '-H', '-i', '-I', '-k', '-l', '-L', '-n', '-N', '-o', '-p', '-r', '-s', '-S', '-u', '-w', '-x',
                            '=2', '=36', '=0', '=-1', '=99', '=10', '=16')),
    'rz-hash': dict.fromkeys(('-B', '-j', '-k', '-L', '-q', '-qq')) | {
        '-a': ALGORITHMS, '-b': NUMBERS, '-c': HEX, '-e': ORDER, '-D': ALGORITHMS, '-E': ALGORITHMS, '-f': NUMBERS, '-t': NUMBERS, '-I': HEX, '-i': ('1', '0', '-1', '100', 'x'),
        '-S': (*HEX, '^90', '@tiny', '@nosuch'), '-K': (*HEX, '@tiny', '@'), '-s': TEXTS, '-x': HEX},
    'rz-diff': dict.fromkeys(('-i', '-j', '-q', '-V', '-A', '-B', '-C', '-T')) | {
        '-a': ARCH, '-b': BITS, '-d': ('myers', 'leven', 'lcs-roll', 'ssdeep', 'nosuch', ''), '-e': SETTINGS, '-0': (*COMMANDS, 'main', '0'), '-1': (*COMMANDS, 'main', '0'),
        '-t': ('bytes', 'lines', 'functions', 'classes', 'command', 'entries', 'fields', 'graphs', 'imports', 'libraries', 'sections', 'strings', 'symbols', 'nosuch', '')},
    'rz-find': dict.fromkeys(('-B', '-C', '-i', '-j', '-m', '-n', '-r', '-q', '-V', '-X', '-z', '-Z')) | {
        '-a': NUMBERS, '-b': NUMBERS, '-e': ('[a-z]+', '(', '', '|', '\\', 'a*', '\\x'), '-f': NUMBERS, '-t': NUMBERS, '-F': FILES, '-M': HEX, '-s': TEXTS, '-w': TEXTS, '-I': ('puts', ''),
        '-S': ('main', ''), '-x': HEX},
}
WORDS = {
    'rz-asm': ('nop', 'mov eax, 1; ret', '90c3', '9', '', 'nosuch', '-', '.org 0x10;nop', '.string "a"', 'a: jmp a', 'zz', '5589e5', '%s%n'),
    'rz-ax': (*NUMBERS, *TEXTS, *LONG[:4], '33+3', '6.3+2.1', '0b11', '10b', '1h', '0o7', '192.168.0.1', '16 0xffff', '-'),
}
# the path of a program, the line of an assertion, the time in the head of a difference, what only a build with a network or a mapped file says.
OWN = ((rb'(?m)^((?:ERROR: )?)/\S*/(?:rizin|rz-\w+|option\.cjs): ', rb'\1'), (rb'\(line \d+\)', b''), (rb'(?m)^((?:---|\+\+\+) .*) \w{3} \w{3} +\d+ [\d:]{8} \d{4}\b', rb'\1'),
       (rb'(?m)^(?:ERROR: Incomplete buffer read|rz_socket_).*\n', b''))


def plain(text):
    for own, instead in OWN:
        text = re.sub(own, instead, text)
    return text


def random_words(tool, rng):
    words = []
    for _ in range(rng.choice((0, 1, 1, 2, 2, 3, 5))):
        option = rng.choice(list(TOOLS[tool]))
        words.append(option)
        if given := TOOLS[tool][option]:
            words.append(rng.choice(LONG) if rng.randrange(20) == 0 else rng.choice(given))
    count = 2 if tool == 'rz-diff' else 1
    choices = WORDS.get(tool, FILES)
    words += [rng.choice(choices) for _ in range(count if rng.randrange(8) else rng.randrange(4))]
    # a prompt has nobody to answer it, and one argument has room for 128 kb.
    return [*(('-N', '-qq', '-e', 'scr.color=0') if tool == 'rizin' else ()), *(word[:100000].replace('\0', '') for word in words)]


def run(kind, programs, samples, tool, words):
    """the answers of a run and, when it ended by itself or never, how."""
    with TemporaryDirectory() as folder:
        for name in FILES:
            copyfile(samples / name, Path(folder, name))
        if kind == 'package':
            argv = ['node', '--stack-trace-limit=30', Path(__file__).with_name('option.cjs').resolve(), programs, tool]
        elif kind == 'reference':
            argv = ['prlimit', f'--data={SMALL}', programs / tool]
        else:
            argv = [programs / tool]
        try:
            done = subprocess.run([*map(str, argv), *(word.encode('utf8', 'surrogateescape') for word in words)], stdin=subprocess.DEVNULL, capture_output=True, cwd=folder,
                                  env=dict(ENVIRONMENT, ASAN_OPTIONS=SANITIZER, LC_ALL='C.UTF-8'), timeout=LIMIT)
        except subprocess.TimeoutExpired:
            return None, 'never ended', ''
        said = done.stderr.replace(folder.encode(), b'')
        text = said[-60000:].decode('utf8', 'replace')
        if done.returncode < 0 or done.returncode > 128 or 'ERROR: AddressSanitizer' in text or re.search(r'^(\w*Error|Aborted)\b', text, re.M) and kind == 'package' and 'wasm' in text:
            return None, f'exit {done.returncode} {ends(text)}', text
        left = b''.join(path.name.encode() + b'\n' + path.read_bytes() for path in sorted(Path(folder).iterdir()) if path.is_file() and (path.name not in FILES or path.read_bytes() != (samples / path.name).read_bytes()))
        return [Answer(done.returncode, plain(done.stdout.replace(folder.encode(), b''))), Answer(None, plain(said)), Answer(None, left)], None, text


def examine(engines, samples, tool, words):
    """kind, group and detail of what is wrong, or nothing."""
    results = {kind: run(kind, programs, samples, tool, words) for kind, programs in engines.items()}
    native = results.get('reference', (None, None, ''))[1]
    for kind, (answers, ended, said) in results.items():
        if kind != 'reference' and ended:
            return f'{kind} ended', ended, dict(native=native, said=said[-4000:])
    if 'package' not in results:
        return None
    first = results['package'][0]
    for kind, other in (('second answer differs', run('package', engines['package'], samples, tool, words)[0]), ('native answers differently', results.get('reference', (first,))[0])):
        for part, left, right in zip(('output', 'errors', 'files'), other or [], first):
            outcome, where = judge(left, right)
            # into a pipe the console writes at once and printf when the program ends, so natively two parts can change places.
            if outcome == 'different' and (left.status != right.status or sorted(b''.join(left.text.split())) != sorted(b''.join(right.text.split()))):
                return kind, part, where
    return None


def smallest(engines, samples, tool, words, found):
    """the same finding with fewer words."""
    at = len(words) - 1
    while at >= 0 and len(words) > 1:
        fewer = words[:at] + words[at + 1:]
        if (tool != 'rizin' or fewer[:4] == ['-N', '-qq', '-e', 'scr.color=0']) and (again := examine(engines, samples, tool, fewer)) and again[:2] == found[:2]:
            words, found = fewer, again
        at -= 1
    return words, found


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ('--reference', '--package', '--sanitized', '--samples'):
        parser.add_argument(name, type=lambda text: Path(text).resolve(), default=os.environ.get('RZWEB_FIXTURES') if name == '--samples' else None)
    parser.add_argument('output', type=Path)
    parser.add_argument('seed', type=int)
    parser.add_argument('count', type=int)
    options = parser.parse_args()
    engines = {kind: getattr(options, kind) for kind in ('reference', 'package', 'sanitized') if getattr(options, kind)}
    rng = random.Random(options.seed)
    asked = [(tool, random_words(tool, rng)) for tool in TOOLS for _ in range(options.count)]
    groups = defaultdict(list)
    options.output.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory() as samples, ThreadPoolExecutor(len(os.sched_getaffinity(0))) as pool, open(options.output / 'findings.jsonl', 'w') as findings:
        samples = Path(samples)
        for name in FILES[:4]:
            copyfile(Path(options.samples, name), samples / name)
        (samples / 'text').write_bytes(b'hello, a line of text\nand another\n\0\xff\xfe')
        (samples / 'broken').write_bytes((samples / 'functions.elf').read_bytes()[:900])

        def one(case):
            found = examine(engines, samples, *case)
            return (case[0], *smallest(engines, samples, *case, found)) if found else None

        for row in filter(None, pool.map(one, asked)):
            tool, words, (kind, group, detail) = row
            findings.write(json.dumps(dict(kind=kind, tool=tool, words=[word[:300] for word in words], group=group, detail=detail)) + '\n')
            findings.flush()
            named = ' '.join(word for word in words if word in TOOLS[tool])
            groups[kind, f'{tool} {group}' if kind.endswith('ended') else f'{tool} {named} {group}'].append((words, detail))
    lines = [f'{len(asked)} runs, {sum(map(len, groups.values()))} findings in {len(groups)} groups']
    for (kind, group), found in sorted(groups.items(), key=lambda item: (item[0][0], -len(item[1]))):
        words, detail = min(found, key=lambda one: sum(map(len, one[0])))
        shown = {key: value for key, value in detail.items() if key != 'said'} if isinstance(detail, dict) else detail
        lines.append(f'{kind}: {len(found)} {group}\n    {[word[:80] for word in words]} {json.dumps(shown)[:400]}')
    (options.output / 'report.txt').write_text('\n'.join(lines) + '\n')
    print('\n'.join(lines))


if __name__ == '__main__':
    main()
