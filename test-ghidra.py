"""the answers of the plugin in the package and in the native reference, side by side.

python3 test-ghidra.py <out> <file>...      every command on the largest functions of each file
python3 test-ghidra.py <out> languages      every processor description on bytes without a meaning
python3 test-ghidra.py <out> tests <folder> the tests of the plugin itself. <folder> is its folder `test`, with rizin-testbins in it

finds the package with $RZWEB_WASM_DIR and the native session with the same plugins with $DRIVER. answers that differ lie in <out>."""
import json
import os
import random
import re
import shlex
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from itertools import groupby
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VERSION = (ROOT / 'VERSION').read_text().strip()
DRIVER = Path(os.environ['DRIVER']).resolve()
LIMIT = int(os.environ.get('LIMIT', 300))
FUNCTIONS = int(os.environ.get('FUNCTIONS', 12))
SHOWS = ['pdg', 'pdgo', 'pdgj', 'pdg*', 'pdgx', 'pdgd', 'pdgsd 8']


def parse(raw):
    """(status, answer) of each step, as far as the session came."""
    rows, at = [], 0
    while (end := raw.find(b'\n', at)) >= 0:
        status, size = raw[at:end].split()
        rows.append((status.decode(), raw[end + 1:end + 1 + int(size)].decode(errors='replace')))
        at = end + 1 + int(size)
    return rows


def comparable(step, text):
    """the answer without what depends on the addresses of one run."""
    if step.startswith('pdgd'):
        # types that are equal otherwise stand in the order of their addresses.
        return '\n'.join(sorted(re.split(r'\n(?=    <\w)', text)))
    if not step.startswith('pdgx'):
        return text
    # calls, operations and the space of a load. no operation names the constant of a space.
    text = re.sub(r'(<addr space="(?:fspec|iop)" offset=")\w+', r'\1pointer', text)
    named = {ref for operation in re.findall(r'<op .*?</op>', text, re.S) for ref in re.findall(r'<addr ref="(\w+)"', operation)}
    text = re.sub(r'(<addr space="const" offset=")\w+(" size="8" ref="(\w+)")',
                  lambda found: found[0] if found[3] in named else f'{found[1]}pointer{found[2]}', text)
    # constants stand in the order of their values, and some of them are addresses.
    constants = iter(sorted(re.findall(r'<high [^>]*class="constant".*?</high>', text, re.S), key=lambda high: re.sub(r'repref="\w+"', '', high) + high))
    text = re.sub(r'<high [^>]*class="constant".*?</high>', lambda _: next(constants), text, flags=re.S)
    # they stand in the order of their values.
    return ''.join(line for places, lines in groupby(text.splitlines(True), lambda line: line.lstrip().startswith('<addr space='))
                   for line in (sorted(lines) if places else lines))


def run(command, text=None, folder=ROOT):
    start = time.time()
    try:
        done = subprocess.run(command, input=text, capture_output=True, timeout=LIMIT, cwd=folder)
        output, said = done.stdout, done.stderr.decode(errors='replace') + (f'\nexit {done.returncode}' if done.returncode else '')
    except subprocess.TimeoutExpired as late:
        output, said = late.stdout or b'', (late.stderr or b'').decode(errors='replace') + '\ntime is up'
    return parse(output), said, time.time() - start


def native(file, steps, folder=ROOT):
    return run([str(DRIVER), VERSION, str(file), '--status', *steps], folder=folder)


def wasm(file, steps, files):
    line = json.dumps({'file': str(file), 'files': files, 'steps': [*steps, '@close']}) + '\n'
    return run(['node', 'session.cjs', os.environ['RZWEB_WASM_DIR']], line.encode())


def compare(name, file, steps, out, folder=ROOT):
    """what a step reads by a name in the folder is a file of the package's session too."""
    read = [line.split()[1] for line in steps if line.startswith('to ')]
    (one, said, first), (other, also, second) = native(file, steps, folder), wasm(file, steps, {path: str(folder / path) for path in read})
    different = []
    for i, step in enumerate(steps):
        answers = [(rows[i][0], comparable(step, rows[i][1])) if i < len(rows) else ('no answer', '') for rows in (one, other)]
        # native says that a header was read when it was not (header-status).
        same = answers[0][1] == answers[1][1] if step.startswith('to ') else answers[0] == answers[1]
        if same and answers[0][0] != 'no answer':
            continue
        different.append(step)
        for side, (status, text) in zip(('native', 'wasm'), answers):
            (out / f'{name}-{i}.{side}').write_text(f'{step}\n{status}\n{text}')
    (out / f'{name}.said').write_text(f'native:\n{said[-3000:]}\nwasm:\n{also[-3000:]}')
    print(f"{name:32} same {len(steps) - len(different):4} different {len(different):4}  native {first:6.1f} s  wasm {second:6.1f} s  {' | '.join(different[:4])}",
          flush=True)
    return len(different)


def functions(source, out):
    # alone in a folder: native reads the debug file that lies beside a program, a session has one file.
    file = out / 'files' / Path(source).name / Path(source).name
    file.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, file)
    listed, _, _ = native(file, ['aaa', 'aflj'])
    found = json.loads(listed[1][1] or '[]') if len(listed) > 1 else []
    largest = sorted(found, key=lambda function: (-function['nbbs'], function['offset']))[:FUNCTIONS]
    different = compare(file.name, file, ['aaa', 'pdgss', *(f"{show} @ {function['offset']}" for function in largest for show in SHOWS)], out)
    shutil.rmtree(file.parent)
    return different


def languages(out):
    """(name, file, steps) for each id of `pdgs`."""
    file = out / 'bytes'
    file.write_bytes(random.Random(1).randbytes(4096))
    for language in native(file, ['pdgs'])[0][0][1].splitlines():
        yield re.sub(r'[^\w.-]', '_', language), file, [
            f'e ghidra.lang={language}', 'pdgsd 12', 'pdga', 'e asm.arch', f'e asm.cpu={language}', 'e asm.bits', 'e cfg.bigendian', 'pd 12', 'pdj 4', 'arp', 'aei', 'aes 4', 'ar', 'af', 'afi', *SHOWS[:-1],
            'pd 400', 'aoj 400', *(step for at in range(256, 4096, 256) for step in (f'af @ {at}', f'pdg @ {at}'))]


def written(source):
    """the fields of each test in a file of rz-test."""
    fields, lines = {}, iter(source.read_text().splitlines())
    for line in lines:
        name, sign, value = line.partition('=')
        if line == 'RUN':
            yield fields
            fields = {}
        elif sign and name.isupper():
            fields[name] = '\n'.join(iter(lambda: next(lines), 'EOF')) if value == '<<EOF' else value


def own_test(name, fields, folder, out):
    """both sides, and the answer that the test asks for."""
    # a program of the system would write past the driver.
    commands = [re.sub(r' *\| grep (\w+)$', r'~\1', line) for line in fields['CMDS'].splitlines() if line.strip()]
    if commands[0].startswith('!rz-asm'):
        words = shlex.split(commands[0])[1:]
        answer, other = (subprocess.run([*command, *words], capture_output=True, text=True, cwd=ROOT).stdout for command in (
            [str(DRIVER.parent / 'rz-asm')], ['node', 'run-tool.cjs', os.environ['RZWEB_WASM_DIR'], 'rz-asm', '--']))
        different = answer != other
        if different:
            print(name, answer, other, sep='\n')
    else:
        file = folder / fields['FILE']
        if not file.is_file():
            if 'rizin-testbins' in fields['FILE']:
                raise SystemExit(f'{file} is missing')
            file = out / 'zeros'
            commands.insert(0, 'e io.cache=true')
        # both sides open the file first, so what the test wants for that opens it again.
        words, again = shlex.split(fields.get('ARGS', '')), {'-B': ['oob {}'], '-F': ['e bin.force={}', 'oob']}
        settings = [line.format(words[i + 1]) for i in range(0, len(words), 2) for line in again[words[i]]]
        commands = ['e scr.utf8=false', 'e scr.color=0', *settings, *commands]
        different = compare(name, file, commands, out, folder)
        answer = ''.join(text for _, text in native(file, commands, folder)[0])
    if answer.strip() != fields['EXPECT'].strip() and 'BROKEN' not in fields:
        (out / f'{name}.wanted').write_text(fields['EXPECT'].strip() + '\n')
        (out / f'{name}.answer').write_text(answer.strip() + '\n')
        print(f'{name:32} native does not answer what the test wants')
    return different


def own_tests(folder, out):
    (out / 'zeros').write_bytes(bytes(2048))
    for source in sorted((folder / 'db/extras').iterdir()):
        for i, fields in enumerate(written(source), 1):
            yield re.sub(r'[^\w.-]', '_', f"{source.name}-{i}-{fields['NAME']}"), fields


if __name__ == '__main__':
    folder, *files = sys.argv[1:]
    folder = Path(folder).resolve()
    folder.mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        if files == ['languages']:
            jobs = [pool.submit(compare, *case, folder) for case in languages(folder)]
        elif files[0] == 'tests':
            source = Path(files[1]).resolve()
            jobs = [pool.submit(own_test, *test, source, folder) for test in own_tests(source, folder)]
        else:
            # ghidra does not know webassembly, and our analysis of it is another one.
            jobs = [pool.submit(functions, file, folder) for file in files if not file.endswith('.wasm')]
        different = sum(job.result() for job in jobs)
    print(f'{len(jobs)} compared, {different} answers differ')
    sys.exit(bool(different or not jobs))
