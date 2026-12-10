"""the answers of the plugin in the package and in the native reference, side by side.

python3 test-ghidra.py <out> <file>...      every command on the largest functions of each file
python3 test-ghidra.py <out> record         the answers of such a run become the recorded ones in expected.json, <out> can come from another machine
python3 test-ghidra.py <out> languages      every processor description on bytes without a meaning
python3 test-ghidra.py <out> project <file> what a person changed is still in the text when the project is opened again
python3 test-ghidra.py <out> tests <folder> the tests of the plugin itself. <folder> is its folder `test`, with rizin-testbins in it. `record` takes this run too

finds the package with $RZWEB_WASM_DIR and the native session with the same plugins with $DRIVER. answers that differ lie in <out>."""
import base64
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

from compare import class_of, digest, expected

ROOT = Path(__file__).resolve().parent
VERSION = (ROOT / 'VERSION').read_text().strip()
DRIVER = Path(os.environ['DRIVER']).resolve()
LIMIT = int(os.environ.get('LIMIT', 300))
FUNCTIONS = int(os.environ.get('FUNCTIONS', 12))
SHOWS = ['pdg', 'pdgo', 'pdgj', 'pdg*', 'pdgx', 'pdgd', 'pdgsd 8']
STAGES = {'ghidra': 'aaa', 'retdec': 'aa'}


def parse(raw):
    rows, at = [], 0
    while (end := raw.find(b'\n', at)) >= 0:
        status, size = raw[at:end].split()
        rows.append((status.decode(), raw[end + 1:end + 1 + int(size)].decode(errors='replace')))
        at = end + 1 + int(size)
    return rows


def comparable(step, text):
    if step.startswith('pdgd'):
        # types that are equal otherwise stand in the order of their addresses, each part of the text ends with a line of its own.
        return '\n  <'.join('\n'.join(sorted(re.split(r'\n(?=    <\w)', part))) for part in text.split('\n  <'))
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


def recorded(suite, name):
    return {step: known for (_, step), (known, _) in expected(suite, Path(name)).items()}


def compare(name, file, steps, out, folder=ROOT, known={}, reads=lambda text: text, only_native=[]):
    """what a step reads by a name in the folder is a file of the package's session too. known has the recorded answers, reads what a sample of a compiler changes in native's. native runs only_native behind the first step."""
    read = [line.split()[1] for line in steps if line.startswith(('to ', 'Po '))]
    files = {path: str(folder / path) for path in read}
    # native finds the debug information of a mach-o beside it.
    symbols = Path(f'{file}.dSYM/Contents/Resources/DWARF', Path(file).name)
    if symbols.is_file():
        files[str(symbols)] = str(symbols)
    (one, said, first), (other, also, second) = native(file, [*steps[:1], *only_native, *steps[1:]], folder), wasm(file, steps, files)
    del one[1:1 + len(only_native)]
    different, on_purpose = [], set()
    for i, step in enumerate(steps):
        answers = [(rows[i][0], comparable(step, rows[i][1])) if i < len(rows) else ('no answer', '') for rows in (one, other)]
        answers[0] = answers[0][0], reads(answers[0][1])
        # native says that a header was read when it was not (header-status).
        same = answers[0][1] == answers[1][1] if step.startswith('to ') else answers[0] == answers[1]
        if same and answers[0][0] != 'no answer':
            continue
        if all(status != 'no answer' for status, _ in answers) and digest('\n'.join(answers[1]).encode()) == known.get(step):
            on_purpose.add(step)
        else:
            different.append(step)
        for side, (status, text) in zip(('native', 'wasm'), answers):
            (out / f'{name}-{i}.{side}').write_text(f'{step}\n{status}\n{text}')
    (out / f'{name}.said').write_text(f'native:\n{said[-3000:]}\nwasm:\n{also[-3000:]}')
    unused = [step for step in known if step not in on_purpose and step not in different]
    print(f"{name:32} same {len(steps) - len(different) - len(on_purpose):4} on purpose {len(on_purpose):4} different {len(different):4}  native {first:6.1f} s  wasm {second:6.1f} s  {' | '.join(different[:4])}",
          flush=True)
    if unused:
        print(f"{name:32} no difference for the recorded answer to {', '.join(unused)}", flush=True)
    return len(different) + len(unused)


def answer(file):
    """what a step said. the notes of the json count characters, so each has the text that it covers instead."""
    step, status, text = file.read_text().split('\n', 2)
    if step.startswith(('pdgj', 'pdzj')):
        code, notes = (json.loads(text)[key] for key in ('code', 'annotations'))
        text = json.dumps([code, [note | {'start': code[note['start']:note['end']], 'end': ''} for note in notes]])
    text = re.sub(r'base64:(\S+)', lambda found: base64.b64decode(found[1]).decode(), text)
    return step, status, text


def record(suite, out, path=ROOT / 'expected.json'):
    """each file keeps the reason that has it in expected.json. the return value is what stands in the way."""
    register, found = json.loads(path.read_text()), {}
    for file in sorted(out.glob('*.wasm'), key=lambda file: int(file.stem.rpartition('-')[2])):
        step, said = file.read_bytes().split(b'\n', 1)
        if said.startswith(b'no answer\n'):
            return f'{file}: the package gave no answer. nothing is recorded.'
        found.setdefault(file.name.rpartition('-')[0], {})[step.decode()] = digest(said)
    for file in out.glob('*.answer'):
        found.setdefault(file.stem, {})['wanted'] = digest(file.read_bytes())
    reasons = {name: entry['answers'][suite] for entry in register.values() for name in entry['answers'].get(suite, {})}
    if missing := sorted(found.keys() - reasons.keys()):
        return f'write "{suite}": {{"{missing[0]}": {{}}}} into the answers of its reason in expected.json first. nothing is recorded. without a reason: {", ".join(missing)}'
    for name, files in reasons.items():
        if name in found:
            files[name] = {STAGES[suite]: found[name]}
        elif (out / f'{name}.said').exists():
            del files[name]
    for entry in register.values():
        if entry['answers'].get(suite) == {}:
            del entry['answers'][suite]
    path.write_text(json.dumps(register, indent=1, ensure_ascii=False) + '\n')
    print(f'{sum(map(len, found.values()))} answers of {len(found)} files recorded')


def largest(file, count):
    listed, _, _ = native(file, ['aaa', 'aflj'])
    found = json.loads(listed[1][1] or '[]') if len(listed) > 1 else []
    return sorted(found, key=lambda function: (-function['nbbs'], function['offset']))[:count]


def classes(file):
    """what gives native the class of each number of debug information, which it leaves out (type-classes)."""
    listed = native(file, ['aaa', 'tj'])[0]
    names = [kind['type'] for kind in json.loads(listed[1][1])] if len(listed) > 1 else []
    names = [name for name in names if class_of(name)]
    shown = native(file, ['aaa', *(f'tk "{name}"' for name in names)])[0][1:]
    return [f'tks "{name}" "{class_of(name)}"' for name, (_, text) in zip(names, shown) if text.strip() == 'None']


def functions(source, out):
    # alone in a folder: native reads the debug file that lies beside a program, a session has one file.
    file = out / 'files' / Path(source).name / Path(source).name
    file.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, file)
    different = compare(file.name, file, ['aaa', 'pdgss', *(f"{show} @ {function['offset']}" for function in largest(file, FUNCTIONS) for show in SHOWS)], out,
                        known=recorded('ghidra', file.name), only_native=classes(file))
    shutil.rmtree(file.parent)
    return different


def project(source, out):
    file, saved = Path(source).resolve(), out / 'saved.rzdb'
    found = largest(file, 3)
    at = found[0]['offset']
    kept = json.loads(native(file, ['aaa', f'afvlj @ {at}'])[0][1][1])
    name, other, *_ = [variable['name'] for place in ('stack', 'reg') for variable in kept.get(place, [])]
    changes = ['e ghidra.indent=2', 'e ghidra.linelen=90', 'e ghidra.nl.brace.ifelse=true', 'td "struct two { int first; char *second; };"',
               f'afn a_new_name @ {at}', f'afvn a_new_variable {name} @ {at}', f'afvt {other} "struct two *" @ {at}', f'CC a remark @ {at}']
    shows = [f"{show} @ {function['offset']}" for function in found for show in SHOWS[:4]]
    rows, _, _ = native(file, ['aaa', shows[0], *changes, *shows, f'Ps {saved}'])
    again, _, _ = native(file, [f'Po {saved}', *shows])
    different = [step for step, before, after in zip(shows, rows[2 + len(changes):-1], again[1:], strict=True) if before != after]
    if {status for status, _ in rows} != {'0'} or 'a_new_variable' not in rows[2 + len(changes)][1] or different:
        print(f'{file.name}: not in the project: {different}, status of the changes: {[status for status, _ in rows]}')
        return max(1, len(different))
    return compare(f'{file.name}-project', file, [f'Po {saved}', *shows], out)


def languages(out):
    file = out / 'bytes'
    file.write_bytes(random.Random(1).randbytes(4096))
    for language in native(file, ['pdgs'])[0][0][1].splitlines():
        yield re.sub(r'[^\w.-]', '_', language), file, [
            f'e ghidra.lang={language}', 'pdgsd 12', 'pdga', 'e asm.arch', f'e asm.cpu={language}', 'e asm.bits', 'e cfg.bigendian', 'pd 12', 'pdj 4', 'arp', 'aei', 'aes 4', 'ar', 'af', 'afi', *SHOWS[:-1],
            'pd 400', 'aoj 400', *(step for at in range(256, 4096, 256) for step in (f'af @ {at}', f'pdg @ {at}'))]


def written(source):
    fields, lines = {}, iter(source.read_text().splitlines())
    for line in lines:
        name, sign, value = line.partition('=')
        if line == 'RUN':
            yield fields
            fields = {}
        elif sign and name.isupper():
            fields[name] = '\n'.join(iter(lambda: next(lines), 'EOF')) if value == '<<EOF' else value


def own_test(name, fields, folder, out):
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
        # both sides open the file first, so what the test wants for that opens it again. without an address that is at 0, a prg stands at 0x801.
        words, again = shlex.split(fields.get('ARGS', '')), {'-B': ['oob {}'], '-F': ['e bin.force={}', 'oob 0x801']}
        settings = [line.format(words[i + 1]) for i in range(0, len(words), 2) for line in again[words[i]]]
        commands = ['e scr.utf8=false', 'e scr.color=0', *settings, *commands]
        different = compare(name, file, commands, out, folder)
        answer = ''.join(text for _, text in native(file, commands, folder)[0])
    # both sides can be wrong in the same way, only the test says so.
    answer, wanted, known = answer.strip() + '\n', fields['EXPECT'].strip() + '\n', recorded('ghidra', name).get('wanted')
    if 'BROKEN' in fields or answer == wanted and not known:
        return different
    (out / f'{name}.wanted').write_text(wanted)
    (out / f'{name}.answer').write_text(answer)
    on_purpose = answer != wanted and digest(answer.encode()) == known
    print(f"{name:32} {'answers' if answer == wanted else 'does not answer'} what the test wants{', on purpose' if on_purpose else ''}")
    return different + (not on_purpose)


def own_tests(folder, out):
    (out / 'zeros').write_bytes(bytes(2048))
    for source in sorted((folder / 'db/extras').iterdir()):
        for i, fields in enumerate(written(source), 1):
            yield re.sub(r'[^\w.-]', '_', f"{source.name}-{i}-{fields['NAME']}"), fields


if __name__ == '__main__':
    folder, *files = sys.argv[1:]
    folder = Path(folder).resolve()
    if files == ['record']:
        sys.exit(record('ghidra', folder))
    folder.mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        if files == ['languages']:
            jobs = [pool.submit(compare, *case, folder) for case in languages(folder)]
        elif files[0] == 'project':
            jobs = [pool.submit(project, files[1], folder)]
        elif files[0] == 'tests':
            source = Path(files[1]).resolve()
            jobs = [pool.submit(own_test, *test, source, folder) for test in own_tests(source, folder)]
        else:
            # ghidra does not know webassembly, and our analysis of it is another one.
            jobs = [pool.submit(functions, file, folder) for file in files if not file.endswith('.wasm')]
        different = sum(job.result() for job in jobs)
    print(f'{len(jobs)} compared, {different} answers differ')
    sys.exit(bool(different or not jobs))
