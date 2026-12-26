# processors.py : code for every processor with each of its models, sizes and byte orders, and lines for those that have an assembler.
import json
import random
import subprocess
from tempfile import NamedTemporaryFile

SIZES = (32, 64, 16, 8)  # the order of targets.c
LENGTH = 1024


def ask(rizin, commands):
    with NamedTemporaryFile('w', suffix='.rz') as script:
        script.write('\n'.join(commands) + '\n')
        script.flush()
        return subprocess.run([rizin, '-N', '-q', '-e', 'scr.color=0', '-i', script.name, f'malloc://{LENGTH}'], stdin=subprocess.DEVNULL, capture_output=True, text=True, errors='replace').stdout


def generate(rizin):
    rows = json.loads(ask(rizin, ['Laj']).strip().splitlines()[-1])
    names = sorted(rows)
    listed = ask(rizin, [line for name in names for line in (f'echo processor {name}', f'e asm.arch={name}', 'e asm.cpu=?')])
    models = {part.split('\n')[0]: max(1, len(part.strip().split('\n')) - 1) for part in listed.split('processor ')[1:]}
    code, commands, marks = {}, [], []
    chance = random.Random(1)
    for number, name in enumerate(names):
        for model in range(min(32, models[name])):
            for size, bits in enumerate(SIZES):
                if str(bits) not in rows[name]['bits'].split():
                    continue
                for big in (0, 1):
                    key = bytes([number, size | big << 2 | model << 3])
                    data = chance.randbytes(LENGTH)
                    code[f'{name}-{model}-{bits}-{"big" if big else "little"}'] = key + data
                    if rows[name]['features'][0] == 'a':
                        marks.append(key)
                        commands += [f'echo code {len(marks) - 1}', f'e asm.arch={name}', f'e asm.bits={bits}', f'e cfg.bigendian={big}', f'wx {data[:256].hex()} @ 0', 'pi 60 @ 0']
    lines = {}
    for part in ask(rizin, commands).split('code ')[1:]:
        first, *text = part.strip().split('\n')
        if not first.isdigit():
            continue
        text = [line for line in dict.fromkeys(text) if line and 'invalid' not in line and 'inc' not in line]
        for at in range(0, len(text), 3):
            lines[f'{first}-{at}'] = marks[int(first)] + '\n'.join(text[at:at + 3]).encode()
    words = {word for text in lines.values() for line in text[2:].decode().split('\n') for word in line.split()[:1] if len(word) < 30}
    return names, code, lines, ''.join('"' + ''.join(c if c.isalnum() or c in '._' else f'\\x{ord(c):02x}' for c in word) + '"\n' for word in sorted(words) if word.isascii())
