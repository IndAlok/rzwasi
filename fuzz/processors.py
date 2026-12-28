# processors.py : code for every processor with each of its models, sizes and byte orders, and lines for those that have an assembler.
import json
import random
import subprocess
from pathlib import Path
from tempfile import NamedTemporaryFile

SIZES = (32, 64, 16, 8)  # the order of targets.c
LENGTH = 1024
ADDED = ['ghidra', 'jaguar-gpu', 'kvx', 'mc7', 'zpu', 'arm.ks', 'hexagon.ks', 'mips.ks', 'ppc.ks', 'sparc.ks', 'sysz.ks', 'x86.ks']  # those of plugins/, the same as in targets.c
# of the extension parser of rizin.
EXTENSIONS = (
    'a c d f h i m v smaia smepmp ssaia svinval svnapot svpbmt za128rs za64rs zacas zawrs zba zbb zbc zbkb zbkc zbkx zbs zca zcb zcd zce zcf zcmop zcmp '
    'zcmt zdinx zfa zfbfmin zfh zfhmin zfinx zhinx zhinxmin zic64b zicbom zicbop zicboz ziccamoa ziccif zicclsm ziccrse zicfilp zicfiss zicntr zicond zicsr '
    'zifencei zihintntl zihintpause zihpm zimop zk zkn zknd zkne zknh zkr zks zksed zksh zkt zmmul ztso zvbb zvbc zve32f zve32x zve64d zve64f zve64x '
    'zvfbfmin zvfbfwma zvfh zvfhmin zvkb zvkg zvkn zvknc zvkned zvkng zvknha zvknhb zvks zvksc zvksed zvksg zvksh zvkt zvl1024b zvl128b zvl16384b zvl2048b '
    'zvl256b zvl32768b zvl32b zvl4096b zvl512b zvl64b zvl65536b zvl8192b '
).split()


def ask(rizin, commands):
    with NamedTemporaryFile('w', suffix='.rz') as script:
        script.write('\n'.join(commands) + '\n')
        script.flush()
        return subprocess.run([rizin, '-N', '-q', '-e', 'scr.color=0', '-i', script.name, f'malloc://{LENGTH}'], stdin=subprocess.DEVNULL, capture_output=True, text=True, errors='replace').stdout


def packets(data, short):
    """hexagon code of whole packets: bits 14 and 15 end one, only a whole one is lifted."""
    whole = bytearray(data)
    for at in range(1, len(whole), 4):
        whole[at] = whole[at] & 0x3f | (0xc0 if short or at // 4 % 3 == 2 else 0x40)
    return bytes(whole)


def every(rizin):
    rows = json.loads(ask(rizin, ['Laj']).strip().splitlines()[-1])
    small = Path(rizin).resolve().parents[2] / 'bin' / 'rizin'
    if small.exists() and (more := sorted(set(rows) - set(json.loads(ask(small, ['Laj']).strip().splitlines()[-1])))) != sorted(ADDED):
        raise SystemExit(f'the processors of plugins/ are {more}: add them to ADDED in processors.py and to added in targets.c')
    names = sorted(rows, key=lambda name: (ADDED.index(name) + 1 if name in ADDED else 0, name))
    listed = ask(rizin, [line for name in names for line in (f'echo processor {name}', f'e asm.arch={name}', 'e asm.cpu=?')])
    models = {part.split('\n')[0]: part.strip().split('\n')[1:] or [''] for part in listed.split('processor ')[1:]}
    return names, [(name, rows[name]['features'], model, models[name][model], size, bits, big) for name in names for model in range(min(32, len(models[name])))
                   for size, bits in enumerate(SIZES) if str(bits) in rows[name]['bits'].split() for big in (0, 1)]


def models(rizin):
    """the name of each model, and the names an elf file of riscv has: its extensions with their versions."""
    names, found = every(rizin)
    texts = {f'{name}-{model}': bytes([names.index(name), size | model << 3]) + text.encode() for name, _, model, text, size, _, big in found if not big}
    key = bytes([names.index('riscv'), 1])
    parts = [EXTENSIONS[at:at + 6] for at in range(0, len(EXTENSIONS), 6)] + [EXTENSIONS]
    for number, part in enumerate(parts):
        texts[f'riscv-versions-{number}'] = key + f'rv64i2p1_{"_".join(name + "1p0" for name in part)}\n{",".join(part)}'.encode()
        texts[f'riscv-names-{number}'] = key + f'rv32i2p1_{"_".join(part)}\n{" ".join(part)}'.encode()
    return texts


def generate(rizin):
    names, found = every(rizin)
    code, commands, marks = {}, [], []
    chance = random.Random(1)
    for name, features, model, _, size, bits, big in found:
        key = bytes([names.index(name), size | big << 2 | model << 3])
        data = chance.randbytes(LENGTH)
        code[f'{name}-{model}-{bits}-{"big" if big else "little"}'] = key + data
        if name == 'hexagon':
            for part in range(20):
                code[f'hexagon-packets-{part}-{"big" if big else "little"}'] = key + packets(chance.randbytes(LENGTH), part % 2)
        # x86.ks and x86.nz only assemble, their lines come from x86. those with as and nasm start a program.
        if features[0] == 'a' and not name.endswith(('.as', '.nasm')):
            marks.append(key)
            commands += [f'echo code {len(marks) - 1}', f'e asm.arch={name.split(".")[0]}', f'e asm.bits={bits}', f'e cfg.bigendian={big}', f'wx {data[:256].hex()} @ 0', 'pi 60 @ 0']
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
