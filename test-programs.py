"""the plugins that are programs of their own, in the package and in the native reference, side by side.

python3 test-programs.py <out> goresym    what it finds in programs of four go versions, built here, and in go itself. needs go and the network
python3 test-programs.py <out> keystone   each assembler on the instructions that rizin prints for random bytes
python3 test-programs.py <out> retdec <file>...   the smallest, one in the middle and the largest function of each file, up to 100 blocks
python3 test-programs.py <out> record    the answers of such a run become the recorded ones in expected.json, <out> can come from another machine

finds both engines as test-ghidra.py does. answers that differ lie in <out>."""
import importlib
import json
import os
import random
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

side = importlib.import_module('test-ghidra')

MAIN = '''package main

import ("fmt"; "os"; "sort"; "strings")

type inner struct { small uint8; wide uint64 }
type point struct { x int8; y int64; names [3]*string; in inner; inner; text string; list []point; any interface{}; next *point; flag bool }

func (p *point) Sum(m map[string]int) (s int) {
	for k, v := range m { if strings.Contains(k, "a") { s += v } }
	return s + int(p.y)
}

func main() {
	w := os.Args
	sort.Strings(w)
	fmt.Println(point{x: 1, y: 2}, inner{}, (&point{}).Sum(map[string]int{"a": 1}))
}
'''
# the layout of the tables changed between them.
VERSIONS = ['1.12.17', '1.17.13', '1.20.14', '1.26.12']
SYSTEMS = ['linux/amd64', 'linux/386', 'linux/arm64', 'windows/amd64', 'darwin/arm64']
# native lists no strings where a section is large, string-limit.patch.
FOUND = ['e scr.color=0', 'goresym*', 'goresymj', 'goresym', 'afl', 'tsl', 'fl~! str.']

# assembler, bits, byte order. hexagon-assembler.patch lets rizin read the other lines of hexagon.
CHOSEN = [('x86.ks', 16, ''), ('x86.ks', 32, ''), ('x86.ks', 64, ''), ('arm.ks', 16, ''), ('arm.ks', 32, ''), ('arm.ks', 32, '-e'), ('arm.ks', 64, ''),
          ('mips.ks', 32, ''), ('mips.ks', 32, '-e'), ('mips.ks', 64, ''), ('ppc.ks', 32, '-e'), ('ppc.ks', 64, '-e'), ('ppc.ks', 64, ''),
          ('sparc.ks', 32, '-e'), ('sparc.ks', 64, '-e'), ('sysz.ks', 32, '-e'), ('sysz.ks', 64, '-e')]
WRITTEN = [('hexagon.ks', 32, '', 'nop'), ('hexagon.ks', 32, '', 'jump 0x1100'), ('x86.ks', 64, '', 'vaddps ymm0, ymm1, ymm2'), ('x86.ks', 64, '', 'jmp 0x1100'),
           ('x86.ks', 32, '', 'push ebp; mov ebp, esp'), ('x86.ks', 64, '', 'not an instruction'), ('arm.ks', 64, '', 'fmla v0.4s, v1.4s, v2.4s'),
           ('arm.ks', 32, '', 'mov r99, r0'), ('ppc.ks', 64, '-e', 'vaddfp 1, 2, 3'), ('sysz.ks', 64, '-e', 'lgr %r1, %r2')]


def go(*words, version=None, **more):
    """a version other than the one that is installed comes from golang.org/dl."""
    program = 'go'
    if version:
        program = Path(go('env', 'GOPATH')) / 'bin' / f'go{version}'
        if not program.exists():
            go('install', f'golang.org/dl/go{version}@latest')
            subprocess.run([program, 'download'], check=True, capture_output=True)
    return subprocess.run([program, *words], check=True, stdout=subprocess.PIPE, text=True, **more).stdout.strip()


def programs(out):
    source = out / 'source'
    source.mkdir(exist_ok=True)
    (source / 'main.go').write_text(MAIN)
    (source / 'go.mod').write_text('module h\n\ngo 1.12\n')
    for version in VERSIONS:
        for system in SYSTEMS:
            if (version, system) == ('1.12.17', 'darwin/arm64'):
                continue
            file = out / f"go-{version}-{system.replace('/', '-')}"
            target = dict(zip(('GOOS', 'GOARCH'), system.split('/')), CGO_ENABLED='0', GOTOOLCHAIN='local')
            go('build', '-ldflags=-s -w', '-o', str(file), '.', version=version, cwd=source, env=os.environ | target)
            yield file
    for name in 'go', 'gofmt':
        yield Path(shutil.copy(Path(go('env', 'GOROOT')) / 'bin' / name, out / f'large-{name}'))


def printed(out):
    file = out / 'bytes'
    file.write_bytes(random.Random(1).randbytes(4096))
    for name, bits, order in CHOSEN:
        chosen = [f"e asm.arch={name.split('.')[0]}", f'e asm.bits={bits}', f"e cfg.bigendian={'true' if order else 'false'}"]
        listing = side.native(file, [*chosen, 'pi 200 @! 1024 @ 0'])[0][-1][1]
        lines = [line for line in dict.fromkeys(listing.split('\n')) if line and not re.search(r'[^ -~]|["\\]|invalid|unaligned', line)]
        # keystone wants the mark that rizin leaves out.
        if name == 'mips.ks':
            lines = [re.sub(r'\b(zero|at|v[01]|a[0-3]|t\d|s[0-8]|k[01]|gp|sp|fp|ra|f\d+)\b', r'$\1', line) for line in lines]
        yield from ((name, bits, order, line) for line in lines[:40])


def assembled(name, bits, order, line):
    words = ['-a', name, '-b', str(bits), *filter(None, [order]), '-o', '0x1000', line]
    return [subprocess.run([*command, *words], capture_output=True, text=True, errors='replace', cwd=side.ROOT, timeout=side.LIMIT) for command in (
        [str(side.DRIVER.parent / 'rz-asm')], ['node', 'run-tool.cjs', os.environ['RZWEB_WASM_DIR'], 'rz-asm', '--'])]


def keystone(out, pool):
    lines = [*WRITTEN, *printed(out)]
    done, different = {}, 0
    for (name, *how), (one, other) in zip(lines, pool.map(lambda line: assembled(*line), lines)):
        good = done.setdefault(name, [0, 0])
        good[not one.stdout.strip()] += 1
        if (one.returncode, one.stdout, one.stderr) != (other.returncode, other.stdout, other.stderr):
            different += 1
            print(name, *how, 'native:', one.returncode, one.stdout.strip(), one.stderr.strip(), 'wasm:', other.returncode, other.stdout.strip(), other.stderr.strip())
    for name, (written, refused) in done.items():
        print(f'{name:12} {written:4} lines written, {refused:4} refused')
        different += not written
    return len(lines), different


def is_text(raw):
    try:
        return not re.search('[\0\x80-\x9f]', raw.decode())
    except UnicodeDecodeError:
        return False


def without_kept(raw, listed, theirs, ours):
    """the names of the package without those that native removes for a text whose bytes are none, format-texts.patch."""
    taken = {int(at, 16) for place, at, size in re.findall(r'^(0x\w+) (0x\w+) +\d+ +(\d+) ', listed, re.M)
             if not is_text(raw[int(place, 16):int(place, 16) + int(size)])}
    return [row for row in ours if row in theirs or int(row.split()[0], 16) not in taken]


def recovered(file, out):
    different = side.compare(file.name, file, FOUND, out)
    names = out / f'{file.name}-{len(FOUND) - 1}.native'
    if not different or not names.exists():
        return different
    (_, status, theirs), (_, other, ours) = (side.answer(one) for one in (names, names.with_suffix('.wasm')))
    listed = side.native(file, [FOUND[0], 'goresym', 'iz'])[0][-1][1]
    return different - (status == other and without_kept(file.read_bytes(), listed, theirs.splitlines(), ours.splitlines()) == theirs.splitlines())


def goresym(out, pool):
    files = list(programs(out))
    return len(files), sum(pool.map(lambda file: recovered(file, out), files))


def wide_argument(text):
    """an argument of thumb code has the width of its register here, like wide_arguments in compare.py."""
    return re.sub(r'\bint16_t(?= result\b)', 'int32_t', text)


def decompiled(file, out):
    # alone in a folder: native reads the debug file that lies beside a program, a session has one file.
    own = out / 'files' / Path(file).name / Path(file).name
    own.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(file, own)
    listed = side.native(own, ['aa', 'aflj'])[0]
    found = sorted((one for one in json.loads(listed[1][1] or '[]') if one['nbbs'] <= 100), key=lambda one: (one['nbbs'], one['offset'])) if len(listed) > 1 else []
    places = dict.fromkeys(one['offset'] for one in found[:1] + found[len(found) // 2:][:1] + found[-1:])
    return side.compare(own.name, own, ['aa', *(f'{show} @ {place}' for place in places for show in ('pdz', 'pdzj', 'pdz*', 'pdzo'))], out,
                       known=side.recorded('retdec', own.name), reads=wide_argument if own.name == 'thumb.o' else str) if places else 0


def retdec(out, pool, *files):
    return len(files), sum(pool.map(lambda file: decompiled(file, out), files))


if __name__ == '__main__':
    folder = Path(sys.argv[1]).resolve()
    folder.mkdir(parents=True, exist_ok=True)
    if sys.argv[2:] == ['record']:
        sys.exit(side.record('retdec', folder))
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        count, different = dict(goresym=goresym, keystone=keystone, retdec=retdec)[sys.argv[2]](folder, pool, *sys.argv[3:])
    print(f'{count} compared, {different} answers differ')
    sys.exit(bool(different or not count))
