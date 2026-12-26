"""make the samples of the native comparison with gcc, binutils, llvm 19 and the lld that comes with rust."""
from ctypes import CDLL, c_void_p, c_char_p, c_int, c_uint, byref
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory
import argparse
from hashlib import sha256
import json

from formats import WRITTEN, generate as format_fixtures, imports
import programs

TARGETS = [
    ('mac.o', 'AArch64', 'arm64-apple-macosx12.0', 'generic'),
    ('arm.o', 'ARM', 'armv7-linux-gnueabi', 'generic'),
    ('a64.o', 'AArch64', 'aarch64-linux-gnu', 'generic'),
    ('ppc.o', 'PowerPC', 'powerpc-linux-gnu', 'generic'),
    ('rv.o', 'RISCV', 'riscv64-linux-gnu', 'generic-rv64'),
    ('rv32.o', 'RISCV', 'riscv32-linux-gnu', 'generic-rv32'),
    ('mips.o', 'Mips', 'mips-linux-gnu', 'mips32'),
    ('mipsel.o', 'Mips', 'mipsel-linux-gnu', 'mips32'),
    ('armbe.o', 'ARM', 'armebv7-linux-gnueabi', 'generic'),
    ('thumb.o', 'ARM', 'thumbv7m-none-eabi', 'cortex-m3'),
    ('a64be.o', 'AArch64', 'aarch64_be-linux-gnu', 'generic'),
    ('ppc64le.o', 'PowerPC', 'powerpc64le-linux-gnu', 'generic'),
    ('sparc.o', 'Sparc', 'sparc-linux-gnu', 'generic'),
    ('msp430.o', 'MSP430', 'msp430-unknown-elf', 'generic'),
    ('windows.obj', 'X86', 'x86_64-pc-windows-msvc', 'generic'),
    ('win32.obj', 'X86', 'i686-pc-windows-msvc', 'generic'),
    ('machintel.o', 'X86', 'x86_64-apple-macosx12.0', 'generic'),
    ('intel.o', 'X86', 'x86_64-linux-gnu', 'generic'),
    ('i386.o', 'X86', 'i386-linux-gnu', 'generic'),
    ('mac386.o', 'X86', 'i386-apple-macosx10.6', 'generic'),
    ('macarmv7.o', 'ARM', 'armv7-apple-ios7.0', 'generic'),
    ('arm64.obj', 'AArch64', 'aarch64-pc-windows-msvc', 'generic'),
    ('s390x.o', 'SystemZ', 's390x-linux-gnu', 'generic'),
    ('loong64.o', 'LoongArch', 'loongarch64-linux-gnu', 'loongarch64'),
    ('mips64.o', 'Mips', 'mips64-linux-gnuabi64', 'mips64'),
    ('ppc64.o', 'PowerPC', 'powerpc64-linux-gnu', 'generic'),
    ('sparc64.o', 'Sparc', 'sparcv9-linux-gnu', 'generic'),
    ('avr.o', 'AVR', 'avr-unknown-unknown', 'atmega328p'),
    ('hexagon.o', 'Hexagon', 'hexagon-unknown-linux-musl', 'hexagonv60'),
    ('bpf.o', 'BPF', 'bpfel', 'generic'),
    ('m68k.o', 'M68k', 'm68k-linux-gnu', 'generic'),
    ('xtensa.o', 'Xtensa', 'xtensa-unknown-elf', 'generic'),
]
# what builds each sample. the written ones need nothing, everything else is made by cc.
MADE_BY = {**dict.fromkeys(WRITTEN, ()), **{name: ('llvm',) for name, *_ in TARGETS}, 'records-pe64.exe': ('binutils',),
           'versions.exe': (), 'pe32.exe': ('llvm', 'binutils'), 'linked.macho': ('llvm', 'lld'), 'arm64.exe': ('llvm', 'lld')}
NAMES = MADE_BY.keys() | programs.NAMES | {
    'debug-pie', 'elf32', 'libexample.so', 'optimized', 'pe64.exe', 'imports.exe', 'stripped', 'tables', 'tiny', 'zero.elf',
    'high.elf', 'dwarf4', 'libmaths.so', 'rebased', 'changed', 'edited', 'edited-stripped',
}

# what the sources say about each sample, written down before an engine reads it: architecture, bits, byte order, entry and names of
# functions. None is not stated, and () is a file without names.
CALLED = ('inc', 'total', 'choose', 'main')
MACHINES = {'AArch64': ('arm', 64), 'ARM': ('arm', 32), 'PowerPC': ('ppc', 32), 'RISCV': ('riscv', 64), 'Mips': ('mips', 32), 'Sparc': ('sparc', 32),
            'MSP430': ('msp430', 16), 'X86': ('x86', 64), 'SystemZ': ('sysz', 64), 'LoongArch': ('loongarch', 64), 'AVR': ('avr', 16),
            'Hexagon': ('hexagon', 32), 'BPF': ('bpf', 64), 'M68k': ('m68k', 32), 'Xtensa': ('xtensa', 32)}
# where the triple decides: 'el' and 'le' at its end are little, the names below are big.
OTHER_BITS = {'riscv32': 32, 'mips64': 64, 'powerpc64': 64, 'powerpc64le': 64, 'sparcv9': 64, 'i686': 32, 'i386': 32}
BIG = {'powerpc', 'mips', 'armebv7', 'aarch64_be', 'sparc', 's390x', 'mips64', 'powerpc64', 'sparcv9', 'm68k'}


def machine(arch, triple):
    name, bits = MACHINES[arch]
    first = triple.split('-')[0]
    return name, OTHER_BITS.get(first, bits), 'BE' if first in BIG else 'LE'


INTEL = ('x86', 64, 'LE')
FACTS = {
    **{name: (*machine(arch, triple), None, CALLED if arch == 'Xtensa' else (*CALLED, 'run')) for name, arch, triple, _ in TARGETS},
    'answer.class': ('java', 32, 'BE', None, ('answer',)),
    'fixture.nes': ('6502', 8, 'LE', 0x8000, None),
    'raw.bin': (None, None, None, None, ()),
    'random.bin': (None, None, None, None, ()),
    **dict.fromkeys(('constant.wasm', 'flow.wasm', 'strings.wasm'), ('wasm', 32, 'LE', None, None)),
    'functions.elf': (*INTEL, 0x400200, ('main', 'choose', 'length', 'early', 'half')),
    'parts.elf': (*INTEL, 0x400200, ('main', 'split', 'other', 'exit', 'split.cold')),
    'texts.elf': (*INTEL, 0x400200, ('main',)),
    'stopped.core': (*INTEL, None, ()),
    'dos.exe': ('x86', 16, 'LE', None, None),
    'windows16.exe': ('x86', 16, 'LE', None, None),
    'dos.obj': ('x86', 16, 'LE', None, None),
    'answer.bflt': ('m68k', 32, 'BE', 0x40, None),
    'answer.luac': ('luac', None, 'LE', None, None),
    'answer.pyc': ('pyc', None, 'LE', None, ('<module>', '<module>.answer')),
    'answer.dex': ('dalvik', 32, 'LE', None, ('answer',)),
    'answer.bf': ('bf', None, None, 0, None),
    'bios.rom': ('x86', 16, 'LE', 0xffff0, None),
    'c166.bin': ('c166', 16, 'LE', None, None),
    'cube.dol': ('ppc', 32, 'BE', 0x80003100, None),
    'modem.gns1': ('arc', None, 'LE', 0x10000000, None),
    'amiga.hunk': ('m68k', 32, 'BE', None, ('_main', '_answer')),
    'boot.mbn': ('arm', 16, 'LE', 0x8000, None),
    'menuet.app': ('x86', 32, 'LE', 48, None),
    'watch.pebble': ('arm', 16, 'LE', 0x80, None),
    'plan9.out': ('x86', 32, 'LE', None, None),
    'station.psx': ('mips', 32, 'LE', 0x80010000, None),
    'master.sms': ('z80', None, 'LE', None, None),
    'drive.smd': ('m68k', 32, 'BE', 0x200, None),
    'sound.spc': ('spc700', None, 'LE', 0, None),
    'terse.te': ('x86', 32, 'LE', None, None),
    'versions.exe': (*INTEL, 0x140001000, None),
    'records-pe64.exe': (*INTEL, None, None),
    'pe64.exe': (*INTEL, None, None),
    'imports.exe': (*INTEL, None, None),
    'pe32.exe': ('x86', 32, 'LE', None, None),
    'arm64.exe': ('arm', 64, 'LE', None, None),
    'linked.macho': ('arm', 64, 'LE', None, (*CALLED, 'run')),
    'elf32': ('x86', 32, 'LE', None, ('inc', 'main')),
    'tiny': (*INTEL, None, ('inc', 'main')),
    'rebased': (*INTEL, None, ('inc', 'main')),
    'changed': (*INTEL, None, ('inc', 'main')),
    'debug-pie': (*INTEL, None, ('sum', 'other', 'main')),
    'optimized': (*INTEL, None, ('sum', 'other', 'main')),
    'edited': (*INTEL, None, ('extra', 'sum', 'other', 'main')),
    'stripped': (*INTEL, None, ()),
    'edited-stripped': (*INTEL, None, ()),
    'libexample.so': (*INTEL, None, ('greeting', 'square')),
    'libmaths.so': (*INTEL, None, ('area', 'main')),
    'dwarf4': (*INTEL, None, ('area', 'main')),
    'tables': (*INTEL, None, ('main',)),
    'high.elf': (*INTEL, 0xffff800000001000, ('main',)),
    'zero.elf': (*INTEL, 0, ('main',)),
    'classes': (*INTEL, None, ('main',)),
    'classes-stripped': (*INTEL, None, ()),
    'templates': (*INTEL, None, ('main',)),
    'globals': (*INTEL, None, ('main',)),
    'layouts': (*INTEL, None, ('shift', 'dispatch', 'main')),
}
# every source is in this repository. gcc adds its start files to the programs that it links with the c library.
LICENSE = 'LGPL-3.0-only'
STARTED = {'tiny', 'rebased', 'changed', 'debug-pie', 'optimized', 'edited', 'stripped', 'edited-stripped', 'libexample.so', 'libmaths.so', 'dwarf4',
           'tables', 'classes', 'classes-stripped', 'templates', 'globals', 'layouts'}

# distributions build other defaults into gcc.
PLAIN = ('-fcf-protection=none', '-fno-stack-protector', '-fno-stack-clash-protection', '-U_FORTIFY_SOURCE', '-Wl,-z,lazy')

# a loop, a switch, a local array, a global, a string and calls.
IR = b"""define i32 @inc(i32 %v) { %t = add i32 %v, 1 ret i32 %t }
define i32 @main() { %t = call i32 @inc(i32 2) ret i32 %t }
@greeting = private unnamed_addr constant [6 x i8] c"hello\\00"
@counter = global i32 7
define i32 @total(ptr %p, i32 %n) {
entry: br label %head
head: %i = phi i32 [ 0, %entry ], [ %j, %body ]
  %s = phi i32 [ 0, %entry ], [ %t, %body ]
  %c = icmp slt i32 %i, %n
  br i1 %c, label %body, label %out
body: %q = getelementptr i32, ptr %p, i32 %i
  %v = load i32, ptr %q
  %t = add i32 %s, %v
  %j = add i32 %i, 1
  br label %head
out: ret i32 %s
}
define i32 @choose(i32 %k) {
  switch i32 %k, label %d [ i32 0, label %a i32 1, label %b i32 2, label %e i32 3, label %f i32 4, label %g ]
a: ret i32 10
b: ret i32 25
e: ret i32 31
f: ret i32 47
g: ret i32 53
d: ret i32 -1
}
define i32 @run() {
  %box = alloca [4 x i32]
  %one = getelementptr [4 x i32], ptr %box, i32 0, i32 1
  store i32 5, ptr %one
  %old = load i32, ptr @counter
  %new = add i32 %old, 1
  store i32 %new, ptr @counter
  %sum = call i32 @total(ptr %box, i32 4)
  %pick = call i32 @choose(i32 %sum)
  %ch = load i8, ptr @greeting
  %w = zext i8 %ch to i32
  %r = add i32 %pick, %w
  ret i32 %r
}
"""
# llvm 19 cannot compile this for xtensa yet, only assemble it.
XTENSA = """
.globl inc
.type inc, @function
.align 4
inc:
  addi a2, a2, 1
  ret
.size inc, .-inc
.globl total
.type total, @function
.align 4
total:
  movi a4, 0
  movi a5, 0
.Lhead:
  bge a5, a3, .Lout
  l32i a6, a2, 0
  add a4, a4, a6
  addi a2, a2, 4
  addi a5, a5, 1
  j .Lhead
.Lout:
  or a2, a4, a4
  ret
.size total, .-total
.globl choose
.type choose, @function
.align 4
choose:
  beqz a2, .La
  movi a3, 1
  beq a2, a3, .Lb
  movi a2, 53
  ret
.La:
  movi a2, 10
  ret
.Lb:
  movi a2, 25
  ret
.size choose, .-choose
.globl main
.type main, @function
.align 4
main:
  addi a1, a1, -32
  s32i a0, a1, 16
  movi a2, 5
  s32i a2, a1, 4
  or a2, a1, a1
  movi a3, 4
  call0 total
  call0 choose
  l32i a0, a1, 16
  addi a1, a1, 32
  ret
.size main, .-main
"""


def objects(dest, targets=TARGETS):
    llvm = CDLL('libLLVM-19.so')
    ptr, string, integer = c_void_p, c_char_p, c_int
    assembly = b''.join(b'module asm "%s"\n' % line.encode() for line in XTENSA.splitlines())

    def bind(name, result, *args):
        fn = getattr(llvm, 'LLVM' + name)
        fn.restype, fn.argtypes = result, args
        return fn

    context = bind('GetGlobalContext', ptr)()
    buffer = bind('CreateMemoryBufferWithMemoryRangeCopy', ptr, string, ptr, string)
    parse = bind('ParseIRInContext', integer, ptr, ptr, ptr, ptr)
    lookup = bind('GetTargetFromTriple', integer, string, ptr, ptr)
    create = bind('CreateTargetMachine', ptr, ptr, string, string, string, integer, integer, integer)
    emit = bind('TargetMachineEmitToFile', integer, ptr, ptr, string, integer, ptr)
    layout = lambda machine: bind('CopyStringRepOfTargetData', string, ptr)(bind('CreateTargetDataLayout', ptr, ptr)(machine))
    for name, arch, triple, cpu in targets:
        for suffix in ('TargetInfo', 'Target', 'TargetMC', 'AsmPrinter', 'AsmParser')[:5 if arch == 'Xtensa' else 4]:
            bind('Initialize' + arch + suffix, None)()
        module, target, error = ptr(), ptr(), string()
        if lookup(triple.encode(), byref(target), byref(error)):
            raise RuntimeError(error.value)
        # the avr backend runs out of registers without optimisation.
        machine = create(target, triple.encode(), cpu.encode(), b'', int(arch == 'AVR'), 0, 0)
        if not machine:
            raise RuntimeError(triple)
        source = b'target datalayout = "%s"\n' % layout(machine) + (assembly if arch == 'Xtensa' else IR)
        if parse(context, buffer(source, len(source), b'fixture'), byref(module), byref(error)):
            raise RuntimeError(error.value)
        bind('SetTarget', None, ptr, string)(module, triple.encode())
        if emit(machine, module, str(dest / name).encode(), 1, byref(error)):
            raise RuntimeError(error.value)
        bind('DisposeTargetMachine', None, ptr)(machine)
        bind('DisposeModule', None, ptr)(module)


def rust_lld():
    root = run(['rustc', '--print', 'sysroot'], capture_output=True, text=True, check=True).stdout.strip()
    return Path(root, 'lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld')


def generate(dest):
    dest.mkdir(parents=True, exist_ok=True)
    objects(dest)
    format_fixtures(dest)
    programs.generate(dest)
    run([rust_lld(), '-flavor', 'darwin', '-arch', 'arm64', '-platform_version', 'macos', '12.0', '12.0', '-e', '_main',
         '-undefined', 'dynamic_lookup', '-o', dest / 'linked.macho', dest / 'mac.o'], check=True)
    run([rust_lld(), '-flavor', 'link', '/entry:main', '/subsystem:console', '/nodefaultlib', '/timestamp:0',
         f"/out:{dest / 'arm64.exe'}", dest / 'arm64.obj'], check=True)
    with TemporaryDirectory() as tmp:
        def build(program, *args, source=None):
            run([program, *(PLAIN if program == 'cc' else ()), *args], input=source, cwd=tmp, check=True)
        code = b'int inc(int x){return x+1;} int main(void){return inc(2);}\n'
        build('cc', '-O0', '-no-pie', '-x', 'c', '-', '-o', dest / 'tiny', source=b'static ' + code)
        Path(tmp, 'fixture.c').write_bytes(code)
        build('cc', '-m32', '-ffreestanding', '-fno-pie', '-nostdlib', '-no-pie', '-Wl,-e,main',
              'fixture.c', '-o', dest / 'elf32')
        build('cc', '-ffreestanding', '-fno-pie', '-c', 'fixture.c', '-o', 'temp.o')
        build('objcopy', '-O', 'pe-x86-64', 'temp.o', 'win.obj')
        build('ld', '-mi386pep', '--no-insert-timestamp', '-e', 'main', '-o', dest / 'pe64.exe', 'win.obj')
        (dest / 'imports.exe').write_bytes(imports((dest / 'pe64.exe').read_bytes()))
        sample = """#include <stdio.h>
int sum(int n) { return n > 0 ? n + sum(n-1) : 0; }
int other(void) { return 42; }
int main(int n, char **v) {
    int t = 0;
    for (int i = 0; i < n; i++) t += i % 2 ? i : sum(i);
    printf("value %d\\n", t);
    return t;
}
"""
        Path(tmp, 'sample.c').write_text(sample)
        build('cc', '-fPIE', '-pie', '-g', '-O0', '-fdebug-prefix-map=' + tmp + '=/fixture',
              'sample.c', '-o', dest / 'debug-pie')
        build('cc', '-O2', '-fPIE', '-pie', '-g', '-fdebug-prefix-map=' + tmp + '=/fixture',
              'sample.c', '-o', dest / 'optimized')
        build('cc', '-shared', '-fPIC', '-O2', '-Wl,-soname,libexample.so.1', '-x', 'c', '-',
              '-o', dest / 'libexample.so', source='''const char *greeting(void) { return "café, 東京\\0goodbye"; }
              int square(int n) { return n * n; }
              '''.encode())
        build('cc', '-O0', '-fno-pie', '-no-pie', '-x', 'c', '-', '-o', dest / 'tables',
              source=b'''const unsigned short palette[] = {0,1,255,256,65535};
              const char *names[] = {"north", "south", "east", "west"};
              unsigned char pixels[65536];
              int main(int n, char **v) { return names[n%4][0] + palette[n%5] + pixels[n%256]; }
              ''')
        build('strip', '-o', dest / 'stripped', dest / 'debug-pie')
        # the same program after a small edit: a new function, one more statement and another string.
        edited = (sample.replace('int sum(', 'int extra(int n) { return n * 3; }\nint sum(')
                  .replace('sum(i);', 'sum(i), t |= 1;').replace('value %d', 'total %d'))
        Path(tmp, 'sample.c').write_text(edited)
        build('cc', '-fPIE', '-pie', '-g', '-O0', '-fdebug-prefix-map=' + tmp + '=/fixture',
              'sample.c', '-o', dest / 'edited')
        build('strip', '-o', dest / 'edited-stripped', dest / 'edited')
        build('ld', '-mi386pe', '--no-insert-timestamp', '-e', '_main', '-o', dest / 'pe32.exe', dest / 'win32.obj')

        bare_c = b'int main(void) { return 42; }'
        bare_flags = ('-ffreestanding', '-fno-pie', '-O0', '-nostdlib', '-no-pie', '-x', 'c', '-')
        build('cc', '-Wl,--build-id=none,-e,main,-Ttext=0xffff800000001000',
              *bare_flags, '-o', dest / 'high.elf', source=bare_c)
        build('cc', '-Wl,--build-id=none,-e,main,-N,-Ttext=0',
              *bare_flags, '-o', dest / 'zero.elf', source=bare_c)
        Path(tmp, 'shapes.c').write_text('''enum shape { dot = 3, line = 5 };
struct point { int x, y; enum shape shape; };
typedef struct point Point;
static Point origin = {1, 2, dot};
int area(Point *a) { return a->x * a->y; }
int main(void) { return area(&origin); }
''')
        debug_flags = ('-O0', '-fdebug-prefix-map=' + tmp + '=/fixture')
        build('cc', '-no-pie', '-gdwarf-4', *debug_flags, 'shapes.c', '-o', dest / 'dwarf4')
        build('cc', '-fPIC', '-shared', '-gdwarf-5', '-Wl,-soname,libmaths.so.1',
              *debug_flags, 'shapes.c', '-o', dest / 'libmaths.so')
        build('cc', '-O0', '-no-pie', '-Wl,-Ttext-segment=0x600000', '-x', 'c', '-', '-o', dest / 'rebased',
              source=b'static ' + code)
        build('cc', '-O0', '-no-pie', '-x', 'c', '-', '-o', dest / 'changed',
              source=b'static int inc(int x){return x+2;} int main(void){return inc(3);}')
    if {p.name for p in dest.iterdir() if p.is_file()} != NAMES:
        raise ValueError('Use a dedicated fixture directory containing only generated samples.')


def tools():
    """what the samples depend on. other versions, or a compiler with other defaults, make other bytes."""
    first = lambda *command: run(command, capture_output=True, text=True, check=True).stdout.splitlines()[0]
    number = [c_uint() for _ in range(3)]
    CDLL('libLLVM-19.so').LLVMGetVersion(*map(byref, number))
    with TemporaryDirectory() as folder:
        run(['cc', '-x', 'c', '-', '-o', 'probe'], input=b'#include <stdio.h>\nint main(void){char s[9];return !fgets(s, 9, stdin);}',
            cwd=folder, check=True)
        probe = sha256(Path(folder, 'probe').read_bytes()).hexdigest()
    return dict(cc=f"{first('cc', '--version')}, a small program is {probe}", binutils=first('ld', '--version'),
                llvm='.'.join(str(part.value) for part in number), lld=first(rust_lld(), '-flavor', 'gnu', '--version'))


def write_manifest(dest, path):
    triples = {name: target for name, _, target, _ in TARGETS}
    fixtures = []
    for name in sorted(NAMES):
        data = (dest / name).read_bytes()
        record = dict(name=name, bytes=len(data), sha256=sha256(data).hexdigest(), madeBy=MADE_BY.get(name, ('cc', 'binutils')))
        arch, bits, endian, entry, functions = FACTS[name]
        record.update(source='formats.py' if name in (*WRITTEN, 'records-pe64.exe') else 'programs.py' if name in programs.NAMES else 'fixtures.py',
                      license=LICENSE + (' and the start files of gcc and glibc' if name in STARTED else ''),
                      facts=dict(arch=arch, bits=bits, endian=endian, entry=entry, functions=functions))
        if name in triples:
            record['target'] = triples[name]
        fixtures.append(record)
    source_paths = [Path(__file__).with_name(name) for name in ('fixtures.py', 'formats.py', 'programs.py')]
    bundle = dict(schema=1, generator='fixtures.py', fixtureUse='Self-authored tests', tools=tools(),
                  sources={p.name: sha256(p.read_bytes()).hexdigest() for p in source_paths}, fixtures=fixtures)
    path.write_text(json.dumps(bundle, indent=2) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--manifest', type=Path)
    args = parser.parse_args()
    dest = args.directory.resolve()
    generate(dest)
    if args.manifest:
        write_manifest(dest, args.manifest)
