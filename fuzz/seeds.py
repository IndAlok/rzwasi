"""seeds.py <small programs> <companion files> <output> [rizin]: the first inputs of every reader, all written by this repository."""
import re
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from zlib import compress

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parent.parent)]
import apple
import archives
import caches
import documents
import dumps
import formats
import kernels
import kinds
import languages
import others
import plugins
import processors
import records
import shapes
import symbols
import windows
from sessions import ask

LARGEST = 82000

TEXTS = {
    'format': ['xxd a b c', 'z', '[4]w', '2xw', '{8}b', '*z', 'e', 'f F g G', 'B (flags)a', 'E (state)b', '? (point)c', ':x', '.', 'N1 N2 N4 N8',
               'i d o p q Q s S T u U X', '3xi a b', '0', 'n4 r (eax)e', '-1x', '[999999999]b', 'x[2]zw first second third', '*?(point)next', 'k Z', 'c[3]c',
               'x1X2d4D8u1U2o4O8b1B2 a b c d e f g h i j', 'f2F4f8F2 half real', ':3:5< :12>x1 mode rest', 'x1@4x4@16u2 a b c', 'v(12)v(16,lsb)v(99999) bits',
               'B4(R=1,W=2,X=4)B1(A=0x80) flags', 'B4 (flags)a', 'E2 (state)b', 'G G(be)G(le) uuid', 't(unix32)T(filetime)t(ntfs)t(dos)t(hfs)t(oletime)t(webkit)t(cocoa)t(unixns) a',
               'u1[@a]x4 a items', 'u2[@a]z[@a] a text', 'z(utf16le)[2]Z(utf32be)s(ebcdic37) name', '[4]x1[2]? (f)row', 'V(t=u1,l=u2)V(t=u2,l=u4,e=be,h=a) a b',
               'V(t=u1,l=u1,d=f) a', 'x1V(t=u1,l=u1,h=l,d=f) a b', '? (f)a', '*? (f)a', '{3}? (f)a', 'x4*x4*z.d4!x1 a b c d', 'p2p4p8p a b c d', 'LQrUcE a', '0x4u1 a b'],
    'type': ['struct point { int x; int y; };', 'typedef unsigned long long u64;', 'enum state { OFF, ON = 5, LAST = -1 };', 'union both { float f; char b[4]; };',
             'int main(int argc, char **argv);', 'typedef int (*callback)(void *, struct point *);', 'struct bits { unsigned a : 3; unsigned b : 29; };',
             'struct tree { struct tree *left, *right; union { int i; double d; } value; char name[16][4]; };', 'const char *', 'unsigned int [4]',
             '#define LIMIT 10\nint table[LIMIT];', 'struct __attribute__((packed)) p { char c; long l; };', 'void (*signal(int, void (*)(int)))(int);'],
    'esil': ['1,rax,+=', 'rsp,[8],rip,=,8,rsp,+=', '0x10,rbp,-,[4],0xffffffff,&,rax,=', 'rax,?{,1,rbx,=,}{,2,rbx,=,}', '4,rcx,<<,rdx,^=,$z,zf,:=', '3,rax,/,rdx,=',
             '0,3,~,GOTO', 'rax,rbx,==,$z,zf,=,$b32,cf,=,$p,pf,=,$s32,sf,=,$o32,of,=', '1,2,3,PICK,DUP,SWAP,POP,CLEAR', '0x1000,[*]', '1,SKIP,2,TODO', '5,LOOP,BREAK',
             '1,I2D,2,D2I,D+,D*', '8,64,~/,~%,>>>>,ASR', '1,NUM,RPICK', '$$,rip,=', '2,3,<<<,>>>'],
    'demangle': ['_ZNSt6vectorIiSaIiEE9push_backERKi', '_ZN4core3fmt9Formatter9write_str17h0123456789abcdefE', '?foo@@YAHPEAD@Z', '??$get@H@S@@QEAAHXZ', '_RNvC6_123foo3bar',
                 '_D3std5stdio7writelnFAyaZv', '$s4main3fooyyF', '_TtC4main3Foo', 'Ljava/lang/String;', 'foo([ILjava/lang/Object;)V', '-[NSString length]', '__OBJC_CLASS_$_Foo',
                 'SYSTEM_$$_ASSERT$SHORTSTRING$SHORTSTRING', '_ZZN1A1fEvE1x_0', '_ZTV1A', '.?AVtype_info@@', '_ZL3fooILi3EEvDpT_', '_RINvNtC3std3mem8align_ofdE'],
    'regex': ['[a-z]+', '(a+)+$', '(?<name>x|y)\\1', '^int\\s+(\\w+)\nint main', '[[:alpha:]]{2,5}?', '(?i)MAIN(?=\\()', '\\x41\\p{L}', '(?:a|ab)(?:c|bcd)(d*)\nabcd', '(?R)?a', 'a{0,65535}'],
    'sdb': ['a=1\nb=2\n/sub\nc=3\n\0a', 'list=x,y,z\n\0[1]list', 'n=5\n\0+n=3;-n;n', 'j={"a":[1,2]}\n\0j:a[1]', 'x=1\n\0*;x=2;x;-x', 'a=b\\nc\\=d\n\0sub/new=1;**',
            'k=v\n\0[]k;[+]k=w;[-]k;[!0]k=u', 'h=x\n\0#h;?h;~h;.', 'a=1\n\0[?]a;[+]a=3;[-0]a'],
    'assemble': ['mov eax, 1\nret', 'a: jmp a', '.org 0x10\nnop\n.string "x"', 'push rbp; mov rbp, rsp', '.arch arm\n.bits 32\nmov r0, 1', '.macro m a\nmov eax, \\a\n.endm\nm 3',
                 'lea rax, [rbx+rcx*4+0x10]', '.equ x, 5\nadd eax, x', '.align 16\n.byte 1,2,3\n.long 0x1234', '.fill 4,2,1', 'lock cmpxchg [rdi], esi', '1: jnz 1b\njz 1f\n1:'],
    'line': ['pd 4 @ 0x401000', 'px 16 @ rsp+8', '% 1+2*3', 'echo x~x[0]', 'pdj 3~{}', 'pd 2 @@ sym.*', 's entry0; af; pdf', 'e asm.bits=64', '%v $$+$b', 'afl~main:0[1]', '(m a b; echo $0; echo $1)',
             '.(m 1 2)', '(l n; echo $0; ?? .(l 1)); .(l 1)', '(*', '(-m', '(a;echo $@ $* $#)()', '(q b c;px $0 @ $1)(4 5)', '(j;(k;echo x)());.(j)', 'f x 4 @ 0x10', 'px @ 0x10!32', 'pf xxd a b', '?? echo y', 'echo `%v 5`', 'p8 4 @{0x10 0x20}', 'pi 5 @a:arm:32', 'x/4xw', '/x 9090', '/ad mov', 'wx 90 @e:io.cache=true',
             '%b 255', 'ahi 16', 'CCu text @ 0x10', 'px 8 @x:414243', 'echo a;echo b', 'td struct a { int b; };', 'iS~..', 'pd 3 @@@ F', 'ae 1,rax,=', 'tl', '%w 0x401000', '3px 4', 'axt @@f'],
    'calls': ['o00\n:aa\n:aflj', 'o00aarm\tb32\tElittle\n:pd 4', 'o11m0x1000\tn\n:wx 90\ns', 'o00easm.bits=32\tz\tz\tf\tu\tX\tM\tx\n:e asm.bits', 'o00B0x10000\tsentry0\tklinux\n:s', 'o00Felf\tImodules.yar',
              'rx86 32 0 0x1000 1\nm0 0x8000 64\nM64 65536 128\n:om', 'Rarm 64 1 4096 0\n:pd 2', 'f11\nw1\n:wx 9090 @ entry0\ns\nc0 16\nn\nw0', ':aa\nS1\nL1\n:aflj', ':f x @ 0x10\nS0\nf01\nA\n:fl',
              '?pd 4 @a:arm:32\n?px 8 @ 0', 'tpdj \ntaf\nh', 'x\n:echo a', 'f10\n:w hello @ 0\nc0 8\nS1\nf00\nL0', 'w1\n:r 10\ns\nn\nc4000 100', 'm0 0xffffffffffffff00 512\n?px @ -1'],
    'completion': ['pd', 'pdj @ entr', 'e asm.', 'e asm.arch=x', 'afl~', 's sym.', 'pd 4 @ main; px', 'echo `pd', 'ta', 'pf.', '(m a; p', 'afvn ', 'Fs ./', 'o ', '. mod', 'f ', 'e cfg.bigendian=', '$', '#!', 'pd @@ ', 'pd @a:', 'é', 'px "a b', 'ahi '],
    'texts': ['{"a":[1,2.5e3,true,null,"\\u0041\\n"],"b":{"c":-1}}', '[[[[[[[[]]]]]]]]', 'aGVsbG8gd29ybGQ=', 'bcher-kva', 'a\nb', 'x\n{"a"', '"\\ud83d\\ude00"', '\xc3\xbc'],
    'magic': ['0 string \\x7fELF ELF\n>4 byte 1 32-bit\n>4 byte 2 64-bit\n>>18 leshort 62 x86\n', '0 belong 0xfeedface Mach\n', '0 regex/20 ^[a-z]+ text\n', '0 search/64 abc found\n',
              '>&4 lelong&0xff >3 v %d\n', '0 name part\n>0 byte x n\n0 use part\n', '0 string/cW abc\\ d x\n!:mime text/plain\n', '(4.l+2) ubyte <5 x\n', '0 der seq x\n', '0 ledate x %s\n'],
    'signature': ['5589E583EC........C9C3 05 1A2B 0020 :0000 _main ^0004 _puts\n---\n', '558BEC........................................................ 00 0000 0010 :0000 a :0004@ b ....8B\n---\n'],
}


def write(directory, inputs):
    directory.mkdir(parents=True, exist_ok=True)
    for name, data in inputs.items():
        (directory / name).write_bytes(data)


def small(*directories):
    found = {}
    for directory in directories:
        for path in sorted(directory.rglob('*')):
            if path.is_file() and path.stat().st_size <= LARGEST:
                found[f'{directory.name}-{path.name}'] = path.read_bytes()
    return found


def projects(rizin, fixtures, output):
    output.mkdir(parents=True, exist_ok=True)
    for name in ('tiny', 'functions.elf', 'mac.o'):
        ask = f'aa; CCu note; f name 4; td "struct a {{ int b; }};"; ahi 16; Ps {output / name}.rzdb'
        subprocess.run([rizin, '-q', '-e', 'scr.interactive=false', '-c', ask, fixtures / name], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)


def generate(fixtures, companions, output, rizin):
    for target, texts in TEXTS.items():
        write(output / target, {f'{number}': text.encode('latin-1') for number, text in enumerate(texts)})
    names, code, lines, words = processors.generate(rizin)
    for path in (output / 'assemble').iterdir():
        path.write_bytes(bytes([names.index('x86'), 1]) + path.read_bytes())
    write(output / 'assemble', lines)
    (output / 'assemble.dict').write_text(words)
    write(output / 'decode', code)
    write(output / 'model', processors.models(rizin))
    with TemporaryDirectory() as made:
        made = Path(made)
        kinds.generate(made)
        files = {**small(made, fixtures, companions), **shapes.generate(), **apple.generate(), **records.generate(), **windows.generate(), **caches.generate(), **dumps.generate(), **kernels.generate(), **symbols.generate(), **others.generate()}
    programs = languages.generate()
    write(output / 'classes', programs)
    files.update(programs)
    write(output / 'bin', files)
    write(output / 'file', files)
    write(output / 'modules', files)
    write(output / 'svd', plugins.devices())
    write(output / 'rules', plugins.rules())
    write(output / 'pdb', {name: data for name, data in files.items() if name.endswith('.pdb')})
    write(output / 'contents', {'certificate': documents.certificate(), 'message': documents.message(), 'key': documents.key(), 'layout': documents.layout(),
                                'fields': bytes.fromhex('0896011204746573741a03089601')})
    plain = b'one line of text, one line of text\n' * 20
    write(output / 'archive', archives.generate())
    write(output / 'unpack', {'zlib': compress(plain), 'raw': compress(plain)[2:-4]})
    # two bytes choose one of about 200 descriptions, some code of the small programs follows.
    code = [data[at:at + 32] for data in files.values() if len(data) > 600 for at in (64, 512)]
    for reader in ('sleigh', 'decompile', 'jsdec'):
        write(output / reader, {f'{number}': number.to_bytes(2, 'big') + code[number % len(code)] for number in range(1024)})
    projects(rizin, fixtures, output / 'project')
    # an entry of the dictionary has at most 64 bytes.
    names = sorted({name for name in ask(str(rizin)) if len(name) < 60})
    words = ''.join('"' + re.sub(r'[^\w ./:-]', lambda c: f'\\x{ord(c[0]):02x}', f'{name}{end}') + '"\n' for name in names for end in ('', ' '))
    for reader in ('line', 'completion', 'calls'):
        (output / f'{reader}.dict').write_text(words)
    (output / 'modules.yar').write_text('\n'.join(plugins.modules().values()))
    (output / 'sample').write_bytes((fixtures / 'tiny').read_bytes())


if __name__ == '__main__':
    generate(*map(Path, sys.argv[1:5]))
