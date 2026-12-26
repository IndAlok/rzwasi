"""files with one of everything that a reader tells apart. they lead the fuzzer to code that the samples of the comparison leave alone."""
from pathlib import Path
from struct import pack
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from kinds import image, record, words

# processors with their own kinds of relocations, (number, 64 bits, big endian, first kinds).
RELOCATED = {
    'sparc': (2, False, True, [0]), 'x86': (3, False, False, [0]), 'm68k': (4, False, True, [0]), 'i860': (7, False, True, [0]), 'mips': (8, False, True, [0]),
    'hppa': (15, False, True, [0]), 'ppc': (20, False, True, [0]), 'ppc64': (21, True, True, [0]), 's390': (22, True, True, [0]), 'arm': (40, False, False, [0]),
    'sh': (42, False, False, [0]), 'sparcv9': (43, True, True, [0]), 'tricore': (44, False, False, [0]), 'arc': (45, False, False, [0]), 'h8300': (46, False, True, [0]),
    'ia64': (50, True, False, [0]), 'x64': (62, True, False, [0]), 'vax': (75, False, False, [0]), 'cris': (76, False, False, [0]), 'avr': (83, False, False, [0]),
    'v850': (87, False, False, [0]), 'm32r': (88, False, True, [0]), 'arcompact': (93, False, False, [0]), 'xtensa': (94, False, False, [0]), 'msp430': (105, False, False, [0]),
    'nios2': (113, False, False, [0]), 'c166': (116, False, False, [0]), 'c6000': (140, False, False, [0]), 'hexagon': (164, False, False, [0]), 'e2k': (175, True, False, [0]),
    'arm64': (183, True, False, [0, 256, 384, 512, 1024]), 'microblaze': (189, False, True, [0]), 'xcore': (203, False, False, [0]), 'riscv': (243, True, False, [0]),
    'bpf': (247, True, False, [0]), 'csky': (252, False, False, [0]), 'kvx': (256, True, False, [0]), 'loongarch': (258, True, False, [0]), 'alpha': (0x9026, True, False, [0]),
}


def relocated(machine, wide, big, firsts):
    """an object file whose code has a relocation of every kind, half of them against a symbol outside."""
    order, word = '>' if big else '<', 'Q' if wide else 'I'
    code = bytes(range(256)) * 4
    names = b'\0answer\0outside\0.text\0.rela.text\0.symtab\0.strtab\0'
    symbol = (lambda name, kind, where, value: pack(order + 'IBBHQQ', name, kind, 0, where, value, 4)) if wide else (
        lambda name, kind, where, value: pack(order + 'IIIBBH', name, value, 4, kind, 0, where))
    symbols = symbol(0, 0, 0, 0) + symbol(1, 0x12, 1, 0x10) + symbol(8, 0x10, 0, 0)
    kinds = [(first + number, 1 + number % 2) for first in firsts for number in range(128 if len(firsts) > 1 else 256)]
    relocations = b''.join(pack(order + word * 3, index * 4 % 1020, which << (32 if wide else 8) | kind, 8) for index, (kind, which) in enumerate(kinds))
    parts = [(0, 0, 0, b'', 0, 0, 0), (16, 1, 6, code, 0, 0, 0), (22, 4, 0x40, relocations, 3, 1, 24 if wide else 12), (33, 2, 0, symbols, 4, 1, 24 if wide else 16), (41, 3, 0, names, 0, 0, 0)]
    at, body, table = 64, b'', b''
    for name, kind, flags, content, link, info, entry in parts:
        table += pack(order + 'II' + word * 4 + 'II' + word * 2, name, kind, flags, 0, at + len(body), len(content), link, info, 4, entry)
        body += content.ljust(-(-len(content) // 8) * 8, b'\0')
    head = b'\x7fELF' + bytes([2 if wide else 1, 2 if big else 1, 1]).ljust(12, b'\0')
    head += pack(order + 'HHI' + word * 3 + 'I6H', 1, machine, 1, 0, 0, at + len(body), 0, 64 if wide else 52, 0, 0, 64 if wide else 40, len(parts), 4)
    return head.ljust(at, b'\0') + body + table


def object_file(machine):
    """a coff object with a relocation of every kind up to 32."""
    code = bytes(range(256))
    relocations = b''.join(pack('<IIH', kind * 4, 0, kind) for kind in range(33))
    head = pack('<HHIIIHH', machine, 1, 0, 60 + len(code) + len(relocations), 2, 0, 0)
    section = pack('<8sIIIIIIHHI', b'.text', 0, 0, len(code), 60, 60 + len(code), 0, 33, 0, 0x60500020)
    return head + section + code + relocations + pack('<8sIhHBB', b'answer', 0, 1, 0x20, 2, 0) + pack('<8sIhHBB', b'outside', 0, 0, 0x20, 2, 0) + words(4)


def leb(value):
    out = b''
    while value > 127:
        out, value = out + bytes([value & 127 | 128]), value >> 7
    return out + bytes([value])


def luajit(stripped):
    """bytecode with a table, a number and a text of every kind, and a function in a function."""
    text = lambda value: leb(5 + len(value)) + value
    table = b'\1' + leb(3) + leb(2) + b'\0\2' + b'\3\5' + text(b'key') + b'\4' + leb(0x55555555) + leb(0x3fd55555) + b'\1' + text(b'other')
    constants = [table, b'\2' + leb(1) + leb(2), b'\3' + leb(3) + leb(4), b'\4' + leb(1) + leb(2) + leb(3) + leb(4), text(b'answer')]

    def function(constants, numbers, count):
        code = b''.join(bytes([operation, 0, operation & 1, 0]) for operation in range(97))
        lines = b'' if stripped else bytes(97) + b'local\0\1\2\0'
        body = bytes([2, 1, 4, 1]) + leb(len(constants)) + leb(count) + leb(97) + (b'' if stripped else leb(len(lines)) + b'\1\x09')
        body += code + b'\0\xc0' + b''.join(constants) + numbers + lines
        return leb(len(body)) + body
    head = b'\x1bLJ\2' + (b'\2' if stripped else b'\0' + leb(8) + b'@answer.')
    return head + function([], b'', 0) + function([b'\0', *constants], leb(84) + leb(0x33333333 << 1 | 1 & 0x7f) + leb(0x3fd33333), 2) + b'\0'


def omf51():
    """an object module of the 8051 with one record of each kind."""
    kinds = [0x60, 0x61, 0x62, 0x63, 0x64, 0x84, 0x88, 0x8e, 0x90, 0x92, 0x94, 0x98, 0x9a, 0xc0, 0xc4, 0xc8, 0xca, 0xd0]
    body = b'\0\1\0\0\6answer\0\0\0\4main\1\2\3\4\5\6\7\x08' + bytes(16)
    return record(0x70, b'\0\0CX51 V9.60\0') + b''.join(record(kind, body) for kind in kinds) + record(0x72, b'\0\0CX51 V9.60\0')


def generate():
    files = {f'relocated-{name}.o': relocated(*rest) for name, rest in RELOCATED.items()}
    for machine in (0x14c, 0x8664, 0x1c0, 0x1c4, 0xaa64, 0x1f0, 0x166, 0x1a2, 0x200, 0x9041):
        files[f'relocated-{machine:x}.obj'] = object_file(machine)
    return {**files, 'whole.luajit': luajit(False), 'stripped.luajit': luajit(True), 'keil51.obj': omf51()}
