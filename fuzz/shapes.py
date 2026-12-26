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
    names = b'\0answer\0outside\0'
    symbol = (lambda name, kind, where, value: pack(order + 'IBBHQQ', name, kind, 0, where, value, 4)) if wide else (
        lambda name, kind, where, value: pack(order + 'IIIBBH', name, value, 4, kind, 0, where))
    symbols = symbol(0, 0, 0, 0) + symbol(1, 0x12, 1, 0x10) + symbol(8, 0x10, 0, 0)
    kinds = [(first + number, 1 + number % 2) for first in firsts for number in range(128 if len(firsts) > 1 else 256)]
    relocations = b''.join(pack(order + word * 3, index * 4 % 1020, which << (32 if wide else 8) | kind, 8) for index, (kind, which) in enumerate(kinds))
    return elf(1, machine, wide, big, [('.text', 1, 6, code, 0, 0, 0), ('.rela.text', 4, 0x40, relocations, 3, 1, 24 if wide else 12),
                                       ('.symtab', 2, 0, symbols, 4, 1, 24 if wide else 16), ('.strtab', 3, 0, names, 0, 0, 0)])


def elf(kind, machine, wide, big, parts):
    """an elf file of sections, each (name, type, flags, content, link, info, size of an entry). the last one also holds their names."""
    order, word = '>' if big else '<', 'Q' if wide else 'I'
    *others, (last, *rest) = parts
    names = rest[2] + b''.join(name.encode() + b'\0' for name, *_ in parts)
    parts = [('', 0, 0, b'', 0, 0, 0), *others, (last, *rest[:2], names, *rest[3:])]
    at, body, table = 64, b'', b''
    for name, sort, flags, content, link, info, entry in parts:
        where = names.index(name.encode() + b'\0') if name else 0
        table += pack(order + 'II' + word * 4 + 'II' + word * 2, where, sort, flags, 0, at + len(body), len(content), link, info, 4, entry)
        body += content.ljust(-(-len(content) // 8) * 8, b'\0')
    head = b'\x7fELF' + bytes([2 if wide else 1, 2 if big else 1, 1]).ljust(12, b'\0')
    head += pack(order + 'HHI' + word * 3 + 'I6H', kind, machine, 1, 0, 0, at + len(body), 0, 64 if wide else 52, 0, 0, 64 if wide else 40, len(parts), len(parts) - 1)
    return head.ljust(at, b'\0') + body + table


def object_file(machine):
    """a coff object with a relocation of every kind up to 32."""
    code = bytes(range(256))
    relocations = b''.join(pack('<IIH', kind * 4, 0, kind) for kind in range(33))
    head = pack('<HHIIIHH', machine, 1, 0, 60 + len(code) + len(relocations), 2, 0, 0)
    section = pack('<8sIIIIIIHHI', b'.text', 0, 0, len(code), 60, 60 + len(code), 0, 33, 0, 0x60500020)
    return head + section + code + relocations + pack('<8sIhHBB', b'answer', 0x10, 1, 0x20, 2, 0) + pack('<8sIhHBB', b'outside', 0, 0, 0x20, 2, 0) + words(4) + bytes(200)


def digital():
    """an object for a c6000 of texas instruments, whose relocations calculate on a stack."""
    code = bytes(range(256))
    # two values, an operation and where the result goes: start, size and room of the field.
    steps = [step for index, operation in enumerate((*range(0x4000, 0x400d), 0x4000)) for step in (
        (0, index % 2, 0, 0x4011), (0, 5, 0, 0x4012), (0, 3, 0, 0x4013), (0, 0, 0, operation), (index * 4, (32 if index % 3 else 16 if index % 2 else 8) << 16 | 5 << 8 | 2, 0, (0x400f, 0x4010, 0x4016)[index % 3]))]
    steps += [(0xc0 + index * 4, 0, 0, kind) for index, kind in enumerate((0xf, 0x10, 0x11, 0x4100))]
    relocations = b''.join(pack('<IIHH', *step) for step in steps)
    head = pack('<HHIIIHHH', 0xc2, 1, 0, 70 + len(code) + len(relocations), 2, 0, 0, 0x99)
    section = pack('<8s10IHH', b'.text', 0, 0, len(code), 70, 70 + len(code), 0, len(steps), 0, 0x20, 0, 0, 0)
    return head + section + code + relocations + pack('<8sIhHBB', b'answer', 0x10, 1, 0x20, 2, 0) + pack('<8sIhHBB', b'outside', 0, 0, 0x20, 2, 0) + words(4) + bytes(200)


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


# the operands of each operation of a dwarf expression: u and s are leb128, b is a block with its length, digits are bytes.
OPERANDS = {**dict.fromkeys(range(0x03, 0xaa), ''), 0x03: '8', 0x08: '1', 0x09: '1', 0x0a: '2', 0x0b: '2', 0x0c: '4', 0x0d: '4', 0x0e: '8', 0x0f: '8',
            0x10: 'u', 0x11: 's', 0x15: '1', 0x23: 'u', 0x28: '2', 0x2f: '2', **dict.fromkeys(range(0x70, 0x90), 's'), 0x90: 'u', 0x91: 's', 0x92: 'us', 0x93: 'u',
            0x94: '1', 0x95: '1', 0x98: '2', 0x99: '4', 0x9a: '4', 0x9d: 'uu', 0x9e: 'b', 0xa0: '4s', 0xa1: 'u', 0xa2: 'u', 0xa3: 'b', 0xa4: 'ub', 0xa5: 'uu',
            0xa6: '1u', 0xa7: '1u', 0xa8: 'u', 0xa9: 'u'}
# a value of each form, the one that rizin does not read last. references lead to the first entry of the unit.
FORMS = {0x01: bytes(8), 0x03: b'\2\0ab', 0x04: b'\2\0\0\0ab', 0x05: b'\1\0', 0x06: b'\1\0\0\0', 0x07: b'\1' + bytes(7), 0x08: b'text\0', 0x09: b'\2ab',
         0x0a: b'\2ab', 0x0b: b'\1', 0x0c: b'\1', 0x0d: b'\x7f', 0x0e: b'\1\0\0\0', 0x0f: b'\1', 0x10: b'\x0c\0\0\0', 0x11: b'\x0c', 0x12: b'\x0c\0',
         0x13: b'\x0c\0\0\0', 0x14: b'\x0c' + bytes(7), 0x15: b'\x0c', 0x17: bytes(4), 0x18: b'\1\x9c', 0x19: b'', 0x1a: b'\1', 0x1b: b'\1',
         0x1c: bytes(4), 0x1d: bytes(4), 0x1e: bytes(16), 0x1f: b'\1\0\0\0', 0x20: bytes(8), 0x21: b'', 0x22: b'\0', 0x23: b'\0', 0x24: bytes(8), 0x25: b'\1',
         0x26: b'\1\0', 0x27: b'\1\0\0', 0x28: b'\1\0\0\0', 0x29: b'\1', 0x2a: b'\1\0', 0x2b: b'\1\0\0', 0x2c: b'\1\0\0\0', 0x16: b'\x0b\1'}


def block(content):
    return leb(len(content)) + content


def expression(operation):
    """two values on the stack, then the operation."""
    values = {'u': b'\1', 's': b'\x7f', 'b': block(b'0')}
    return b'\x34\x32' + bytes([operation]) + b''.join(values.get(kind) or bytes(int(kind)) for kind in OPERANDS[operation])


def lines(version):
    """a program of lines with every operation, a file and a folder with every kind of entry."""
    extended = lambda operation, value: b'\0' + block(bytes([operation]) + value)
    steps = b''.join([extended(2, bytes(8)), b'\2\4', b'\3\x7f', b'\4\1', b'\5\3', b'\1', b'\6\7\x08', b'\x09\4\0', b'\x0a\x0b', b'\x0c\1', bytes(range(13, 256)),
                      extended(4, b'\7'), *([] if version == 5 else [extended(3, b'more.h\0\1\2\3')]), extended(0x80, b'xy'), b'\4\7\1', extended(1, b'')])
    if version == 5:
        names = b'\1\1\x08' + b'\2/src\0inc\0'
        names += b'\5' + bytes([1, 8, 2, 0x0b, 3, 6, 4, 0x0f, 5, 0x1e]) + b'\2' + b''.join(name + b'\0' + b'\1' + bytes(4) + b'\x20' + bytes(range(16)) for name in (b'answer.c', b'answer.h'))
    else:
        names = b'inc\0/abs\0\0' + b'answer.c\0\0\1\2' + b'answer.h\0\1\0\0' + b'far.h\0\2\0\0' + b'\0'
    rest = b'\1' + (b'\4' if version >= 4 else b'') + b'\1\xfb\x0e\x0d' + bytes([0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1]) + names
    body = pack('<H', version) + (b'\x08\0' if version == 5 else b'') + pack('<I', len(rest)) + rest + steps
    return pack('<I', len(body)) + body


def debugged(version, machine):
    """debug information with every tag, attribute, form, operation and kind of list."""
    abbreviations, entries, start = [], b'', 12 if version == 5 else 11

    def add(tag, *attributes, children=False):
        nonlocal entries
        where = start + len(entries)
        entries += leb(len(abbreviations) + 1) + b''.join(value for *_, value in attributes)
        abbreviations.append(leb(len(abbreviations) + 1) + leb(tag) + bytes([children]) + b''.join(
            leb(name) + leb(form) + (b'\5' if form == 0x21 else b'') for name, form, _ in attributes) + b'\0\0')
        return where
    text = lambda name: (3, 8, name.encode() + b'\0')
    code = (0x11, 1, bytes(8)), (0x12, 7, pack('<Q', 256))
    bases = [(name, 0x17, pack('<I', where)) for name, where in ((0x72, 8), (0x73, 8), (0x74, 12), (0x8c, 12))] if version == 5 else []
    add(0x11, text('answer.c'), (0x13, 5, b'\x1d\0'), (0x1b, 8, b'/src\0'), *code, (0x10, 0x17 if version >= 4 else 6, bytes(4)), *bases, children=True)
    number = lambda at: (0x49, 0x13, pack('<I', at))
    whole = [add(0x24, text(f'base{kind}'), (0x0b, 0x0b, bytes([size])), (0x3e, 0x0b, bytes([kind]))) for kind, size in (*((kind, 4) for kind in range(1, 0x13)), (5, 8), (7, 16))][4]
    add(0x2e, text('main'), *code, (0x40, 0x18, block(b'\x9c')), number(whole), (0x3f, 0x19, b''), children=True)
    for operation in OPERANDS:
        add(0x34, text(f'local{operation}'), number(whole), (0x02, 0x18, block(expression(operation))))
    lists = [(0x02, 0x22, b'\0'), (0x02, 0x17, pack('<I', 16))] if version == 5 else [(0x02, 0x17, bytes(4))]
    for place in lists:
        add(0x05, text('moved'), number(whole), place)
    for place in [(0x55, 0x23, b'\0'), (0x55, 0x17, pack('<I', 16))] if version == 5 else [(0x55, 0x17, bytes(4))]:
        add(0x0b, place, children=True)
        add(0x34, text('inner'), number(whole))
        entries += b'\0'
    add(0x48, *code[:1], (0x7f, 0x13, pack('<I', whole)), children=True)
    add(0x49, (0x02, 0x18, block(b'\x55')), (0x7e, 0x18, block(b'\x31')))
    entries += b'\0\0'
    # every tag has a member with a size, a place and a type.
    for tag in range(1, 0x4c):
        if tag not in (0x11, 0x3c, 0x41):
            add(tag, text(f'tag{tag}'), number(whole), (0x0b, 0x0b, b'\x08'), children=True)
            for inner in (0x05, 0x0d, 0x18, 0x1c, 0x21, 0x28, 0x2f, 0x30):
                add(inner, text(f'part{inner}'), number(whole), (0x38, 0x0b, b'\4'), (0x1c, 0x0d, b'\x7f'), (0x2f, 0x0b, b'\7'), (0x37, 0x0b, b'\2'))
            entries += b'\0'
    for name in (*range(1, 0x8d), *range(0x2001, 0x2010), *range(0x2101, 0x2120), *range(0x3fe0, 0x3ff0)):
        add(0x34, text(f'attribute{name}'), (name, 0x0b, b'\1'))
    for form, value in FORMS.items():
        for name in (0x1c, 0x02, 0x3e, 0x49, 0x6e):
            add(0x34, text(f'form{form}'), (name, form, value))
    entries += b'\0'
    head = pack('<HBBI', 5, 1, 8, 0) if version == 5 else pack('<HIB', version, 0, 8)
    sized = lambda body: pack('<I', len(body)) + body
    where = lambda count: b''.join(pack('<Q', 16 * at) for at in range(count))
    found = block(b'\x50')
    if version == 5:
        two = b'\0\1'
        places = b''.join([b'\1\0', b'\2' + two + found, b'\3\0\x10' + found, b'\4\0\x10' + found, b'\5' + found, b'\6' + bytes(8), b'\7' + where(2) + found,
                           b'\x08' + where(1) + b'\x10' + found, b'\0'])
        ranges = b''.join([b'\1\0', b'\2' + two, b'\3\0\x10', b'\4\0\x10', b'\5' + bytes(8), b'\6' + where(2), b'\7' + where(1) + b'\x10', b'\0'])
        listed = lambda body: sized(pack('<HBBII', 5, 8, 0, 1, 4) + body)
        extra = {'.debug_loclists': listed(places), '.debug_rnglists': listed(ranges), '.debug_addr': sized(pack('<HBB', 5, 8, 0) + where(4)),
                 '.debug_str_offsets': sized(pack('<HH', 5, 0) + pack('<4I', 0, 1, 6, 1)), '.debug_line_str': b'\0answer\0'}
    else:
        far = pack('<QQ', 2 ** 64 - 1, 16)
        extra = {'.debug_loc': where(2) + b'\1\0\x50' + far + where(2) + b'\1\0\x51' + bytes(16), '.debug_ranges': where(2) + far + where(2) + bytes(16)}
    parts = {'.debug_info': sized(head + entries), '.debug_abbrev': b''.join(abbreviations) + b'\0', '.debug_str': b'\0text\0answer\0',
             '.debug_line': lines(version), '.debug_aranges': sized(pack('<HIBB4x', 2, 0, 8, 0) + where(2) + bytes(16)), **extra}
    return elf(1, machine, True, False, [('.text', 1, 6, bytes(256), 0, 0, 0), *((name, 1, 0, content, 0, 0, 0) for name, content in parts.items()), ('.shstrtab', 3, 0, b'\0', 0, 0, 0)])


def recorded():
    """the older debug information of stabs, with every kind of type and symbol."""
    types = ['int:t(0,1)=r(0,1);-2147483648;2147483647;', 'char:t2=r2;0;127;', 'unsigned:t3=r3;0;037777777777;', 'float:t4=r1;4;0;', 'double:t5=r1;8;0;', 'long:t6=@s64;r6;0;-1;', 'void:t7=7',
             'huge:t8=r8;01000000000000000000000;0777777777777777777777;', 'next:T9=s16value:(0,1),0,32;bits:3,32,5;link:10=*9,64,64;name:11=ar1;0;7;2,128,64;;', 'both:T12=u8a:1,0,32;b:5,0,64;;',
             'state:T13=eOFF:0,ON:5,LAST:-1,;', 'later:t14=xslater:', 'other:t15=xeother:', 'third:t16=xuthird:', 'call:t17=*18=f1', 'same:t19=9', 'table:t20=ar1;0;-1;21=ar1;0;3;9',
             'fast:t22=k23=B1', 'deep:t24=*25=*26=*27=*2']
    strings, records = bytearray(b'\0'), b''
    for kind, text, line, value in [(0x64, '/src/', 0, 0), (0x64, 'answer.c', 0, 0), *((0x80, text, 0, 0) for text in types), (0x82, 'answer.h', 0, 0), (0xa2, '', 0, 0), (0x84, 'inner.h', 0, 0),
                                    (0x20, 'whole:G9', 0, 0), (0x26, 'kept:S1', 0, 8), (0x28, 'empty:V2', 0, 16), (0x24, 'main:F1', 3, 0), (0xa0, 'argc:p1', 0, 8), (0xa0, 'argv:P10', 0, 12),
                                    (0x40, 'quick:r1', 0, 3), (0x80, 'local:9', 0, -8), (0x80, 'cut:t30=s4a:1,0', 0, 0), (0x80, 'long\\\\', 0, 0), (0x80, 'name:t31=1', 0, 0), (0x44, '', 3, 0),
                                    (0x44, '', 4, 4), (0xc0, '', 0, 0), (0xe0, '', 0, 8), (0x44, '', 65535, 12), (0x24, '', 0, 32), (0x24, 'quiet:f7', 0, 32), (0x64, '', 0, 64)]:
        records += pack('<IBBHI', len(strings) if text else 0, kind, 0, line, value & 0xffffffff)
        strings += text.encode() + b'\0' if text else b''
    records = pack('<IBBHI', 1, 0, 0, len(records) // 12, len(strings)) + records
    return elf(1, 3, False, False, [('.text', 1, 6, bytes(256), 0, 0, 0), ('.stab', 1, 0, records, 3, 0, 12), ('.stabstr', 3, 0, bytes(strings), 0, 0, 0), ('.shstrtab', 3, 0, b'\0', 0, 0, 0)])


# how each format of chained pointers writes a rebase and a bind to the next pointer: size, step and the bits of next and bind.
CHAINS = {1: (8, 8, 51, 62), 2: (8, 4, 51, 63), 3: (4, 4, 26, 31), 4: (4, 4, 30, 31), 5: (4, 4, 26, 31), 6: (8, 4, 51, 63), 7: (8, 4, 51, 62), 8: (8, 4, 51, 63),
          9: (8, 8, 51, 62), 10: (8, 4, 51, 62), 11: (8, 1, 51, 63), 12: (8, 8, 51, 62)}


def linked(blocks, base):
    """a list of (label, parts) as bytes. a part is bytes, a label for its address, or ('near', label) for its distance."""
    size = lambda part: len(part) if isinstance(part, bytes) else 8 if isinstance(part, str) else 4
    places, at = {}, base
    for label, *parts in blocks:
        places[label] = at
        at += -(-sum(map(size, parts)) // 8) * 8
    out = b''
    for _, *parts in blocks:
        for part in parts:
            here = base + len(out)
            out += part if isinstance(part, bytes) else pack('<Q', places[part]) if isinstance(part, str) else pack('<i', places[part[1]] - here)
        out = out.ljust(-(-len(out) // 8) * 8, b'\0')
    return out, places


def classes():
    """two classes, a category and a protocol of objective-c with methods, fields and properties of every kind."""
    null = bytes(8)
    def described(name, parent, meta, lists, flags):
        return [(name, meta, parent, null, null, name + '_ro'), (name + '_ro', pack('<IIII', flags, 8, 24, 0), null, 'text_' + name.removesuffix('_meta'), *lists)]
    texts = [('text_' + text, text.encode() + b'\0') for text in ('Answer', 'Other', 'Extra', 'Known', 'run:', 'field', 'v24@0:8@16', '@"Other"', 'T@"Other",&,Vfield')]
    methods = [('methods', pack('<II', 24, 2), *('text_run:', 'text_v24@0:8@16', 'code') * 2)]
    small = [('small', pack('<II', 0x8000000c, 1), ('near', 'selector'), ('near', 'text_v24@0:8@16'), ('near', 'code')), ('selector', 'text_run:')]
    fields = [('fields', pack('<II', 32, 1), 'offset', 'text_field', 'text_@"Other"', pack('<II', 3, 8)), ('offset', pack('<Q', 16)),
              ('properties', pack('<II', 16, 1), 'text_field', 'text_T@"Other",&,Vfield')]
    protocols = [('protocols', pack('<Q', 1), 'protocol'), ('protocol', null, 'text_Known', null, 'methods', 'small', 'methods', 'small', 'properties', pack('<II', 96, 0))]
    lists = ['methods', 'protocols', 'fields', null, 'properties']
    return [('list', 'Answer', 'Other'), ('categories', 'category'), ('known', 'protocol'), ('selectors', 'text_run:'), ('used', 'Answer', 'Other'),
            *described('Answer', 'Other', 'Answer_meta', lists, 0), *described('Answer_meta', 'Other_meta', null, ['small', null, null, null, null], 1),
            *described('Other', null, 'Other_meta', ['small', null, null, null, null], 2), *described('Other_meta', null, null, [null] * 5, 3),
            ('category', 'text_Extra', 'Answer', 'methods', 'small', 'protocols', 'properties'), *methods, *small, *fields, *protocols, ('code', b'\xc0\x03\x5f\xd6'), *texts]


def mach0(machine, chain=None):
    """a program for macos with classes, and either every operation for its loader or chained pointers."""
    base, page = 1 << 32, 0x4000
    data, places = linked(classes(), base + page)
    known = ['list', 'categories', 'known', 'selectors', 'used', 'Answer']
    sections = [(b'__objc_classlist', 'list'), (b'__objc_catlist', 'categories'), (b'__objc_protolist', 'known'), (b'__objc_selrefs', 'selectors'), (b'__objc_classrefs', 'used')]
    part = lambda name, segment, where, size, at, flags: pack('<16s16sQQ8I', name, segment, where, size, at, 3, 0, 0, flags, 0, 0, 0)
    segment = lambda name, where, size, at, length, parts=(): pack('<II16sQQQQIIII', 0x19, 72 + 80 * len(parts), name, where, size, at, length, 7, 3, len(parts), 0) + b''.join(parts)
    inside = [part(name, b'__DATA', places[label], places[after] - places[label], places[label] - base, 0x10000000) for (name, label), after in zip(sections, known[1:])]
    inside.append(part(b'__data', b'__DATA', places['Answer'], len(data) - (places['Answer'] - base - page), places['Answer'] - base, 0))
    # behind the classes there is a page with chained pointers.
    pointers = b''
    if chain:
        size, step, following, bind = CHAINS[chain]
        for index in range(12):
            value = index % 3 | (index % 2 << bind) | ((size // step if index < 11 else 0) << following)
            if chain in (1, 7, 9, 10, 12):
                value |= (index // 2 % 2) << 63
            pointers += (value & (1 << size * 8) - 1).to_bytes(size, 'little')
    data = data.ljust(page, b'\0') + pointers.ljust(page, b'\0')
    symbols = pack('<IBBHQ', 1, 0x0f, 1, 0, base + 0x800) + pack('<IBBHQ', 9, 1, 0, 0x100, 0)
    names = b'\0_answer\0_outside\0'
    commands, tail, at = [], b'', page * 3

    def behind(content):
        nonlocal tail
        where = at + len(tail)
        tail += content.ljust(-(-len(content) // 8) * 8, b'\0')
        return where, len(content)
    if chain:
        page_starts = pack('<IHHQIHHH', 24, page, chain, page, 0, 2, 0xffff, 0)
        starts = pack('<IIII', 3, 0, 16, 0) + page_starts
        for_format = chain % 3 + 1
        named = {1: pack('<I', 1 | 1 << 9), 2: pack('<Ii', 1 | 1 << 9, 8), 3: pack('<QQ', 1 | 1 << 32, 8)}[for_format] * 3
        chained = pack('<7I', 0, 32, 32 + len(starts), 32 + len(starts) + len(named), 3, for_format, 0).ljust(32, b'\0') + starts + named + names
        commands += [pack('<IIII', 0x80000034, 16, *behind(chained)), pack('<IIII', 0x80000033, 16, *behind(b'\0\1_answer\0\x0b\3\0\x80\x10\0'))]
    else:
        rebase = bytes([0x11, 0x21, 0, 0x51, 0x30, 8, 0x42, 0x60, 2, 0x70, 8, 0x80, 2, 8, 0])
        name = b'\x40_outside\0'
        bind = b'\x11' + name + bytes([0x51, 0x60, 8, 0x71, 0x80, 8, 0x90, 0xa0, 8, 0xb1, 0xc0, 2, 8, 0x20, 1, 0x3e, 0x90, 0xd0, 2, 0xd1, 0])
        weak, lazy = name + b'\x51\x71\0\x90\0', b'\x71\0\x11' + name + b'\x90\0'
        exports = b'\0\2_a\0\x0a_b\0\x0f' + b'\3\0\x80\x10\0' + b'\5\x08\1_c\0\1x\0\x19' + b'\5\x10\x80\x10\x90\x10\0'
        commands.append(pack('<II10I', 0x80000022, 48, *(number for content in (rebase, bind, weak, lazy, exports) for number in behind(content))))
    where, size = behind(symbols)
    texts, length = behind(names)
    commands += [pack('<6I', 2, 24, where, 2, texts, length), pack('<20I', 0xb, 80, 0, 0, 0, 1, 1, 1, *[0] * 12), pack('<IIQQ', 0x80000028, 24, 0x800, 0),
                 pack('<6I', 0xc, 48, 24, 2, 0x10000, 0x10000) + b'/usr/lib/libanswer.dylib', pack('<II16s', 0x1b, 24, bytes(range(16))),
                 pack('<6I', 0x32, 24, 1, 0xb0000, 0xb0000, 0), pack('<IIII', 0x26, 16, *behind(b'\x80\x10\4\0')), pack('<IIII', 0x29, 16, *behind(pack('<IHH', 0x800, 4, 1)))]
    commands = [segment(b'__TEXT', base, page, 0, page, [part(b'__text', b'__TEXT', base + 0x800, 0x400, 0x800, 0x80000400)]),
                segment(b'__DATA', base + page, page * 2, page, page * 2, inside), segment(b'__LINKEDIT', base + page * 3, page, at, len(tail)), *commands]
    load = b''.join(commands)
    return (pack('<8I', 0xfeedfacf, machine, 0, 2, len(commands), len(load), 0x200085, 0) + load).ljust(0x800, b'\0') + b'\xc0\x03\x5f\xd6' * 0x200 + bytes(page - 0x1000) + data + tail


def ecoff(magic, order, marked):
    """a program of the mips or alpha compilers with a symbol of each kind in each class, files and procedures in the old and the newer order of fields."""
    wide = magic in (0x183, 0x185)
    word, wordsize = ('Q', 8) if wide else ('I', 4)
    put = lambda layout, *values: pack(order + layout.replace('P', word), *values)
    base = 0x120000000 if wide else 0x400000
    texts, text = b'\0', {}
    for name in (b'main', b'answer', b'value', b'answer.c', b'odd'):
        text[name] = len(texts)
        texts += name + b'\0'
    kinds = [(6, 1), (14, 1), (14, 22), (14, 26), (1, 13), (1, 17), (7, 11), (8, 1), (11, 1), (2, 2), (3, 15), (4, 3), (5, 24), (15, 27), (1, 6), (2, 20), *((kind, 1) for kind in range(64)), *((1, place) for place in range(33))]
    names = list(text.values())
    symbols = b''.join(put('PII', base + 4 * (index % 8) if index % 5 else 0, names[index % len(names)] if index % 7 else 0xffffffff, kind | place << 6 | index << 12)
                       for index, (kind, place) in enumerate(kinds))
    outer = b''.join(put('PIIIi', base + index, names[index], 6 | (1 if index else 6) << 6, 0x1ff >> index, index - 1) for index in range(4))
    files = procedures = b''
    for index in range(32):
        bits = index | 5 << 5 | index % 4 << 8
        count = len(kinds) if index < 2 else 0
        if marked == 0x1992:
            files += put('4P14iHHI', base, 0, 4, len(texts), 1, 0, 0, count, 0, 2, 0, 0, 0, 2, 0, 0, 0, 0, bits, 0x30b, 0)
        else:
            files += put('PiiP10iIPi', base, 1, 0, len(texts), 0, count, 0, 0, 0, 2, 0, 0, 0, 0, bits, 0, 2)
    for address, first in ((base, 0), (base + 8, 1), (base + 16, 0xffffff)):
        if marked == 0x1992:
            procedures += put('PPiiIiiIiiiiIhh', address, 0, first, 0, 0x4000000, -8, 0, 0, 0, 16, 1, 9, 0x1000f08, 30, 26)
        else:
            procedures += put('PiPIiiIiihhiii', address, first, 0, 0x80000000, -4, 0, 0, 0, 24, 29, 31, 1, 9, 0)
    parts = {'symbols': symbols, 'outer': outer, 'files': files, 'procedures': procedures, 'texts': texts, 'lines': b'\x01\x12\x80\0\1\0\0\0'}
    optional = put('4H7QIIQ', 0x10b, 0x30b, 0, 0, 0x40, 0x40, 0x20, base, base, base + 0x1000, base + 0x2000, 1, 2, base + 0x1800) if wide else \
        put('HH13I', 0x10b, 0x30b, 0x40, 0x40, 0x20, base, base, base + 0x1000, base + 0x2000, *range(1, 6), base + 0x1800)
    head, section, sections = 16 + wordsize, 28 + 6 * wordsize - 12, [(b'.text', 0x20), (b'.rdata', 0x100), (b'.data', 0x40), (b'.sdata', 0x200), (b'.bss', 0x80), (b'.comment', 0x2100000), (b'.dynamic', 0xffffffff)]
    code = head + len(optional) + 8 + (8 + 6 * wordsize + 8) * len(sections)
    header, places = code + 0x100, {}
    at = header + 4 + 44 + 12 * wordsize
    for name, content in parts.items():
        at = -(-at // 8) * 8
        places[name] = at
        at += len(content)
    count = {'line': 2, 'dn': 0, 'pd': 3, 'sym': len(kinds), 'opt': 0, 'aux': 0, 'ss': len(texts), 'ss_ext': len(texts), 'fd': 32, 'rfd': 0, 'ext': 4}
    where = {'line': 'lines', 'dn': None, 'pd': 'procedures', 'sym': 'symbols', 'opt': None, 'aux': None, 'ss': 'texts', 'ss_ext': 'texts', 'fd': 'files', 'rfd': None, 'ext': 'outer'}
    offset = {name: places.get(part, 0) for name, part in where.items()}
    if marked == 0x1992:
        known = put('11iP11P', *count.values(), 8, *offset.values())
    else:
        known = put('iPP', 2, 8, offset['line']) + b''.join(put('iP', count[name], offset[name]) for name in list(count)[1:])
    data = put('HHIPIHH', magic, len(sections), 0x5f000000, header, len(known) + 4, len(optional), 0x1007) + optional
    for index, (name, flags) in enumerate(sections):
        data += name.ljust(8, b'\0')[:8] + put('6PHHI', base + 0x1000 * index, base + 0x1000 * index, 0x20, code + 0x20 * index, 0, 0, 0, 0, flags)
    data = data.ljust(header, b'\0') + put('HH', marked, 0x30b) + known
    for name, content in parts.items():
        data = data.ljust(places[name], b'\0') + content
    return data


# jumps to other files, (number, 64 bits, big endian, kinds of the list for the jumps, table of a linker).
IMPORTED = {
    'x86': (3, False, False, [7, 6, 1], 3), 'x64': (62, True, False, [7, 6, 37], 3), 'arm': (40, False, False, [22, 21, 2, 3, 20, 160], 3), 'arm64': (183, True, False, [1026, 1032, 1025, 22], 3),
    'mips': (8, False, True, [127, 126], 0x70000032), 'hppa': (15, False, True, [129, 128], 3), 'hppa64': (15, True, True, [129, 64], 3), 'riscv': (243, True, False, [5, 2], 3),
    'sparc': (2, False, True, [21, 20], 3), 'sparcv9': (43, True, True, [21, 20], 3), 'ppc': (20, False, True, [21, 20], 3), 'ppc64le': (21, True, False, [21, 20], 3),
    'alpha': (0x9026, True, False, [26, 25], 3), 'hexagon': (164, False, False, [148, 147], 3), 'loongarch': (258, True, False, [5, 2], 3), 's390': (22, True, True, [11], 3),
}


def imported(machine, wide, big, kinds, table, known=''):
    """a program that calls functions of a library, with a jump for each and a table of their addresses. known names the section for the jumps that is told apart."""
    order, word, size = '>' if big else '<', 'Q' if wide else 'I', 8 if wide else 4
    put = lambda layout, *values: pack(order + layout.replace('P', word), *values)
    base, names = 0x10000, b'\0libanswer.so\0'
    symbols, slots, jumps = bytes(24 if wide else 16), b'', b''
    entries = [kind for kind in kinds for _ in range(2)]
    for index, kind in enumerate(entries):
        where = len(names)
        names += b'call_%d\0' % index
        symbols += put('IBBHQQ', where, 0x12, 0, 0, 0, 0) if wide else put('IIIBBH', where, 0, 0, 0x12, 0, 0)
        jumps += put('PPP', base + 0x800 + (index + 3) * size, index + 1 << (32 if wide else 8) | kind, 0x2000 * (index % 2))
    # with a known section the table is empty, the jumps themselves say where they lead.
    slots = put('P', base + 0x600) * 3 + b''.join(put('P', 0 if known == '.plt.got' else base + 0x606 + 16 * index) for index in range(len(entries)))
    code = b''.join((b'\xff\x25' + put('i', (index + 3) * size + 0x800 - 0x606 - 16 * index)).ljust(16, b'\x90') for index in range(len(entries)))
    if machine == 15:
        code = bytes.fromhex('2b7e0000 0ec01095 34360010 48350010 eaa0c000 48330018' if not wide else '53610020 e820d000 537b0030 08000240') * 8
    if machine == 8:
        code = bytes.fromhex('3c0f0001 8df90800 25f80800 03200008') * 8
    count = len(entries) + 1
    parts = {0x200: symbols, 0x400: names, 0x500: jumps, 0x600: code, 0x800: slots, 0x880: put('III', 1, count, 1) + b''.join(put('I', (index + 1) % count) for index in range(count))}
    dynamic = b''.join(put('PP', *entry) for entry in ((1, 1), (5, base + 0x400), (6, base + 0x200), (10, len(names)), (11, 24 if wide else 16), (table, base + 0x800), (4, base + 0x880),
                                                      (20, 7), (2, len(jumps)), (23, base + 0x500), (7, base + 0x500), (8, len(jumps)), (9, 24 if wide else 12), (24, 0), (30, 8), (0, 0)))
    parts[0x900] = dynamic
    names_of = [b'', (known or '.plt').encode(), b'.got.plt', b'.dynamic', b'.dynsym', b'.dynstr', b'.shstrtab']
    listed = b'\0' + b''.join(name + b'\0' for name in names_of[1:])
    described = [(0, 0, 0, 0, 0, 0), (1, 6, 0x600, len(code), 0, 16), (1, 3, 0x800, len(slots), 0, size), (6, 3, 0x900, len(dynamic), 5, 2 * size), (11, 2, 0x200, len(symbols), 5, 24 if wide else 16),
                 (3, 2, 0x400, len(names), 0, 0), (3, 0, 0xa80, len(listed), 0, 0)]
    parts[0xa80] = listed
    parts[0xb00] = b''.join(put('IIPPPPIIPP', listed.index(b'\0' + name + b'\0') + 1 if name else 0, kind, flags, base + at if at else 0, at, length, link, 0, 8, entry)
                            for name, (kind, flags, at, length, link, entry) in zip(names_of, described))
    program = lambda kind, flags, at, length: put('IIPPPPPP', kind, flags, at, base + at, base + at, length, length, 8) if wide else put('8I', kind, at, base + at, base + at, length, length, flags, 8)
    parts[0x40] = program(1, 7, 0, 0xe00) + program(2, 6, 0x900, len(dynamic)) + program(0x6474e552, 4, 0x800, 0x100)
    head = b'\x7fELF' + bytes([2 if wide else 1, 2 if big else 1, 1]).ljust(12, b'\0')
    data = bytearray(0xe00)
    data[:64] = (head + put('HHIPPPI6H', 3, machine, 1, base + 0x600, 0x40, 0xb00, 0, 64 if wide else 52, 56 if wide else 32, 3, 64 if wide else 40, len(described), len(described) - 1)).ljust(64, b'\0')
    for at, content in parts.items():
        data[at:at + len(content)] = content
    return bytes(data)


def webassembly():
    """a module with every section, every kind of import and names for the module, its functions and their variables."""
    text = lambda name: leb(len(name)) + name
    many = lambda *entries: leb(len(entries)) + b''.join(entries)
    section = lambda number, content: bytes([number]) + leb(len(content)) + content
    limits, end = b'\1\1\x10', b'\x0b'
    called = [text(b'env') + text(name) + rest for name, rest in ((b'print', b'\0\1'), (b'table', b'\1\x70' + limits), (b'memory', b'\2' + limits), (b'base', b'\3\x7f\0'))]
    code = lambda variables, body: (lambda whole: leb(len(whole)) + whole)(many(*variables) + body + end)
    names = b''.join(bytes([kind]) + leb(len(content)) + content for kind, content in (
        (0, text(b'answer')), (1, many(b'\0' + text(b'print'), b'\1' + text(b'main'), b'\2' + text(b'twice'))), (2, many(b'\1' + many(b'\0' + text(b'count'), b'\1' + text(b'sum'))))))
    return b'\0asm\1\0\0\0' + b''.join((
        section(1, many(b'\x60\2\x7f\x7e\1\x7f', b'\x60\0\0', b'\x60\1\x7d\1\x7c')), section(2, many(*called)), section(3, many(b'\0', b'\1')), section(4, many(b'\x70\0\4', b'\x6f\1\1\2')),
        section(5, many(limits, b'\0\1')), section(13, many(b'\0\1')), section(6, many(b'\x7f\1\x41\x2a' + end, b'\x7e\0\x42\x7f' + end)),
        section(7, many(*(text(name) + rest for name, rest in ((b'main', b'\0\1'), (b'table', b'\1\0'), (b'memory', b'\2\0'), (b'count', b'\3\0'))))), section(8, b'\1'),
        section(9, many(b'\0\x41\0' + end + many(b'\1', b'\2'))), section(12, b'\1'),
        section(10, many(code([b'\2\x7f', b'\1\x7e'], b'\x20\0\x41\1\x6a\x10\0\x02\x40\x0c\0' + end), code([], b'\x03\x40\x0d\0' + end + b'\xfd\x0c' + bytes(16) + b'\xfc\x0a\0\0\xfe\x03\0'))),
        section(11, many(b'\0\x41\x10' + end + text(b'hello world'))), section(0, text(b'name') + names), section(0, text(b'producers') + b'\1\2\3')))


def phone(version):
    """a start image of android in the five forms of its head."""
    line = b'console=ttyS0 quiet\0'
    if version < 3:
        head = pack('<10I', 0x1000, 0x10008000, 0x800, 0x11000000, 0x400, 0x10f00000, 0x10000100, 2048, version, 0x12345678) + b'answer'.ljust(16, b'\0') + line.ljust(512, b'\0') + bytes(range(32)) + line.ljust(1024, b'\0')
        head += pack('<IQI', 0x200, 0x3000, 1648) * (version > 0) + pack('<IQ', 0x100, 0x11f00000) * (version > 1)
    else:
        head = pack('<9I', 0x1000, 0x800, 0x12345678, 1580, 0, 0, 0, 0, version) + line.ljust(1536, b'\0') + pack('<I', 0x100) * (version > 3)
    return (b'ANDROID!' + head).ljust(0x1000, b'\0') + bytes(range(256)) * 0x28


def modem():
    """firmware for a qualcomm processor: a list of parts whose files lie beside it, see split() in targets.c. an elf file, a signature, a part without content and plain data."""
    inside, signature = relocated(164, False, False, [0]), pack('<10I', 3, 3, 0, 0x4000, 0x80, 0x20, 0x4020, 0x30, 0x4050, 0x30) + bytes(range(0x80))
    parts, at, listed = [(0, 7 << 24, b'\x7fELF' * 0x20, 0), (0, 2 << 24, signature, 0x1000), (1, 5 | 1 << 27, inside, len(inside)), (1, 6, b'', 0x2000), (1, 4 | 1 << 27, bytes(range(256)), 0x100)], 0x200, b''
    body = b''
    for index, (kind, flags, content, memory) in enumerate(parts):
        listed += pack('<8I', kind, at + len(body) if index else 0, 0xc0000000 + index * 0x100000, 0x80000000 + index * 0x100000, len(content), memory, flags, 0x1000)
        body += content
    head = b'\x7fELF\1\1\1'.ljust(16, b'\0') + pack('<HHIIIIIHHHHHH', 2, 164, 1, 0xc0200000, 52, 0, 5, 52, 32, len(parts), 40, 0, 0)
    return (head + listed).ljust(0x200, b'\0') + body


def generate():
    files = {f'relocated-{name}.o': relocated(*rest) for name, rest in RELOCATED.items()}
    for machine in (0x14c, 0x8664, 0x1c0, 0x1c4, 0xaa64, 0x1f0, 0x166, 0x1a2, 0x200, 0x9041):
        files[f'relocated-{machine:x}.obj'] = object_file(machine)
    for version, machine in ((5, 62), (5, 183), (4, 62), (3, 40), (2, 8)):
        files[f'debugged-{version}-{machine}.o'] = debugged(version, machine)
    for name, machine in (('x64', 0x1000007), ('arm64', 0x100000c)):
        files[f'loaded-{name}.macho'] = mach0(machine)
    for magic, order in ((0x162, '<'), (0x160, '>'), (0x142, '<'), (0x140, '>'), (0x180, '<'), (0x163, '>'), (0x183, '<'), (0x185, '<')):
        for marked in (0x7009, 0x1992):
            files[f'described-{magic:x}-{marked:x}.ecoff'] = ecoff(magic, order, marked)
    for name, rest in IMPORTED.items():
        files[f'imported-{name}.so'] = imported(*rest)
    for known in ('.plt.sec', '.plt.got'):
        files[f'imported-{known[5:]}-x64.so'] = imported(*IMPORTED['x64'], known)
    for version in range(5):
        files[f'phone-{version}.img'] = phone(version)
    for chain in CHAINS:
        files[f'chained-{chain}.macho'] = mach0(0x100000c, chain)
    return {**files, 'whole.luajit': luajit(False), 'stripped.luajit': luajit(True), 'keil51.obj': omf51(), 'recorded.o': recorded(), 'digital.obj': digital(), 'whole.wasm': webassembly(), 'modem.mdt': modem()}
