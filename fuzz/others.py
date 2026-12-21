"""files for the readers that the other modules leave at their first lines."""
from lzma import FORMAT_ALONE, compress
from struct import pack

from kinds import mtk, record
from shapes import IMPORTED, elf, imported, relocated


def names(*texts):
    return b''.join(bytes([len(text)]) + text for text in texts)


def keil():
    """a linked program of the 8051 with every record its reader takes."""
    symbol = lambda kind, at, name: pack('<HBHHI', 1, kind, 0, 0, at) + names(name)
    register = lambda kind, at, name: pack('<HBHHHH', 0, kind, at, 0, 0, 0) + names(name)
    rows = [(0x9a, b'\1\0\0' + names(b'answer.c', b'C:\\source\\') + bytes(4)), (0x84, pack('<BHIBHHBB', 0, 0x20, 0x100, 0, 0x20, 0, 2, 0) + names(b'?PR?MAIN?ANSWER')),
            (0x8e, symbol(0, 0x100, b'main') + symbol(1, 0x108, b'answer') + symbol(0x80, 0x20, b'count') + symbol(0x81, 0x21, b'flag') + symbol(10, 0x22, b'last')),
            (0xd0, register(0, 0x80, b'P0') + register(1, 0x88, b'IT0') + register(0, 0x80, b'P0')), (0x92, b'\1\0\0' + b''.join(pack('<BHBHB', 0, line, 0, 0x100 + line * 2, 0) for line in (3, 1, 2))),
            (0x88, bytes(14) + names(b'main')), (0x94, pack('<B5xI', 0, 0x100) + b'\x75\x80\x55\x22' * 8), (0x90, bytes(8)), (0x8c, bytes(8)), (0x60, bytes(11) + names(b'answer.c', b'answer.obj') + b'\0'),
            (0x61, pack('<IH', 0x5f000000, 1) + names(b'answer.c')), (0x62, pack('<HH', 1, 0) + names(b'MAIN')), (0x63, bytes(16)), (0x64, pack('<HBB', 2, 0, 0) + bytes(32)),
            (0xc0, names(b'MAIN', b'?C_STARTUP')), (0xc8, bytes(8)), (0x98, bytes(26)), (0xca, pack('<I', 0x100)), (0x80, b'\0' + names(b'answer', b'main'))]
    return record(0x70, b'\0\0CX51 V9.60\0') + b''.join(record(*row) for row in rows)


def intel():
    """an object of a compiler for dos: segments of every kind, groups, comments, lines, and fixups of every kind."""
    out = [record(0x80, names(b'answer.c')), record(0x88, b'\0\x9d3O\0'), record(0x88, b'\x80\xe9' + pack('<I', 0x5f000000) + names(b'answer.c') + b'\0'), record(0x88, b'\0\x9b' + pack('<I', 0x5f000000) + names(b'answer.c')),
           record(0x88, b'\x4b\0answer.c'), *(record(0x88, bytes([0, kind]) + b'text') for kind in (*range(0, 256, 5), 0x9e, 0x9f, 0xa0, 0xa1, 0xa2, 0xa3)),
           record(0x96, names(b'', b'_TEXT', b'CODE', b'_DATA', b'DATA', b'BSS', b'CONST', b'STACK', b'DGROUP'))]
    for index in range(32):
        frame = pack('<HB', 0x40, 1) if index & 7 == 0 else b''
        kind = (index & 7) << 5 | (index * 3 & 7) << 2 | (index >> 4 & 1)
        out.append(record(0x98 | index >> 3 & 1, bytes([kind]) + frame + pack('<I' if index >> 3 & 1 else '<H', 0x20) + bytes([2 + index % 7, 3 + index % 5, 1])))
    out += [record(0x9a, b'\x09\xff\4\xff\5'), record(0x9a, b'\x09\xff\1'), record(0x8c, names(b'outside') + b'\0' + names(b'answer') + b'\0'), record(0xb4, names(b'inside') + b'\0'),
            record(0x90, b'\0\1' + names(b'main') + b'\0\0\0' + names(b'answer') + b'\4\0\0'), record(0x91, b'\1\4' + names(b'count') + bytes(5)), record(0xb6, b'\0\1' + names(b'local') + b'\x08\0\0'),
            record(0xb7, b'\0\2' + names(b'more') + bytes(5)), record(0x90, b'\0\0\x40\0' + names(b'fixed') + b'\0\0\0')]
    for index, (kind, at) in enumerate(((0xa0, b'\1\0\0'), (0xa1, b'\x02' + bytes(4)), (0xa0, b'\4\0\0'))):
        out.append(record(kind, at + bytes(range(0x90, 0xd0))))
        # two threads, then a place of every kind, half of them counted from where it lies.
        fixups = b'\0\1\x40\1' + b''.join(bytes([0x80 | place & 1 << 6 | place << 2 & 0x3c, place, way]) + (b'\1' if not way & 0x80 and way >> 4 & 7 < 3 else b'') + (b'\1' if not way & 8 else b'') + (b'' if way & 4 else b'\0\0')
                                              for place in range(14) for way in ((place * 0x11 + index * 5) & 0x5f, 0x80 | place & 0x0f))
        out.append(record(0x9c | index & 1, fixups))
    out += [record(0x94, b'\0\1' + b''.join(pack('<HH', line, line * 4) for line in range(1, 5))), record(0x94, b'\0\0\x40\0\1\0\0\0'), record(0x95, b'\0\1' + bytes(6)), record(0x8a, b'\xc1\0\1\1\0\0')]
    return b''.join(out)


def program(machine, wide, big, kind, segments):
    """an elf file without a table of sections. a segment is (type, flags, address, content)."""
    order, word = '>' if big else '<', 'Q' if wide else 'I'
    at, table, body = 64 + len(segments) * 56, b'', b''
    for sort, flags, address, content in segments:
        rest = (at + len(body), address, address, len(content), len(content))
        table += pack(order + 'IIQQQQQQ', sort, flags, *rest, 8) if wide else pack(order + '8I', sort, *rest, flags, 8)
        body += content.ljust(-(-len(content) // 8) * 8, b'\0')
    head = b'\x7fELF' + bytes([2 if wide else 1, 2 if big else 1, 1]).ljust(12, b'\0')
    head += pack(order + 'HHI' + word * 3 + 'I6H', kind, machine, 1, segments[0][2], 64, 0, 0, 64 if wide else 52, 56 if wide else 32, len(segments), 0, 0, 0)
    return (head.ljust(64, b'\0') + table).ljust(at, b'\0') + body


# processors whose registers a core file keeps, (number, 64 bits, big endian).
CORES = {'arm64': (183, True, False), 'arm': (40, False, False), 'x86': (3, False, False), 'x64': (62, True, False), 'sparc': (2, False, True), 'sparcv8plus': (18, False, True), 'sparcv9': (43, True, True),
         'mips': (8, False, True), 'mips64': (8, True, True), 'alpha': (0x9026, True, False), 'hppa': (15, False, True), 'hppa64': (15, True, True), 'ppc64': (21, True, True), 'm68k': (4, False, True),
         's390': (22, True, True), 'loongarch32': (258, False, False), 'loongarch': (258, True, False), 'riscv32': (243, False, False), 'riscv': (243, True, False), 'vax': (75, False, False)}


def core(machine, wide, big):
    """the memory of a program that ended, with its registers and the files it had open."""
    order, word = '>' if big else '<', 'Q' if wide else 'I'
    note = lambda name, kind, content: pack(order + 'III', len(name), len(content), kind) + name.ljust(8, b'\0') + content.ljust(-(-len(content) // 4) * 4, b'\0')
    registers = b''.join(pack(order + word, 0x10000 + index) for index in range(800 // (8 if wide else 4)))
    files = pack(order + word * 8, 2, 1, 0x10000, 0x10100, 0, 0x20000, 0x20100, 1) + b'/bin/answer\0/lib/libanswer.so\0'
    notes = [note(b'CORE\0', kind, content) for kind, content in ((1, registers), (2, registers), (3, bytes(136)), (0x46494c45, files), (6, bytes(32)))]
    notes += [note(b'OpenBSD\0', kind, registers) for kind in (20, 21, 22)]
    return program(machine, wide, big, 4, [(1, 5, 0x10000, bytes(256)), (4, 4, 0, b''.join(notes)), (1, 6, 0x20000, bytes(256))])


def versions(wide, big):
    """a library whose functions have versions, one of its own and one that it needs. only the table for the loader says where things are."""
    order, word, size = '>' if big else '<', 'Q' if wide else 'I', 8 if wide else 4
    put = lambda layout, *values: pack(order + layout.replace('P', word), *values)
    base, texts = 0x10000, b'\0libanswer.so\0ANSWER_1\0ANSWER_2\0first\0second\0third\0libc.so.6\0GLIBC_2\0'
    text = lambda name: texts.index(b'\0' + name + b'\0') + 1
    symbol = lambda name, where: put('IBBHQQ', name, 0x12, 0, where, base * bool(where), 4) if wide else put('IIIBBH', name, base * bool(where), 4, 0x12, 0, where)
    symbols = symbol(0, 0) + symbol(text(b'first'), 1) + symbol(text(b'second'), 1) + symbol(text(b'third'), 0) + symbol(text(b'first'), 1)
    known = lambda number, name, more: put('HHHHIII', 1, 0, number, 1, number, 20, 28 if more else 0) + put('II', text(name), 0)
    parts = {5: texts, 6: symbols, 4: put('III', 1, 5, 1) + put('5I', 0, 2, 3, 4, 0), 0x6ffffff0: put('5H', 0, 1, 2, 4, 0x8003),
             0x6ffffffc: known(1, b'libanswer.so', True) + known(2, b'ANSWER_1', True) + known(3, b'ANSWER_2', False),
             0x6ffffffe: put('HHIII', 1, 1, text(b'libc.so.6'), 16, 0) + put('IHHII', 0x12345, 0, 4, text(b'GLIBC_2'), 0), 3: put('6P', *[0] * 6),
             7: put('PPP', base + 8, 1 << (32 if wide else 8) | 6, 0), 17: put('PP', base + 16, 2 << (32 if wide else 8) | 6), 23: put('PPP', base + 24, 3 << (32 if wide else 8) | 7, 0)}
    content, places = b'\xc3' * 64, {}
    for kind, part in parts.items():
        places[kind] = base + len(content)
        content += part.ljust(-(-len(part) // 8) * 8, b'\0')
    entries = [(1, 1), (14, 1), *places.items(), (10, len(texts)), (11, len(symbols) // 5), (0x6ffffffd, 3), (0x6fffffff, 1), (8, 3 * size), (9, 3 * size), (18, 2 * size), (19, 2 * size), (2, 3 * size), (20, 7), (0, 0)]
    dynamic = b''.join(put('PP', *entry) for entry in entries)
    where = 64 + 2 * 56 + len(content)
    data = program(62 if wide else 4 if big else 3, wide, big, 3, [(1, 7, base, content + dynamic), (2, 6, base + len(content), dynamic)])
    assert data[where:where + len(dynamic)] == dynamic
    return data


def go(wide, big):
    """what go writes about the build of a program: as texts, and as places of texts."""
    number = lambda text: bytes([len(text) & 0x7f | 0x80, len(text) >> 7]) + text
    order, word, size = '>' if big else '<', 'Q' if wide else 'I', 8 if wide else 4
    settings = b'\x30\x77\xaf\x0c\x92\x74\x08\x02\x41\xe1\xc1\x07\xe6\xd6\x18\xe6' + b'path\tcommand-line-arguments\nbuild\t-compiler=gc\nbuild\tCGO_ENABLED=0\n' + b'\xf9\x32\x43\x31\x86\x18\x20\x72\x00\x82\x42\x10\x41\x16\xd8\xf2'
    inside = b'\xff Go buildinf:' + bytes([size, 2 | big]) + bytes(16) + number(b'go1.22.1') + number(settings)
    texts = b'go1.17.2'.ljust(16, b'\0') + settings
    listed = b'\xff Go buildinf:' + bytes([size, int(big)]) + pack(order + word * 2, 0x80, 0x80 + 2 * size).ljust(0x70, b'\0') + pack(order + word * 4, 0x100, 8, 0x110, len(settings)).ljust(0x80, b'\0') + texts
    machine = {(True, False): 62, (False, True): 8, (False, False): 3, (True, True): 22}[wide, big]
    return {f'go-{name}-{machine}.o': elf(2, machine, wide, big, [('.go.buildinfo', 1, 3, content, 0, 0, 0), ('.shstrtab', 3, 0, b'\0', 0, 0, 0)]) for name, content in (('texts', inside), ('places', listed))}


def cartridge():
    """a game for the super nintendo whose memory is mapped in whole banks."""
    head = b'ANSWER'.ljust(21) + bytes([0x31, 2, 9, 1, 1, 0x33, 0]) + pack('<HH', 0xedcb, 0x1234) + bytes(4) + pack('<6H', *[0x8000] * 6) + bytes(4) + pack('<6H', *[0x8000] * 6)
    return (b'\x78\x18\xfb\x4c\0\x80' + bytes(0xffba)).ljust(0xffc0, b'\0') + head[:0x40]


def kernel(start):
    """the kernel of linux for a riscv, start says how its first jump is written."""
    head = start.ljust(8, b'\0') + pack('<QQQIIQ', 0x200000 if len(start) == 4 else 0x400000 if len(start) == 6 else 0, 0x1000, 0, 2, 0, 0) + b'RISCV\0\0\0RSC\5' + pack('<I', 0x40 if len(start) == 4 else 0)
    return head + b'PE\0\0' + bytes(0x200)


def modem(packed):
    """an image of a modem with two lists of names in one container, as they are or packed."""
    def part(name, content, kind=0):
        return pack('<4sI32sII4s7I', b'\x88\x16\x88\x58', len(content), name, 0x90000000, 0, b'\x89\x16\x89\x58', 0x200, 1, kind, 0, 16, 0, 0).ljust(0x200, b'\0') + content.ljust(-(-len(content) // 16) * 16, b'\0')
    lists = b''.join(b'CATI' + pack('<II', kind, 0) + b'modem\0answer\0release\0' + b'2026\0' + pack('<II', 0, 0) + b''.join(name + pack('<II', at, at + 16) for name, at in names) + b'\0'
                     for kind, names in ((1, ((b'main\0', 0x90000100), (b'loop\0', 0x90000200))), (2, ((b'filter\0', 0x90000300),))))
    held = b'CATI' + pack('<III', 0x524e5443, 0, 0x10 + len(lists)) + lists
    return part(b'md1rom', bytes(16) + mtk()) + part(b'md1_dbginfo', compress(held, FORMAT_ALONE) if packed else held, 1) + part(b'md1_dbginfodsp', lists, 2)


def generate():
    files = {f'core-{name}': core(*rest) for name, rest in CORES.items()}
    files |= {f'versions-{wide:d}{big:d}.so': versions(wide, big) for wide in (True, False) for big in (True, False)}
    for wide, big in ((True, False), (True, True), (False, True), (False, False)):
        files |= go(wide, big)
    for name, (machine, wide) in {'nanomips': (249, False), 'c28x': (141, False)}.items():
        files[f'relocated-{name}.o'] = relocated(machine, wide, False, [0])
    for name in ('x64', 'x86', 'arm', 'mips', 'hppa'):
        data, wide = bytearray(imported(*IMPORTED[name])), IMPORTED[name][1]
        data[0x28 if wide else 0x20:0x30 if wide else 0x24] = bytes(8 if wide else 4)
        data[0x3c if wide else 0x30:0x40 if wide else 0x34] = bytes(4)
        files[f'loaded-{name}.so'] = bytes(data)
    kernels = {f'kernel-{number}.img': kernel(start) for number, start in enumerate((b'\x4d\x5a\x81\xa0', b'\x81\xa0\0\0\0\0', b'\x6f\0\0\4\0\0\0\0'))}
    return {**files, **kernels, 'modem-plain.img': modem(False), 'modem-packed.img': modem(True), 'keil51.obj': keil(), 'intel.obj': intel(), 'banks.sfc': cartridge(), 'commodore.prg': b'\1\x08\x0b\x08\x0a\0\x9e2061\0\0\0' + b'\xa9\0\x60' * 40}
