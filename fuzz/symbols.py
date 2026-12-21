"""debugging symbols of windows with a type and a symbol of every kind, with names that end with a zero and with the older ones that are counted, and the cabinets they are sent in."""
from struct import pack
from zlib import compressobj

BLOCK = 512
FIRST = 0x1000
SIMPLE = [kind | mode << 8 for kind in (0, 3, 7, 8, 0x10, 0x11, 0x12, 0x13, 0x14, 0x20, 0x21, 0x22, 0x23, 0x24, 0x30, 0x31, 0x32, 0x33, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x50, 0x51, 0x52, 0x53, 0x60,
                                  0x68, 0x69, 0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x7b) for mode in (0, 4)] + [0x174, 0x274, 0x374, 0x574, 0x674, 0x774]
# every way a number is written.
NUMBERS = [pack('<H', 5), pack('<Hb', 0x8000, -3), pack('<Hh', 0x8001, -300), pack('<HH', 0x8002, 40000), pack('<Hi', 0x8003, -70000), pack('<HI', 0x8004, 3000000000), pack('<Hq', 0x8009, -1 << 40), pack('<HQ', 0x800a, 1 << 63)]
UNSIGNED = [NUMBERS[0], pack('<HB', 0x8000, 9), *(NUMBERS[at] for at in (3, 5, 7))]
UNIQUE, FORWARD = 1 << 9, 1 << 7


def container(streams):
    """the streams in blocks of 512 bytes, behind them the directory and its map."""
    blocks, places = [], []
    for stream in streams:
        cut = [stream[at:at + BLOCK].ljust(BLOCK, b'\0') for at in range(0, len(stream), BLOCK)]
        places.append(range(3 + len(blocks), 3 + len(blocks) + len(cut)))
        blocks += cut
    directory = pack('<I', len(streams)) + b''.join(pack('<I', len(stream)) for stream in streams) + b''.join(pack('<I', at) for place in places for at in place)
    parts = [directory[at:at + BLOCK].ljust(BLOCK, b'\0') for at in range(0, len(directory), BLOCK)]
    start = 3 + len(blocks)
    table = b''.join(pack('<I', start + at) for at in range(len(parts))).ljust(BLOCK, b'\0')
    head = b'Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0' + pack('<6I', BLOCK, 1, start + len(parts) + 1, len(directory), 0, start + len(parts))
    return b''.join([head.ljust(BLOCK, b'\0'), b'\xff' * BLOCK, bytes(BLOCK), *blocks, *parts, table])


def types(old):
    """each record with the number of the leaf, fields of all kinds in lists, and what refers to them."""
    text = (lambda name: bytes([len(name)]) + name.encode()) if old else (lambda name: name.encode() + b'\0')
    leaf = lambda new, counted: counted if old else new
    made = []

    def add(kind, data):
        data = pack('<H', kind) + data
        rest = -(len(data) + 2) % 4
        made.append(data + bytes(0xf0 + left for left in range(rest, 0, -1)))
        return FIRST + len(made) - 1

    def fields(*parts):
        listed = b''
        for kind, data in parts:
            listed += pack('<H', kind) + data
            listed += bytes(0xf0 + left for left in range(-len(listed) % 4, 0, -1))
        return add(0x1203, listed)

    member = lambda type, offset, name, access=3: (leaf(0x150d, 0x1405), pack('<HI', access, type) + offset + text(name))
    nested = lambda type, name: (leaf(0x1510, 0x1408), pack('<HI', 0, type) + text(name))
    shaped = lambda kind, listed, name, size, properties=0, derived=0, shape=0: add(kind, pack('<HHIII', 4, properties, listed, derived, shape) + size + text(name) + (text(f'.?AU{name}@@') if properties & UNIQUE else b''))
    joined = lambda listed, name, size, properties=0: add(leaf(0x1506, 0x1006), pack('<HHI', 2, properties, listed) + size + text(name) + (text(f'.?AT{name}@@') if properties & UNIQUE else b''))
    structure, klass, listing = leaf(0x1505, 0x1005), leaf(0x1504, 0x1004), leaf(0x1507, 0x1007)

    changed = [add(0x1001, pack('<IHH', 0x74, how, 0)) for how in (1, 2, 4, 7)]
    ahead = shaped(structure, 0, 'later', NUMBERS[0], FORWARD | UNIQUE)
    pointers = [add(0x1002, pack('<II', to, 0xa | mode << 5 | 4 << 13 | flags) + (pack('<IH', ahead, 1) if mode in (2, 3) else b'')) for to in (0x74, ahead, changed[0]) for mode in range(5) for flags in (0, 0x400)]
    arguments = [add(0x1201, pack('<I', len(given)) + b''.join(pack('<I', one) for one in given)) for given in ((), (0x74, pointers[0], 0), (ahead, changed[3], 0x670))]
    functions = [add(0x1008, pack('<IBBHI', 0x74, way, 0, count, arguments[count and 1])) for way in (*range(0x19), 0xff) for count in (0, 3)]
    methods = [add(0x1009, pack('<IIIBBHIi', 0x3, ahead, this, 0xb, 2, 3, arguments[2], -8)) for this in (0, pointers[1])]
    called = [add(0x1002, pack('<II', one, 0x1000c)) for one in (functions[0], methods[0])]
    rows = [add(leaf(0x1503, 0x1003), pack('<II', of, 0x23) + size + b'\0') for of in (0x74, 0x70, ahead, called[0]) for size in UNSIGNED]
    rows += [add(leaf(0x1503, 0x1003), pack('<II', rows[0], 0x23) + pack('<H', 40) + b'\0'), add(0x1516, pack('<III', 0x40, 0x23, 8) + pack('<H', 32) + b'\0')]
    bits = [add(0x1205, pack('<IBB', of, length, place)) for of, length, place in ((0x75, 3, 0), (0x75, 29, 3), (0x23, 64, 0))]
    table = add(0x000a, pack('<H', 3) + b'\x55\x05')
    add(0x151d, pack('<III', ahead, 0, 0) + pack('<H', 14) + b'names\0first\0second\0')
    several = add(0x1206, b''.join(pack('<HHI', how << 2 | 3, 0, methods[0]) + (pack('<I', 8) if how in (4, 6) else b'') for how in range(7)))
    add(0x000e, pack('<I', 4))
    cases = fields(*((leaf(0x1502, 0x0403), pack('<H', 3) + number + text(f'case{at}')) for at, number in enumerate(NUMBERS)))
    chosen = [add(listing, pack('<HHII', len(NUMBERS), properties, of, cases) + text(name) + (text(f'.?AW4{name}@@') if properties & UNIQUE else b'')) for name, of, properties in (('colour', 0x74, UNIQUE), ('small', 0x20, 0), ('<unnamed-tag>', 0x75, 0))]
    simple = fields(*(member(one, pack('<H', 8 * at), f's{at}') for at, one in enumerate(SIMPLE)))
    shaped(structure, simple, 'simple', pack('<H', 8 * len(SIMPLE)), UNIQUE)
    parts = fields(member(bits[0], NUMBERS[0], 'low'), member(bits[1], NUMBERS[0], 'high'), member(bits[2], pack('<H', 8), 'wide'), *(member(one, UNSIGNED[at % 5], f'r{at}') for at, one in enumerate(rows)),
                   *(member(one, pack('<H', 4 * at), f'p{at}') for at, one in enumerate((*pointers, *called, *changed, *chosen))))
    shaped(structure, parts, 'later', pack('<H', 400), UNIQUE)
    either = fields(member(0x74, pack('<H', 0), 'number'), member(ahead, pack('<H', 0), 'inside'), member(bits[0], pack('<H', 0), 'three'), nested(chosen[0], 'colour'), member(rows[0], pack('<H', 0), 'row'))
    unions = [joined(either, name, pack('<H', 400), properties) for name, properties in (('either', UNIQUE), ('<unnamed-tag>', 0), ('missing', FORWARD))]
    more = fields(member(0x74, pack('<H', 64), 'behind'))
    everything = fields(
        (0x1400, pack('<HI', 3, ahead) + pack('<H', 0)), (0x151a, pack('<HI', 3, ahead) + pack('<H', 8)), (0x1401, pack('<HII', 3, ahead, pointers[0]) + pack('<HH', 4, 1)), (0x1402, pack('<HII', 3, ahead, pointers[0]) + pack('<HH', 4, 2)),
        (0x1409, pack('<HI', 0, pointers[0])), member(unions[1], pack('<H', 16), ''), member(unions[0], pack('<H', 20), 'known'), (leaf(0x150e, 0x1406), pack('<HI', 3, 0x74) + text('shared')),
        (leaf(0x150f, 0x1407), pack('<HI', 7, several) + text('several')), *((leaf(0x1511, 0x140b), pack('<HI', how << 2 | 3, methods[how % 2]) + (pack('<I', 16) if how in (4, 6) else b'') + text(f'method{how}')) for how in range(7)),
        nested(unions[0], 'either'), nested(chosen[2], 'unnamed'), (leaf(0x1512, 0x140d), pack('<HI', 3, ahead) + text('further')), (0x1404, pack('<HI', 0, more)))
    for kind, name in ((klass, 'everything'), (structure, 'space::plain<int>'), (0x1519, 'agreed')):
        shaped(kind, everything, name, pack('<H', 400), UNIQUE, 0, table)
    if not old:
        for kind in (0x1608, 0x1609, 0x160b):
            add(kind, pack('<IIIIH', UNIQUE, more, 0, table, 1) + UNSIGNED[kind % 5] + text(f'recent{kind:x}') + text('.?AUrecent@@'))
        add(0x160a, pack('<IIH', UNIQUE, either, 1) + pack('<H', 8) + text('chosen') + text('.?ATchosen@@'))
    # a type that holds itself, one that waits for a later one, and a record nobody knows.
    here = FIRST + len(made)
    fields(member(here + 1, pack('<H', 0), 'again'), member(here + 9, pack('<H', 4), 'nowhere'))
    shaped(structure, here, 'loop', pack('<H', 8))
    add(0x1515, bytes(16))
    data = b''.join(pack('<H', len(one)) + one for one in made)
    return pack('<5IHH8I', 20040203, 56, FIRST, FIRST + len(made), len(data), 0xffff, 0xffff, 4, 0x3ffff, *[0] * 6) + data


def symbol(kind, data):
    data = pack('<H', kind) + data
    return pack('<H', len(data) + -(len(data) + 2) % 4) + data + bytes(-(len(data) + 2) % 4)


def named(old):
    """what the whole program or one part of it names."""
    text = (lambda name: bytes([len(name)]) + name.encode()) if old else (lambda name: name.encode() + b'\0')
    found = b''.join(symbol(kind, pack('<IIH', type, 16 * at, 1 + at % 3) + text(f'data{kind:x}')) for at, (kind, type) in enumerate(
        ((0x1007, FIRST), (0x1008, 0x74), (0x1020, 0x674), (0x1021, FIRST + 3)) if old else ((0x110c, FIRST), (0x110d, 0x74), (0x111c, FIRST + 40), (0x111d, 0xffffff))))
    return found + b''.join(symbol(0x1009 if old else 0x110e, pack('<IIH', flags, 32 * flags, flags % 4) + text(f'?public{flags}@@YAXXZ')) for flags in range(8)) + symbol(0x402, bytes(4)) + symbol(7, b'') + symbol(0x113c, bytes(20))


def program(old, mapped):
    """the streams: an empty one, the version, types, parts, symbols, sections, a map of a program that was put in another order, the symbols of a part, the map back and the older sections."""
    parts = b''
    for at, (stream, size) in enumerate(((7, 4 + len(named(old))), (0xffff, 0), (7, 4))):
        part = pack('<IHHIIIHHIIHHIIIHHIII', 0, 1, 0, 0, 16, 0x60000020, at, 0, 0, 0, 0, stream, size, 0, 0, 1, 0, 0, 0, 0) + f'part{at}.obj\0library.lib\0'.encode()
        parts += part + bytes(-len(part) % 4)
    extra = pack('<11H', 0xffff, 0xffff, 0xffff, *((6, 8) if mapped else (0xffff, 0xffff)), 5, 0xffff, 0xffff, 0xffff, 0xffff, 9 if mapped else 0xffff)
    streams = pack('<iIIHHHHHHIIIIIIIIHHI', -1, 19990903, 1, 0xffff, 0x8e00, 0xffff, 0, 4, 0, len(parts), 0, 0, 0, 0, 0, len(extra), 0, 0, 0x8664, 0) + parts + extra
    sections = b''.join(name.ljust(8, b'\0') + pack('<6IHHI', 0x1000, 0x1000 * (at + 1), 0x200, 0x200 * (at + 1), 0, 0, 0, 0, 0x60000020) for at, name in enumerate((b'.text', b'.data', b'.rdata')))
    maps = b''.join(pack('<II', 0x1000 + 0x10 * at, (0x2000 + 0x10 * at) * (at % 4 > 0)) for at in range(12))
    return [b'', pack('<IIIIHH8s', 20000404, 1, 1, 0x11223344, 0x5566, 0x7788, bytes(range(8))), types(old), streams, named(old), sections, maps, pack('<I', 4) + named(old), maps[:40], sections[:80]]


def packed(method, block, first):
    """a block of a cabinet: as it is, deflated, a block of lzx without compression, or bytes that quantum takes for something."""
    if method & 15 == 1:
        deflate = compressobj(9, 8, -15)
        return b'CK' + deflate.compress(block) + deflate.flush()
    if method & 15 == 3:
        # one bit about jumps before the first one, three for the kind, 24 for the length.
        head = (3 << 24 | len(block)) << (4 if first else 5)
        return pack('<HHIII', head >> 16, head & 0xffff, 1, 1, 1) + block + bytes(len(block) % 2)
    return block if method == 0 else bytes(range(1, 200)) * 3


def cabinet(method, flags):
    """a file of symbols, a second one across two blocks, and one whose name leaves the folder."""
    names = (b'shape.pdb', 'b\xe4r.txt'.encode(), b'../../third') if flags else (b'shape.pdb', b'second.txt', b'/third')
    plain = (b'one line of text, ' * 60)[:1000]
    blocks = [plain[:600], plain[600:]]
    sizes = ((0, 300), (300, 600), (900, 100))
    data = b''.join(pack('<IHH', 0, len(one), len(block)) + (b'\1\2' if flags & 4 else b'') + one for block in blocks for one in (packed(method, block, block is blocks[0]),))
    reserve = pack('<HBB', 4, 2, 2) + b'kept' if flags & 4 else b''
    near = b''.join(name + b'\0' for bit in (1, 2) if flags & bit for name in (b'other.cab', b'other disk'))
    folders = 36 + len(reserve) + len(near)
    files = b''.join(pack('<IIHHHH', size, at, 0, 0x5a21, 0x6000, 0x20 | (0x80 if flags else 0)) + name + b'\0' for name, (at, size) in zip(names, sizes))
    first = folders + 8 + (2 if flags & 4 else 0)
    folder = pack('<IHH', first + len(files), len(blocks), method) + (b'\1\2' if flags & 4 else b'')
    head = b'MSCF' + pack('<IIIIIBBHHHHH', 0, first + len(files) + len(data), 0, first, 0, 3, 1, 1, len(names), flags, 7, 0)
    return head + reserve + near + folder + files + data


def generate():
    return {f'symbols-{"counted" if old else "ended"}{"-moved" if mapped else ""}.pdb': container(program(old, mapped)) for old in (False, True) for mapped in (False, True)} | {
        f'cabinet-{method:x}-{flags}.pdb': cabinet(method, flags) for method in (0, 1, 0x0f72, 0x0f03, 0x1503) for flags in (0, 4, 7)}
