"""programs with classes as compilers of other languages leave them: c++ of both kinds, rust, d and objective-c, and the table of functions of go."""
from struct import pack

import shapes

BASE, DATA = 0x10000, 0x12000
# (number, 64 bits, big endian)
MACHINES = {'x64': (62, True, False), 'arm64': (183, True, False), 'x86': (3, False, False), 'mips': (8, False, True)}


def code(name, first, second):
    """0x00: puts the address of first in the register of the first two arguments, writes second to it and calls. 0x40: calls three entries of the table. from 0x80 each 16 bytes a function."""
    near = lambda at, to: pack('<i', to - at)
    if name == 'x64':
        begin = b'\x48\x8d\x3d' + near(BASE + 7, first) + b'\x48\x8d\x35' + near(BASE + 14, second) + b'\x48\x89\x37\xe8' + near(BASE + 22, BASE + 0x40) + b'\xc3'
        call = b'\x48\x8b\x07' + b''.join(b'\xff\x50' + bytes([at]) + b'\xff\x56' + bytes([at]) for at in (8, 24, 32)) + b'\xc3'
        each = b'\x48\xb8' + bytes(range(1, 9)) + b'\x31\xd2\xc3'
    elif name == 'arm64':
        adr = lambda register, at, to: pack('<I', 0x10000000 | (to - at & 3) << 29 | (to - at >> 2 & 0x7ffff) << 5 | register)
        begin = adr(0, BASE, first) + adr(1, BASE + 4, second) + pack('<III', 0xf9000001, 0x94000000 | (0x40 - 12) // 4, 0xd65f03c0)
        call = pack('<I', 0xf9400008) + b''.join(pack('<IIII', 0xf9400109 | at // 8 << 10, 0xd63f0120, 0xf9400029 | at // 8 << 10, 0xd63f0120) for at in (8, 24, 32)) + pack('<I', 0xd65f03c0)
        each = pack('<IIII', 0xd2802460, 0xf2acf120, 0xd2800001, 0xd65f03c0)
    elif name == 'x86':
        begin = b'\xb9' + pack('<I', first) + b'\xba' + pack('<I', second) + b'\x89\x11\xe8' + near(BASE + 17, BASE + 0x40) + b'\xc3'
        call = b'\x8b\x01' + b''.join(b'\xff\x50' + bytes([at]) + b'\xff\x52' + bytes([at]) for at in (4, 12, 16)) + b'\xc3'
        each = b'\xb8\1\2\3\4\x31\xd2\xc3'
    else:
        high = lambda value: value + 0x8000 >> 16
        begin = pack('>8I', 0x3c040000 | high(first), 0x24840000 | first & 0xffff, 0x3c050000 | high(second), 0x24a50000 | second & 0xffff, 0xac850000, 0x0c000000 | (BASE + 0x40) >> 2, 0, 0x03e00008)
        call = pack('>I', 0x8c880000) + b''.join(pack('>III', 0x8d190000 | at, 0x0320f809, 0) for at in (4, 12, 16)) + pack('>II', 0x03e00008, 0)
        each = pack('>IIII', 0x3c020102, 0x34420304, 0x03e00008, 0)
    return begin.ljust(0x40, b'\0') + call.ljust(0x40, b'\0') + each.ljust(16, b'\0') * 24


def linked(blocks, wide, big):
    """a list of (label, parts) as bytes. a part is bytes, a number of the size of an address, a label or (label, distance) for an address, or ('from', label) for one of 32 bits from the start of the program."""
    order, word, size = '>' if big else '<', 'Q' if wide else 'I', 8 if wide else 4
    measured = lambda part: len(part) if isinstance(part, bytes) else 4 if isinstance(part, tuple) and part[0] == 'from' else size
    places, at = {f'code{number}': BASE + 0x80 + 16 * number for number in range(24)}, DATA
    for label, *parts in blocks:
        places[label] = at
        at += -(-sum(map(measured, parts)) // 8) * 8
    out = b''
    for _, *parts in blocks:
        for part in parts:
            if isinstance(part, str):
                part = places[part]
            elif isinstance(part, tuple):
                part = pack(order + 'I', places[part[1]] - (BASE if wide else 0)) if part[0] == 'from' else places[part[0]] + part[1]
            out += part if isinstance(part, bytes) else pack(order + word, part)
        out = out.ljust(-(-len(out) // 8) * 8, b'\0')
    return out, places


def program(name, blocks, names, first, second, kept='.data.rel.ro'):
    """a program of code and one section of data. names are its symbols: (name, label)."""
    machine, wide, big = MACHINES[name]
    order, word = '>' if big else '<', 'Q' if wide else 'I'
    data, places = linked(blocks, wide, big)
    texts, symbols = b'\0', bytes(24 if wide else 16)
    for symbol, label in names:
        kind, where, at = (0x12, 1, len(texts)) if label.startswith('code') else (0x11, 2, len(texts))
        symbols += pack(order + 'IBBHQQ', at, kind, 0, where, places[label], 16) if wide else pack(order + 'IIIBBH', at, places[label], 16, kind, 0, where)
        texts += symbol.encode() + b'\0'
    sections = [('', 0, 0, 0, b'', 0, 0), ('.text', 1, 6, BASE, code(name, places[first], places[second]), 0, 0), (kept, 1, 3, DATA, data, 0, 0),
                ('.symtab', 2, 0, 0, symbols, 4, 24 if wide else 16), ('.strtab', 3, 0, 0, texts, 0, 0), ('.shstrtab', 3, 0, 0, f'\0.text\0{kept}\0.symtab\0.strtab\0.shstrtab\0'.encode(), 0, 0)]
    head, each = (64, 56) if wide else (52, 32)
    at, body, table, loads = 0x100, b'', b'', b''
    for section, kind, flags, where, content, link, entry in sections:
        table += pack(order + 'II' + word * 4 + 'II' + word * 2, sections[5][4].index(section.encode() + b'\0'), kind, flags, where, at + len(body), len(content), link, 0, 8, entry)
        if where:
            permitted = 5 if flags & 4 else 6
            loads += pack(order + 'II' + word * 6, 1, permitted, at + len(body), where, where, len(content), len(content), 1) if wide else pack(order + '8I', 1, at + len(body), where, where, len(content), len(content), permitted, 1)
        body += content.ljust(-(-len(content) // 8) * 8, b'\0')
    start = b'\x7fELF' + bytes([2 if wide else 1, 2 if big else 1, 1]).ljust(12, b'\0')
    start += pack(order + 'HHI' + word * 3 + 'I6H', 2, machine, 1, BASE, head, at + len(body), 0, head, each, 2, 64 if wide else 40, len(sections), len(sections) - 1)
    return (start + loads).ljust(at, b'\0') + body + table


def itanium(name):
    """a class, one that inherits from it and one with two parents, one of them virtual."""
    _, wide, big = MACHINES[name]
    number, size = lambda value: pack('>I' if big else '<I', value), 8 if wide else 4
    known = {'kind': '__class_type_info', 'single': '__si_class_type_info', 'many': '__vmi_class_type_info'}
    blocks = [('object', 0, 0), *((label, 0, 0, 'code20', 'code21', 0) for label in known)]
    for label, *parents in (('4Base',), ('5Other',), ('7Derived', '4Base'), ('5Multi', '4Base', '5Other')):
        kind = ('kind', 'single', 'many')[len(parents)]
        listed = [number(3), number(len(parents)), *(part for at, parent in enumerate(parents) for part in ('_ZTI' + parent, at * size << 8 | 2 + at))] if len(parents) > 1 else ['_ZTI' + parent for parent in parents]
        first = 4 * len(blocks) % 16
        blocks += [('_ZTS' + label, label.encode() + b'\0'), ('_ZTI' + label, (kind, 2 * size), '_ZTS' + label, *listed), ('_ZTV' + label, 0, '_ZTI' + label, *(f'code{first + index}' for index in range(4)))]
        if len(parents) > 1:
            blocks += [('second', (1 << 8 * size) - size, '_ZTI' + label, f'code{first}', 'code19', 0)]
    names = [(f'_ZTVN10__cxxabiv1{len(text)}{text}E', label) for label, text in known.items()] + [(block[0], block[0]) for block in blocks if block[0].startswith('_ZT')]
    return program(name, [*blocks, ('end', 0)], [*names, ('_ZN4BaseC2Ev', 'code18'), ('_ZN4BaseD0Ev', 'code0'), ('_ZN7Derived3runEv', 'code1')], 'object', '_ZTV7Derived')


def microsoft(name):
    """the same as the compiler of microsoft writes it: an object locator before each table, a list of parents and a name."""
    _, wide, big = MACHINES[name]
    number = lambda value: pack('>I' if big else '<I', value)
    blocks = [('object', 0, 0)]
    for at, (label, *parents) in enumerate((('Base',), ('Other',), ('Derived', 'Base'), ('Multi', 'Base', 'Other'))):
        blocks += [('type' + label, 'typetable', 0, b'.?AV' + label.encode() + b'@@\0'),
                   ('part' + label, ('from', 'type' + label), number(len(parents)), number(at * 4), number(0xffffffff), number(0), number(0x40), ('from', 'tree' + label)),
                   ('list' + label, *(('from', 'part' + parent) for parent in (label, *parents)), number(0)),
                   ('tree' + label, number(0), number(len(parents) > 1), number(1 + len(parents)), ('from', 'list' + label)),
                   ('locator' + label, number(int(wide)), number(0), number(0), ('from', 'type' + label), ('from', 'tree' + label), *([('from', 'locator' + label)] if wide else [])),
                   ('before' + label, 'locator' + label), ('table' + label, *(f'code{4 * at + index}' for index in range(4)), 0)]
    names = [(f'??_7{label}@@6B@', 'table' + label) for label in ('Base', 'Other', 'Derived', 'Multi')]
    return program(name, [*blocks, ('typetable', 'code16', 0)], [*names, ('??1Base@@UEAA@XZ', 'code0'), ('?run@Derived@@UEAAHXZ', 'code9')], 'object', 'tableDerived', '.rdata')


def rust(name):
    """tables of two traits for two types, one of them any, one with the table of the trait it extends."""
    method = lambda kind, trait, text: '_ZN' + ''.join(f'{len(part)}{part}' for part in (f'_$LT${kind}$u20$as$u20${trait}$GT$', text, 'h0123456789abcdef')) + 'E'
    blocks = [('object', 0, 0), ('dogs', 'code0', 16, 8, 'code1', 'code2', 'code3'), ('cats', 0, 0, 1, 'code4', 'code5', 'dogs', 'code6'), ('any', 'code0', 16, 8, 'code7', 0), ('id', 0x0807060504030201 & (0xffffffffffffffff if MACHINES[name][1] else 0xffffffff), 0)]
    names = [(method('app..Dog', 'app..Speak', text), f'code{1 + at}') for at, text in enumerate(('speak', 'name', 'run'))]
    names += [(method('app..Cat$LT$u8$GT$', 'app..Speak', text), f'code{4 + at}') for at, text in enumerate(('speak', 'name', 'run'))]
    return program(name, blocks, [*names, (method('app..Dog', 'core..any..Any', 'type_id'), 'code7'), ('_ZN3app4main17h0123456789abcdefE', 'code8')], 'object', 'dogs')


def dlang(name):
    """an interface, a class with it and one that inherits."""
    size = 8 if MACHINES[name][1] else 4
    text = lambda label: ('text' + label, b'app.' + label.encode())
    info = lambda label, space, start, methods, table, links, linked_to, base: ('info' + label, 'infotable', 0, space, start, 4 + len(label), 'text' + label, methods, table, links, linked_to, base, 0, 0, 12, 0, 0, 0, 0, 0)
    blocks = [('object', 0, 0), ('infotable', 'code16', 'code17', 'code18', 0), text('Walks'), text('Animal'), text('Dog'), info('Walks', 0, 0, 0, 0, 0, 0, 0),
              info('Animal', 4 * size, 'startAnimal', 5, 'tableAnimal', 1, 'links', 0), info('Dog', 4 * size, 'startDog', 6, 'tableDog', 0, 0, 'infoAnimal'),
              ('startAnimal', 'tableAnimal', 0, 'walks', 1), ('startDog', 'tableDog', 0, 'walks', 2), ('links', 'infoWalks', 3, 'walks', 2 * size), ('walks', 'links', 'code5', 'code6'),
              ('tableAnimal', 'infoAnimal', *(f'code{at}' for at in range(4))), ('tableDog', 'infoDog', *(f'code{at}' for at in (0, 7, 8, 9, 10)))]
    names = [('_D3app5Walks11__InterfaceZ', 'infoWalks'), ('_D3app6Animal7__ClassZ', 'infoAnimal'), ('_D3app3Dog7__ClassZ', 'infoDog'), ('_D3app6Animal6__vtblZ', 'tableAnimal'), ('_D3app3Dog6__vtblZ', 'tableDog'),
             ('_D3app6Animal3runMFZi', 'code1'), ('_D3app3Dog3runMFZi', 'code7'), ('_D3app3Dog6__ctorMFZCQqQo', 'code10')]
    return program(name, blocks, names, 'object', 'tableDog')


def go(name, version):
    """the table of functions in one of its forms, 0 has a magic number that nothing knows."""
    _, wide, big = MACHINES[name]
    order, size = '>' if big else '<', 8 if wide else 4
    word = lambda *values: pack(order + ('Q' if wide else 'I') * len(values), *values)
    texts = [b'main.main', b'main.(*Dog).Speak', b'runtime.morestack_noctxt', b'github.com/some/lib.Run', b'go.buildid', b'type..eq.main.Dog', b'']
    named, places = b'', []
    for text in texts:
        places.append(len(named))
        named += text + b'\0'
    magic, late = {2: 0xfffffffb, 16: 0xfffffffa, 18: 0xfffffff0, 20: 0xfffffff1, 0: 0x12345678}[version], version in (0, 18, 20)
    start, count, each = pack(order + 'I', magic) + bytes([0, 0, 4 if name in ('arm64', 'mips') else 1, size]), len(texts), 4 if late else size
    entry = lambda *values: pack(order + ('I' if each == 4 else 'Q') * len(values), *values)
    head = len(start) + size * (1 if version == 2 else 8 if late else 7)
    length = (2 * count + 1) * each
    if version == 2:
        # names and files are placed from the start of the table.
        described = head + length + 4
        inside = described + count * (size + 32)
        rows = b''.join(entry(BASE + 0x80 + 16 * at, described + at * (size + 32)) for at in range(count)) + entry(BASE + 0x200)
        each_one = b''.join(word(BASE + 0x80 + 16 * at) + pack(order + '8I', inside + place, 8, 0, 1, 2, 3, 0, 0) for at, place in enumerate(places))
        table = start + word(count) + rows + pack(order + 'I', inside + len(named)) + each_one + named + pack(order + 'II', 2, inside) + bytes(16)
    else:
        behind = head + -(-len(named) // 8) * 8
        first = BASE if late else 0
        rows = b''.join(entry(BASE + 0x80 + 16 * at - first, length + at * 40) for at in range(count)) + entry(BASE + 0x200 - first)
        each_one = b''.join((entry(BASE + 0x80 + 16 * at - first) + pack(order + '8I', place, 8, 0, 1, 2, 3, 0, 0)).ljust(40, b'\0') for at, place in enumerate(places))
        table = (start + word(count, 1, *([BASE] if late else []), head, behind, behind + 8, behind + 16, behind + 24) + named).ljust(behind, b'\0') + bytes(24) + rows + each_one
    blocks = [('table', table), ('texts', b'panic: unreachable text of go'), ('string', 'texts', 18)]
    return program(name, blocks, [('go.buildid', 'texts'), ('main.main', 'code0')], 'texts', 'string', '.gopclntab')


def generate():
    files = {}
    for name in MACHINES:
        for kind in (itanium, microsoft, rust, dlang):
            files[f'{kind.__name__}-{name}.elf'] = kind(name)
        for version in (0, 2, 16, 18, 20):
            files[f'go-{version}-{name}.elf'] = go(name, version)
    for name, machine in (('x64', 0x1000007), ('arm64', 0x100000c)):
        files[f'objective-{name}.macho'] = shapes.mach0(machine, outside=b'_objc_msgSend')
    return files
