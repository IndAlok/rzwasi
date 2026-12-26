"""kernel caches of ios: kexts in a list of the kernel, carved from its tables or as entries of a file set, with stubs, system calls, message routines and pointers that wait for the loader."""
from struct import pack

BASE = 0xfffffff007004000
PAGE = 0x1000
SEGMENTS = {'__TEXT': 1, '__TEXT_EXEC': 2, '__DATA_CONST': 3, '__DATA': 4, '__PRELINK_TEXT': 5, '__PRELINK_DATA': 7, '__PRELINK_INFO': 8, '__LINKEDIT': 10}
KEXTS = {'com.example.driver.Answer': 5, 'com.example.Other': 6}


def program(kind, at, sections, commands, flags=0x200001):
    """a header whose sections, (segment, name, place, size), lie at the same distance from their addresses."""
    segments = {}
    for where, name, place, size in sections:
        segments.setdefault(where, []).append((name, place, size))
    load = []
    for where, inside in segments.items():
        first, last = min(place for _, place, _ in inside) // PAGE * PAGE, max(place + size for _, place, size in inside)
        parts = b''.join(pack('<16s16sQQ8I', name.encode(), where.encode(), BASE + at + place, size, place, 2, 0, 0, 0, 0, 0, 0) for name, place, size in inside)
        load.append(pack('<II16sQQQQIIII', 0x19, 72 + len(parts), where.encode(), BASE + at + first, last - first, first, last - first, 5, 5, len(inside), 0) + parts)
    load = [*load, *commands]
    return pack('<8I', 0xfeedfacf, 0x100000c, 2, kind, len(load), sum(map(len, load)), flags, 0) + b''.join(load)


def symbols(at, named, place):
    """a table of symbols and the command for it, both for a program that begins at `at`."""
    table = texts = b''
    for name, address in named.items():
        table += pack('<IBBHQ', len(texts) + 1, 0x0f, 1, 0, BASE + at + address)
        texts += b'\0' + name.encode()
    return pack('<6I', 2, 24, place, len(named), place + len(table), len(texts) + 1), table + texts + b'\0'


def put(data, at, content):
    data[at:at + len(content)] = content


def pointer(address, step=0):
    """an address as it is before the start: from the base of the kernel, with the distance to the next one."""
    return pack('<Q', 1 << 63 | step // 4 << 51 | address - BASE)


def kext(number, others):
    """a program of one page with code, stubs to the kernel, to another kext and over two tables, and its own list of functions for the start."""
    at, data = number * PAGE, bytearray(PAGE)
    command, table = symbols(at, {'__start': 0x800, '__stop': 0x820}, 0xe00)
    sections = [('__TEXT_EXEC', '__text', 0x800, 0x200), ('__TEXT_EXEC', '__stubs', 0xa00, 48), ('__DATA_CONST', '__got', 0xb00, 32),
                ('__DATA_CONST', '__mod_init_func', 0xb40, 16), ('__DATA_CONST', '__mod_term_func', 0xb50, 8), ('__DATA_CONST', '__kalloc_type', 0xb60, 0x40)]
    put(data, 0, program(11, at, sections, [command, pack('<II16s', 0x1b, 24, bytes(range(16)))]))
    put(data, 0x800, b'\xc0\x03\x5f\xd6' * 0x80)
    for index, target in enumerate((2 * PAGE + 0x100, others * PAGE + 0x820, at + 0xb00, 0x300000)):
        put(data, 0xa00 + index * 12, pack('<III', 0x90000010, 0xf9400210 | (0xb00 + index * 8) // 8 << 10, 0xd61f0200))
        put(data, 0xb00 + index * 8, pack('<Q', BASE + target))
    put(data, 0xb40, pack('<QQQ', BASE + at + 0x800, BASE + at + 0x810, BASE + at + 0x820))
    put(data, 0xe00, table)
    return bytes(data)


def described():
    """what the kernel knows of its kexts, with every kind of value and values that are named once and used again."""
    kexts = ''.join(f'''<dict><key>CFBundleIdentifier</key><string>{name}</string><key>CFBundlePackageType</key>{'<string IDREF="0"/>' if index else '<string ID="0">KEXT</string>'}
<key>_PrelinkExecutableLoadAddr</key><integer size="64">{BASE + number * PAGE:#x}</integer><key>_PrelinkExecutableSize</key><integer size="64">0x1000</integer>
<key>_PrelinkKmodInfo</key><integer size="64">{BASE + 7 * PAGE + number * 0x100:#x}</integer><key>OSBundleLibraries</key><dict ID="{index + 1}"><key>com.apple.kpi.bsd</key><string>8.0</string></dict>
<key>IOKitPersonalities</key><array><dict IDREF="{index + 1}"/><true/><false/><string/><integer>-1</integer><integer>077</integer><data>AAEC</data><array><integer>1</integer></array></array></dict>'''
                    for index, (name, number) in enumerate(reversed(KEXTS.items()))).replace('\n', '')
    return (f'<dict><key>_PrelinkInfoDictionary</key><array ID="3">{kexts}<string>no kext &amp; &#65;</string><dict/></array>'
            '<key>_PrelinkLinkKASLROffsets</key><data>AAAA</data><key>all</key><array IDREF="3"/></dict>').encode()


def cache(way):
    """way: 'listed', 'carved' or 'filed' says where the kexts are found, 'threads' and 'chained' how its pointers are linked."""
    data = bytearray(11 * PAGE)
    sections = [('__TEXT', '__const', 0x1100, 0x100), ('__TEXT_EXEC', '__text', 2 * PAGE, PAGE), ('__DATA_CONST', '__const', 3 * PAGE, PAGE), ('__DATA_CONST', '__mod_init_func', 0x3f00, 16),
                ('__DATA', '__data', 4 * PAGE, PAGE), ('__PRELINK_TEXT', '__text', 5 * PAGE, 2 * PAGE), ('__PRELINK_DATA', '__data', 7 * PAGE, PAGE)]
    information = described() if way in ('listed', 'chained') else b''
    sections += [('__PRELINK_INFO', '__info', 8 * PAGE, len(information)), ('__PRELINK_INFO', '__kmod_start', 0x9800, 24), ('__PRELINK_INFO', '__kmod_info', 0x9840, 16),
                 ('__PRELINK_INFO', '__kmod_init', 0x9880, 24), ('__PRELINK_INFO', '__kmod_term', 0x98c0, 16), ('__LINKEDIT', '__symbols', 10 * PAGE, PAGE)]
    command, table = symbols(0, {'_enosys': 0x2100, '_read': 0x2200, '_vm_table': 0x3800, '_kernel': 0x2000}, 10 * PAGE)
    commands = [command, pack('<4I272x', 5, 288, 6, 68)]
    address = pointer if way == 'threads' else lambda address, step=0: pack('<Q', address)
    if way == 'threads':
        sections.insert(0, ('__TEXT', '__thread_starts', PAGE, 24))
        put(data, PAGE, pack('<6I', 0, 0x3a00, 0x9840, 0x9800, 0x4000, 0xffffffff))
        put(data, 0x3a00, b''.join(address(BASE + 0x2000 + index * 4, 8 if index < 7 else 0) for index in range(8)))
    if way == 'chained':
        starts = pack('<11I', 10, 0, 0, 48, *[0] * 7)
        starts = starts.ljust(48, b'\0') + pack('<IHHQIHH', 24, PAGE, 8, 3 * PAGE, 0, 1, 0xa00)
        fixups = pack('<7I', 0, 32, 32 + len(starts), 32 + len(starts), 0, 1, 0).ljust(32, b'\0') + starts
        put(data, 0x3a00, b''.join(pack('<Q', 0x2000 + index * 4 | (2 if index < 7 else 0) << 51 | (index % 2) << 63) for index in range(8)))
        put(data, 0xa800, fixups)
        commands.append(pack('<4I', 0x80000034, 16, 0xa800, len(fixups)))
    if way == 'filed':
        for name, number in KEXTS.items():
            text = name.encode() + bytes(8 - len(name) % 8)
            commands.append(pack('<IIQQII', 0x80000035, 32 + len(text), BASE + number * PAGE, number * PAGE, 32, 0) + text)
    put(data, 0, program(12 if way == 'filed' else 2, 0, sections, commands))
    put(data, 2 * PAGE, b'\xc0\x03\x5f\xd6' * 0x400)
    # system calls behind something else, a subsystem of messages with a gap, and one that says too much.
    put(data, 0x3040, b''.join(pack('<QQIHH', BASE + 0x2000 + index * 16 if index % 5 else BASE + 0x2100, 0, 1, index % 8, index % 8 * 4) for index in range(64)))
    put(data, 0x3700, pack('<QIIQQ', BASE + 0x2300, 1000, 1005, 0x100, 0) + b''.join(pack('<QQQQQ', 0, BASE + 0x2300 + index * 8 if index != 2 else 0, 4, 0, 0x40) for index in range(5)))
    put(data, 0x3880, pack('<QIIQQ', BASE + 0x2300, 200, 290, 0x100, 0))
    put(data, 0x3f00, address(BASE + 0x2040) + address(BASE + 0x2080))
    for (name, number), other in zip(KEXTS.items(), (6, 5)):
        put(data, number * PAGE, kext(number, other))
        put(data, 0x4000 + number * 0x100, pack('<QIi64s64siIQQQQQ', 0, 1, number, name.encode(), b'1.0', 1, 0, 0, BASE + number * PAGE, PAGE, 0, 0)[:0xb4] + address(BASE + number * PAGE + 0x800))
    numbers = list(KEXTS.values())
    put(data, 0x9800, b''.join(address(BASE + number * PAGE, 8) for number in numbers) + address(BASE + 0x2000))
    put(data, 0x9840, b''.join(address(BASE + 0x4000 + number * 0x100, 8 * (number == 5)) for number in numbers))
    put(data, 0x9880, b''.join(address(BASE + number * PAGE + 0x840) for number in numbers) + address(BASE + 0x2000))
    put(data, 0x98c0, b''.join(address(BASE + number * PAGE + 0x860) for number in numbers))
    put(data, 8 * PAGE, information)
    put(data, 10 * PAGE, table)
    return bytes(data)


def generate():
    return {f'kernel-{way}.macho': cache(way) for way in ('listed', 'carved', 'filed', 'threads', 'chained')}
