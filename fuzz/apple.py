"""programs of apple and next with every command, processor state, relocation and signature that the reader of mach-o tells apart."""
from pathlib import Path
from struct import pack
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from documents import message

# processor, kinds of its states with their size in words of 32 bits, byte order.
MACHINES = {'x86': (7, [(1, 16), (7, 18), (0xffffffff, 16)], '<'), 'x64': (0x1000007, [(5, 4), (4, 42)], '<'), 'arm': (12, [(1, 17)], '<'), 'arm64': (0x100000c, [(6, 68)], '<'),
            'ppc': (18, [(1, 40)], '>'), 'ppc64': (0x1000012, [(5, 77)], '>'), 'm68k': (6, [(1, 18)], '>'), 'sparc': (14, [(1, 19)], '>'), 'hppa': (11, [(2, 24)], '>'),
            'm88k': (13, [(1, 35)], '>'), 'i860': (15, [(4, 70)], '>')}


def signature():
    """a signature with two directories of the code, requirements, entitlements, a certificate and slots nobody reads."""
    wants = b'<plist version="1.0"><dict><key>get-task-allow</key><true/><key>com.apple.security.cs.allow-jit</key><false/></dict></plist>'
    def directory(version, kind, size):
        fixed = 44 + 4 * (version >= 0x20100) + 4 * (version >= 0x20200)
        body = b'org.example.answer\0' + b'TEAM123456\0'
        return pack('>9I4BI', 0xfade0c02, fixed + len(body) + size, version, 2, fixed + len(body), fixed, 0, 1, 0x1000, size, kind, 0, 12, 0) \
            + pack('>II', 0, fixed + 19)[:fixed - 44] + body + bytes(range(size))
    needs = pack('>4I', 0xfade0c01, 76, 1, 3) + pack('>I', 20) + pack('>7I', 0xfade0c00, 56, 1, 2, 18, 18, 0)[:24] + b'org.example.answer\0\0' + bytes(12)
    blobs = [(0, directory(0x20400, 2, 32)), (1, pack('>II', 0xfade0b01, 8)), (2, needs), (5, pack('>II', 0xfade7171, 8 + len(wants)) + wants), (7, pack('>II', 0xfade7172, 10) + b'\x30\0'),
             (0x1000, directory(0x20001, 1, 20)), (0x1001, directory(0x20100, 4, 48)), (0x10000, pack('>II', 0xfade0b01, 8 + len(message())) + message()), (0x20000, b'')]
    index, content, first = b'', b'', 12 + 8 * len(blobs)
    for kind, blob in blobs:
        index += pack('>II', kind, first + len(content))
        content += blob
    return pack('>3I', 0xfade0cc0, first + len(content), len(blobs)) + index + content


def program(machine, states, order, subtype=0, loader=None):
    """one page each of code, data and tables. `loader`: the operations that bind outside symbols, without them their tables tell where they go."""
    wide, page = bool(machine >> 24), 0x1000
    base, word, step = 1 << 32 if wide else page, 'Q' if wide else 'I', 8 if wide else 4
    p = lambda form, *values: pack(order + form, *values)
    text = lambda number, fields, name: p('II', number, -(-(8 + len(fields) + len(name) + 1) // 8) * 8) + fields + name.ljust(-(-(8 + len(fields) + len(name) + 1) // 8) * 8 - 8 - len(fields), b'\0')

    def section(name, where, at, size, kind, first=0, each=0):
        return p('16s16s' + word * 2, name, where, base + at, size) + p('7I', at, 2, at, 1, kind, first, each) + (p('I', 0) if wide else b'')

    def segment(name, at, sections=(), size=page):
        body = p('16s' + word * 4 + 'IIII', name, base + at, size, at, size, 7, 5, len(sections), 0) + b''.join(sections)
        return p('II', 0x19 if wide else 1, 8 + len(body)) + body
    tail = b''

    def behind(content):
        nonlocal tail
        where = page * 3 + len(tail)
        tail += content.ljust(-(-len(content) // 8) * 8, b'\0')
        return where, len(content)
    code = [section(b'__text', b'__TEXT', 0x1000, 0x100, 0x80000400), section(b'__stubs', b'__TEXT', 0x1100, 24, 0x80000408, 0, 6), section(b'__cstring', b'__TEXT', 0x1200, 32, 2),
            section(b'__auth_stubs', b'__TEXT', 0x1140, 24, 0x80000408, 5, 12), section(b'__literal4', b'__TEXT', 0x1220, 16, 3), section(b'__literal8', b'__TEXT', 0x1230, 16, 4)]
    data = [section(b'__nl_symbol_ptr', b'__DATA', 0x2000, 32, 6, 4), section(b'__la_symbol_ptr', b'__DATA', 0x2020, 32, 7, 6), section(b'__mod_init_func', b'__DATA', 0x2040, 16, 9),
            section(b'__mod_term_func', b'__DATA', 0x2050, 16, 10), section(b'__cfstring', b'__DATA', 0x2060, 64, 0), section(b'__literal_ptrs', b'__DATA', 0x20a0, 16, 5),
            section(b'__thread_vars', b'__DATA', 0x20b0, 24, 0x13), section(b'__auth_got', b'__DATA', 0x20c8, 16, 6, 8), section(b'__bss', b'__DATA', 0x2100, 64, 1)]
    names = b'\0_answer\0_outside\0_lazy\0_weak\0_other\0_stab\0'
    # a symbol for a debugger, a private, known, absolute, indirect and thumb one, then those of libraries.
    symbols = [(38, 0x24, 1, 4, 0x1000), (31, 0x1e, 1, 0, 0x1010), (1, 0x0f, 1, 8, 0x1020), (1, 3, 0, 0, 0x55), (31, 0x0b, 0, 0, 1), (9, 1, 0, 0x100, 0), (18, 1, 0, 0x101, 0), (24, 1, 0, 0x240, 0)]
    where, size = behind(b''.join(p('IBBH' + word, name, kind, number, about, base + value if number else value) for name, kind, number, about, value in symbols))
    texts, length = behind(names)
    indirect, count = behind(p('10I', 5, 6, 7, 0x80000000, 5, 0x40000000, 6, 7, 5, 0xffff))
    moved = [(at, symbol, near, size, outside, kind) for kind in range(16) for at, symbol, near, size, outside in ((0x1000 + kind * 4, 5, 1, 2, 1), (0x2000 + kind * 8, 2, 0, 3 if wide else 2, kind % 2))]
    join = (lambda symbol, near, size, outside, kind: symbol << 8 | near << 7 | size << 5 | outside << 4 | kind) if order == '>' else \
        (lambda symbol, near, size, outside, kind: symbol | near << 24 | size << 25 | outside << 27 | kind << 28)
    relocations, amount = behind(b''.join(p('II', at, join(*rest)) for at, *rest in moved))
    contents, modules, used = behind(p('4I', 1, 0, 2, 0))[0], behind(p('12I', 1, 2, 1, 0, 2, 0, 1, 0, 2, 0, 1, 16) + p(word, base + 0x2000))[0], behind(p('2I', 5, 0x01000006))[0]
    tables = [0, 2, 2, 3, 5, 3, contents, 2, modules, 1, used, 2, indirect, count // 4, relocations, amount // 16, relocations + amount // 2, amount // 16]
    if loader:
        weak = b'\x40_weak\0\x51\x71\x10\x90\0'
        numbers = (*behind(b'\x11\x51\x71\0\x54\0')[:2], *behind(loader), *behind(weak), *behind(b'\x71\0\x12\x40_lazy\0\x90\0'), 0, 0)
        tables[1 + 11] = tables[1 + 12] = 0
    state = b''.join(p('II', kind, size) + (p('II', 1, 16) + p('I', base + page) * 16 if kind == 7 else (p(word, base + page) * size)[:size * 4]) for kind, size in states)
    linked = lambda number, content: p('4I', number, 16, *behind(content))
    number = lambda *values: p(f'{len(values)}I', *values)
    commands = [
        segment(b'__PAGEZERO', 0, size=0), segment(b'__TEXT', page, code), segment(b'__DATA', page * 2, data), None,
        number(2, 24, where, len(symbols), texts, length), number(0xb, 80, *tables), number(3, 16, 0x1000, 32), number(4 if loader else 5, 8 + len(state)) + state,
        *(text(kind, number(20, 2, base + 0x100 & 0xffffffff), b'/lib/libold') for kind in (6, 7)), text(8, b'one\0two\0', b'three'), text(9, number(16, 0x1000), b'/lib/fixed'), number(0xa, 8),
        *(text(kind, number(24, 0x1a741800 if kind == 0x20 else 2, 0x10203, 0x10000), b'/usr/lib/libanswer.dylib') for kind in (0xc, 0xd, 0x80000018, 0x8000001f, 0x20, 0x80000023)),
        *(text(kind, number(12), b'/usr/lib/dyld') for kind in (0xe, 0xf, 0x27)), text(0x10, number(20, 9, 20), b'\x55\1/lib/bound'),
        number(0x11, 40, page, 1, *[0] * 6), number(0x1a, 72) + pack(order + '8Q', base + page, 1, *[0] * 6), *(text(kind, number(12), b'Answer') for kind in (0x12, 0x13, 0x14, 0x15)),
        number(0x16, 16, used, 2), number(0x17, 12, 0x1234), text(0x8000001c, number(12), b'@loader_path/../lib'), linked(0x1d, signature()), linked(0x1e, b'\1\x10\4\0'),
        number(0x21, 20, 0x1000, 0x100, 1), number(0x2c, 24, 0x1000, 0x100, 0, 0), *(number(kind, 16, 0xa0f00, 0xb0102) for kind in (0x24, 0x25, 0x2f, 0x30)), linked(0x26, b'\x80\x20\x10\x20\0'),
        linked(0x29, p('IHHIHH', 0x1000, 4, 1, 0x1010, 8, 4)), number(0x2a, 16) + pack(order + 'Q', 1 << 40 | 2 << 30 | 3 << 20), linked(0x2b, pack('>3I', 0xfade0c05, 12, 0)),
        text(0x2d, number(2), b'-lanswer\0-framework'), linked(0x2e, b'\1\2\x80\x20\x84\x20\0'), number(0x31, 40) + b'all image infos'.ljust(16, b'\0') + pack(order + 'QQ', 0x2000, 16),
        number(0x32, 40, 1, 0xb0000, 0xc0000, 2, 1, 0x10000, 3, 0x20000), text(0x39, number(12), b'arm64-apple-macosx'), *(linked(kind, p('4I', 1, 16, 0, 0)) for kind in (0x36, 0x37, 0x38, 0x3a)), number(0x1b, 24) + bytes(range(16))]
    if loader:
        commands.append(number(0x80000022, 48, *numbers))
    commands[3] = segment(b'__LINKEDIT', page * 3, size=-(-len(tail) // page) * page)
    load = b''.join(commands)
    head = number(0xfeedfacf if wide else 0xfeedface, machine, subtype, 2, len(commands), len(load), 0x85) + (number(0) if wide else b'') + load
    text_page = (b'\x1f\x20\x03\xd5' * 64 + bytes(0x100)) + b'one text\0another text\0'.ljust(0x100, b'\0')
    strings = b''.join(p(word * 4, 0, 0x7c8, base + 0x1200 + at, size).ljust(32, b'\0') for at, size in ((0, 8), (9, 12)))
    # pointers of arm64e, each with the distance to the next one: to a place, to a library, both also signed.
    chained = b''.join(pack('<Q', kind << 62 | 1 << 51 | (index % 3 if kind & 1 else page + index * 4)) for index, kind in enumerate((0, 1, 2, 3))) + bytes(8)
    data_page = (chained if loader and subtype == 2 else p(word, base + page) * 8).ljust(0x60, b'\0') + strings
    return head.ljust(page, b'\0') + text_page.ljust(page, b'\0') + data_page.ljust(page, b'\0') + tail


# the operations of older arm64e programs: a table of three symbols, then the places where a chain begins.
THREADED = b'\xd0\3\x11\x51\x40_outside\0\x90\x12\x40_lazy\0\x60\x08\x90\x40_weak\0\x90\x72\0\xd1\0'
PLAIN = b'\x11\x51\x40_outside\0\x72\0\x90\x12\x40_lazy\0\x60\x7c\xb1\xc0\3\x08\xa0\x10\x3f\x90\0'


def generate():
    files = {f'commands-{name}.macho': program(*rest) for name, rest in MACHINES.items()}
    for name in ('x86', 'x64', 'arm', 'ppc'):
        files[f'bound-{name}.macho'] = program(*MACHINES[name], loader=PLAIN)
    files['threaded-arm64e.macho'] = program(*MACHINES['arm64'], subtype=2, loader=THREADED)
    return files
