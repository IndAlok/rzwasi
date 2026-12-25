"""One C program as a Windows program with its PDB and as a Mach-O program with its dSYM."""
from hashlib import md5
from pathlib import Path
from struct import pack, pack_into, unpack_from
from subprocess import run
from tempfile import TemporaryDirectory

SOURCE = '''struct point { int x, y; };
struct point origin = {3, 4};
int area(struct point *a) {
  int result = a->x * a->y;
  return result;
}
int main(void) {
  return area(&origin);
}
'''
FLAGS = ('-O0', '-fno-ident', '-fno-asynchronous-unwind-tables', '-fcf-protection=none')


def symbols(elf):
    text = run(['nm', elf], check=True, capture_output=True, text=True).stdout
    return {name: int(at, 16) for at, _, name in map(str.split, text.splitlines())}


def elf_sections(data):
    table, = unpack_from('<Q', data, 40)
    count, names = unpack_from('<HH', data, 60)
    rows = [unpack_from('<IIQQQQ', data, table + 64 * i) for i in range(count)]
    texts = data[rows[names][4]:]
    return {texts[row[0]:texts.index(b'\0', row[0])].decode(): (row[3], data[row[4]:row[4] + row[5]])
            for row in rows if row[1] not in (0, 8)}


def apple_files(output, build):
    build('cc', *FLAGS, '-gdwarf-4', '-fPIE', '-no-pie', '-static', '-nostdlib',
          '-Wl,--build-id=none,-e,main,-Ttext=0x100001000,-Tdata=0x100002000', 'point.c', '-o', 'point.elf')
    elf = Path(build.folder, 'point.elf')
    sections, places = elf_sections(elf.read_bytes()), symbols(elf)
    uuid = md5(b'point').digest()

    def segment(name, address, size, offset, stored, parts=()):
        rows = b''.join(pack('<16s16sQQ8I', label.encode(), name.encode(), at, length, start, 0, 0, 0, flags, 0, 0, 0)
                        for label, at, length, start, flags in parts)
        return pack('<II16sQQQQiiII', 0x19, 72 + len(rows), name.encode(), address, size, offset, stored, 7, 5, len(parts), 0) + rows

    def image(kind, commands, body):
        data = pack('<8I', 0xfeedfacf, 0x1000007, 3, kind, len(commands), sum(map(len, commands)), 0x200085, 0) + b''.join(commands)
        return data.ljust(0x1000, b'\0') + body

    text, data = sections['.text'], sections['.data']
    own = pack('<II16s', 0x1b, 24, uuid)
    names = b'\0_area\0_main\0_origin\0'
    table = b''.join(pack('<IBBHQ', names.index(f'_{name}\0'.encode()), 0xf, 2 if name == 'origin' else 1, 0, places[name])
                     for name in ('area', 'main', 'origin'))
    (output / 'point.macho').write_bytes(image(2, [
        segment('__PAGEZERO', 0, 1 << 32, 0, 0),
        segment('__TEXT', 1 << 32, 0x2000, 0, 0x2000, [('__text', text[0], len(text[1]), 0x1000, 0x80000400)]),
        segment('__DATA', data[0], 0x1000, 0x2000, 0x1000, [('__data', data[0], len(data[1]), 0x2000, 0)]),
        own, pack('<IIQQ', 0x80000028, 24, places['main'] - (1 << 32), 0),
    ], text[1].ljust(0x1000, b'\0') + data[1].ljust(0x1000, b'\0')))
    debug, parts = table + names, []
    for name, (_, content) in sections.items():
        if name.startswith('.debug_'):
            parts.append(('__' + name[1:], (1 << 32) + 0x3000 + len(debug), len(content), 0x1000 + len(debug), 0x2000000))
            debug += content
    # what the program lost: its symbols and its lines.
    (output / 'point.dsym').write_bytes(image(10, [
        own, pack('<6I', 2, 24, 0x1000, 3, 0x1000 + len(table), len(names)),
        segment('__TEXT', 1 << 32, 0x2000, 0, 0, [('__text', text[0], len(text[1]), 0, 0x80000400)]),
        segment('__DWARF', (1 << 32) + 0x3000, 0x1000, 0x1000, len(debug), parts),
    ], debug))


def streams(parts, size=512):
    # a pdb is a file system: blocks of one size, with a directory of its streams.
    blocks = [b'', bytes(size), bytes(size)]

    def store(data):
        first = len(blocks)
        blocks.extend(data[at:at + size].ljust(size, b'\0') for at in range(0, len(data), size))
        return range(first, len(blocks))

    places = [store(part) for part in parts]
    directory = pack(f'<{len(parts) + 1}I', len(parts), *map(len, parts)) + b''.join(pack('<I', at) for place in places for at in place)
    index = store(b''.join(pack('<I', at) for at in store(directory)))[0]
    blocks[0] = (b'Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0' + pack('<6I', size, 1, len(blocks), len(directory), 0, index)).ljust(size, b'\0')
    return b''.join(blocks)


def record(kind, *fields, name=None, member=False):
    body = pack('<H', kind) + b''.join(fields) + (name.encode() + b'\0' if name else b'')
    fill = -(len(body) + 2 * (not member)) % 4
    body += bytes(0xf0 + i for i in range(fill, 0, -1))
    return body if member else pack('<H', len(body)) + body


def database(mark, places, headers):
    """a pdb with the struct point and three symbols. places are counted from the start of the image."""
    starts = [unpack_from('<I', headers, at + 12)[0] for at in range(0, len(headers), 40)]
    types = [
        record(0x1203, *(record(0x150d, pack('<HIH', 3, 0x74, at), name=name, member=True) for name, at in (('x', 0), ('y', 4)))),
        record(0x1505, pack('<HHIIIH', 2, 0, 0x1000, 0, 0, 8), name='point'),
    ]
    tpi = b''.join(types)
    tpi = pack('<IIIIIHHIIiIiIiI', 20040203, 56, 0x1000, 0x1000 + len(types), len(tpi), 0xffff, 0xffff, 4, 0x3ffff, 0, 0, 0, 0, 0, 0) + tpi

    def place(label):
        section = max(i for i, start in enumerate(starts) if start <= places[label])
        return pack('<IH', places[label] - starts[section], section + 1)

    publics = b''.join([
        record(0x110d, pack('<I', 0x1001), place('origin'), name='origin'),
        record(0x110e, pack('<I', 2), place('area'), name='area'),
        record(0x110e, pack('<I', 2), place('main'), name='main'),
        record(0x110e, pack('<I', 0), place('origin'), name='origin'),
    ])
    info = pack('<III', 20000404, 1, 1) + mark + pack('<5I', 0, 0, 1, 0, 0)
    dbi = pack('<iIIHHHHHHiiiiiIiiHHI', -1, 19990903, 1, 0xffff, 0, 0xffff, 0, 4, 0, 0, 0, 0, 0, 0, 0, 22, 0, 0, 0x8664, 0)
    dbi += pack('<11H', *[0xffff] * 5, 5, *[0xffff] * 5)
    return streams([b'', info, tpi, dbi, publics, headers])


def windows_files(output, build):
    build('cc', *FLAGS, '-mabi=ms', '-ffreestanding', '-fpie', '-c', 'point.c', '-o', 'point.o')
    # objcopy loses the address of origin, so the linker takes the elf object. it only writes the build id beside a windows one.
    build('as', '/dev/null', '-o', 'empty.o')
    build('objcopy', '-O', 'pe-x86-64', 'empty.o', 'empty.obj')
    build('ld', '-mi386pep', '--no-insert-timestamp', '--build-id', '-e', 'main', 'empty.obj', 'point.o', '-o', 'point.exe')
    program = Path(build.folder, 'point.exe')
    places, data = symbols(program), bytearray(program.read_bytes())
    pe = unpack_from('<I', data, 0x3c)[0]
    rows = pe + 24 + unpack_from('<H', data, pe + 20)[0]
    count = unpack_from('<H', data, pe + 6)[0]
    headers = bytes(data[rows:rows + 40 * count])
    # the linker leaves out the name of the pdb.
    at = data.index(b'RSDS')
    pdb = b'C:\\build\\point.pdb\0'
    data[at + 24:at + 24 + len(pdb)] = pdb
    pack_into('<I', data, data.index(pack('<I', at)) - 8, 24 + len(pdb))
    (output / 'point.exe').write_bytes(data)

    inside = {name: at - 0x140000000 for name, at in places.items()}
    (output / 'point.pdb').write_bytes(database(data[at + 4:at + 20], inside, headers))


def generate(output):
    with TemporaryDirectory() as folder:
        Path(folder, 'point.c').write_text(SOURCE)

        def build(*args):
            run([args[0], *(['-fdebug-prefix-map=' + folder + '=/build'] if args[0] == 'cc' else []), *args[1:]], cwd=folder, check=True)
        build.folder = folder
        apple_files(output, build)
        windows_files(output, build)
