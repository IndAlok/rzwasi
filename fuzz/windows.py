"""a program of windows with every directory filled, a signature, resources of every type and the metadata of .net."""
from struct import pack

from kinds import image, words

BASE, AT, FILE = 0x400000, 0x2000, 0x400

# what a row of each table of .net holds, H is also an index into a heap or a table.
ROWS = {
    0: 'HHHHH', 1: 'HHH', 2: 'IHHHHH', 3: 'H', 4: 'HHH', 5: 'H', 6: 'IHHHHH', 7: 'H', 8: 'HHH', 9: 'HH', 10: 'HHH', 11: 'BBHH', 12: 'HHH', 13: 'HH', 14: 'HHH',
    15: 'HIH', 16: 'IH', 17: 'H', 18: 'HH', 19: 'H', 20: 'HHH', 21: 'HH', 22: 'H', 23: 'HHH', 24: 'HHH', 25: 'HHH', 26: 'H', 27: 'H', 28: 'HHHH', 29: 'IH',
    30: 'II', 31: 'I', 32: 'IHHHHIHHH', 33: 'I', 34: 'III', 35: 'HHHHIHHHH', 36: 'IH', 37: 'IIIH', 38: 'IHH', 39: 'IIHHH', 40: 'IIHH', 41: 'HH', 42: 'HHHH',
    43: 'HH', 44: 'HH', 48: 'HHHH', 49: 'HH', 50: 'HHHHII', 51: 'HHH', 52: 'HH', 53: 'HH', 54: 'HH', 55: 'HHH',
}
# signatures of types: a pointer, a reference, a class, generics, arrays, a function, modifiers and what may stand alone.
TYPES = [bytes([kind]) for kind in (*range(1, 15), 0x16, 0x18, 0x19, 0x1c)] + [
    b'\x0f\x08', b'\x10\x0e', b'\x11\x05', b'\x12\x09', b'\x13\x00', b'\x1e\x00', b'\x14\x08\x02\x02\x03\x04\x02\x00\x01', b'\x15\x12\x05\x02\x08\x0e',
    b'\x1d\x1d\x0e', b'\x1b\x00\x01\x01\x08', b'\x1f\x05\x08', b'\x20\x09\x0f\x01', b'\x45\x0e', b'\x12\x06', b'\x15\x11\x06\x01\x13\x00']


def aligned(data, to=4):
    return data.ljust(-(-len(data) // to) * to, b'\0')


def compressed(value):
    return bytes([value]) if value < 0x80 else pack('>H', value | 0x8000) if value < 0x4000 else pack('>I', value | 0xc0000000)


def metadata(methods, packed):
    """the root of the metadata with its five heaps. a table that only an edited program has comes with the heap of the tables that are not packed."""
    strings, blobs, texts = bytearray(b'\0'), bytearray(b'\0'), b'\0'
    def text(value):
        strings.extend(value.encode() + b'\0')
        return len(strings) - len(value.encode()) - 1
    def blob(value):
        at = len(blobs)
        blobs.extend(compressed(len(value)) + value)
        return at
    for value in ('hello', 'a "quoted"\n\t\\ one', 'z' * 200, ''):
        data = value.encode('utf-16le') + b'\0'
        texts += compressed(len(data)) + data
    kinds = [blob(b'\x06' + kind) for kind in TYPES]
    takes = [blob(bytes([call, *extra, len(TYPES) if call != 5 else 2]) + b'\x01' + (b''.join(TYPES) if call != 5 else b'\x08\x41\x0e'))
             for call, extra in ((0, b''), (0x20, b''), (0x60, b''), (0x10, b'\x02'), (0x30, b'\x01'), (5, b''))]
    names = [text(name) for name in ('Program', 'Space.Inner', 'Inner', 'Main', '.ctor', '.cctor', 'field', 'System', 'Object', 'user32.dll', 'MessageBoxA', 'data.bin', 'T', 'mscorlib')]
    name = lambda number: names[number % len(names)]
    rows = {
        0: [(0, name(0), 1, 0, 0)], 1: [(6, name(8), name(7)), (7, name(2), 0), (4, name(8), name(7)), (5, name(1), name(1))],
        2: [(0, name(0), 0, 0, 1, 1), (0x100001, name(0), name(1), 5, 1, 1), (0x102, name(2), 0, 9, len(TYPES) // 2, 3), (0xa3, name(12), name(1), 0, len(TYPES), 5), (0x185, name(2), 0, 6, len(TYPES), 7)],
        3: [(number + 1,) for number in range(len(TYPES))], 4: [(number % 8 | (number % 4) << 4, name(number), kind) for number, kind in enumerate(kinds)],
        5: [(number + 1,) for number in range(len(methods))],
        6: [(rva, number % 4, (0x16, 0x1886, 0x1891, 0x2013, 0x5c6, 0x96)[number % 6], name(3 + number % 4), takes[number % len(takes)], number + 1) for number, rva in enumerate(methods)],
        7: [(number + 1,) for number in range(4)], 8: [(number, number, name(number)) for number in range(4)], 9: [(2, 5), (3, 6)],
        10: [(number << 3 | kind, name(3 + number), takes[number % 6] if number % 2 else kinds[number % len(kinds)]) for number in range(1, 5) for kind in range(5)],
        11: [(0x0e, 0, 4, blob('constant'.encode('utf-16le'))), (0x08, 0, 5, blob(words(42)))], 12: [(0x2a, 10, blob(b'\1\0\0\0'))], 13: [(2, blob(b'\x15'))], 14: [(8, 4, blob(b'.'))],
        15: [(8, 16, 3)], 16: [(8, 1)], 17: [(blob(b'\x07\x02\x08\x0e'),)], 18: [(2, 1)], 19: [(1,)], 20: [(0, name(6), 5)], 21: [(2, 1)], 22: [(1,)], 23: [(0, name(6), blob(b'\x28\0\x08'))],
        24: [(2, 1, 3)], 25: [(2, 2, 3)], 26: [(name(9),)], 27: [(blob(kind),) for kind in TYPES], 28: [(0x100, 3, name(10), 1)], 29: [(AT + 0x100, 1)],
        30: [(0x06000001, 0)], 31: [(0x06000001,)], 32: [(0x8004, 1, 2, 3, 4, 1, blob(b'\7' * 8), name(0), 0)], 33: [(0,)], 34: [(1, 2, 3)],
        35: [(4, 0, 0, 0, 0, blob(b'\xb7\x7a\x5c\x56\x19\x34\xe0\x89'), name(13), 0, 0)], 36: [(0, 1)], 37: [(1, 2, 3, 1)], 38: [(0, name(11), blob(b'hash'))],
        39: [(1, 0, name(0), name(1), 4)], 40: [(0, 1, name(11), 0), (0x20, 2, name(11), 0), (0, 1, name(11), 4)], 41: [(3, 2), (5, 3)],
        42: [(0, 0, 4, name(12)), (1, 0, 5, name(12))], 43: [(4, blob(b'\x0a\x02\x08\x0e')), (5, blob(b'\x0a\x01\x12\x05'))], 44: [(1, 5)],
        48: [(1, 1, 1, 1)], 49: [(1, 0)], 50: [(1, 1, 1, 1, 0, 4)], 51: [(0, 0, name(6))], 52: [(name(6), 0)], 53: [(0, 0)], 54: [(1, 1)], 55: [(0, 1, 0)],
    }
    if packed:
        for number in (3, 5, 7, 19, 22, 30, 31, *range(48, 56)):
            del rows[number]
    order = sorted(rows)
    # the metadata of a program that was edited has a number behind the counts.
    tables = pack('<IBBBBQQ', 0, 2, 0, 0 if packed else 0x40, 1, sum(1 << number for number in order), 0x16003301fa00) + words(*(len(rows[number]) for number in order))
    tables += (b'' if packed else words(0)) + b''.join(pack('<' + ROWS[number], *row) for number in order for row in rows[number])
    heaps = [(b'#~' if packed else b'#-', tables), (b'#Strings', bytes(strings)), (b'#US', texts), (b'#GUID', bytes(range(16))), (b'#Blob', bytes(blobs))]
    head = b'BSJB' + pack('<HHII', 1, 1, 0, 12) + aligned(b'v4.0.30319\0') + pack('<HH', 0, len(heaps))
    at, listed, content = len(head) + sum(8 + len(aligned(name + b'\0')) for name, _ in heaps), b'', b''
    for name, data in heaps:
        listed += words(at + len(content), len(data)) + aligned(name + b'\0')
        content += aligned(data)
    return head + listed + content


def managed(at, packed):
    """the header of .net at this address, bodies of methods, resources and the metadata. what may stand in a body: small, with locals, with handlers of both sizes."""
    code = b'\0\x72\x01\0\0\x70\x28\x01\0\0\x0a\x73\x02\0\0\x0a\x26\x7e\x01\0\0\x04\x8c\x02\0\0\x02\xd0\x01\0\0\x1b\x28\x01\0\0\x2b\x29\x01\0\0\x11\x2a'
    fat = lambda flags: pack('<HHII', 0x3000 | flags, 8, len(code), 0x11000001) + aligned(code)
    small = pack('<BBH', 1, 4 + 12 * 4, 0) + b''.join(pack('<HHBHBI', kind, 0, 8, 8, 8, value) for kind, value in ((0, 0x01000001), (1, 12), (2, 0), (4, 0)))
    large = pack('<I', 0x41 | (4 + 24 * 2) << 8) + words(0, 0, 8, 8, 8, 0x01000001) + words(1, 0, 8, 8, 8, 12)
    chained = pack('<I', 0x81 | 16 << 8) + pack('<HHBHBI', 2, 0, 8, 8, 8, 0) + large
    bodies = [bytes([len(code) << 2 | 2]) + code, fat(0x13), fat(0x1b) + small, fat(0x1b) + large, fat(0x1b) + chained, b'']
    out, methods = bytes(72), []
    for body in bodies:
        out = aligned(out)
        methods.append(at + len(out) if body else 0)
        out += body
    out = aligned(out)
    held, resources = at + len(out), words(5) + b'hello' + b'\xce\xca\xef\xbe'
    out = aligned(out + resources)
    root, table = at + len(out), metadata(methods, packed)
    head = pack('<IHH', 72, 2, 5) + words(root, len(table), 1 if packed else 3, 0x06000002) + words(held, len(resources), root, 16, 0, 0, held, 8, 0, 0, 0, 0)
    return head + out[72:] + table


def version():
    """the description of a program, with texts in two languages."""
    def part(key, value, children=b'', text=0, length=None):
        body = aligned(b'\0' * 6 + (key + '\0').encode('utf-16le'))[6:] + value
        body = aligned(b'\0' * 6 + body)[6:] + children if children else body
        return aligned(pack('<HHH', 6 + len(body), len(value) if length is None else length, text) + body)
    fixed = words(0xfeef04bd, 0x10000, 0x10002, 0x30004, 0x10002, 0x30004, 0x3f, 0, 0x40004, 1, 0, 0, 0)
    words16 = lambda value: (value + '\0').encode('utf-16le')
    tables = b''.join(part(language, b'', b''.join(part(key, words16(value), text=1, length=len(value) + 1) for key, value in (('CompanyName', 'someone'), ('FileVersion', '1.2'), ('Empty', ''))), 1)
                      for language in ('040904b0', '040704e4'))
    return part('VS_VERSION_INFO', fixed, part('StringFileInfo', b'', tables, 1) + part('VarFileInfo', b'', part('Translation', pack('<HHHH', 0x409, 1200, 0x407, 1252)), 1))


def resources(at):
    """every known type of resource in three languages, one with a name, and a folder that leads back to the first."""
    kinds = [*range(1, 25), 240, 241, 300]
    folder = lambda named, numbered: pack('<IIHHHH', 0, 0, 4, 0, named, numbered)
    first = 16 + 8 * (len(kinds) + 1)
    second, third = first + 24 * (len(kinds) + 1), first + 24 * (len(kinds) + 1) + 40 * (len(kinds) + 1)
    names = third + 16 * (len(kinds) + 1)
    name = pack('<H', 4) + 'NAME'.encode('utf-16le')
    data = aligned(name) + version()
    top, middle, bottom, leaves = folder(1, len(kinds)) + words(1 << 31 | names, 1 << 31 | first), b'', b'', b''
    for number, kind in enumerate([None, *kinds]):
        if number:
            top += words(kind, 1 << 31 | first + number * 24)
        middle += folder(0, 1) + words(1, 1 << 31 | (second + number * 40 if number != 9 else 0))
        bottom += folder(0, 3) + b''.join(words(language, third + number * 16) for language in (0x409, 0x407, number * 0x401))
        leaves += words(at + names + len(aligned(name)), len(data) - len(aligned(name)), 1252, 0)
    return top + middle + bottom + leaves + data


def der(kind, *parts):
    body = b''.join(parts)
    size = bytes([len(body)]) if len(body) < 0x80 else pack('>BH', 0x82, len(body))
    return bytes([kind]) + size + body


def oid(text):
    first, second, *rest = map(int, text.split('.'))
    out = bytes([first * 40 + second])
    for value in rest:
        digits = [value & 0x7f]
        while value := value >> 7:
            digits.insert(0, value & 0x7f | 0x80)
        out += bytes(digits)
    return der(6, out)


def signature():
    """a signed message of the kind that programs carry, its certificate with all extensions, a list of what was called back, and a countersignature."""
    whole, name, null = lambda value: der(2, value), lambda *pairs: der(0x30, *(der(0x31, der(0x30, oid(kind), der(sort, text))) for kind, sort, text in pairs)), der(5)
    sha256, sha1, rsa = (der(0x30, oid(kind), null) for kind in ('2.16.840.1.101.3.4.2.1', '1.3.14.3.2.26', '1.2.840.113549.1.1.11'))
    issuer = name(('2.5.4.6', 0x13, b'DE'), ('2.5.4.10', 0x0c, 'jemand é'.encode()), ('2.5.4.3', 0x1e, 'root'.encode('utf-16be')), ('1.2.840.113549.1.9.1', 0x16, b'a@b.example'))
    dates = der(0x30, der(0x17, b'240101000000Z'), der(0x18, b'20340101000000+0100'))
    key = der(0x30, der(0x30, oid('1.2.840.113549.1.1.1'), null), der(3, b'\0' + der(0x30, whole(b'\0' + b'\xc3' * 32), whole(b'\1\0\1'))))
    extension = lambda kind, body, critical=False: der(0x30, oid(kind), *([der(1, b'\xff')] if critical else []), der(4, body))
    extensions = der(0xa3, der(0x30,
        extension('2.5.29.14', der(4, b'\1' * 20)), extension('2.5.29.15', der(3, b'\7\x80'), True), extension('2.5.29.19', der(0x30, der(1, b'\xff'), whole(b'\2')), True),
        extension('2.5.29.35', der(0x30, der(0x80, b'\2' * 20), der(0xa1, der(0xa4, issuer)), der(0x82, b'\3'))), extension('2.5.29.37', der(0x30, oid('1.3.6.1.5.5.7.3.3'))),
        extension('2.5.29.17', der(0x30, der(0x82, b'example.org'), der(0x81, b'a@b'), der(0x87, b'\x7f\0\0\1'), der(0xa4, issuer))),
        extension('2.5.29.31', der(0x30, der(0x30, der(0xa0, der(0xa0, der(0x86, b'http://c.example/crl')))))),
        extension('2.5.29.32', der(0x30, der(0x30, oid('2.23.140.1.4.1'), der(0x30, der(0x30, oid('1.3.6.1.5.5.7.2.1'), der(0x16, b'http://c.example'))))))))
    certificate = der(0x30, der(0x30, der(0xa0, whole(b'\2')), whole(b'\x12\x34'), rsa, issuer, dates, issuer, key, der(0x81, b'\0\1'), der(0x82, b'\0\2'), extensions), rsa, der(3, b'\0' + b'\x5a' * 32))
    called = der(0x30, der(0x30, whole(b'\1'), rsa, issuer, der(0x17, b'240101000000Z'), der(0x17, b'250101000000Z'), der(0x30, der(0x30, whole(b'\7'), der(0x17, b'240101000000Z')))), rsa, der(3, b'\0' + b'\x5a' * 32))
    content = der(0x30, der(0x30, oid('1.3.6.1.4.1.311.2.1.15'), der(0x30, der(3, b'\0'), der(0xa0, der(0xa2, der(0x80, '<<<Obsolete>>>'.encode('utf-16be')))))), der(0x30, sha256, der(4, b'\4' * 32)))
    attributes = lambda tag: der(tag, der(0x30, oid('1.2.840.113549.1.9.3'), der(0x31, oid('1.3.6.1.4.1.311.2.1.4'))), der(0x30, oid('1.2.840.113549.1.9.4'), der(0x31, der(4, b'\5' * 32))),
                                 der(0x30, oid('1.2.840.113549.1.9.5'), der(0x31, der(0x17, b'240101000000Z'))))
    signer = der(0x30, whole(b'\1'), der(0x30, issuer, whole(b'\x12\x34')), sha256, attributes(0xa0), rsa, der(4, b'\x6b' * 32), attributes(0xa1))
    signed = der(0x30, whole(b'\1'), der(0x31, sha256, sha1), der(0x30, oid('1.3.6.1.4.1.311.2.1.4'), der(0xa0, content)), der(0xa0, certificate), der(0xa1, called), der(0x31, signer))
    return der(0x30, oid('1.2.840.113549.1.7.2'), der(0xa0, signed))


def program(wide, packed):
    """one section that holds everything the directories name."""
    word, base = ('Q', BASE) if wide else ('I', BASE)
    parts, at = {}, AT + 0x200
    def put(content, to=16):
        nonlocal at
        parts[at - AT] = content
        where, at = at, at + -(-len(content) // to) * to
        return where
    text = lambda value: put(value + b'\0')
    code = b'\x55\x48\x89\xe5\x31\xc0\x5d\xc3' * 4
    parts[0x100] = code
    # exports: two with names, one of another library, one with a number only.
    names, forward = [text(name) for name in (b'answer', b'other', b'sent')], text(b'NTDLL.RtlSend')
    exports = put(words(0, 0, 0, text(b'shape.dll'), 1, 4, 3, put(words(AT + 0x100, AT + 0x108, 0, AT + 0x110)), put(words(*names)), put(pack('<3H', 0, 1, 2))))
    parts[parts and max(offset for offset in parts if parts[offset][:4] == words(AT + 0x100))] = words(AT + 0x100, AT + 0x108, exports + 40, AT + 0x110)
    parts[exports - AT] += b'NTDLL.RtlSend\0'; at += 16
    # imports by name and by number, at once, late and bound.
    called = put(b'\1\0MessageBoxA\0')
    table = pack('<3' + word, called, 1 << (63 if wide else 31) | 17, 0)
    library = text(b'user32.dll')
    imports = put(words(put(table), 0, 0, library, put(table)) + bytes(20))
    late = put(words(1, library, put(bytes(8)), put(table), put(table), put(table), 0, 0) + bytes(32))
    bound = put(pack('<IHH', 1, 24, 1) + pack('<IHH', 1, 24, 0) + bytes(8) + b'user32.dll\0')
    relocations = put(pack('<II6H', AT, 20, 0x3100, 0xa108, 0x1110, 0x2110, 0x4110, 0))
    callbacks = put(pack('<3' + word, base + AT + 0x100, base + AT + 0x108, 0))
    tls = put(pack('<4' + word + 'II', base + AT + 0x100, base + AT + 0x110, base + AT + 0x1f0, base + callbacks, 0, 0))
    unwind = [put(content) for content in (b'\1\4\2\5\4\3\1\x50', b'\x09\4\1\0\4\x42\0\0' + words(AT + 0x108, 1, AT + 0x100, AT + 0x104, 1, AT + 0x110), b'\x21\0\0\0' + words(AT + 0x100, AT + 0x108, at))]
    exceptions = put(b''.join(words(AT + 0x100 + 8 * number, AT + 0x108 + 8 * number, where) for number, where in enumerate(unwind)))
    symbols = [b'RSDS' + bytes(range(16)) + words(1) + b'c:\\shape.pdb\0', b'NB10' + words(0, 1, 1) + b'old.pdb\0', b'\1\0\0\0' + words(272) + b'\0\0\0\0shape.dbg\0', bytes(16)]
    debug = b''
    for kind, content in zip((2, 2, 4, 16), symbols):
        where = put(content)
        debug += words(0, 1, 0, kind, len(content), where, where - AT + FILE)
    debug = put(debug)
    config = put(pack('<I', 0x100).ljust(0x100, b'\1'))
    head = put(managed(at, packed))
    held = put(resources(at))
    size = -(-(at - AT) // 0x200) * 0x200
    signed = signature()
    signed = aligned(pack('<IHH', 8 + len(signed), 0x200, 2) + signed, 8) + aligned(pack('<IHH', 12, 0x100, 1) + b'x509', 8)
    folders = [(exports, 0x60), (imports, 40), (held, 0x2000), (exceptions, 36), (FILE + size, len(signed)), (relocations, 20), (debug, 28 * 4), (0, 0), (0, 0), (tls, 40), (config, 0x100), (bound, 0x30), (0, 0), (late, 64), (head, 72), (0, 0)]
    optional = pack('<HBBIIIII', 0x20b if wide else 0x10b, 14, 0, size, 0, 0, AT + 0x100, AT) + (pack('<Q', base) if wide else words(AT, base))
    optional += words(0x1000, 0x200) + pack('<6H', 6, 0, 0, 0, 6, 0) + words(0, AT + 0x10000, FILE, 0) + pack('<HH', 3, 0x8540) + pack('<4' + word, 0x100000, 0x1000, 0x100000, 0x1000) + words(0, 16)
    optional += b''.join(words(*folder) for folder in folders)
    stamps = words(0x536e6144 ^ 0x11223344, *[0x11223344] * 3, *(value ^ 0x11223344 for value in (0x01045e97, 3, 0x00fd6b14, 9, 0x00010000, 1))) + b'Rich' + words(0x11223344)
    nt = b'PE\0\0' + pack('<HHIIIHH', 0x8664 if wide else 0x14c, 1, 1, 0, 0, len(optional), 0x22 if wide else 0x102) + optional
    nt += b'.text\0\0\0' + words(size, AT, size, FILE, 0, 0, 0, 0xe0000020)
    return image(FILE + size, {0: b'MZ'.ljust(0x3c, b'\0') + words(0x100), 0x80: stamps, 0x100: nt, **{FILE + offset: content for offset, content in parts.items()}}) + signed


def generate():
    return {'every-directory-32.exe': program(False, True), 'every-directory-64.exe': program(True, True), 'edited-32.dll': program(False, False), 'edited-64.dll': program(True, False)}
