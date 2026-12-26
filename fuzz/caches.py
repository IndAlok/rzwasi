"""shared caches of apple with every kind of slide info, local symbols, a part behind the first and the tables of the library of objective-c."""
from struct import pack

from kinds import ARM64, image, macho64, words

BASE, PAGE = 0x180000000, 0x1000
LIBRARIES = ('/usr/lib/libobjc.A.dylib', '/usr/lib/libsecond.dylib')


def library(at, base, needs):
    """a library in the cache whose places in the file count from the start of the cache."""
    data = at + 0x4000
    parts = [('__TEXT', '__text', base + at + 0x800, at + 0x800, ARM64), ('__DATA', '__objc_classlist', base + data, data, bytes(32)),
             ('__DATA', '__objc_data', base + data + 0x100, data + 0x100, bytes(0x100)), ('__DATA', '__objc_scoffs', base + data + 0x200, data + 0x200, bytes(64))]
    path = needs.encode().ljust(32, b'\0')
    return macho64(0x100000c, 6, parts, 0x100085, pack('<IIIIII', 0xc, 24 + len(path), 24, 2, 0x10000, 0x10000) + path)


def slide(version):
    """what tells the pages with pointers apart: one without any, one with a chain, one with two, one whose chain leaves the page."""
    if version == 1:
        return words(1, 24, 4, 32, 2, 128) + pack('<4H', 0, 1, 0, 9) + bytes(range(128)) + b'\xff' * 128
    if version == 3:
        return pack('<IIIIQ', 3, PAGE, 4, 0, BASE) + pack('<4H', 0, 0xffff, 0x100, 0xff8)
    mask, starts, extras = (0xffff0000000000, (0, 0x4000, 0x8000, 0x3fe), (0x40, 0x8080)) if version == 2 else (0xc0000000, (0, 0xffff, 0x8000, 0x3fe), (0x40, 0x8080))
    return words(version, PAGE, 40, 4, 48, 2) + pack('<QQ', mask, BASE if version == 2 else 0) + pack('<4H', *starts) + pack('<2H', *extras)


def pointers(version):
    """two pages of pointers, each leads to the next one, 8 bytes further."""
    step = {1: 0, 2: 2 << 40, 3: 1 << 51, 4: 2 << 30, 5: 1 << 52}[version]
    value = lambda number: (0x900 + number * 8) | (BASE if version in (1, 5) else 0)
    chain = [value(number) | (step if number % 16 != 15 else 0) | (1 << 63 if version == 3 and number % 3 == 1 else 0) for number in range(PAGE // 4)]
    return pack(f'<{len(chain)}Q', *chain)


def symbols(count, large):
    """the names that the libraries keep for themselves."""
    names = b'\0_kept\0_also\0'
    entries = b''.join(pack('<QII' if large else '<III', number * 0x1000 + (0 if number else 0), number * 2, 2) for number in range(count))
    listed = b''.join(pack('<IBBHQ', name, 0xe, 1, 0, BASE + 0x800 + number * 4) for number, name in enumerate((1, 7, 1, 99)))
    at = 24
    return words(at + len(entries), 4, at + len(entries) + len(listed), len(names), at, count) + entries + listed + names


def head(processor, fields, mapping, images=()):
    """the head as long as the place of the maps says. fields are (offset, value of 64 bits)."""
    out = bytearray(mapping)
    out[:16] = b'dyld_v1' + processor.rjust(8) + b'\0'
    for at, value in fields.items():
        out[at:at + 8] = pack('<Q', value)
    return bytes(out)


def cache(version, parts, objc=True):
    """a cache with two libraries. an old one names one slide info, a newer one has one for each map, and may go on in another part behind its signature."""
    old, first = parts == 0, 0x98 if version == 1 else 0x138
    first = first if old else 0x200
    maps = pack('<QQQII', BASE, 0x4000, 0, 5, 5) + pack('<QQQII', BASE + 0x4000, 0x4000, 0x4000, 3, 3)
    sliding = pack('<6QII', BASE, 0x4000, 0, 0, 0, 0, 5, 5) + pack('<6QII', BASE + 0x4000, 0x4000, 0x4000, 0x8000, 0x400, 0, 3, 3)
    images = b''.join(pack('<QQQII', BASE + 0x1000 * (number + 1), 0, 0, 0x700 + number * 0x40, 0) for number in range(2))
    pair = lambda low, high: low | high << 32
    fields = {0x10: pair(first, 2), 0x18: pair(0x600, 2), 0x20: BASE, 0x28: 0x9000, 0x30: 0x1000, 0x48: 0x8800, 0x50: 0x400, 0x68: 1, 0x78: BASE + 0x780, 0x80: 0x80, 0x88: 0x600, 0x90: 2}
    if old:
        fields |= {0x38: 0x8000, 0x40: 0x400}
    else:
        fields |= {0xd8: pair(2, version), 0xe0: BASE, 0xe8: 0x10000, 0x138: pair(0x500, 2), 0x188: pair(0x5f0, parts - 1), 0x1c0: pair(0x600, 2), 0x1c8: 2, 0x1d0: 0x780}
    accel = words(0x40, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x60, 2, 0, 0, 0) + pack('<QQIIII', 0, 0, 0, 0, 0, 0)[:32] + pack('<HH', 1, 0xffff)
    whole = image(0xa000, {
        0: head(b'arm64e' if version == 3 else b'arm64', fields, first), first: maps, 0x500: sliding, 0x600: images, 0x700: LIBRARIES[0].encode(), 0x740: LIBRARIES[1].encode(), 0x780: accel,
        0x1000: library(0x1000, BASE, LIBRARIES[1]), 0x2000: library(0x2000, BASE, LIBRARIES[0]), 0x1800: ARM64, 0x2800: ARM64, 0x4000: pointers(version),
        0x8000: slide(version) if version != 5 else pack('<IIIIQ', 5, PAGE, 4, 0, BASE) + pack('<4H', 0, 0xffff, 0x100, 0xff8), 0x8800: symbols(2, parts > 1)})
    if objc:
        whole = whole[:0x5200] + pack('<QQQQQ', 2, BASE + 0x700, BASE + 0x740, 0, 0) + whole[0x5228:]
    return whole + (cache(version, 1, False) if parts > 1 else b'')


def generate():
    return {f'slid-{version}-{parts}.cache': cache(version, parts) for version in range(1, 6) for parts in range(3)}
