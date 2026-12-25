"""one small file for each format the engine reads and the other samples do not have, written byte by byte from its reader."""
import sys
from hashlib import sha1, sha256
from pathlib import Path
from struct import pack
from zlib import adler32, compress


def image(size, parts):
    """a file of zeros with these parts at their offsets."""
    out = bytearray(size)
    for at, part in parts.items():
        if at + len(part) > size:
            raise ValueError(f'{len(part)} bytes at {at:#x} do not fit in {size:#x}')
        out[at:at + len(part)] = part
    return bytes(out)


def words(*values, order='<'):
    return pack(f'{order}{len(values)}I', *values)


ARM = words(0xe3a0002a, 0xe12fff1e)
ARM64 = words(0x52800540, 0xd65f03c0)
PPC = words(0x3860002a, 0x4e800020, order='>')
M68K = b'\x70\x2a\x4e\x75'
X86 = b'\xb8\x2a\0\0\0\xc3'
X86_16 = b'\xb8\x2a\0\xc3'


def art():
    head = b'art\n017\0' + words(0x70000000, 0x200, 0x100, 0x40, 0x12345678, 0x70001000, 0x70002000, 0x70003000, 0x70004000, 0, 0x70000080, 1)
    return image(0x200, {0: head, 0x80: ARM})


def avr():
    jump = lambda to: pack('<HH', 0x940c, to // 2)
    start = pack('<6H', 0x2411, 0xbe1f, 0x940e, 0x7c // 2, 0x940c, 0x7c // 2)
    return image(0x100, {0: jump(0x68) + jump(0x78) * 25, 0x68: start, 0x78: jump(0), 0x7c: pack('<HH', 0xe28a, 0x9508)})


def bflt():
    head = b'bFLT' + words(4, 0x40, 0x60, 0x70, 0x90, 0x1000, 0x70, 1, 1, 0x5f000000, order='>')
    return image(0x74, {0: head, 0x40: ARM, 0x60: words(4), 0x70: words(0x20, order='>')})


def bios():
    return image(0x20000, {0x1e05b: b'\xfa\x31\xc0\x8e\xd8\xf4', 0x1fff0: b'\xea\x5b\xe0\0\xf0' + b'12/25/26'})


def bootimg():
    head = b'ANDROID!' + words(len(ARM), 0x10008000, 4, 0x11000000, 4, 0x10f00000, 0x10000100, 0x800, 1, 0x16000190) + b'sample'.ljust(16, b'\0') + b'console=ttyS0'
    return image(0x2000, {0: head, 0x660: pack('<IQI', 0, 0, 0x670), 0x800: ARM, 0x1000: b'ramd', 0x1800: b'next'})


def c166():
    jump = lambda to: b'\xfa\xc0' + pack('<H', to)
    return image(0x100, {0: b''.join(map(jump, [0x40] + [0x48] * 15)), 0x40: b'\xe6\xf4\x2a\0\xcb\0', 0x48: b'\xfb\x88'})


def cgc():
    head = b'\x7fCGC\x01\x01\x01\x43'.ljust(16, b'\0') + pack('<HHIIIIIHHHHHH', 2, 3, 1, 0x8048054, 52, 0, 0, 52, 32, 1, 40, 0, 0)
    size = 0x54 + len(X86)
    return head + words(1, 0, 0x8048000, 0x8048000, size, size, 5, 0x1000) + X86


def dex():
    """a class with one method that returns a number."""
    names = [b'I', b'LFixture;', b'Ljava/lang/Object;', b'answer', b'Fixture.java']
    texts, at, places = b'', 0x130, []
    for name in names:
        places.append(at + len(texts))
        texts += bytes([len(name)]) + name + b'\0'
    code, data = 0x118, at + len(texts)
    ids = {'strings': (0x70, 5), 'types': (0x84, 3), 'protos': (0x90, 1), 'fields': (0x9c, 1), 'methods': (0xa4, 1), 'classes': (0xac, 1)}
    body = image(0x200, {
        0x20: words(0x200, 0x70, 0x12345678, 0, 0, 0xcc), 0x38: words(*[value for at, count in ids.values() for value in (count, at)]),
        0x68: words(0x200 - 0xcc, 0xcc), 0x70: words(*places), 0x84: words(0, 1, 2), 0x90: words(0, 0, 0), 0x9c: pack('<HHI', 1, 0, 3), 0xa4: pack('<HHI', 1, 0, 3),
        0xac: words(1, 1, 2, 0, 4, 0, data, 0), 0xcc: words(1) + pack('<HHII', 0, 0, 1, 0),
        code: pack('<HHHHII', 1, 0, 0, 0, 0, 3) + b'\x13\0\x2a\0\x0f\0', at: texts, data: b'\1\0\1\0\0\x09\0\x09' + bytes([code & 127 | 128, code >> 7]),
    })
    body = body[:12] + sha1(body[32:]).digest() + body[32:]
    return b'dex\n035\0' + words(adler32(body[12:])) + body[12:]


def dmp64():
    head = {0: b'PAGEDU64' + words(15, 19041) + pack('<QQQQII', 0x1000, 0, 0, 0, 0x8664, 1) + words(0xd1), 0x40: pack('<4Q', 1, 2, 3, 4),
            0x88: pack('<IIQQQ', 1, 0, 1, 1, 1), 0xf00: words(0x80000003), 0xf98: words(1)}
    return image(0x3000, {**head, 0x2000: X86})


def dol():
    head = {0: words(0x100, order='>'), 0x1c: words(0x120, order='>'), 0x48: words(0x80003100, order='>'), 0x64: words(0x80004000, order='>'),
            0x90: words(0x20, order='>'), 0xac: words(0x20, order='>'), 0xd8: words(0x80005000, 0x100, 0x80003100, order='>')}
    return image(0x140, {**head, 0x100: PPC, 0x120: b'fixture'})


def macho64(processor, kind, parts, flags=0, commands=b''):
    """the head of a mach-o file of 64 bits. parts are (segment, section, address, offset, content)."""
    count = len(parts) + bool(commands)
    for segment, section, address, offset, content in parts:
        size, code = len(content), segment.startswith('__TEXT')
        commands += pack('<II16sQQQQIIII', 0x19, 152, segment.encode(), address, size, offset, size, 5 if code else 3, 5 if code else 3, 1, 0)
        commands += pack('<16s16sQQ8I', section.encode(), segment.encode(), address, size, offset, 2, 0, 0, 0x80000400 if code else 0, 0, 0, 0)
    return words(0xfeedfacf, processor, 0, kind, count, len(commands), flags, 0) + commands


def dyldcache():
    base = 0x180000000
    head = b'dyld_v1   arm64\0' + words(0x98, 1, 0xb8, 1) + pack('<Q', base)
    library = macho64(0x100000c, 6, [('__TEXT', '__text', base + 0x2000, 0x2000, ARM64)])
    return image(0x3000, {0: head, 0x98: pack('<QQQII', base, 0x3000, 0, 5, 5), 0xb8: pack('<QQQII', base + 0x1000, 0, 0, 0x100, 0),
                          0x100: b'/usr/lib/libfixture.dylib', 0x1000: library, 0x2000: ARM64})


def ecoff():
    """a program for the alpha. the mips programs of this kind go to the reader of coff files."""
    head = pack('<HHIQIHH', 0x183, 1, 0, 0, 0, 80, 0x1003) + pack('<4H7QIIQ', 0x10b, 0, 0, 0, 0x20, 0, 0, 0x120000000, 0x120000000, 0, 0, 0, 0, 0)
    section = pack('<8s6QHHI', b'.text', 0x120000000, 0x120000000, 0x20, 0xc0, 0, 0, 0, 0, 0x20)
    return image(0xe0, {0: head, len(head): section, 0xc0: words(0x201f002a, 0x6bfa8001)})


def gns1():
    return image(0x100, {0: words(0x20, 0x12000000, 0x80, 0x10, 0x15000000, 0xc0), 0x80: ARM, 0xc0: b'fixture'})


def hunk():
    code = M68K + b'\x4e\x71\x4e\x71' + words(0, order='>')
    return words(0x3f3, 0, 2, 0, 1, 3, 1, 0x3e9, 3, order='>') + code + words(0x3ec, 1, 1, 8, 0, 0x3f0, 2, order='>') + b'answer\0\0' + words(
        0, 0, 0x3f2, 0x3ea, 1, 42, 0x3f2, order='>')


def kernelcache():
    base, info = 0xfffffff007004000, b'<dict><key>_PrelinkInfoDictionary</key><array></array></dict>\0'
    parts = [('__TEXT', '__const', base, 0, bytes(8)), ('__TEXT_EXEC', '__text', base + 0x800, 0x800, ARM64), ('__PRELINK_TEXT', '__text', base + 0x900, 0x900, ARM64),
             ('__PRELINK_DATA', '__data', base + 0xa00, 0xa00, bytes(8)), ('__PRELINK_INFO', '__info', base + 0xb00, 0xb00, info)]
    thread = words(5, 288, 6, 68) + bytes(256) + pack('<QQ', base + 0x800, 0)
    return image(0xc00, {0: macho64(0x100000c, 2, parts, 0x200000, thread), **{offset: content for *_, offset, content in parts[1:]}})


def le():
    head = b'LX\0\0' + pack('<IHH', 0, 2, 1) + words(0, 0x200, 1, 1, 0, 1, 0x1000, 0x1000, 0, 0x20, 0, 0x30, 0, 0xc4, 1, 0xdc, 0, 0, 0, 0xe4, 0xf0, 0, 0,
                                                    0xf4, 0xfc, 0xfc, 0, 0xfc, 0, 0x200, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0x1000)
    return image(0x240, {0: head, 0xc4: words(0x1000, 0x10000, 0x2045, 1, 1, 0), 0xdc: pack('<IHH', 0, 0x40, 0), 0xe4: b'\7FIXTURE\0\0\0', 0x200: X86})


def luac():
    """the lua 5.4 code of `return 42`."""
    head = b'\x1bLua\x54\0\x19\x93\r\n\x1a\n\4\x08\x08' + pack('<qd', 0x5678, 370.5) + b'\1'
    code = words(0x51, 42 + 65535 << 15 | 1, 0x01020046)
    return head + b'\x8c@answer.lua' + b'\x80\x80\0\1\2' + b'\x83' + code + b'\x80' + b'\x81\1\0\0' + b'\x80' + b'\x83\1\0\0' + b'\x80\x80' + b'\x81\x85_ENV'


def mbn():
    return words(7, 3, 0, 0x8000, 8, 8, 0x8008, 0, 0x8008, 0) + ARM


def mdmp():
    system = pack('<HHHBBIIIIIHH', 9, 6, 0, 1, 1, 10, 0, 19045, 2, 0, 0, 0).ljust(56, b'\0')
    module = words(1) + pack('<QIIII', 0x140000000, 0x1000, 0, 0x5f000000, 0x180).ljust(108, b'\0')
    streams = words(7, len(system), 0x60, 4, len(module), 0xa0, 5, 20, 0x160)
    return image(0x200, {0: b'MDMP\x93\xa7\0\0' + words(3, 0x20, 0, 0x5f000000, 0, 0), 0x20: streams, 0x60: system, 0xa0: module,
                         0x160: words(1) + pack('<QII', 0x140000000, 8, 0x1c0), 0x180: words(24) + 'fixture.exe\0'.encode('utf-16le'), 0x1c0: X86})


def elf32(machine, base, flags, code):
    head = b'\x7fELF\1\1\1'.ljust(16, b'\0') + pack('<HHIIIIIHHHHHH', 2, machine, 1, base + 0x100, 52, 0, 0, 52, 32, 1, 40, 0, 0)
    return image(0x120, {0: head + words(1, 0, base, base, 0x120, 0x120, flags, 0x1000), 0x100: code})


def menuet():
    return b'MENUET01' + words(1, 0x24, 0x2c, 0x1000, 0x1000, 0, 0) + X86.ljust(8, b'\0')


def mz():
    return image(0x40, {0: b'MZ' + pack('<13H', 0x40, 1, 0, 2, 0, 0xffff, 0, 0x100, 0, 0, 0, 0x1c, 0), 0x20: X86_16})


def ne():
    head = b'NE\5\1' + pack('<HHIHHHHIIHHHHHHHHIHHHBBHHHH', 0x60, 2, 0, 0x300, 0, 0, 0x1000, 0x10000, 0x10000, 1, 0, 0, 0x40, 0x58, 0x48, 0x58, 0x58, 0xf0, 0, 4, 0, 2,
                              0, 0, 0, 0, 0x30a)
    return image(0x140, {0: mz(), 0x3c: words(0x80), 0x80: head, 0xc0: pack('<4H', 0x12, 0x10, 0, 0x10), 0xc8: b'\7FIXTURE\0\0\0', 0x120: X86_16})


def nin3ds():
    section = lambda at, to, kind: words(at, to, 8, kind) + bytes(32)
    head = b'FIRM' + words(0, 0x1ff80000, 0x08006000) + bytes(48) + section(0x200, 0x08006000, 0) + section(0x400, 0x1ff80000, 1)
    return image(0x600, {0: head, 0x200: ARM, 0x400: ARM})


def ninds():
    return image(0x600, {0: b'FIXTURE\0\0\0\0\0' + b'AFIX01', 0x20: words(0x200, 0x02000000, 0x02000000, 8, 0x400, 0x02380000, 0x02380000, 8), 0x80: words(0x600, 0x200),
                         0xc0: bytes.fromhex(GBA_LOGO)[:156], 0x200: ARM, 0x400: ARM})


# both consoles look for these bytes, and so do the readers.
GB_LOGO = (
    'ceed6666cc0d000b03730083000c000d0008111f8889000edccc6ee6ddddd999bbbb67636e0eecccdddc999fbbb9333e')
GBA_LOGO = (
    '24ffae51699aa2213d84820a84e409ad11248b98c0817f21a352be199309ce2010464a4af82731ec58c7e83382e3cebf85f4df94ce4b09c194568ac0'
    '1372a7fc9f844d73a3ca9a615897a327fc039876231dc7610304ae56bf38840040a70efdff52fe036f9530f197fbc08560d68025a963be03014e38e2'
    'f9a234ffbb3e0344780090cb88113a9465c07c6387f03cafd625e48b380aac7221d4f807')


def ningb():
    head = b'FIXTURE'.ljust(16, b'\0') + b'00\0\0\0\0\1\x33\0'
    return image(0x8000, {0x100: b'\0\xc3\x50\1', 0x104: bytes.fromhex(GB_LOGO), 0x134: head, 0x14d: bytes([-sum(byte + 1 for byte in head) & 255]), 0x150: b'\x3e\x2a\xc9'})


def ningba():
    return image(0x200, {0: words(0xea00002e), 4: bytes.fromhex(GBA_LOGO), 0xa0: b'FIXTURE\0\0\0\0\0AFIX01\x96', 0xc0: ARM})


def nro():
    head = words(0x14000020, 0x90, 0, 0) + b'NRO0' + words(0, 0x3000, 0, 0, 0x1000, 0x1000, 0x1000, 0x2000, 0x1000, 0x100, 0)
    return image(0x3000, {0: head, 0x80: ARM64, 0x90: b'MOD0' + words(0x1f70, 0x2f70, 0x3070, 0, 0, 0)})


def nso():
    text = words(0, 0x10) + ARM64 + b'MOD0' + words(0x100, 0x100, 0x200, 0, 0, 0)
    packed = [bytes([0xf0, len(part) - 15]) + part for part in (text, b'fixture'.ljust(16, b'\0'), bytes(16))]
    at = [0x100, 0x100 + len(packed[0]), 0x100 + len(packed[0]) + len(packed[1])]
    head = b'NSO0' + words(0, 0, 7, at[0], 0, len(text), 0x100, at[1], 0x1000, 16, 0, at[2], 0x2000, 16, 0x100) + bytes(32) + words(*map(len, packed))
    return image(0x100 + sum(map(len, packed)), {0: head, 0x100: b''.join(packed)})


def record(kind, body):
    """one part of an object file of intel's kind. all its bytes add up to zero."""
    body = bytes([kind]) + pack('<H', len(body) + 1) + body
    return body + bytes([-sum(body) & 255])


def omf():
    return b''.join([record(0x80, b'\7fixture'), record(0x96, b'\0\5_TEXT\4CODE'), record(0x98, b'\x28' + pack('<H', 4) + b'\2\3\1'),
                     record(0x90, b'\0\1\6answer\0\0\0'), record(0xa0, b'\1\0\0' + X86_16), record(0x8a, b'\0')])


def omf166():
    return record(0x70, b'\0\0C166 V7.50\0') + record(0x72, b'\0\0C166 V7.50\0')


def p9():
    return words(0x1eb, len(X86), 4, 0x10, 0, 0x1020, 0, 0, order='>') + X86 + b'data'


def pebble():
    head = b'PBLAPP\0\0\x10\0\5\0\1\0' + pack('<HII', 0x98, 0x90, 0) + b'Fixture'.ljust(32, b'\0') + b'Sample'.ljust(32, b'\0') + words(0, 0x94, 0, 0x98, 0) + bytes(range(16))
    return image(0x98, {0: head, 0x90: b'\x2a\x20\x70\x47'})


def pef():
    section = lambda at, size, kind: pack('>iIIIIIBBBB', -1, 0, size, size, size, at, kind, 1, 4, 0)
    head = b'Joy!peffpwpc' + words(1, 0, 0, 0, 0, order='>') + pack('>HHI', 3, 2, 0)
    loader = pack('>iIiIiI', 1, 0, -1, 0, -1, 0) + words(0, 0, 0, 0x38, 0x38, 0x38, 0, 0, order='>')
    return image(0x140, {0: head + section(0x80, 8, 0) + section(0x90, 8, 1) + section(0xa0, len(loader), 4), 0x80: PPC, 0xa0: loader})


def psxexe():
    return image(0x1000, {0: b'PS-X EXE', 0x10: words(0x80010000, 0, 0x80010000, 0x800), 0x30: words(0x801ffff0), 0x800: words(0x2402002a, 0x03e00008, 0)})


def pyc():
    """the python 3.8 code of `return 42`."""
    name = lambda text: b'\xda' + bytes([len(text)]) + text
    code = b'\xe3' + words(0, 0, 0, 0, 1, 64) + b's' + words(4) + b'd\0S\0' + b'\xa9\1i' + words(42) + b'\xa9\0' * 4 + name(b'answer.py') + name(b'<module>') + words(1) + b's' + words(0)
    return b'\x55\r\r\n' + words(0, 0x5f000000, 10) + code


def qnx():
    part = lambda kind, body: pack('<BBHH', kind, 0, len(body), 0) + body
    head = pack('<10H', 400, 0, 386, 0, 0, 1, 1, 1, 0, 0) + words(0, 0x1000, 0, 0, 0, 0) + words(0x20000010, 0x10000010, 0)
    return part(0, head) + part(2, pack('<HI', 0, 0) + X86) + part(2, pack('<HI', 1, 0) + b'fixture\0') + part(5, bytes(6))


def sfc():
    head = b'FIXTURE'.ljust(21) + b'\x20\0\5\0\1\0\0' + pack('<HH', 0xffff, 0)
    return image(0x8000, {0: b'\x78\xa9\x2a\x60', 0x7fc0: head, 0x7fe0: pack('<16H', *[0x8000] * 16)})


def smd():
    head = b'SEGA MEGA DRIVE (C)TEST 2026.DEC' + b'FIXTURE'.ljust(48) * 2 + b'GM 00000000-00' + bytes(2) + b'J'.ljust(16) + words(0, 0x3ff, 0xff0000, 0xffffff, order='>')
    return image(0x400, {0: words(0xfffe00, *[0x200] * 63, order='>'), 0x100: head, 0x200: M68K})


def sms():
    return image(0x8000, {0: b'\xf3\x3e\x2a\xc9', 0x7ff0: b'TMR SEGA\0\0\0\0\x34\x12\0\x4c'})


def spc700():
    return image(0x10200, {0: b'SNES-SPC700 Sound File Data v0.30\x1a\x1a\x1a\x1e' + pack('<H5B', 0x200, 0, 0, 0, 2, 0xef), 0x2e: b'Fixture', 0x300: b'\xe8\x2a\x6f'})


def symbols():
    """what a debugger keeps about a library: its segments, sections and names."""
    texts, names = b'', []
    for name in [b'__text', b'answer', b'_answer', b'fixture.c']:
        names.append(len(texts))
        texts += name + b'\0'
    body = pack('<QQ16s', 0, 0x4000, b'__TEXT') + pack('<QQ16s', 0x4000, 0x4000, b'__DATA') + pack('<3Q', 0x1000, 0x100, names[0])
    body += words(0x1010, 8, 0, names[1], names[2], 0) + words(0x1010, 4, names[3], 7, 1) + words(0, 0) + texts + bytes(8)
    head = words(1, 0x58 + len(body), 2, 1, 1, 0, 1, *[0] * 6) + bytes(range(16)) + words(0x100000c, 0, 0, 0, 0)
    path = b'/usr/lib/libfixture.dylib'.ljust(32, b'\0')
    metadata = words(0x100000c, 0, 2, len(path)) + path + bytes(64)
    return words(0xff01ff02, 1).ljust(0x40, b'\0') + metadata + words(0xa1b22b1a, 3) * 2 + head + body


def te():
    head = b'VZ' + pack('<HBBHIIQ4I', 0x8664, 1, 11, 0x28, 0x1000, 0x1000, 0xffe00000, 0, 0, 0, 0)
    return image(0x200, {0: head + b'.text\0\0\0' + words(0x100, 0x1000, 0x100, 0x100, 0, 0, 0, 0x60000020), 0x100: X86})


def vsf():
    module = lambda name, body: name.ljust(16, b'\0') + b'\0\0' + words(len(body) + 22) + body
    head = b'VICE Snapshot File\x1a\1\1' + b'C64'.ljust(16, b'\0')
    return head + module(b'MAINCPU', bytes(4) + b'\0\0\0\xff\0\x10\0' + bytes(16)) + module(b'C64MEM', b'\x37\x2f\0\0' + image(0x10000, {0x1000: b'\xa9\x2a\x60'}))


def xbe():
    head = {0: b'XBEH', 0x104: words(0x10000, 0x400, 0x2000, 0x178, 0x5f000000, 0x10180, 1, 0x10360, 0, 0x11000 ^ 0xa8fc57ab), 0x158: words(0x11040 ^ 0x5b6d40b6)}
    return image(0x1100, {**head, 0x14c: words(0x103c0, 0x103c3), 0x180: words(0x1d0), 0x360: words(6, 0x11000, 0x100, 0x1000, 0x100, 0x103a0, 0), 0x3a0: b'.text\0', 0x3c0: b'D:/default.exe\0', 0x1000: X86,
                          0x1040: words(0x80000001, 0)})


def z64():
    return image(0x2000, {0: words(0x80371240, 15, 0x80000400, 0x144c, order='>'), 0x20: b'FIXTURE'.ljust(20), 0x3b: b'NFXE', 0x1000: words(0x2402002a, 0x03e00008, 0, order='>')})


def zimg():
    return image(0x100, {0: words(*[0xe1a00000] * 8, 0xea000006, 0x016f2818, 0, 0x100, 0x04030201), 0x40: ARM})


def cart():
    """a program in the wrapper that keeps samples from running by accident. the key is part of the file."""
    key, state, at = bytes([3, 1, 4, 1, 5, 9, 2, 6] * 2), list(range(256)), 0
    for i in range(256):
        at = at + state[i] + key[i % 16] & 255
        state[i], state[at] = state[at], state[i]
    body, at = bytearray(compress(cgc().replace(b'CGC', b'ELF', 1), 0)), 0
    for i in range(len(body)):
        step = i + 1 & 255
        at = at + state[step] & 255
        state[step], state[at] = state[at], state[step]
        body[i] ^= state[state[step] + state[at] & 255]
    return pack('<4shQ16sQ', b'CART', 1, 0, key, 0) + body + pack('<4sQQQ', b'TRAC', 0, 38 + len(body), 0)


def sep64():
    """the firmware of a secure processor: its start, a kernel and two programs."""
    program = lambda at: {at: macho64(0x100000c, 2, [('__TEXT', '__text', 0x4000, 0, bytes(0x400)), ('__DATA', '__data', 0x4400, 0x400, bytes(0x100))]), at + 0x300: ARM64}
    head = bytes(16) + pack('<16Q', 0, 0x2000, 0x3000, 0x4000, 0x5000, 0x5000, 0, 0, 0, 0x3000, *[0] * 6) + b'SEPOS'.ljust(16) + bytes(16) + pack('<3Q', 0, 0, 1)
    app = pack('<9QII', 0x4000, 0x400, 0x4400, 0, 0x4000, 0x4300, 0, 0, 0, 0xffffffff, 0) + b'fixture'.ljust(16) + bytes(24)
    return image(0x5000, {0: words(0x14000400, 0x10003fe2, 0xd518c002), 0x800: words(0x14000000), 0xffc: words(0x14000000), 0x1010: words(0x326e6f69, 0x1100),
                          0x1100: head + app, **program(0x2000), **program(0x3000), **program(0x4000)})


# the readers of processors that crash on arbitrary bytes, in the release too, get a short program after them.
PROGRAMS = {
    '8051': b'\x75\x81\x2f\x7f\x2a\xef\x04\x22', 'z80': b'\x3e\x2a\x06\x05\x80\x10\xfd\xc9',
    'luac': words(0x51, 42 + 65535 << 15 | 1, 0x01020046), 'pyc': b'd\0S\0',
}


def opcodes():
    """bytes that every processor reads as some instructions and some mistakes, and the programs."""
    return b''.join(sha256(bytes([block])).digest() for block in range(64)) + b''.join(code.ljust(16, b'\0') for code in PROGRAMS.values())


# the file for each name of a format. a c64 program has no mark, so only its ending tells.
WRITTEN = {
    'any': ('opcodes.bin', opcodes),
    'art': ('boot.art', art), 'avr': ('blink.avr', avr), 'bf': ('letter.bf', lambda: b'++++++++[>++++++++<-]>+.\n'), 'bflt': ('fixture.bflt', bflt),
    'bios': ('bios.rom', bios), 'bootimg': ('boot.img', bootimg), 'c166': ('c166.rom', c166), 'cgc': ('fixture.cgc', cgc),
    'dex': ('classes.dex', dex), 'dmp64': ('memory.dmp', dmp64), 'dol': ('fixture.dol', dol), 'dyldcache': ('dyld_shared_cache_arm64', dyldcache),
    'ecoff': ('fixture.ecoff', ecoff), 'gns1': ('gns1.bin', gns1), 'hunk': ('fixture.hunk', hunk),
    'kernelcache': ('kernelcache', kernelcache), 'le': ('fixture.lx', le), 'luac': ('answer.luac', luac), 'mbn': ('sbl1.mbn', mbn), 'mdmp': ('small.mdmp', mdmp),
    'mdt': ('modem.mdt', lambda: elf32(164, 0x1000, 7 << 24, words(0x7800c540, 0x529fc000))), 'menuet': ('fixture.kex', menuet), 'mz': ('dos.exe', mz),
    'ne': ('windows16.exe', ne), 'nin3ds': ('firm.bin', nin3ds), 'ninds': ('fixture.nds', ninds), 'ningb': ('fixture.gb', ningb), 'ningba': ('fixture.gba', ningba),
    'nro': ('fixture.nro', nro), 'nso': ('fixture.nso', nso), 'omf': ('fixture.obj', omf), 'omf166': ('c166.obj', omf166), 'p9': ('plan9.out', p9),
    'pebble': ('pebble-app.bin', pebble), 'pef': ('fixture.pef', pef), 'prg': ('fixture.prg', lambda: b'\1\x08\x0b\x08\x0a\0\x9e2061\0\0\0\xa9\x2a\x60'),
    'psxexe': ('fixture.psx', psxexe), 'pyc': ('answer.pyc', pyc), 'qnx': ('fixture.qnx', qnx), 'sfc': ('fixture.sfc', sfc), 'smd': ('fixture.md', smd),
    'sms': ('fixture.sms', sms), 'spc700': ('fixture.spc', spc700), 'symbols': ('fixture.symbols', symbols), 'te': ('fixture.te', te), 'vsf': ('fixture.vsf', vsf), 'xbe': ('default.xbe', xbe),
    'xtr.cart': ('fixture.cart', cart), 'xtr.sep64': ('sep.bin', sep64), 'z64': ('fixture.z64', z64), 'zimg': ('zImage', zimg),
}


# these are among the samples of fixtures.py and containers.py.
ELSEWHERE = {
    'coff': 'win32.obj', 'elf': 'armbe.o', 'elf64': 'tiny', 'java': 'answer.class', 'mach0': 'macarmv7.o', 'mach064': 'machintel.o', 'nes': 'fixture.nes',
    'pe': 'pe32.exe', 'pe64': 'pe64.exe', 'wasm': 'flow.wasm', 'xtr.fatmach0': 'universal',
}
READERS = {name: kind for kind, (name, _) in WRITTEN.items()} | {name: kind for kind, name in ELSEWHERE.items()}


def generate(directory):
    directory.mkdir(parents=True, exist_ok=True)
    for name, content in WRITTEN.values():
        (directory / name).write_bytes(content())


if __name__ == '__main__':
    generate(Path(sys.argv[1]))
