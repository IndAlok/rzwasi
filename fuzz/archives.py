"""what the readers behind name:// open: texts with addresses in every kind of record, archives with every way to store a name or a file."""
import gzip
import struct
import zlib

import plugins

BYTES = bytes(range(40))


def intel(kind, address, data=b''):
    row = bytes([len(data)]) + struct.pack('>H', address) + bytes([kind]) + data
    return ':' + (row + bytes([-sum(row) & 255])).hex().upper()


def motorola(kind, address, data=b''):
    row = address.to_bytes({'0': 2, '1': 2, '2': 3, '3': 4, '5': 2, '6': 3, '7': 4, '8': 3, '9': 2}[kind], 'big') + data
    row = bytes([len(row) + 1]) + row
    return f'S{kind}' + (row + bytes([~sum(row) & 255])).hex().upper()


def zipped(entries, end=b'', count=None):
    """entries: name, data, method, flags, extra field, what stands in the directory for the sizes."""
    out, directory = b'', b''
    for name, data, method, flags, extra, sizes in entries:
        body = zlib.compress(data)[2:-4] if method == 8 else data
        sums = struct.pack('<III', zlib.crc32(data), *(sizes or (len(body), len(data))))
        directory += b'PK\1\2' + struct.pack('<HHHHHH', 45, 45, flags, method, 0, 0) + sums + struct.pack('<HHHHHII', len(name), len(extra), 4, 0, 0, 0x81a40000, len(out)) + name + extra + b'note'
        out += b'PK\3\4' + struct.pack('<HHHHH', 45, flags, method, 0, 0) + sums + struct.pack('<HH', len(name), len(extra)) + name + extra + body
    number = len(entries) if count is None else count
    return out + directory + b'PK\5\6' + struct.pack('<HHHHIIH', 0, 0, number, number, len(directory), len(out), len(end)) + end


def library(entries):
    """entries: the field of the name as it is written, what follows the head, the length when it is another one."""
    head = lambda name, data, *length: f'{name:16}{0:<12}{0:<6}{0:<6}{644:<8}{(length or [len(data)])[0]:<10}`\n'.encode()
    return b'!<arch>\n' + b''.join(head(*entry) + entry[1] + b'\n' * (len(entry[1]) % 2) for entry in entries)


def generate():
    text = lambda *lines, end='\n': end.join([*lines, '']).encode()
    long = b'folder/a-name-that-is-longer-than-sixteen.o'
    files = {name: data for name, data in plugins.files().items() if name not in ('plain.bin',)}
    files.update({
        'segments.hex': text(intel(2, 0, b'\x10\x00'), intel(0, 0xfff0, BYTES[:16]), intel(4, 0, b'\x00\x02'), intel(0, 0xfff8, BYTES), intel(3, 0, BYTES[:4]), intel(5, 0, BYTES[:4]), intel(0, 0, b''), intel(1, 0)),
        'last.hex': text(intel(4, 0, b'\xff\xff'), intel(0, 0xfff0, BYTES), intel(1, 0), end='\r\n'),
        'backwards.hex': text(intel(0, 0x200, BYTES), intel(0, 0x1f0, BYTES), intel(0, 0x210, BYTES[:3]), intel(1, 0)),
        'largest.hex': text(intel(0, 0, bytes(255)), intel(0, 0xff, bytes(255))),
        'three.srec': text(motorola('0', 0, b'HDR'), motorola('1', 0xfff0, BYTES), motorola('2', 0xfffff0, BYTES), motorola('3', 0xfffffff0, BYTES), motorola('5', 3), motorola('6', 3), motorola('7', 0x1000), motorola('8', 0x1000), motorola('9', 0x1000)),
        'seventeen.srec': text(motorola('3', 0x100, BYTES[:17]), motorola('3', 0x200, b'a'), motorola('7', 0)),
        'unknown.hex': text(intel(0x2b, 0, BYTES[:2]), intel(1, 0)),
        'backwards.srec': text(motorola('3', 0x200, BYTES), motorola('3', 0x1f0, BYTES), motorola('1', 0x210, b''), motorola('7', 0), end='\r\n'),
        'parts.txt': text('@F000', BYTES[:16].hex(' ').upper(), BYTES[16:19].hex(' '), '@FFFF0', BYTES[:16].hex(' '), '@F008', '01 02', 'q'),
        'windows.txt': text('@FFFFFFF8', BYTES[:16].hex(' ').upper(), 'q', end='\r\n'),
        'named.gz': b'\x1f\x8b\x08\x1d' + bytes(6) + b'\4\0abcd' + b'one.bin\0' + b'a note\0' + gzip.compress(BYTES * 9, mtime=0)[10:],
        'twice.gz': gzip.compress(BYTES, mtime=0) + gzip.compress(BYTES[::-1], mtime=0),
        'kinds.zip': zipped([(b'one.bin', BYTES * 9, 8, 0, b'', None), (b'folder/', b'', 0, 0, b'', None), (long, BYTES, 0, 0x800, b'\1\0\x10\0' + struct.pack('<QQ', 40, 40), (0xffffffff, 0xffffffff)),
                             (b'one.bin', BYTES, 0, 0, b'', None), (b'../up', BYTES, 0, 0, b'', None), (b'\xff\xfe', b'', 8, 0, b'up' + b'\6\0\1' + bytes(4) + b'a', None)], b'a note'),
        'locked.zip': zipped([(b'one.bin', BYTES, 0, 1, b'', None), (b'two', BYTES, 99, 1, b'\1\x99\7\0\2\0AE\3\0\0', None), (b'three', BYTES, 12, 0, b'', None), (b'four', BYTES, 14, 0, b'', None)]),
        'sizes.zip': zipped([(b'one.bin', BYTES * 9, 8, 8, b'', (0, 0)), (b'two', BYTES * 9, 8, 0, b'', (12, 0x7fffffff))]),
        'names.a': library([('/', struct.pack('>II', 1, 0x44) + b'main\0'), ('//', long + b'/\nshort-name-in-the-table.o/\n'), ('/0', BYTES), ('/44', BYTES[:7]), ('/900', BYTES), ('one.bin/', BYTES), ('one.bin/', b'')]),
        'itself.a': library([('one.bin/', b'', -60)]),
        'names-before.a': library([('//', long + b'/\n', -1), ('/0', BYTES)]),
        'apple.a': library([('#1/20', b'__.SYMDEF SORTED\0\0\0\0' + bytes(8)), (f'#1/{len(long)}', long + BYTES), ('#1/0', BYTES), ('#1/900', BYTES), ('one.bin', BYTES), ('two.o', BYTES[:5])]),
    })
    return files
