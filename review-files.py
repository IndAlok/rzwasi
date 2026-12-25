# small dos, le and te programs: review-files.py <folder>
import struct, sys, pathlib
out = pathlib.Path(sys.argv[1]); out.mkdir(exist_ok=True)
def dos(pages, last, size, lfa=0):
    h = bytearray(size); h[:2] = b'MZ'; struct.pack_into('<HHHHHHHH', h, 2, last, pages, 0, 4, 0, 0xffff, 0, 256); struct.pack_into('<I', h, 0x3c, lfa); h[0x40:0x44] = b'\xb4\x4c\xcd\x21'; return bytes(h)
def le():
    h = bytearray(0x200); h[:2] = b'LE'
    f = {8: (2, 'H'), 0xa: (1, 'H'), 0x14: (1, 'I'), 0x18: (1, 'I'), 0x20: (1, 'I'), 0x24: (0x100, 'I'), 0x28: (4096, 'I'), 0x2c: (4, 'I'), 0x40: (0xc4, 'I'), 0x44: (1, 'I'), 0x48: (0xdc, 'I'), 0x58: (0xe0, 'I'), 0x5c: (0xe1, 'I'), 0x68: (0xe8, 'I'), 0x6c: (0xf0, 'I'), 0x70: (0xf0, 'I'), 0x78: (0xf0, 'I')}
    for at, (v, k) in f.items(): struct.pack_into('<' + k, h, at, v)
    struct.pack_into('<IIIIII', h, 0xc4, 0x1000, 0x10000, 0x2045, 1, 1, 0)
    h[0xdc:0xe0] = bytes([0, 0, 1, 0]); return bytes(h) + b'\x90\x90\xc3' + bytes(0x1fd)
(out / 'full-page.exe').write_bytes(dos(1, 0, 512))
(out / 'full-pages.exe').write_bytes(dos(3, 0, 4096))
(out / 'no-pages.exe').write_bytes(dos(0, 0, 1024))
(out / 'bound-part.exe').write_bytes(dos(1, 0x1f0, 0x1f0) + le())
(out / 'bound-full.exe').write_bytes(dos(1, 0, 512) + le())
(out / 'plain.le').write_bytes(dos(1, 0x80, 0x80, 0x80) + le())
te = b'VZ' + struct.pack('<HBBHIIQIIII', 0x8664, 1, 11, 0x1b8, 0x1000, 0x1000, 0x400000, 0, 0, 0, 0)
te += b'.text\0\0\0' + struct.pack('<IIIIIIHHI', 0x200, 0x1000, 0x200, 0x200 + 0x1b8 - 40, 0, 0, 0, 0, 0x60000020)
(out / 'small.te').write_bytes(te.ljust(0x200, b'\0') + b'\x90\xc3'.ljust(0x200, b'\xcc'))
