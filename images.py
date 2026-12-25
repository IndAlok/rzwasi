"""the smallest programs for loaders of firmware, consoles and rare systems.

each one starts at its entry, calls a function that returns 42 and stops. every byte is written here.
"""
from struct import pack

X86 = bytes.fromhex('e801000000 c3 b82a000000 c3')
M68K = bytes.fromhex('6102 4e75 702a 4e75')


def words(order, *values):
    return pack(f'{order}{len(values)}I', *values)


def bios_image():
    # the processor starts sixteen bytes before the end.
    return bytes.fromhex('e80100 f4 b82a00 c3').ljust(0xfff0, b'\0') + bytes.fromhex('ea000000f0').ljust(16, b'\0')


def c166_image():
    vectors = bytes.fromhex('fac0400000000000') * 8
    return vectors + bytes.fromhex('ca004800 0dff cc00 e6f42a00 cb00').ljust(32, b'\0')


def dol_image():
    code = words('>', 0x48000009, 0x48000000, 0x3860002a, 0x4e800020)
    text = b'Hello from a cube.'.ljust(32, b'\0')
    table = lambda count, *first: words('>', *first, *[0] * (count - len(first)))
    head = (table(7, 256) + table(11, 256 + len(code)) + table(7, 0x80003100) + table(11, 0x80004000)
            + table(7, len(code)) + table(11, len(text)) + words('>', 0x80005000, 64, 0x80003100))
    return head.ljust(256, b'\0') + code + text


def gns1_image():
    code = bytes.fromhex('2ad8 e07e')
    return (words('<', len(code), 0x12000000, 0x64) + words('<', 4, 0x12001000, 0x68)).ljust(0x64, b'\0') + code + pack('<I', 42)


def hunk_program():
    symbol = lambda name, at: pack('>I', (len(name) + 3) // 4) + name.ljust((len(name) + 3) // 4 * 4, b'\0') + pack('>I', at)
    return (words('>', 0x3f3, 0, 1, 0, 0, len(M68K) // 4) + words('>', 0x3e9, len(M68K) // 4) + M68K
            + pack('>I', 0x3f0) + symbol(b'_main', 0) + symbol(b'_answer', 4) + pack('>I', 0) + pack('>I', 0x3f2))


def mbn_image():
    code = bytes.fromhex('00f001f8 fee7 2a20 7047')
    start, size = 0x8000, len(code)
    return words('<', 5, 3, 0, start, size, 0, start + size, 8, start + size + 8, 8) + code + b'unsigned' + b'no chain'


def menuet_program():
    # the loader looks for the range of the imports behind the header, also in files of the first version.
    return (b'MENUET01' + words('<', 1, 48, 48 + len(X86), 0x1000, 0x1000, 0, 0)).ljust(48, b'\0') + X86


def pebble_program():
    code = bytes.fromhex('00f001f8 fee7 2a20 7047')
    size = 128 + len(code)
    head = (b'PBLAPP\0\0' + bytes([8, 0, 3, 0, 1, 0]) + pack('<HII', size, 0x80, 0) + b'Fixture'.ljust(32, b'\0') + b'Fixtures'.ljust(32, b'\0')
            + words('<', 0, size, 0, size, 0) + bytes(range(16)))
    return head.ljust(128, b'\0') + code


def plan9_program():
    return words('>', 0x1eb, len(X86), 32, 0, 0, 0x1020, 0, 0) + X86 + b'Hello from another plan.'.ljust(32, b'\0')


def playstation_program():
    code = words('<', 0x0c004004, 0, 0x1000ffff, 0, 0x03e00008, 0x2402002a)
    head = b'PS-X EXE' + words('<', 0, 0, 0x80010000, 0, 0x80010000, len(code), 0, 0, 0, 0, 0x801ffff0)
    return head.ljust(2048, b'\0') + code


def master_system_rom():
    code = bytes.fromhex('31f0df cd0800 76 00 3e2a c9')
    return code.ljust(0x1ff0, b'\0') + b'TMR SEGA' + bytes.fromhex('0000 0000 2670 01 4a')


def mega_drive_rom():
    vectors = words('>', 0xfffffe, 0x200, *[0x202] * 62)
    text = lambda size, value: value.ljust(size)
    head = (text(16, b'SEGA MEGA DRIVE') + text(16, b'FIXTURES') + text(48, b'FIXTURE') * 2 + text(14, b'GM 00000000-00') + pack('>H', 0)
            + text(16, b'J') + words('>', 0, 0x207, 0xff0000, 0xffffff)).ljust(240) + text(16, b'JUE')
    return vectors + head + M68K.ljust(16, b'\0')


def sound_file():
    code = bytes.fromhex('3f0600 2ffe 00 e82a 6f')
    return (b'SNES-SPC700 Sound File Data v0.30\x1a\x1a\x1b\x1e').ljust(256, b'\0') + code.ljust(512, b'\0')


def terse_image():
    section = pack('<8s6I2HI', b'.text', len(X86), 96, 16, 96, 0, 0, 0, 0, 0x60000020)
    return (pack('<2s HBBH IIQ 4I', b'VZ', 0x14c, 1, 11, 40, 96, 96, 0xfff00000, 0, 0, 0, 0) + section).ljust(96, b'\0') + X86.ljust(16, b'\0')


IMAGES = {
    'answer.bf': lambda: b'++++++[>+++++++<-]>.\n',
    'bios.rom': bios_image,
    'c166.bin': c166_image,
    'cube.dol': dol_image,
    'modem.gns1': gns1_image,
    'amiga.hunk': hunk_program,
    'boot.mbn': mbn_image,
    'menuet.app': menuet_program,
    'watch.pebble': pebble_program,
    'plan9.out': plan9_program,
    'station.psx': playstation_program,
    'master.sms': master_system_rom,
    'drive.smd': mega_drive_rom,
    'sound.spc': sound_file,
    'terse.te': terse_image,
}
