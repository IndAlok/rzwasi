"""memory dumps: a crash of the kernel in every layout, a process with every stream and two programs in its memory."""
from struct import pack, unpack_from

import windows

PAGE = 0x1000


def crash(kind, body, machine=0x8664, product=1, block=b'PAGE', code=0x50):
    """a crash dump, `block` describes the memory of a full one."""
    head = b'PAGEDU64' + pack('<II4Q3I4x4Q', 15, 19041, 0x1ad000, 1, 0xfffff80000001000, 2, machine, 4, code, 1, 2, 3, 4) + bytes(32) + pack('<Q', 0xfffff80000002000)
    head = (head + block).ljust(0x344, b'\0').ljust(0xf98, b'\x11') + pack('<I4xQQ', kind, 0x4000, 1 << 56)
    return head.ljust(0x1030, b'\0') + pack('<QIIII', 77, 3, 0, product, 0x100) + bytes(0x2000 - 0x1048) + body


def pages(bits, magic=b'SDMP'):
    return (magic + b'DUMP' + bytes(24) + pack('<3Q', 0x3000, sum(bit == '1' for bit in bits), len(bits)) + int(bits[::-1], 2).to_bytes(len(bits) // 8 + 1, 'little')).ljust(PAGE, b'\0') + b'\xc3' * PAGE


def triage():
    """drivers with names and blocks of memory."""
    start, names = 0x2000 + 144, b''
    blocks, drivers = start, start + 3 * 16
    at = drivers + 2 * 144
    entries = b''
    for number, name in enumerate(('\\driver.sys', 'n\u00e4me')):
        entry = pack('<48xQQI', 0xfffff80000100000 + (number << 20), 0x1000, 0x2000).ljust(128, b'\0') + pack('<II', 0x5f000000, 0)
        entries += pack('<II', at + len(names), 0) + entry
        names += pack('<I', len(name)) + name.encode('utf-16-le') + b'\0\0'
    data = at + len(names)
    head = pack('<18IQ', 0, data + 64, data, 0x344, 0xf00, *[data] * 6, 64, drivers, 2, at, len(names), 0, 0xffffffff, 0xfffff80000003000) + bytes(16)
    head += pack('<Q6I', 0xfffff80000004000, data, 32, data, 32, blocks, 3)
    return head.ljust(144, b'\0') + b''.join(pack('<QII', 0xfffff80000005000 + number * 32, data + number * 8, 32) for number in range(3)) + entries + names + b'\xc3' * 64


def loaded(program):
    """a program as it lies in memory: each section at its own address."""
    head = unpack_from('<I', program, 60)[0]
    count, options = unpack_from('<H', program, head + 6)[0], unpack_from('<H', program, head + 20)[0]
    image = bytearray(program[:PAGE])
    for number in range(count):
        size, address, raw, at = unpack_from('<4I', program, head + 24 + options + 40 * number + 8)
        image[len(image):] = bytes(max(0, address + max(size, raw) - len(image)))
        image[address:address + raw] = program[at:at + raw]
    return bytes(image)


def process(machine, wide_list):
    """a minidump. its memory is listed with 64 bits or with 32."""
    images = {0x400000: loaded(windows.program(False, False)), 0x140000000: loaded(windows.program(True, False))}
    counted = lambda *values, size, head: pack(head, *values).ljust(size, b'\0')
    name, trace = 0x20, b''.join(pack('<Q', 0x401000 + number) for number in range(32))
    out = bytearray(pack('<4sIIIIIQ', b'MDMP', 0xa793, 0, 0, 0, 0x5f000000, 0x1826))
    text = 'C:\\w\u00efndows\\one.exe'.encode('utf-16-le')
    out += pack('<I', len(text)) + text + b'\0\0'
    module = lambda base, size: pack('<Q4I', base, size, 1, 0x5f000000, name) + pack('<13I', 0xfeef04bd, 0x10000, 1, 2, 3, 4, 63, 0, 4, 1, 0, 0, 0) + bytes(32)
    context, stack = pack('<II', 64, name), pack('<QII', 0x10000, 32, name)
    thread = pack('<4IQ', 1, 0, 32, 8, 0x7000) + stack + context
    versions = {'os': pack('<HHHBB6I', machine, 6, 0x3c03, 4, 1, 10, 0, 19041, 2, name, 0x100) + pack('<QQ', 1, 2)}
    streams = [
        (3, pack('<I', 2) + thread * 2), (4, pack('<I', 3) + b''.join(module(base, len(image)) for base, image in images.items()) + module(0x99000000, 0x1000)),
        (6, pack('<II2I2Q2I', 1, 0, 0xc0000005, 0, 0, 0x401000, 2, 0) + bytes(120) + context), (7, versions['os']), (8, pack('<I', 1) + thread + stack), (10, b'comment\0'), (11, 'comment\0'.encode('utf-16-le')),
        (12, pack('<4I', 16, 32, 1, 0) + bytes(32)), (13, pack('<6I', 24, 24, 24, 12, 1, 0) + bytes(24)), (14, pack('<3IQ4I', 12, 24, 1, 0x500000, 0x1000, 1, 2, name)),
        (15, counted(44, 7, 99, 1, 2, 3, head='<6I', size=44)),
        (16, pack('<IIQ', 16, 48, 11) + b''.join(pack('<QQIIQIIII', 0x400000 + number * PAGE, 0x400000, 1 << number, 0, PAGE, (0x1000, 0x2000, 0x10000)[number % 3], 1 << number, (0x20000, 0x40000, 0x1000000)[number % 3], 0) for number in range(11))),
        (17, pack('<3I4I6Q', 12, 64, 1, 1, 2, 0, 259, 1, 2, 3, 4, 0x401000, 15)), (18, pack('<4IQ4III', 16, 288, 1, 0, 4, 1, 1, 2, 0, 32, 0) + trace), (19, pack('<4IIIQ', 32, 1, 16, 16, 16, 1, 5)),
        *((number, bytes(16)) for number in (0, 1, 2, 20, 21, 22, 23, 24, 25, 0xffff))]
    listing = 9 if wide_list else 5
    streams.append((listing, bytes(16 + 16 * len(images) if wide_list else 4 + 16 * len(images))))
    directory = b''
    for kind, content in streams:
        out += bytes(-len(out) % 8)
        directory += pack('<III', kind, len(content), len(out))
        last = len(out)
        out += content
    out[8:16] = pack('<II', len(streams), len(out))
    out += directory
    if wide_list:
        memory = pack('<QQ', len(images), len(out)) + b''.join(pack('<QQ', base, len(image)) for base, image in images.items())
    else:
        memory, at = pack('<I', len(images)), len(out)
        for base, image in images.items():
            memory += pack('<QII', base, len(image), at)
            at += len(image)
    out[last:last + len(memory)] = memory
    return bytes(out) + b''.join(images.values())


def generate():
    runs = pack('<I4xQ4Q', 2, 3, 1, 2, 0x10, 1)
    files = {'dump-full': crash(1, b'\xc3' * PAGE * 4, block=runs), 'dump-full-arm': crash(1, b'\xc3' * PAGE * 4, 0xaa64, 3, runs, 0x7e), 'dump-bitmap': crash(5, pages('1101' * 3, b'FDMP'), product=2),
             'dump-kernel': crash(6, pages('0110000011')), 'dump-triage': crash(4, triage(), product=9, code=0), 'dump-summary': crash(2, b'', code=0xffff)}
    for machine in (0, 5, 6, 9, 12):
        files[f'process-{machine}'] = process(machine, machine in (9, 12))
    return files
