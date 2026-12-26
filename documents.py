"""files that the commands about certificates, keys, android layouts and symbol databases read. nothing here was ever in use."""
from struct import pack, pack_into
from zlib import compressobj

from debug_files import database

ED25519 = bytes.fromhex('06032b6570')


def der(tag, *parts):
    body = b''.join(parts)
    size = bytes([len(body)]) if len(body) < 128 else b'\x82' + pack('>H', len(body))
    return bytes([tag]) + size + body


def named(text):
    return der(0x30, der(0x31, der(0x30, bytes.fromhex('0603550403'), der(0x0c, text))))


def certificate():
    algorithm = der(0x30, ED25519)
    body = der(0x30, der(0xa0, der(0x02, b'\2')), der(0x02, b'\1'), algorithm, named(b'made here'),
               der(0x30, der(0x17, b'250101000000Z'), der(0x17, b'350101000000Z')), named(b'made for a check'),
               der(0x30, algorithm, der(0x03, b'\0', bytes(range(32)))),
               der(0xa3, der(0x30, der(0x30, bytes.fromhex('0603551d13'), der(0x01, b'\xff'), der(0x04, der(0x30, der(0x01, b'\xff')))))))
    return der(0x30, body, algorithm, der(0x03, b'\0', bytes(64)))


def message():
    """pkcs7: signed data without a signature, only with the certificate."""
    signed, data = (bytes.fromhex(f'06092a864886f70d01070{kind}') for kind in (2, 1))
    return der(0x30, signed, der(0xa0, der(0x30, der(0x02, b'\1'), der(0x31), der(0x30, data), der(0xa0, certificate()), der(0x31))))


def key():
    return der(0x30, der(0x02, b'\0'), der(0x30, ED25519), der(0x04, der(0x04, bytes(range(32)))))


def layout():
    """android's binary form of <view name="made" size="16" shown="true"></view>."""
    words = [b'view', b'name', b'made', b'size', b'shown']
    texts, places = b'', []
    for word in words:
        places.append(len(texts))
        texts += bytes([len(word), len(word)]) + word + b'\0'
    texts += bytes(-len(texts) % 4)

    def chunk(kind, header, body):
        return pack('<HHI', kind, header, 8 + len(body)) + body

    none = 0xffffffff
    values = [(1, 2, 3, 2), (3, none, 0x10, 16), (4, none, 0x12, 1)]
    attributes = b''.join(pack('<IIIHBBI', none, name, raw, 8, 0, kind, value) for name, raw, kind, value in values)
    pool = pack('<5I', len(words), 0, 1 << 8, 28 + 4 * len(words), 0) + pack(f'<{len(words)}I', *places) + texts
    return chunk(3, 8, chunk(1, 28, pool)
                 + chunk(0x102, 16, pack('<5I4H', 1, none, none, 0, 0x140014, len(values), 0, 0, 0) + attributes)
                 + chunk(0x103, 16, pack('<4I', 1, none, none, 0)))


def symbols():
    header = pack('<8s6I2HI', b'.text', 0x1000, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    return database(bytes(range(16)), {'main': 0x1000, 'area': 0x1010, 'origin': 0x1020}, header)


def cabinet(name, data):
    """a cabinet with one file, packed as microsoft packs its debug files."""
    packer = compressobj(wbits=-15)
    block = b'CK' + packer.compress(data) + packer.flush()
    file = pack('<IIHHHH', len(data), 0, 0, 0, 0, 0x20) + name.encode() + b'\0'
    folder = pack('<IHH', 44 + len(file), 1, 1)
    blocks = pack('<IHH', 0, len(block), len(data)) + block
    size = 44 + len(file) + len(blocks)
    return b'MSCF' + pack('<IIIIIBBHHHHH', 0, size, 0, 44, 0, 3, 1, 1, 1, 0, 0, 0) + folder + file + blocks


def fat(intel, arm):
    """one mach-o file for two processors."""
    first, second = 0x1000, 0x1000 + (len(intel) + 0xfff & ~0xfff)
    head = pack('>II5I5I', 0xcafebabe, 2, 0x1000007, 3, first, len(intel), 12, 0x100000c, 0, second, len(arm), 12)
    return head.ljust(first, b'\0') + intel.ljust(second - first, b'\0') + arm


def sdb(**entries):
    """a small database as rizin's own tool writes it."""
    body, slots = b'', [[] for _ in range(256)]
    for key, text in entries.items():
        mark = 5381
        for letter in key.encode():
            mark = (mark * 33 ^ letter) & 0xffffffff
        slots[mark & 255].append((mark, 1024 + len(body)))
        body += pack('<BI', len(key) + 1, len(text) + 1)[:4] + key.encode() + b'\0' + text.encode() + b'\0'
    heads = []
    for entry in slots:
        heads.append(1024 + len(body))
        table = [(0, 0)] * (2 * len(entry))
        for mark, at in entry:
            spot = (mark >> 8) % len(table)
            while table[spot][1]:
                spot = (spot + 1) % len(table)
            table[spot] = mark, at
        body += b''.join(pack('<II', *row) for row in table)
    return pack('<256I', *heads) + body


def program(parts, symbols=()):
    """an elf for x86-64 whose code starts at 0x400200, with the sections (name, flags, address, bytes) and the symbols (name, type, address, size)."""
    names = b'\0' + b''.join(name + b'\0' for name, *_ in symbols)
    rows = bytes(24) + b''.join(pack('<IBBHQQ', names.index(b'\0' + name + b'\0') + 1, 16 | kind, 0,
                                     next(number for number, (_, _, start, body) in enumerate(parts, 1) if start <= address < start + len(body)),
                                     address, size) for name, kind, address, size in symbols)
    titles = b'\0' + b''.join(name + b'\0' for name, *_ in parts) + (b'.symtab\0.strtab\0' if symbols else b'') + b'.shstrtab\0'
    end = max(address + len(body) for _, _, address, body in parts) - 0x400000
    image = bytearray(end) + titles
    tables = [(b'.symtab', 2, rows, len(parts) + 2, 1, 24), (b'.strtab', 3, names, 0, 0, 0)] if symbols else []
    places = []
    for _, _, body, *_ in tables:
        image += bytes(-len(image) % 8)
        places.append(len(image))
        image += body
    image += bytes(-len(image) % 8)
    count = len(parts) + len(tables) + 2
    pack_into('<16sHHIQQQIHHHHHH', image, 0, b'\x7fELF\2\1\1', 2, 62, 1, 0x400200, 64, len(image), 0, 64, 56, 1, 64, count, count - 1)
    pack_into('<IIQQQQQQ', image, 64, 1, 5, 0, 0x400000, 0x400000, end + len(titles), end + len(titles), 0x1000)
    image += bytes(64)
    for name, flags, address, body in parts:
        image[address - 0x400000:address - 0x400000 + len(body)] = body
        image += pack('<IIQQQQIIQQ', titles.index(name + b'\0'), 1, flags, address, address - 0x400000, len(body), 0, 0, 1, 0)
    for (name, kind, body, link, first, width), place in zip(tables, places):
        image += pack('<IIQQQQIIQQ', titles.index(name + b'\0'), kind, 0, 0, place, len(body), link, first, 1, width)
    return bytes(image + pack('<IIQQQQIIQQ', titles.index(b'.shstrtab\0'), 3, 0, 0, end, len(titles), 0, 0, 1, 0))


def recovered():
    """a program without symbols. its functions stand in the table of a go program, and a stub of objective-c sends `length`."""
    code = bytes.fromhex('488d05f9000000 bb0c000000 e80f000000 c3').ljust(32, b'\x90')
    code += bytes.fromhex('31c0 c3').ljust(16, b'\x90') + bytes.fromhex('0f0b').ljust(16, b'\x90')
    stub = bytes.fromhex('488b35') + pack('<i', 0x400380 - 0x400287) + bytes.fromhex('ff25') + pack('<i', 0x400388 - 0x40028d)
    text = b'Hello, world' + bytes(4) + b'length\0'
    pointers = pack('<QQ', 0x400310, 0)
    names, functions = b'', b''
    labels = [(0, 'main.main'), (32, 'main.(*Greeting).String'), (48, 'runtime.panicIndex')]
    entries = 8 * len(labels) + 4
    for at, name in labels:
        functions += pack('<Ii', at, len(names)) + bytes(36)
        names += name.encode() + b'\0'
    table = b''.join(pack('<II', at, entries + 44 * number) for number, (at, _) in enumerate(labels)) + pack('<I', len(code)) + functions
    names += bytes(-len(names) % 8)
    head = bytes.fromhex('f1ffffff00000108') + pack('<8Q', len(labels), 1, 0x400200, 72, 72 + len(names), 80 + len(names), 88 + len(names), 96 + len(names))
    lines = head + names + bytes(8) + b'main.go\0' + bytes(8) + table
    return program([(b'.text', 6, 0x400200, code), (b'__TEXT.__objc_stubs', 6, 0x400280, stub), (b'.rodata', 2, 0x400300, text),
                    (b'.data.rel.ro', 2, 0x400380, pointers), (b'.gopclntab', 2, 0x400400, lines)])


def messages():
    """a program that sends `greet` to the class `Greeter` through objc_msgSend."""
    def lea(register, target, at):
        return bytes.fromhex('48 8d' + register) + pack('<i', target - at - 7)
    code = bytes.fromhex('55 4889e5') + lea('3d', 0x400380, 0x400204) + lea('35', 0x400300, 0x40020b)
    code += b'\xe8' + pack('<i', 0x400240 - 0x400217) + bytes.fromhex('5d c3')
    code = code.ljust(32, b'\x90') + bytes.fromhex('b801000000 c3').ljust(32, b'\x90') + bytes.fromhex('31c0 c3')
    return program([(b'.text', 6, 0x400200, code), (b'.rodata', 2, 0x400300, b'greet\0'), (b'.data', 3, 0x400380, bytes(40))],
                   [(b'main', 2, 0x400200, 25), (b'greeting', 2, 0x400220, 6), (b'objc_msgSend', 2, 0x400240, 3), (b'_OBJC_CLASS_$_Greeter', 1, 0x400380, 40)])
