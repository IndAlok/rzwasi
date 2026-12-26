"""files that the commands about certificates, keys, android layouts and symbol databases read. nothing here was ever in use."""
from struct import pack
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
