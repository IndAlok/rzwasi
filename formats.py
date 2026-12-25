"""small samples written byte by byte, so they are the same on every machine, and one pe file with exception and resource tables."""
from hashlib import sha256
from struct import pack, pack_into, unpack_from
from subprocess import run
from tempfile import TemporaryDirectory


def java_class():
    def utf8(text):
        value = text.encode('ascii')
        return pack('>BH', 1, len(value)) + value

    pool = b''.join([
        utf8('Fixture'), pack('>BH', 7, 1), utf8('java/lang/Object'), pack('>BH', 7, 3),
        utf8('answer'), utf8('()I'), utf8('Code'), utf8('SourceFile'), utf8('Fixture.java'), utf8('count'), utf8('I'),
    ])
    field = pack('>HHHH', 9, 10, 11, 0)
    code = pack('>HHI', 1, 0, 3) + b'\x10\x2a\xac' + pack('>HH', 0, 0)
    method = pack('>HHHHHI', 9, 5, 6, 1, 7, len(code)) + code
    return (pack('>IHHH', 0xcafebabe, 0, 52, 12) + pool
            + pack('>HHHHH', 0x21, 2, 4, 0, 1) + field + pack('>H', 1) + method
            + pack('>HHIH', 1, 8, 2, 9))


def nes_file():
    program = bytearray(16 * 1024)
    program[:4] = b'\xa9\x2a\x60\xea'
    program[-6:] = pack('<HHH', 0x8000, 0x8000, 0x8000)
    return b'NES\x1a\x01\x01' + bytes(10) + program + bytes(8192)


def leb(value, signed=False):
    """the variable length numbers of webassembly."""
    out = bytearray()
    while True:
        byte, value = value & 127, value >> 7
        if value == (-(byte >> 6) if signed else 0):
            return bytes([*out, byte])
        out.append(byte | 128)


def vector(items):
    return leb(len(items)) + b''.join(items)


def text(value):
    return leb(len(value)) + value.encode()


def constant(value):
    return b'\x41' + leb(value, signed=True)


# instructions that came after the first release of webassembly, and indexes padded to five bytes as linkers write them.
NEWER = [
    ('i32.const 200', constant(200)), ('i32.extend8_s', b'\xc0'), ('i64.extend_s/i32', b'\xac'), ('i64.extend32_s', b'\xc4'), ('drop', b'\x1a'),
    ('i32.const 0', constant(0)), ('i32.const 0', constant(0)), ('i32.const 8', constant(8)), ('memory.copy 0 0', b'\xfc\x0a\0\0'),
    ('i32.const 0', constant(0)), ('i32.const 1', constant(1)), ('i32.const 4', constant(4)), ('memory.fill 0', b'\xfc\x0b\0'),
    ('i32.const 0', constant(0)), ('table.get 0', b'\x25\0'), ('ref.is_null', b'\xd1'), ('drop', b'\x1a'),
    ('i32.const 0', constant(0)), ('call_indirect 1 0', b'\x11\x81\x80\x80\x80\0\x80\x80\x80\x80\0'), ('drop', b'\x1a'),
    ('i32.const 3', constant(3)), ('i8x16.splat', b'\xfd\x0f'), ('v128.any_true', b'\xfd\x53'), ('end', b'\x0b'),
]


def wasm(functions, data, table=False):
    """a module. every function is (name, takes a number, local count, code) and returns a number."""
    section = lambda kind, body: bytes([kind]) + leb(len(body)) + body
    number = b'\x7f'
    body = lambda count, code: (lambda part: leb(len(part)) + part)(vector([leb(count) + number] if count else []) + code)
    return b''.join([
        b'\0asm\1\0\0\0',
        section(1, vector([b'\x60' + vector([number]) + vector([number]), b'\x60' + vector([]) + vector([number])])),
        section(3, vector([leb(0 if takes else 1) for _, takes, _, _ in functions])),
        section(4, vector([b'\x70\0' + leb(1)])) if table else b'',
        section(5, vector([b'\0' + leb(2)])),
        section(7, vector([text(name) + b'\0' + leb(at) for at, (name, *_) in enumerate(functions)])),
        section(9, vector([b'\0' + constant(0) + b'\x0b' + vector([leb(len(functions) - 1)])])) if table else b'',
        section(10, vector([body(count, code) for _, _, count, code in functions])),
        section(11, vector([b'\0' + constant(1024) + b'\x0b' + leb(len(data)) + data])),
    ])


def flow_module():
    """a loop, a branch table, nested conditions and newer instructions."""
    get, put, call, br, br_if = (lambda n, op=op: op + leb(n) for op in (b'\x20', b'\x21', b'\x10', b'\x0c', b'\x0d'))
    block, loop, choice, other, end, leave, times, minus, zero, above = (
        b'\x02\x40', b'\x03\x40', b'\x04\x7f', b'\x05', b'\x0b', b'\x0f', b'\x6c', b'\x6b', b'\x45', b'\x4a')
    factorial = b''.join([constant(1), put(1), block, loop, get(0), zero, br_if(1), get(1), get(0), times, put(1),
                          get(0), constant(1), minus, put(0), br(0), end, end, get(1), end])
    branches = b''.join([block * 3, get(0), b'\x0e', vector([leb(0), leb(1)]), leb(2), end, constant(10), leave,
                         end, constant(20), leave, end, constant(30), end])
    nested = b''.join([get(0), choice, get(0), constant(5), above, choice, constant(1), other, constant(2), end,
                       other, constant(3), end, call(0), end])
    return wasm([('factorial', True, 1, factorial), ('branches', True, 0, branches), ('nested', True, 0, nested),
                 ('newer', False, 0, b''.join(code for _, code in NEWER)),
                 ('main', False, 0, constant(300) + call(2) + end)], b'hello wasm\0', table=True)


def strings_module():
    """70 kib of data with a string on both sides of the first 64 kib."""
    data = bytearray(70000)
    module = lambda: wasm([], bytes(data))
    start = len(module()) - len(data)
    for at, value in [(0x100, 'first words'), (0xfff0, 'a sentence across the first boundary'), (0x11000, 'caf\u00e9, \u6771\u4eac')]:
        value = value.encode() + b'\0'
        data[at - start:at - start + len(value)] = value
    return module()


def functions_elf():
    """an x86-64 program without a compiler. main adds choose(i) in a loop, choose is a switch with a jump table, length is strlen.
    the jump in early lands inside the return before it, so its last two blocks overlap."""
    code = {
        'main': '554889e54883ec20897decc745fc00000000c745f800000000eb0f8b7df8e82d0000000145fc8345f8018b45f83b45ec7ce9bf30034000e84400000003'
                '45fcc9c3',
        'choose': '83ff03772389f8ff24c500034000b80a000000c3b819000000c38b042558134000c3b82f000000c331c0c3',
        'length': '31c0803c0700740548ffc0ebf5c3',
        'early': '85ff7401c2c300',
        'half': '89f8d1f8c3',
    }
    image, symbols, at = bytearray(0x370), [], 0x200
    for name, body in code.items():
        body = bytes.fromhex(body)
        image[at:at + len(body)] = body
        symbols.append((name, 0x12, 1, 0x400000 + at, len(body)))
        at += len(body) + -len(body) % 16
    # the cases of choose, the text for length and the numbers in the writable segment.
    pack_into('<4Q', image, 0x300, 0x40025e, 0x400264, 0x40026a, 0x400272)
    pack_into('17s', image, 0x330, b'hello, functions')
    pack_into('<8i', image, 0x350, 7, -1, 31, 65536, 0, 1, 2, 3)
    symbols += [('cases', 0x11, 2, 0x400300, 32), ('greeting', 0x11, 2, 0x400330, 17), ('numbers', 0x11, 3, 0x401350, 32)]
    names = b'\0' + b''.join(name.encode() + b'\0' for name, *_ in symbols)
    table = bytes(24) + b''.join(pack('<IBBHQQ', names.index(b'\0' + name.encode() + b'\0') + 1, kind, 0, section, value, size)
                                 for name, kind, section, value, size in symbols)
    titles = b'\0.text\0.rodata\0.data\0.symtab\0.strtab\0.shstrtab\0'
    # name, type, flags, address, offset, size, link, info, alignment, entry size
    end = len(image)
    sections = [('.text', 1, 6, 0x400200, 0x200, 0xb0, 0, 0, 16, 0), ('.rodata', 1, 2, 0x400300, 0x300, 0x50, 0, 0, 16, 0),
                ('.data', 1, 3, 0x401350, 0x350, 0x20, 0, 0, 16, 0), ('.symtab', 2, 0, 0, end, len(table), 5, 1, 8, 24),
                ('.strtab', 3, 0, 0, end + len(table), len(names), 0, 0, 1, 0),
                ('.shstrtab', 3, 0, 0, end + len(table) + len(names), len(titles), 0, 0, 1, 0)]
    image += table + names + titles
    image += bytes(-len(image) % 8)
    pack_into('<16sHHIQQQIHHHHHH', image, 0, b'\x7fELF\2\1\1', 2, 62, 1, 0x400200, 64, len(image), 0, 64, 56, 2, 64, 7, 6)
    pack_into('<IIQQQQQQ', image, 64, 1, 5, 0, 0x400000, 0x400000, 0x350, 0x350, 0x1000)
    pack_into('<IIQQQQQQ', image, 120, 1, 6, 0x350, 0x401350, 0x401350, 0x20, 0x20, 0x1000)
    image += bytes(64)
    for name, kind, flags, address, offset, size, link, info, alignment, entry in sections:
        image += pack('<IIQQQQIIQQ', titles.index(b'\0' + name.encode() + b'\0') + 1, kind, flags, address, offset, size, link, info,
                      alignment, entry)
    return bytes(image)


def pe_file(path):
    # The functions are simple constants. The PE tables describe one handler
    # range and one RCDATA item. This fixture is only read by the comparison tools.
    assembly = '''
.text
.globl main
main:
  xor %eax,%eax
  nop
  ret
handler:
  mov $42,%eax
  ret
.section .pdata,"a"
.balign 4
.space 12
.section .xdata,"a"
.balign 4
.space 28
.section .rsrc,"a"
.balign 4
.space 112
'''
    with TemporaryDirectory() as temp:
        def build(*args, **kwargs):
            run(args, cwd=temp, check=True, **kwargs)
        build('as', '--64', '-o', 'fixture.o', input=assembly.encode())
        build('objcopy', '-O', 'pe-x86-64', 'fixture.o', 'fixture.obj')
        build('ld', '-mi386pep', '--no-insert-timestamp', '-e', 'main', '-o', path, 'fixture.obj')

    data = bytearray(path.read_bytes())
    pe = unpack_from('<I', data, 0x3c)[0]
    assert data[pe:pe + 4] == b'PE\0\0'
    count = unpack_from('<H', data, pe + 6)[0]
    optional = pe + 24
    size = unpack_from('<H', data, pe + 20)[0]
    assert unpack_from('<H', data, optional)[0] == 0x20b
    table = {}
    for index in range(count):
        at = optional + size + index * 40
        name = data[at:at + 8].rstrip(b'\0').decode('ascii')
        _, rva, raw_size, raw = unpack_from('<IIII', data, at + 8)
        table[name] = (rva, raw_size, raw)
    entry, _, _ = table['.text']
    unwind, _, unwind_file = table['.xdata']
    functions, _, functions_file = table['.pdata']
    resource, _, resource_file = table['.rsrc']
    handler = entry + 4
    pack_into('<III', data, functions_file, entry, handler, unwind)
    pack_into('<BBBBIIIIII', data, unwind_file, 9, 0, 0, 0, handler, 1, entry, handler, 1, handler)
    for index, (identifier, target) in enumerate([(10, 0x80000018), (1, 0x80000030), (0x409, 72)]):
        pack_into('<IIHHHHII', data, resource_file + 24 * index, 0, 0, 0, 0, 0, 1, identifier, target)
    payload = b'Rizin fixture\0'
    pack_into('<IIII', data, resource_file + 72, resource + 88, len(payload), 0, 0)
    data[resource_file + 88:resource_file + 88 + len(payload)] = payload
    directories = optional + 112
    pack_into('<II', data, directories + 2 * 8, resource, 112)
    pack_into('<II', data, directories + 3 * 8, functions, 12)
    path.write_bytes(data)


def imports(program):
    # ld leaves an empty import directory in the last section. describe one module and two functions there.
    data = bytearray(program)
    header = unpack_from('<I', data, 0x3c)[0]
    count, size = unpack_from('<H', data, header + 6)[0], unpack_from('<H', data, header + 20)[0]
    section = header + 24 + size + 40 * (count - 1)
    name, _, rva, length, start = unpack_from('<8sIIII', data, section)
    assert name.rstrip(b'\0') == b'.idata'
    pack_into('<I', data, section + 8, length)
    pack_into('<II', data, header + 24 + 112 + 8, rva, 40)
    pack_into('<IIIII', data, start, rva + 0x40, 0, 0, rva + 0x80, rva + 0x60)
    for table in (0x40, 0x60):
        pack_into('<QQ', data, start + table, rva + 0x90, rva + 0xa0)
    for at, text in ((0x80, b'KERNEL32.dll'), (0x92, b'ExitProcess'), (0xa2, b'GetTickCount')):
        data[start + at:start + at + len(text)] = text
    return data


WRITTEN = {
    'answer.class': java_class,
    'fixture.nes': nes_file,
    'raw.bin': lambda: bytes(range(256)),
    'random.bin': lambda: b''.join(sha256(bytes([number])).digest() for number in range(32)),
    'constant.wasm': lambda: bytes.fromhex('0061736d010000000105016000017f03020100070801046d61696e00000a0601040041030b'),
    'flow.wasm': flow_module,
    'strings.wasm': strings_module,
    'functions.elf': functions_elf,
}


def generate(directory):
    for name, content in WRITTEN.items():
        (directory / name).write_bytes(content())
    pe_file(directory / 'records-pe64.exe')
