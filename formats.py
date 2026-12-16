"""small samples written byte by byte, so they are the same on every machine, and one pe file with exception and resource tables."""
from hashlib import sha1, sha256
from struct import pack, pack_into, unpack_from
from subprocess import run
from tempfile import TemporaryDirectory
from zlib import adler32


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
    """an x86-64 program without a compiler, choose has a jump table. the jump in early lands inside the return before it, so its last two blocks overlap."""
    code = {
        'main': '554889e54883ec20897decc745fc00000000c745f800000000eb0f8b7df8e82d0000000145fc8345f8018b45f83b45ec7ce9bf30034000e84400000003'
                '45fcc9c3',
        'choose': '83ff03772389f8ff24c500034000b80a000000c3b819000000c38b042558134000c3b82f000000c331c0c3',
        'length': '31c0803c0700740548ffc0ebf5c3',
        'early': '85ff7401c2c300',
        'half': '89f8d1f8c3',
    }
    # the cases of choose, the text for length and the numbers in the writable segment.
    cases, greeting = pack('<4Q', 0x40025e, 0x400264, 0x40026a, 0x400272), b'hello, functions\0'
    return elf_program(code, cases.ljust(48, b'\0') + greeting, pack('<8i', 7, -1, 31, 65536, 0, 1, 2, 3),
                       [('cases', 0x11, 2, 0x400300, 32), ('greeting', 0x11, 2, 0x400330, 17), ('numbers', 0x11, 3, 0x401350, 32)])


def parts_elf():
    """main adds to its own data, calls other through a register and ends in exit, which never returns. split has its rare half
    behind exit, other jumps through a register over three bytes that are no code."""
    code = {
        'main': '554889e58b3c2550134000e82000000001042550134000488d0522000000ffd08904255413400089c7e832000000',
        'split': '83ff07753bb801000000c3',
        'other': '488d0505000000ffe0112233b803000000c3',
        'exit': 'b83c0000000f05f4',
        'split.cold': '893c2558134000b809000000c3',
    }
    return elf_program(code, b'one program in several parts\0', pack('<8i', 7, 0, 0, 0, 4, 5, 6, 7), [('numbers', 0x11, 3, 0x401350, 32)])


def core_dump():
    """what linux writes when functions.elf is ended by a signal in choose: registers, the files in memory, the writable data and the stack."""
    program, stack = functions_elf(), 0x7ffc00001000
    # r15 r14 r13 r12 rbp rbx r11 r10 r9 r8 rax rcx rdx rsi rdi orig_rax rip cs eflags rsp ss fs_base gs_base ds es fs gs
    registers = pack('<27Q', 15, 14, 13, 12, stack + 0xe0, 0, 0x246, 10, 9, 8, 0x400300, 0x400241, 2, 0x401350, 3, 2**64 - 1, 0x400258, 0x33, 0x10246,
                     stack + 0xb8, 0x2b, 0, 0, 0, 0, 0, 0)
    status = pack('<3IHH2Q4I', 11, 0, 0, 11, 0, 0, 0, 77, 1, 77, 77) + bytes(64) + registers + bytes(8)
    process = pack('<4BIQ2I4I16s80s', 0, ord('R'), 0, 0, 4, 0x400600, 1000, 1000, 77, 1, 77, 77, b'functions.elf', b'./functions.elf 8')
    mapped = pack('<8Q', 2, 0x1000, 0x400000, 0x401000, 0, 0x401000, 0x402000, 0) + b'/samples/functions.elf\0' * 2
    notes = b''
    for kind, body in [(1, status), (3, process), (6, pack('<4Q', 9, 0x400200, 0, 0)), (0x46494c45, mapped)]:
        notes += pack('<3I8s', 5, len(body), kind, b'CORE') + body + bytes(-len(body) % 4)
    frames = bytearray(0x200)
    pack_into('<Q', frames, 0xb8, 0x400225)
    pack_into('<4i2Q', frames, 0xd0, 0, 8, 3, 21, 0, 0x400040)
    segments = [(4, 4, 0, notes), (1, 5, 0x400000, program[:0x350]), (1, 6, 0x401350, program[0x350:0x370]), (1, 6, stack, bytes(frames))]
    head, at = pack('<16sHHIQQQIHHHHHH', b'\x7fELF\2\1\1', 4, 62, 1, 0, 64, 0, 0, 64, 56, len(segments), 0, 0, 0), 64 + 56 * len(segments)
    for kind, flags, address, body in segments:
        head += pack('<IIQQQQQQ', kind, flags, at, address, 0, len(body), len(body) if address else 0, 1)
        at += len(body)
    return head + b''.join(body for *_, body in segments)


def elf_program(code, constants, data, others):
    """code holds the bytes of each function. others are the symbols of the constants at 0x400300 and of the data at 0x401350."""
    image, symbols, at = bytearray(0x370), [], 0x200
    for name, body in code.items():
        body = bytes.fromhex(body)
        image[at:at + len(body)] = body
        symbols.append((name, 0x12, 1, 0x400000 + at, len(body)))
        at += len(body) + -len(body) % 16
    image[0x300:0x300 + len(constants)] = constants
    image[0x350:] = data
    symbols += others
    # name, flags, address, offset, size, alignment
    sections = [('.text', 6, 0x400200, 0x200, 0xb0, 16), ('.rodata', 2, 0x400300, 0x300, 0x50, 16), ('.data', 3, 0x401350, 0x350, 0x20, 16)]
    return elf_file(image, 0x400200, [(5, 0, 0x400000, 0x350), (6, 0x350, 0x401350, 0x20)], sections, symbols)


def elf_file(image, entry, segments, sections, symbols):
    """a 64-bit intel program from the bytes of its segments. the headers fill the start of the image, the tables follow it."""
    names = b'\0' + b''.join(name.encode() + b'\0' for name, *_ in symbols)
    table = bytes(24) + b''.join(pack('<IBBHQQ', names.index(b'\0' + name.encode() + b'\0') + 1, kind, 0, section, value, size)
                                 for name, kind, section, value, size in symbols)
    titles = b'\0' + b''.join(name.encode() + b'\0' for name, *_ in sections) + b'.symtab\0.strtab\0.shstrtab\0'
    count, end = len(sections), len(image)
    # name, type, flags, address, offset, size, link, info, alignment, entry size
    sections = [(name, 1, flags, address, offset, size, 0, 0, alignment, 0) for name, flags, address, offset, size, alignment in sections]
    sections += [('.symtab', 2, 0, 0, end, len(table), count + 2, 1, 8, 24), ('.strtab', 3, 0, 0, end + len(table), len(names), 0, 0, 1, 0),
                 ('.shstrtab', 3, 0, 0, end + len(table) + len(names), len(titles), 0, 0, 1, 0)]
    image += table + names + titles
    image += bytes(-len(image) % 8)
    pack_into('<16sHHIQQQIHHHHHH', image, 0, b'\x7fELF\2\1\1', 2, 62, 1, entry, 64, len(image), 0, 64, 56, len(segments), 64, count + 4, count + 3)
    for number, (flags, offset, address, size) in enumerate(segments):
        pack_into('<IIQQQQQQ', image, 64 + 56 * number, 1, flags, offset, address, address, size, size, 0x1000)
    image += bytes(64)
    for name, kind, flags, address, offset, size, link, info, alignment, entry_size in sections:
        image += pack('<IIQQQQIIQQ', titles.index(b'\0' + name.encode() + b'\0') + 1, kind, flags, address, offset, size, link, info,
                      alignment, entry_size)
    return bytes(image)


def placed_elf(parts, symbols):
    """a program of one segment. parts hold the name, the flags, the address and the bytes of each section, the first one starts it."""
    image, sections = bytearray(max(address + len(data) for _, _, address, data in parts) - 0x400000), []
    for name, flags, address, data in parts:
        image[address - 0x400000:address - 0x400000 + len(data)] = data
        sections.append((name, flags, address, address - 0x400000, len(data), 8))
    return elf_file(image, parts[0][2], [(7, 0, 0x400000, len(image))], sections, symbols)


def virtual_elf():
    """a c++ program without a library. main makes a dog with new and calls speak through its table of virtual functions."""
    code = bytes.fromhex(
        '554889e548897df8b8100340005dc390554889e548897df88975f4ba08034000488b45f8488910488b45f88b55f4895008905dc3554889e548897df8488b45f8'
        '8b40085dc390554889e54883ec1048897df88975f4488b45f88b55f489d64889c7e8aaffffffbaf0024000488b45f848891090c9c390554889e548897df8488b'
        '45f88b500889d0c1e00329d05dc3554889e5534883ec18bf10000000e85fffffff4889c3be030000004889dfe895ffffff48895de8488b45e8488b00488b1048'
        '8b45e84889c7ffd290488b5df8c9c3')
    functions = [('_Znwm', 0x400200, 15), ('_ZN6AnimalC1Ei', 0x400210, 36), ('_ZN6Animal5speakEv', 0x400234, 17), ('_ZN3DogC1Ei', 0x400246, 47),
                 ('_ZN3Dog5speakEv', 0x400276, 24), ('main', 0x40028e, 65)]
    return placed_elf([('.text', 6, 0x400200, code), ('.rodata', 2, 0x4002e0, pack('<6Q', 0, 0, 0x400276, 0, 0, 0x400234)), ('.data', 3, 0x400310, bytes(16))],
                      [(name, 0x12, 1, address, size) for name, address, size in functions])


def go_elf():
    """a program with the table of functions that go 1.16 writes, and a text that code reads with its length."""
    code = bytes.fromhex('eb0e' + '90' * 14 + '554889e5e8070000005dc3' + '90' * 5 + '488d05d9000000bb05000000c3')
    names = b'main.main\0strings.Second\0'
    # the places of the names, the units, the files, the lines and the functions in the table.
    table = pack('<IBBBB7Q', 0xfffffffa, 0, 0, 1, 8, 2, 1, 64, 92, 96, 100, 104) + names.ljust(40, b'\0')
    table += pack('<5Q', 0x400210, 40, 0x400220, 64, 0x400240) + pack('<Q4I', 0x400210, 0, 0, 0, 0) + pack('<Q4I', 0x400220, 10, 0, 0, 0) + bytes(56)
    return placed_elf([('.text', 6, 0x400200, code), ('.rodata', 2, 0x400300, b'helloworld'), ('.gopclntab', 2, 0x400310, table)],
                      [('_start', 0x12, 1, 0x400200, 2)])


def texts_elf():
    """a program that reads texts with signs of several scripts, in the encodings that compilers write."""
    code = texts = b''
    for encoding, written in {
        'utf-8': ('gr\u00f6\u00dfe \u2014 \u540d\u524d', 'na\u00efve caf\u00e9 12 \u20ac', 'emoji \U0001f6b2 bike', '\u041f\u0440\u0438\u0432\u0435\u0442 \u043c\u0438\u0440'),
        'utf-16-le': ('gr\u00f6\u00dfe \u2014 \u540d\u524d', '\u65e5\u672c\u8a9e\u30c6\u30ad\u30b9\u30c8', '\u00c4nderungen'),
        'utf-32-le': ('gr\u00f6\u00dfe \u2014 \u540d\u524d', 'price: 5 \u20ac'),
    }.items():
        for text in written:
            # lea rdi, [rip + text]
            code += b'\x48\x8d\x3d' + pack('<i', 0x79 + len(texts) - len(code))
            texts += (text + '\0').encode(encoding)
            texts += bytes(-len(texts) % 4)
    code += b'\xc3'
    return placed_elf([('.text', 6, 0x400200, code), ('.rodata', 2, 0x400280, texts)], [('main', 0x12, 1, 0x400200, len(code))])


def overlay_elf():
    """a program with two overlays at one address. the second one is on top and shorter, so the end of the first one is seen."""
    image = bytearray(0x600)
    for at, data in {
        # xor eax, eax; call 0x500000; ret
        0x200: bytes.fromhex('31c0e8f9fd0f00c3'),
        # lea rdi, [rip + 0x39]; ret
        0x300: bytes.fromhex('488d3d39000000c3'), 0x340: b'covered greeting', 0x3a0: b'text behind the overlay',
        0x400: bytes.fromhex('488d3d39000000c3'), 0x440: b'greeting on top',
    }.items():
        image[at:at + len(data)] = data
    sections = [('.text', 6, 0x400200, 0x200, 0x10, 16), ('.first', 6, 0x500000, 0x300, 0x40, 16), ('.rodata.first', 2, 0x500040, 0x340, 0x80, 16),
                ('.second', 6, 0x500000, 0x400, 0x40, 16), ('.rodata.second', 2, 0x500040, 0x440, 0x40, 16)]
    symbols = [('main', 0x12, 1, 0x400200, 8), ('first', 0x12, 2, 0x500000, 8), ('second', 0x12, 4, 0x500000, 8),
               ('first_text', 0x11, 3, 0x500040, 17), ('second_text', 0x11, 5, 0x500040, 16), ('last_text', 0x11, 3, 0x5000a0, 24)]
    return elf_file(image, 0x400200, [(5, 0, 0x400000, 0x210), (5, 0x300, 0x500000, 0xc0), (5, 0x400, 0x500000, 0x80)], sections, symbols)


def selector_elf():
    """a class of objective-c with one method, and the stub that sends its selector, in the sections of a mac program."""
    send = lambda at, jump: b'\x48\x8b\x35' + pack('<i', 0x400340 - at - 7) + jump + pack('<i', 0x400350 - at - 13)
    code = send(0x400200, b'\xff\x15') + b'\xc3\x90\x90' + bytes.fromhex('b807000000c3')
    words = b'answer:\0i16@0:8\0Oracle\0'
    selector, types, name = 0x400300, 0x400308, 0x400310
    methods = pack('<2I3Q', 24, 1, selector, types, 0x400210)
    return placed_elf([('.text', 6, 0x400200, code), ('0.__DATA.__objc_stubs', 6, 0x400220, send(0x400220, b'\xff\x25')),
                       ('0.__DATA.__objc_methname', 2, 0x400300, words), ('0.__DATA.__objc_selrefs', 3, 0x400340, pack('<2Q', selector, 0)),
                       ('.got', 3, 0x400350, bytes(8)),
                       ('0.__DATA.__objc_const', 3, 0x400360, methods + pack('<4I7Q', 0, 0, 0, 0, 0, name, 0x400360, 0, 0, 0, 0)),
                       ('0.__DATA.__objc_data', 3, 0x4003d0, pack('<10Q', 0, 0, 0, 0, 0x400380, 0, 0, 0, 0, 0))],
                      [('_start', 0x12, 1, 0x400200, 14), ('answer', 0x12, 1, 0x400210, 6)])


def record(kind, body):
    """a record of an object file for dos. its bytes add up to zero."""
    data = pack('<BH', kind, len(body) + 1) + body
    return data + bytes([-sum(data) & 255])


def counted(*names):
    return b''.join(bytes([len(name)]) + name.encode('ascii') for name in names)


def dos_program():
    code = bytes.fromhex('b80200 8ed8 ba0000 e80500 b8004c cd21 b409 cd21 c3').ljust(32, b'\x90')
    image = code + b'Hello from DOS.$'
    head = pack('<2s13H', b'MZ', (32 + len(image)) % 512, 1, 1, 2, 0, 0xffff, 3, 256, 0, 0, 0, 28, 0)
    # the segment of the text is relocated.
    return head + pack('<2H', 1, 0) + image


def windows16_program():
    code = bytes.fromhex('9affff0000 0e e80100 cb b82a00 cb')
    calls = pack('<H2B3H', 1, 3, 1, 1, 1, 91)
    data = b'Hello from Windows 3.\0'
    names = counted('FIXTURE') + pack('<H', 0) + counted('ANSWER') + pack('<H', 1) + b'\0'
    libraries = b'\0' + counted('KERNEL')
    entries = pack('<3BHB', 1, 1, 1, 10, 0)
    text = counted('Hi there') + b'\0' * 15
    # one table with sixteen strings, the first says something.
    resources = pack('<3HI', 4, 0x8006, 1, 0) + pack('<6H', 20, 2, 0x1030, 0x8001, 0, 0) + bytes(3)
    segments = 64
    resource = segments + 16
    resident = resource + len(resources)
    modules = resident + len(names)
    imports = modules + 2
    entry = imports + len(libraries)
    start = 64
    head = pack('<2s2BHHIHHHHHHHHHHHHHHHHIHHHBBHHHH', b'NE', 5, 0, entry, len(entries), 0, 2, 2, 1024, 4096, 0, 1, 0, 2, 2, 1, 0,
                segments, resource, resident, modules, imports, 0, 0, 4, 1, 2, 0, 0, 0, 0, 0x30a)
    table = pack('<8H', 16, len(code), 0x100, len(code), 18, len(data), 1, len(data))
    stub = pack('<2s13H', b'MZ', 64, 1, 0, 4, 0, 0xffff, 0, 0, 0, 0, 0, 64, 0).ljust(60, b'\0') + pack('<I', start)
    file = stub + head + table + resources + names + pack('<H', 1) + libraries + entries
    return (file.ljust(256, b'\0') + code + calls).ljust(288, b'\0') + data.ljust(32, b'\0') + text.ljust(32, b'\0')


def dos_object():
    code = bytes.fromhex('b82a00 c3 e80000 c3')
    segment = lambda size, name, kind: record(0x98, pack('<BH3B', 0x48, size, name, kind, 1))
    return b''.join([
        record(0x80, counted('answer.c')), record(0x96, counted('', '_TEXT', 'CODE', '_DATA', 'DATA')),
        segment(len(code), 2, 3), segment(4, 4, 5), record(0x8c, counted('_print') + b'\0'),
        record(0x90, b'\0\1' + b''.join(counted(name) + pack('<HB', at, 0) for name, at in (('_answer', 0), ('_run', 4)))),
        record(0x90, b'\0\2' + counted('_count') + pack('<HB', 0, 0)),
        record(0xa0, pack('<BH', 1, 0) + code), record(0x9c, bytes([0x84, 5, 0x56, 1])),
        record(0xa0, pack('<BH', 2, 0) + pack('<I', 42)), record(0x8a, b'\0'),
    ])


def flat_program():
    # link, movea.l #count, move.l (a0), unlk, rts
    code = bytes.fromhex('4e560000 207c00000010 2010 4e5e 4e75')
    data = pack('>I', 42)
    end = 64 + len(code) + len(data)
    head = pack('>4s10I', b'bFLT', 4, 64, 64 + len(code), end, end + 4, 4096, end, 1, 1, 0).ljust(64, b'\0')
    return head + code + data + pack('>I', 6)


def lua_code():
    """function answer() return 42 end print(answer()), for lua 5.3."""
    text = lambda value: bytes([len(value) + 1]) + value.encode('ascii')
    listed = lambda items: pack('<I', len(items)) + b''.join(items)
    word = lambda op, a, b=0, c=0: pack('<I', op | a << 6 | c << 14 | b << 23)

    def function(source, lines, vararg, stack, code, constants, upvalues, inner, names):
        return (source + pack('<II3B', *lines, 0, vararg, stack) + listed(code) + listed(constants) + listed(upvalues) + listed(inner)
                + listed([pack('<I', 1)] * len(code)) + listed([]) + listed(names))

    answer = function(b'\0', (1, 1), 0, 2, [word(1, 0), word(38, 0, 2), word(38, 0, 1)], [b'\x13' + pack('<q', 42)], [], [], [])
    main = function(text('@answer.lua'), (0, 0), 1, 2,
                    [word(44, 0), word(8, 0, 256, 0), word(6, 0, 0, 257), word(6, 1, 0, 256), word(36, 1, 1, 0), word(36, 0, 0, 1), word(38, 0, 1)],
                    [b'\4' + text('answer'), b'\4' + text('print')], [b'\1\0'], [answer], [text('_ENV')])
    return b'\x1bLua\x53\0\x19\x93\r\n\x1a\n\4\x08\4\x08\x08' + pack('<qd', 0x5678, 370.5) + b'\1' + main


def python_code():
    """def answer(): return 42, print(answer()), for python 3.8."""
    text = lambda value: b'z' + bytes([len(value)]) + value.encode('ascii')
    several = lambda *items: b')' + bytes([len(items)]) + b''.join(items)

    def function(name, stack, flags, code, constants, names):
        return (b'c' + pack('<6I', 0, 0, 0, 0, stack, flags) + b's' + pack('<I', len(code)) + code + several(*constants) + several(*map(text, names))
                + several() * 3 + text('answer.py') + text(name) + pack('<I', 1) + b's' + pack('<I', 0))

    answer = function('answer', 1, 0x43, bytes.fromhex('6401 5300'), [b'N', b'i' + pack('<I', 42)], [])
    main = function('<module>', 2, 0x40, bytes.fromhex('6400 6401 8400 5a00 6501 6500 8300 8301 0100 6402 5300'),
                    [answer, text('answer'), b'N'], ['answer', 'print'])
    return pack('<H2s3I', 3413, b'\r\n', 0, 0, 0) + main


def dex_file():
    strings = ['Fixture.java', 'I', 'LFixture;', 'Ljava/lang/Object;', 'answer', 'count']
    ids = 112
    types = ids + 4 * len(strings)
    protos = types + 12
    fields = protos + 12
    methods = fields + 8
    classes = methods + 8
    code = classes + 32
    # const/16 v0, 42 and return v0
    body = pack('<4H2I', 1, 0, 0, 0, 0, 3) + bytes.fromhex('13002a000f00')
    place = code + len(body)
    texts, offsets = b'', []
    for value in strings:
        offsets.append(place + len(texts))
        texts += counted(value) + b'\0'
    members = place + len(texts)
    listing = bytes([1, 0, 1, 0, 0, 9, 0, 9]) + leb(code)
    layout = (members + len(listing) + 3) & ~3
    parts = [(0, 1, 0), (1, 6, ids), (2, 3, types), (3, 1, protos), (4, 1, fields), (5, 1, methods), (6, 1, classes), (0x2001, 1, code), (0x2002, 6, place),
             (0x2000, 1, members), (0x1000, 1, layout)]
    data = (pack('<6I', *offsets) + pack('<3I', 1, 2, 3) + pack('<3I', 1, 0, 0) + pack('<2HI', 1, 0, 5) + pack('<2HI', 1, 0, 4) + pack('<8I', 1, 1, 2, 0, 0, 0, members, 0)
            + body + texts + listing).ljust(layout - ids, b'\0')
    data += pack('<I', len(parts)) + b''.join(pack('<2H2I', kind, 0, count, at) for kind, count, at in parts)
    size = ids + len(data)
    rest = pack('<20I', size, ids, 0x12345678, 0, 0, layout, 6, ids, 3, types, 1, protos, 1, fields, 1, methods, 1, classes, size - code, code) + data
    signed = sha1(rest).digest() + rest
    return b'dex\n035\0' + pack('<I', adler32(signed)) + signed


def pe_file(path):
    # one handler range and one rcdata item. it is read, never run.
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
    # ld leaves an empty import directory in the last section. describe one module and two functions there, and one address that
    # moves with the image.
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
    base = unpack_from('<Q', data, header + 24 + 24)[0]
    pack_into('<Q', data, start + 0xb0, base + rva + 0x92)
    pack_into('<IIHH', data, start + 0xc0, rva, 12, 10 << 12 | 0xb0, 0)
    pack_into('<II', data, header + 24 + 112 + 5 * 8, rva + 0xc0, 12)
    flags = unpack_from('<H', data, header + 22)[0]
    pack_into('<H', data, header + 22, flags & ~1)
    return data


# the smallest programs for loaders of firmware, consoles and rare systems. each one starts at its entry, calls a function that
# returns 42 and stops.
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
    return vectors + head + M68K.ljust(32, b'\0')


def sound_file():
    code = bytes.fromhex('3f0600 2ffe 00 e82a 6f')
    return (b'SNES-SPC700 Sound File Data v0.30\x1a\x1a\x1b\x1e').ljust(256, b'\0') + code.ljust(512, b'\0')


def terse_image():
    section = pack('<8s6I2HI', b'.text', len(X86), 96, 16, 96, 0, 0, 0, 0, 0x60000020)
    return (pack('<2s HBBH IIQ 4I', b'VZ', 0x14c, 1, 11, 40, 96, 96, 0xfff00000, 0, 0, 0, 0) + section).ljust(96, b'\0') + X86.ljust(16, b'\0')


WRITTEN = {
    'answer.class': java_class,
    'fixture.nes': nes_file,
    'raw.bin': lambda: bytes(range(256)),
    'random.bin': lambda: b''.join(sha256(bytes([number])).digest() for number in range(32)),
    'constant.wasm': lambda: bytes.fromhex('0061736d010000000105016000017f03020100070801046d61696e00000a0601040041030b'),
    'flow.wasm': flow_module,
    'strings.wasm': strings_module,
    'functions.elf': functions_elf,
    'parts.elf': parts_elf,
    'texts.elf': texts_elf,
    'overlay.elf': overlay_elf,
    'stopped.core': core_dump,
    'dos.exe': dos_program,
    'windows16.exe': windows16_program,
    'dos.obj': dos_object,
    'answer.bflt': flat_program,
    'answer.luac': lua_code,
    'answer.pyc': python_code,
    'answer.dex': dex_file,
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


def generate(directory):
    for name, content in WRITTEN.items():
        (directory / name).write_bytes(content())
    pe_file(directory / 'records-pe64.exe')
