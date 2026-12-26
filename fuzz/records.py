"""programs made of records that say what follows, each kind of record at least once."""
from struct import pack


def java():
    """a class with every constant and attribute, and a method with every instruction."""
    constants, count = b'', 1

    def constant(kind, content, slots=1):
        nonlocal constants, count
        constants += bytes([kind]) + content
        count += slots
        return count - slots
    text = lambda value: constant(1, pack('>H', len(value)) + value)
    name = {value: text(value.encode()) for value in (
        'Answer', 'java/lang/Object', 'field', 'I', 'run', '([Ljava/lang/String;J)V', 'Code', 'ConstantValue', 'SourceFile', 'SourceDebugExtension', 'LineNumberTable', 'LocalVariableTable',
        'LocalVariableTypeTable', 'Module', 'ModulePackages', 'ModuleMainClass', 'Deprecated', 'Known', '<init>', '()V')}
    text(b'\xc0\x80\xed\xa0\x80\xed\xb0\x80\xc3\xbc')
    this, parent, known = (constant(7, pack('>H', name[value])) for value in ('Answer', 'java/lang/Object', 'Known'))
    whole = constant(3, pack('>i', -7))
    constant(4, pack('>f', 1.5))
    constant(5, pack('>q', -(2 ** 40)), 2)
    constant(6, pack('>d', 2.5), 2)
    constant(8, pack('>H', name['run']))
    kinds = constant(12, pack('>HH', name['field'], name['I'])), constant(12, pack('>HH', name['run'], name['([Ljava/lang/String;J)V']))
    field, method, _ = (constant(kind, pack('>HH', this, kinds[kind != 9])) for kind in (9, 10, 11))
    for way in range(1, 10):
        constant(15, bytes([way]) + pack('>H', field if way < 5 else method))
    constant(16, pack('>H', name['()V']))
    for kind in (17, 18):
        constant(kind, pack('>HH', 0, kinds[1]))
    module, package = constant(19, pack('>H', name['Answer'])), constant(20, pack('>H', name['run']))
    half = lambda *values: pack(f'>{len(values)}H', *values)
    attribute = lambda which, content: half(name[which]) + pack('>I', len(content)) + content
    listed = lambda *attributes: half(len(attributes)) + b''.join(attributes)
    code = b''.join(bytes([operation]) + b'\0\1\0\4' for operation in range(202))
    code += bytes(-len(code) % 4) + b'\0\0\0\xaa' + pack('>4i', 8, 0, 1, 4) + pack('>i', 8) + b'\0\0\0\xab' + pack('>4i', 8, 1, 5, 8) + b'\xc4\x15\0\1\xc4\x84\0\1\0\2\xb1'
    inner = listed(attribute('LineNumberTable', half(2, 0, 1, 4, 2)), attribute('LocalVariableTable', half(1, 0, 8, name['field'], name['I'], 1)),
                   attribute('LocalVariableTypeTable', half(1, 0, 8, name['field'], name['I'], 1)))
    body = attribute('Code', half(4, 4) + pack('>I', len(code)) + code + half(2, 0, 8, 8, parent, 0, 8, 12, 0) + inner)
    about = attribute('Module', half(module, 0x8020, name['I'], 2, module, 0x40, name['I'], module, 0x80, 0) + half(2, package, 0, 0, package, 0x1000, 2, module, module)
                      + half(1, package, 0x8000, 1, module) + half(1, this) + half(1, this, 1, known))
    rest = half(0x7fff, this, parent, 1, known) + half(2, 0xffff, name['field'], name['I']) + listed(attribute('ConstantValue', half(whole)), attribute('Deprecated', b''))
    rest += half(0x1a, name['field'], name['I'], 0) + half(2, 0xffff, name['run'], name['([Ljava/lang/String;J)V']) + listed(body) + half(1, name['<init>'], name['()V']) + listed(body)
    rest += listed(attribute('SourceFile', half(name['Answer'])), attribute('SourceDebugExtension', b'SMAP\n'), about, attribute('ModulePackages', half(2, package, package)),
                   attribute('ModuleMainClass', half(this)))
    return pack('>IHHH', 0xcafebabe, 0, 61, count) + constants + rest


def siemens():
    """an object of the c166 with every record and kind of type. the last byte of each is zero, so a changed one is still read."""
    names = lambda *texts: b''.join(bytes([len(text)]) + text for text in texts)
    record = lambda kind, body: bytes([kind]) + pack('<H', len(body) + 1) + body + b'\0'
    classes = [name.encode() for name in 'ICODE FCODE NCODE FCONST HCONST XCONST NCONST SDATA SDATA0 IDATA IDATA0 FDATA HDATA XDATA NDATA BIT BDATA EBDATA'.split()]
    stamp = pack('<BI', 0, 0x5f000000)
    out = [record(0x70, b'\xff\x0aC166 V7.50'), record(0x80, names(b'fixture')), record(0x82, names(b'library')), record(0xe7, b'\x0c'), record(0x96, names(b'', *classes))]
    for number in range(len(classes)):
        out.append(record(0xb0, pack('<BBBBHHBBB', number << 6 & 0xc0 | number, 0, 0xc0, 0, number * 16, 16, number + 2, number + 2, 1)))
    out += [record(0xc5, pack('<BBBBHIBBB', 0xa0, 0, 0xc1, 0, 0, 0x20000, 2, 2, 1)), record(0xb1, b'\1\xff\1\xff\2')]
    parts = pack('<HHHBB', 0x42, 0, 0, 0, 0) + names(b'first') + pack('<HHHBB', 0x80, 4, 0, 1, 3) + names(b'next')
    kinds = [b'\x20' + pack('<H', 2) + parts, b'\x21\4\0\0\0\x4a\0', b'\x22' + pack('<BBHI', 1, 0, 0x44, 4), b'\x22' + pack('<BBHI', 1, 0, 0x81, 0xffffffff), b'\x23' + pack('<BHH', 1, 0x44, 0x80),
             b'\x23' + pack('<BHH', 0, 0x4a, 0x4a), b'\x24' + pack('<BIH', 0, 8, 0x80) + names(b'tag'), b'\x24' + pack('<BIH', 1, 8, 0x86) + names(b'self'), b'\x25' + pack('<HBB', 0x44, 3, 5)]
    out += [record(0xf0, kind) for kind in kinds]
    symbols = b''.join(names(b'symbol%d' % rep) + pack('<HB', rep * 4, rep << 4 | rep) + (b'\x80\x86' if rep % 2 else b'\x44') for rep in range(8))
    out += [record(kind, pack('<I', 0xc00000) + symbols) for kind in (0xb3, 0xb5, 0xe6)]
    out += [record(0xb6, frame + symbols) for frame in (b'\2\1', b'\0' + bytes(4), b'\1\1')]
    out += [record(0xb7, where + names(b'block') + pack('<HHB', 0x10, 8, 0x80) + b'\0\0\x80\x84') for where in (b'\1\1', b'\0\0\xc0\0')] + [record(0x7c, b'\0')]
    out += [record(0x88, b'\0' + bytes([sort]) + b'\0answer.c') for sort in (0x4b, 1)]
    out += [record(0x94, where + pack('<4H', 1, 0, 2, 4)) for where in (b'\1\1', b'\0\0\xc0\0')]
    out += [record(kind, pack('<BHB', 0xc0, 8 * number, 0) + bytes(range(32))) for number, kind in enumerate((0xb9, 0xe9))]
    out += [record(0xb8, where + b'\0\0' + bytes(range(16))) for where in (b'\1', b'\x80\1')]
    out += [record(0x70, b''.join(bytes([sort]) + stamp + names(b'answer.c') for sort in (0, 1, 2, 3)) + b'\xff' + names(b'C166 answer.c')), record(0x70, b'\4' + stamp + names(b'answer.obj'))]
    out += [record(kind, bytes(11) + names(b'one', b'two') + bytes(8)) for kind in (0x60, 0x61, 0x62, 0x63, 0xe3, 0xe5, 0x72)]
    out += [record(0x64, pack('<HBB', 2, 0, 0) + bytes(range(32))), record(0x8a, b'\0')]
    return b''.join(out)


def linear():
    """an os/2 program with pages of every kind, entries of every kind and a fixup for each source and target."""
    packed = bytes([2 << 2]) + b'ab' + b'\0\x10\xc3' + pack('<H', 1 | 1 << 2 | 1 << 4 | 2 << 7) + b'c' + pack('<H', 2 | 1 << 2 | 3 << 4)
    packed += pack('<I', 3 | 2 << 2 | 9 << 6 | 4 << 12)[:3] + b'de' + b'\0\0'
    contents = [bytes(range(256)) * 2, pack('<HH', 100, 3) + b'\x90\x90\xc3' + pack('<HH', 1, 2) + b'ab', b'', b'', b'', packed, pack('<I', 0xfff << 20 | 8) * 128]
    fixups = b''
    for source in (0, 2, 3, 5, 6, 7, 8):
        for target in (0, 1, 2, 3):
            for wide in (0, 0x10, 0x40, 0x24, 0x04, 0x80):
                if wide == 0x80 and target != 1:
                    continue
                value = b'' if target == 3 or (target == 0 and source == 2) else b'\1' if wide == 0x80 else pack('<I' if wide == 0x10 else '<H', 1)
                more = b'' if not wide & 4 else pack('<I' if wide & 0x20 else '<H', 4)
                fixups += bytes([source, target | wide]) + pack('<H', source * 32 + target * 8) + (b'\1\0' if wide == 0x40 else b'\1') + value + more
        fixups += bytes([source | 0x20, 0, 3, 1]) + (b'' if source == 2 else b'\4\0') + pack('<3h', 0, -2, 510)
    chained = b'\7\x08' + pack('<HBH', 16, 1, 0)
    records = [fixups, b'', b'', b'', b'', b'', chained]
    starts = [sum(map(len, records[:at])) for at in range(len(records) + 1)]
    names = lambda *texts: b''.join(bytes([len(text)]) + text + tail for text, tail in texts)
    entries = b'\2\1' + pack('<H', 1) + pack('<BH', 1, 0) + pack('<BH', 3, 8) + b'\1\0' + b'\1\2' + pack('<HBHH', 1, 1, 0, 0) + b'\1\3' + pack('<HBI', 1, 1, 16)
    entries += b'\2\4' + pack('<H', 0) + pack('<BHI', 0, 1, 1) + pack('<BHI', 1, 1, 7) + b'\0'
    blocks = {'objects': pack('<6I', 0xc00, 0x10000, 0x2047, 1, 6, 0) + pack('<6I', 0x200, 0x20000, 0x2043, 7, 1, 0), 'pages': b'', 'resident': names((b'FIXTURE', b'\0\0'), (b'answer', b'\1\0')) + b'\0',
              'entries': entries, 'starts': pack('<8I', *starts), 'records': b''.join(records), 'modules': names((b'DOSCALLS', b''), (b'OTHER', b'')), 'names': b'\0' + names((b'DosExit', b'')),
              'others': names((b'a fixture', b'\0\0'), (b'later', b'\3\0')) + b'\0'}
    blocks['pages'] = b''.join(pack('<IHH', sum(map(len, contents[:at])), len(content), at if at < 6 else 0) for at, content in enumerate(contents))
    places, at = {}, 0xc4
    for label, content in blocks.items():
        places[label] = at
        at += len(content)
    data = -(-at // 16) * 16
    head = b'LX\0\0' + pack('<IHH', 0, 2, 1) + pack('<30I', 0, 0x200, 7, 1, 0, 2, 0x200, 0x200, 0, len(blocks['starts'] + blocks['records']), 0, 0x100, 0, places['objects'], 2, places['pages'], 0, 0, 0,
                                                     places['resident'], places['entries'], 0, 0, places['starts'], places['records'], places['modules'], 2, places['names'], 0, data)
    head += pack('<11I', 0, places['others'], len(blocks['others']), 0, 2, 0, 0, 0, 0, 0, 0x1000)
    return (head.ljust(0xc4, b'\0') + b''.join(blocks.values())).ljust(data, b'\0') + b''.join(contents)


def python(magic, major, minor):
    """a compiled module with a value of every kind, a function in it and references to both."""
    version, number = (major, minor), lambda value: pack('<I', value)
    counted = lambda kind, value: kind + number(len(value)) + value
    listed = lambda kind, *values: kind + number(len(values)) + b''.join(values)
    text = (lambda value: b'\xda' + bytes([len(value)]) + value) if version > (3, 3) else (lambda value: counted(b't' if major > 1 else b's', value))
    digits = lambda sign, *values: b'l' + pack(f'<i{len(values)}H', sign * len(values), *values)
    values = [b'N', b'T', b'F', b'.', b'S', b'i' + pack('<i', -5), b'I' + pack('<q', -2 ** 40), digits(1, 1, 2, 3), digits(-1, 0x7fff), digits(1), b'f\x031.5', b'g' + pack('<d', 2.5), b'x\x011\x012',
              b'y' + pack('<dd', 1, 2), counted(b's', b'\0raw'), counted(b'u', 'n\u00e4me'.encode()), listed(b'(', b'N', b'T'), listed(b'[', b'i' + number(1)), b'{' + b'i' + number(1) + b'N' + b'0',
              listed(b'<', b'T'), listed(b'>', b'F')]
    if major == 2:
        values += [counted(b't', b'once'), b'R' + number(0)]
    if version > (3, 3):
        values += [counted(b'a', b'plain'), counted(b'A', b'kept'), b'z\5short', b'Z\5again', b')\2NT', b'\xe9\1r' + number(0), b'r' + number(1)]
    if version >= (3, 14):
        values.append(b':i' + number(1) + b'NN')

    def code(name, constants):
        small = major == 1 and minor >= 3 or version < (2, 3) and major == 2
        count = lambda value: pack('<H', value) if small else number(value)
        head = b'' if version < (1, 3) else count(1)
        head += number(1) * (version >= (3, 8)) + number(1) * (major == 3)
        head += count(2) if (1, 3) <= version < (3, 11) else b''
        head += count(4) if version >= (1, 5) else b''
        head += count(0x43) if version >= (1, 3) else b''
        names = listed(b'(', text(b'print'), text(b'value'))
        parts = [counted(b's', bytes(range(0, 180, 3)) + b'S\0'), listed(b'(', *constants), names]
        if version >= (3, 11):
            parts += [listed(b'(', *map(text, (b'a', b'b', b'c', b'd'))), counted(b's', b'\x20\x40\x80\x60')]
        elif version >= (1, 3):
            parts.append(names)
            parts += [listed(b'(', text(b'free')), listed(b'(', text(b'cell'))] if version >= (2, 1) else []
        parts += [text(b'answer.py'), text(name)] + [text(b'module.' + name)] * (version >= (3, 11))
        parts.append(b'' if version < (1, 5) else count(1) + counted(b's', b'\2\1\4\1'))
        parts += [counted(b's', b'\x81\2\3\0')] * (version >= (3, 11))
        return (b'\xe3' if version > (3, 3) else b'c') + head + b''.join(parts)
    head = pack('<I', magic) + bytes(4 if version < (3, 3) else 8 if version < (3, 7) else 12)
    return head + code(b'<module>', [*values, code(b'run', values[:6])])


PYTHONS = {(1, 0): 0x999902, (1, 4): 0x0a0d4e95, (1, 5): 0x0a0d4e99, (2, 1): 0x0a0deb2a, (2, 7): 0x0a0df303, (3, 3): 0x0a0d0c9e, (3, 7): 0x0a0d0d42, (3, 8): 0x0a0d0d55, (3, 11): 0x0a0d0da7, (3, 14): 0x0a0d0e2b}


def generate():
    return {'whole.class': java(), 'siemens.obj': siemens(), 'linear.exe': linear(), **{f'{major}-{minor}.pyc': python(magic, major, minor) for (major, minor), magic in PYTHONS.items()}}
