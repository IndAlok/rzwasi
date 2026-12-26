"""what the hash, cipher, parser, demangler and file plug-ins are asked in both engines, and what the standards say about it."""
from collections import namedtuple
import gzip
import hashlib
import io
import json
import re
import zipfile
import zlib

Case = namedtuple('Case', 'family name about command')

# the whole sample, one byte, a part that starts and ends between two blocks, and more than the file has. a block never gets empty,
# so `@! 0` is one byte too.
RANGES = {'of the file': '@! 1024 @ 0', 'of one byte': '@! 1 @ 5', 'of nothing': '@! 0 @ 5', 'across blocks': '@! 307 @ 250',
          'behind the end': '@! 512 @ 900'}


def digests(data):
    """checksums that python knows as well, by the name of the plug-in."""
    known = {name: hashlib.new(name.replace('sha3-', 'sha3_'), data).hexdigest() for name in
             ('md5', 'sha1', 'sha256', 'sha384', 'sha512', 'sha3-224', 'sha3-256', 'sha3-384', 'sha3-512', 'blake2b', 'blake2s')}
    return known | dict(crc32=f'{zlib.crc32(data):08x}', adler32=f'{zlib.adler32(data):08x}')


def key_size(key):
    return len(key[2:]) if key.startswith('s:') else len(key) // 2


def text(words):
    return words.encode().hex()


# name, key, start value, plain bytes, encrypted bytes. the last are those of the standard, none where it has no example of this form.
CIPHERS = [
    # fips 197, appendix c
    ('aes-ecb', '000102030405060708090a0b0c0d0e0f', '', '00112233445566778899aabbccddeeff', '69c4e0d86a7b0430d8cdb78070b4c55a'),
    ('aes-ecb', '000102030405060708090a0b0c0d0e0f1011121314151617', '', '00112233445566778899aabbccddeeff', 'dda97ca4864cdfe06eaf70a0ec0d7191'),
    ('aes-ecb', '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f', '', '00112233445566778899aabbccddeeff',
     '8ea2b7ca516745bfeafc49904b496089'),
    # nist sp 800-38a, f.2.1
    ('aes-cbc', '2b7e151628aed2a6abf7158809cf4f3c', '000102030405060708090a0b0c0d0e0f',
     '6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51', '7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2'),
    ('des-ecb', '133457799bbcdff1', '', '0123456789abcdef', '85e813540f0ab405'),
    ('blowfish', '0123456789abcdef', '', '1111111111111111', '61f9c3802281b096'),
    # the examples of rfc 2268 use fewer bits of the key than the plug-in.
    ('rc2', '88bca90e90875a7f0f79c384627bafb2', '', '0000000000000000', None),
    ('rc4', text('Key'), '', text('Plaintext'), 'bbf316e8d940af0ad3'),
    ('rc6', '00' * 16, '', '00' * 16, '8fc3a53656b1f778c129df4e9848a41e'),
    # the first key of the submission to nist, which nessie writes with its bytes the other way around. libgcrypt says the same
    ('serpent-ecb', '80' + '00' * 15, '', '00' * 16, '264e5481eff42a4606abda06c0bfda3d'),
    # gb/t 32907, a.1
    ('sm4-ecb', '0123456789abcdeffedcba9876543210', '', '0123456789abcdeffedcba9876543210', '681edf34d206965e86b3e94f536e4246'),
    ('cps2', '0123456789abcdef', '', '00112233445566778899aabbccddeeff', None),
    ('xor', '0ff0', '', '00112233445566', '0fe12dc34ba569'),
    ('rol', '01', '', '8001ff40', '0102ff80'),
    ('ror', '01', '', '8001ff40', '4080ff20'),
    ('rot', 's:13', '', text('Hello'), text('Uryyb')),
    # rfc 4648, 10
    ('base16', '00', '', text('foobar'), text('666f6f626172')),
    ('base32', '00', '', text('foobar'), text('MZXW6YTBOI======')),
    ('base64', '00', '', text('foobar'), text('Zm9vYmFy')),
    ('base36', '00', '', text('123456'), None),
    ('base85', '00', '', text('foobar!!'), None),
    ('base91', '00', '', text('foobar'), None),
    ('punycode', '00', '', text('bücher'), text('bcher-kva')),
]

NAMES = {
    'c++': ['_ZN3foo3barEv', '_ZNSt6vectorIiSaIiEE9push_backEOi', '_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE4sizeEv',
            '_ZN5ShapeC2ERKS_', '_ZN5ShapeD0Ev', '_ZTV5Shape', '_ZTI5Shape', '_ZTS5Shape', '_ZThn16_N7Drawing4areaEv', '_ZGVZ4mainE5cache',
            '_ZplRK5PointS1_', '_ZN5PointcvdEv', '_Z3sumIJiifEEDaDpT_', '_ZZ4mainENKUlvE_clEv', '_ZN12_GLOBAL__N_16hiddenEv',
            '_Z4loopIXadL_Z4stepiEEEvv', '_Z1fPFivEPA10_iRKcz', '_ZNO3Box4takeEv', '_ZdlPvm', '_Znwm', '__ZN3foo3barEv',
            '_ZN3foo3barEv.part.0', '_ZN3foo3barEv@@V1.2', '_Z3addDv4_fS_', '_ZN3fooB5cxx113barEv', '_ZNSsC1Ev', 'main'],
    'rust': ['_ZN4core3fmt9Formatter9write_str17h0123456789abcdefE', '_ZN71_$LT$alloc..vec..Vec$LT$T$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h8c5a1f0e2d3b4a69E',
             '_ZN3std2rt10lang_start28_$u7b$$u7b$closure$u7d$$u7d$17h00112233445566ffE', '_RNvC6_123foo3bar', '_RNvCs1234_7mycrate4main',
             '_RNvMs_C7mycrateNtB4_5Point3new', '_RINvNtC4core3mem4swapjEC7mycrate', '_RNCNvC7mycrate4main0B3_',
             '_RNvXs_C7mycrateNtB4_5PointNtNtC4core3fmt7Display3fmt', '_RNvC7mycrateu8gdel_5qa', '__RNvC6_123foo3bar'],
    'swift': ['$s4main3fooyyF', '$s4main5PointV1xSivg', '$s4main5PointV1x1yACSi_SitcfC', '$s4main5ShapeC4areaSdyF', '$s4main5ShapeCMa',
              '$s4main5ShapeCfD', '$sSS5countSivg', '$s4main4swapyyxz_xztlF', '_$s4main3fooyyF', '_TFC4main5Shape4areafT_Sd',
              '_T04main3fooyyF', '_TtC4main5Shape', '_TMaC4main5Shape', '_TWVC4main5Shape', '_TF4main3addFTSi1bSi_Si', '_TtGSaSi_'],
    'dlang': ['_D3std5stdio8writelnFZv', '_D4test3fooFiZi', '_D4test3Foo3barMFAyaZv', '_D4test3Foo6__ctorMFiZC4test3Foo', '_D4test1xi',
              '_D4test__T3addTiTiZQjFNaNbNiNfiiZi', '_D4test3Foo6__vtblZ', '_D4test3Foo7__ClassZ', '_D4test12__ModuleInfoZ',
              '_D4test3funFNaNbNiNeKxAaJiZPv', '_D4test3mapFHAyaiZv', '_D4test8callbackFDFiZvZv', '_Dmain'],
    'java': ['Fake([BCDFIJSZ)Ltest/class/name;', 'Ljava/lang/String;', '[[I', '[Ljava/lang/Object;', 'main([Ljava/lang/String;)V',
             'java/util/Map.put(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;', '<init>()V', '<clinit>()V', 'count:J',
             'Lcom/example/Outer$Inner;->run()V', 'Lkotlin/jvm/functions/Function1;', '([[[DZ)[B'],
    'msvc': ['?foo@@YAHXZ', '?bar@Foo@@QEAAXH@Z', '??0Foo@@QEAA@XZ', '??1Foo@@UEAA@XZ', '??_7Foo@@6B@', '??_GFoo@@UEAAPEAXI@Z',
             '??4Foo@@QEAAAEAV0@AEBV0@@Z', '??HPoint@@QEBA?AV0@AEBV0@@Z', '?count@Foo@@2HA', '?get@?$Box@H@@QEBAHXZ',
             '??$max@N@std@@YAAEBNAEBN0@Z', '?name@ns@@3PEBDEB', '??_C@_05CJBACGMB@hello?$AA@', '??_R0?AVFoo@@@8', '??2@YAPEAX_K@Z',
             '?run@@YGXP6AHH@Z@Z', '.?AVFoo@@', '.?AUPoint@geo@@', '?f@@YAXPAPAY09D@Z', '?pick@@YA?AW4Color@@W41@@Z', '_foo@8', '@fast@8'],
    'objc': ['-[NSString length]', '+[NSObject alloc]', '_OBJC_CLASS_$_NSObject', '_OBJC_METACLASS_$_Shape', '_OBJC_IVAR_$_Shape._area',
             '_i_NSString__initWithFormat_arguments_', '_c_NSObject__alloc', '__OBJC_$_INSTANCE_METHODS_Shape', '-[Shape(Extra) drawIn:at:]',
             '_i_Shape_Extra_drawIn_at_', '_objc_msgSend'],
    'pascal': ['EXAMPLE$_$SUMOFSQUARES$LONGINT$$LONGINT', 'SYSTEM_$$_WRITELN', 'P$PROGRAM_$$_ADD$LONGINT$LONGINT$$LONGINT',
               'UNIT1$_$TFORM1_$__$$_CREATE$TCOMPONENT$$TFORM1', 'VMT_$SYSTEM_$$_TOBJECT', 'SYSUTILS_$$_INTTOSTR$INT64$$ANSISTRING',
               'U_$P$PROGRAM_$$_COUNT', 'FPC_INITIALIZEUNITS', 'MATH$_$TSTACK_$__$$_PUSH$SMALLINT'],
}
PLAIN = ['zzz', '_', '_Z', '_R', '_D', '$s', '_T', '?', '??', 'größe', '日本語']


def broken(name):
    """a name that ends too early, has a wrong length or goes on behind its end."""
    return [name[:len(name) // 2], name[:-1], name + 'Zz9', name[:3] + '99999999' + name[3:]]


def long(language):
    """names of some thousand letters, most of them nested."""
    many = 700
    return {
        'c++': ['_Z1f' + 'P' * many + 'i', '_ZN' + '3abc' * many + 'Ev', '_Z1fI' + 'St6vectorI' * 100 + 'i' + 'E' * 100 + 'EvT_', '_Z' + '9' * many],
        'rust': ['_ZN' + '3abc' * many + '17h0123456789abcdefE', '_RNvC' + str(4 * many) + 'abcd' * many + '3bar', '_RINvC1a1b' + 'S' * 200 + 'jE'],
        'swift': ['$s4main' + str(4 * many) + 'abcd' * many + 'yyF', '_TtGSa' * 100 + 'Si' + '_' * 100],
        'dlang': ['_D' + '3abc' * many + 'FZv', '_D1fF' + 'P' * many + 'iZv'],
        'java': ['f(' + '[' * many + 'I)V', 'L' + 'abc/' * many + 'Name;'],
        'msvc': ['?f@' + 'abc@' * many + '@YAHXZ', '?f@@YAX' + 'PEA' * many + 'H@Z', '?g@' + '?$Box@V' * 60 + 'A@@' + '@@' * 60 + '@YAXXZ'],
        'objc': ['-[' + 'Name' * many + ' length]', '_i_' + 'Name_' * many],
        'pascal': ['UNIT$_$' + 'NAME' * many + '$LONGINT$$LONGINT', 'UNIT$_$F' + '$LONGINT' * many],
    }[language]


def names():
    for language, known in NAMES.items():
        others = [name for own in NAMES if own != language for name in NAMES[own][:3]]
        for about, group in (('known names', known), ('names of other languages', others + PLAIN), ('long names', long(language)),
                             ('broken names', [part for name in known for part in broken(name)])):
            for name in dict.fromkeys(group):
                yield Case('demangler', language, about, f'iD {language} "{name}"')


def hashes(algorithms):
    for name in algorithms:
        yield from (Case('hash', name, about, f'ph {name} {span}') for about, span in RANGES.items())


def ciphers():
    """encrypt a block, look at it and at what is behind it, and take it back. an encoded text is longer than its bytes."""
    yield Case('crypto', 'aes-ecb', 'with a key of 16 bytes', 'e io.cache=true')
    for name, key, start, plain, secret in CIPHERS:
        about = f'with a key of {key_size(key)} bytes'
        size, end = len(plain) // 2, len(secret or plain) // 2
        for command in (f'wx {plain}', f'woE {name} {key} {start} @! {size}', f'p8 {end}', 'p8 64', f'woD {name} {key} {start} @! {end}', 'p8 64',
                        f'woE {name} 01020304050607080900 @! 24', 'p8 64'):
            yield Case('crypto', name, about, command + ' @ 0')
    yield Case('crypto', 'punycode', 'with a key of 1 bytes', 'e io.cache=false')


def stated():
    """what python and the standards say, by command."""
    for name, key, start, plain, secret in CIPHERS:
        size = len(plain) // 2
        if secret:
            write = [f'wx {plain} @ 0', f'woE {name} {key} {start} @! {size} @ 0', f'p8 {len(secret) // 2} @ 0']
            about = f'with a key of {key_size(key)} bytes'
            yield f'{name} {about}', write, secret
            # these two only turn in one direction, each takes back what the other did.
            undo = {'rol': 'woE ror', 'ror': 'woE rol'}.get(name, 'woD ' + name)
            yield f'{name} back, {about}', [f'{undo} {key} {start} @! {len(secret) // 2} @ 0', f'p8 {size} @ 0'], plain


def parsers(readers, catalog):
    """random bytes as pseudo code, with every width and byte order of the architecture that a parser belongs to."""
    for reader in readers:
        arch = reader.split('.')[0]
        for bits, order in ((bits, order) for bits in catalog[arch]['bits'] for order in ('little', 'big')):
            chosen = f"e asm.arch={arch}; e asm.parser={reader}; e asm.bits={bits}; e cfg.bigendian={'true' if order == 'big' else 'false'}"
            for command in (f'{chosen}; e asm.pseudo=true', 'pd 240 @! 1024 @ 0', 'pdj 240 @! 1024 @ 0', 'e asm.pseudo=false'):
                yield Case('parser', reader, f'{bits} {order}', command)


# these start an assembler of the computer.
OUTSIDE = ('arm.as', 'ppc.as', 'x86.as', 'x86.nasm')


def assemblers(catalog):
    """each assembler with every width and byte order: about it, how it is chosen."""
    for name, about in catalog.items():
        if 'a' in about['features'] and name not in OUTSIDE:
            for bits, order in ((bits, order) for bits in about['bits'] for order in ('little', 'big')):
                yield name, f'{bits} {order}', (f"e asm.arch={name.split('.')[0]}; e asm.assembler={name}; e asm.bits={bits}; "
                                                f"e cfg.bigendian={'true' if order == 'big' else 'false'}")


def assembled(name, about, chosen, listing):
    """the instructions of a listing, each given to the assembler."""
    lines = [line for line in dict.fromkeys(listing.split('\n')) if line and not re.search(r'[^ -~]|["\\]|invalid', line)]
    return [Case('assembler', name, about, command) for command in (chosen, *(f'pa "{line}"' for line in lines[:60]))] if lines else []


# the first functions of a program as pseudo code, with their variables.
PSEUDO = ('aa', 'e asm.pseudo=true', 'pd 300', 'pdj 100')


# the bytes inside of each written file.
INSIDE = bytes(range(16)) + b'hello from a file'


def records(data, lead, first, kind):
    """lines of 16 bytes with their count, address and checksum, as intel and motorola write them."""
    for at in range(0, len(data), 16):
        line = data[at:at + 16]
        yield kind(first + at, line, lead)


def intel(at, line, lead):
    row = bytes([len(line), *at.to_bytes(2, 'big'), 0]) + line
    return f'{lead}{row.hex()}{-sum(row) & 255:02x}'.upper()


def motorola(at, line, lead):
    row = bytes([len(line) + 3, *at.to_bytes(2, 'big')]) + line
    return f'{lead}{row.hex()}{~sum(row) & 255:02x}'.upper()


def packed(names):
    """an archive that is the same in every run."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as archive:
        for name, data in names.items():
            archive.writestr(zipfile.ZipInfo(name, (2020, 1, 1, 0, 0, 0)), data, zipfile.ZIP_DEFLATED)
    return out.getvalue()


def library(names):
    head = lambda name, data: f'{name + "/":16}{0:<12}{0:<6}{0:<6}{644:<8}{len(data):<10}`\n'.encode()
    return b'!<arch>\n' + b''.join(head(name, data) + data + b'\n' * (len(data) % 2) for name, data in names.items())


def files():
    """what the file plug-ins read, by name. some are broken."""
    two = {'one.bin': INSIDE, 'two.bin': INSIDE[::-1]}
    return {
        'plain.bin': INSIDE,
        'intel.hex': '\n'.join([*records(INSIDE, ':', 0x100, intel), ':00000001FF', '']).encode(),
        'motorola.srec': '\n'.join(['S0030000FC', *records(INSIDE, 'S1', 0x100, motorola), 'S9030000FC', '']).encode(),
        'ti.txt': ('@0100\n' + '\n'.join(INSIDE[at:at + 16].hex(' ').upper() for at in range(0, len(INSIDE), 16)) + '\nq\n').encode(),
        'packed.gz': gzip.compress(INSIDE, mtime=0),
        'two.zip': packed(two),
        'two.a': library(two),
        'broken.hex': b':10010000zz\n', 'broken.zip': packed(two)[:40], 'broken.gz': gzip.compress(INSIDE, mtime=0)[:20], 'broken.a': b'!<arch>\nshort',
    }


# name of the plug-in and what it opens.
SOURCES = [
    ('malloc', 'malloc://32'), ('malloc', 'hex://90c3'), ('malloc', 'hex://9'), ('null', 'null://64'), ('sparse', 'sparse://64'),
    ('default', 'file://plain.bin'), ('default', 'missing.bin'),
    ('ihex', 'ihex://intel.hex'), ('ihex', 'ihex://broken.hex'), ('srec', 'srec://motorola.srec'), ('srec', 'srec://broken.hex'),
    ('titxt', 'titxt://ti.txt'), ('titxt', 'titxt://broken.hex'), ('gzip', 'gzip://packed.gz'), ('gzip', 'gzip://broken.gz'),
    ('zip', 'zip://two.zip'), ('zip', 'zip://two.zip//two.bin'), ('zip', 'zip://two.zip//three.bin'), ('zip', 'zipall://two.zip'),
    ('zip', 'apk://two.zip//one.bin'), ('zip', 'zip://broken.zip'), ('ar', 'ar://two.a//one.bin'), ('ar', 'ar://two.a//three.bin'),
    ('ar', 'lib://two.a'), ('ar', 'ar://broken.a//one.bin'), ('vfile', 'vfile://7/none'),
]

# what a browser has not got.
NETWORK = 'It needs a connection to another program or computer, which the engine in a browser does not have'
PROCESS = 'It reads the memory of a process, which a browser does not show'
REFUSED = {
    'http://127.0.0.1:9/x': NETWORK, 'tcp://127.0.0.1:9': NETWORK, 'gdb://127.0.0.1:9': NETWORK, 'qnx://127.0.0.1:9': NETWORK,
    'winkd://127.0.0.1:9': NETWORK, 'bochs://none#none': PROCESS, 'winedbg://none': PROCESS, 'self://': PROCESS, 'shm://1': PROCESS,
    'mach://1': PROCESS,
}


# code of the processors that only a linked plug-in has: numbers of every size, jumps, ends.
CODE = {
    'mc7': '1001700b00036500fff800040500650010026501',
    'zpu': '1521505270717385',
    'jaguar-gpu': '9802567812347fe3fc24d7e0',
    'kvx': '009e00e00c0204b8158d040041010088400009710800009800f0037f0000d00f42000df54c000f27fdffff170c0204b80c020438842004810400053e0000d00f',
}
# an organization block of a step 7 controller, the example of rz-libmc7.
BLOCK = bytes.fromhex('''
    70700101010800010000008e00000000034a1228373002e16c8c2c71001c000600140024c10049300000d080c10049b10000f080c2005400c3006c00
    4c0053823003000d4b806500010000140000000205020502050205020502050505050505050e05200100220000000000000000000000000000000000
    0000000000000000000010004de50000000000000000
''')

DEVICE = """<?xml version="1.0" encoding="utf-8"?>
<device schemaVersion="1.3">
  <name>EXAMPLE</name>
  <size>32</size>
  <peripherals>
    <peripheral>
      <name>GPIOA</name>
      <baseAddress>0x80000000</baseAddress>
      <addressBlock><offset>0</offset><size>0x400</size></addressBlock>
      <registers>
        <register><name>MODER</name><description>Port
            mode &amp; direction</description><addressOffset>0x0</addressOffset>
          <fields><field><name>MODE0</name><bitOffset>0</bitOffset></field></fields></register>
        <register><name>IN_%s</name><dim>2</dim><dimIncrement>2</dimIncrement><dimIndex>L,H</dimIndex><addressOffset>0x10</addressOffset><size>0x10</size></register>
        <register><name>ALT</name><displayName>ALT_1</displayName><description>Second view</description><addressOffset>#0</addressOffset></register>
      </registers>
    </peripheral>
    <peripheral derivedFrom="GPIOA"><name>GPIOB</name><baseAddress>0x80000400</baseAddress></peripheral>
    <peripheral>
      <name>DMA</name>
      <baseAddress>0xFFFF000000000000</baseAddress>
      <registers>
        <cluster><name>CH[%s]</name><dim>3</dim><dimIncrement>0x20</dimIncrement><addressOffset>1k</addressOffset>
          <register><name>CTRL</name><addressOffset>0</addressOffset><size>8</size></register>
          <register derivedFrom="GPIOA.MODER"><name>COPY</name><addressOffset>8</addressOffset></register>
        </cluster>
      </registers>
    </peripheral>
  </peripherals>
</device>
"""


def devices():
    """register descriptions by name, most of them wrong in one way."""
    head, tail = '<device><peripherals><peripheral><name>P</name><baseAddress>0</baseAddress><registers>', '</registers></peripheral></peripherals></device>'
    register = lambda name, more='': f'<register{more}><name>{name}</name><addressOffset>4</addressOffset></register>'
    return {name: text.encode() for name, text in {
        'device.svd': DEVICE,
        'short.svd': DEVICE[:900],
        'words.svd': 'no description',
        'page.svd': '<html><body>registers</body></html>',
        'number.svd': head + '<register><name>A</name><addressOffset>4 bytes</addressOffset></register>' + tail,
        'nowhere.svd': head + '<register><name>A</name></register>' + tail,
        'unnamed.svd': head + '<register><addressOffset>4</addressOffset></register>' + tail,
        'circle.svd': head + register('A', ' derivedFrom="B"') + register('B', ' derivedFrom="A"') + tail,
        'missing.svd': head + register('A', ' derivedFrom="Q.B"') + tail,
        'nested.svd': head + '<cluster derivedFrom="P"><name>C</name><addressOffset>0</addressOffset></cluster>' + tail,
        'many.svd': head + '<register><name>A%s</name><dim>2000000</dim><dimIncrement>4</dimIncrement><addressOffset>4</addressOffset></register>' + tail,
        'twice.svd': head + register('A') + '<register><name>A</name><addressOffset>8</addressOffset></register>' + tail,
    }.items()}


# what each module of yara says about a file.
VALUES = {
    'pe': ['pe.machine', 'pe.timestamp', 'pe.entry_point', 'pe.number_of_sections', 'pe.sections[0].name', 'pe.sections[1].raw_data_size', 'pe.number_of_imports',
           'pe.number_of_imported_functions', 'pe.number_of_exports', 'pe.number_of_resources', 'pe.number_of_signatures', 'pe.imphash()', 'pe.calculate_checksum()',
           'pe.rich_signature.length', 'pe.rich_signature.clear_data', 'pe.overlay.size', 'pe.pdb_path', 'pe.version_info["ProductName"]', 'pe.is_dll()'],
    'elf': ['elf.type', 'elf.machine', 'elf.entry_point', 'elf.number_of_sections', 'elf.sections[1].name', 'elf.number_of_segments', 'elf.segments[1].virtual_address',
            'elf.symtab_entries', 'elf.dynsym_entries', 'elf.symtab[2].name', 'elf.dynamic_section_entries', 'elf.telfhash()', 'elf.import_md5()'],
    'macho': ['macho.cputype', 'macho.filetype', 'macho.ncmds', 'macho.entry_point', 'macho.number_of_segments', 'macho.segments[1].segname', 'macho.segments[1].nsects'],
    'dex': ['dex.header.checksum', 'dex.header.signature', 'dex.header.string_ids_size', 'dex.string_ids[1].value', 'dex.number_of_fields', 'dex.number_of_methods', 'dex.method[0].name'],
    'dotnet': ['dotnet.is_dotnet', 'dotnet.version', 'dotnet.number_of_streams', 'dotnet.number_of_classes'],
    'hash': [f'hash.{name}(0, filesize)' for name in ('md5', 'sha1', 'sha256', 'crc32', 'checksum32')] + ['hash.md5("text")', 'hash.sha1(filesize, 1)'],
    'math': [*(f'math.{name}(0, filesize)' for name in ('entropy', 'mean', 'serial_correlation', 'monte_carlo_pi', 'mode')), 'math.deviation(0, filesize, 127.5)',
             'math.count(0x00, 0, filesize)', 'math.percentage(0x00)'],
    'string': ['string.to_int("0x1f")', 'string.length("text")'],
}
# the kinds of strings and conditions of yara.
RULES = r'''
rule text { meta: author = "me" level = 3 strings: $a = "ELF" $b = "main" nocase wide ascii $c = "libc" fullword $d = "this program" xor(0-255) condition: any of them }
rule coded { strings: $a = "This program cannot" base64 base64wide $b = "printf" private condition: any of them }
rule bytes : one two { strings: $a = { 48 8? [1-4] ( 00 | FF ) } $b = { 4D 5A ~00 } $c = { 55 [2-] C3 } condition: #a > 2 or $b at 0 or #c in (0..filesize) > 0 }
rule expression { strings: $a = /[a-z_]{6,12}\.(so|dll|c)/ $b = /\x00[A-Z]\w+\x00/s $c = /^.{3}$/ wide condition: 1 of them }
private rule hidden { condition: uint16be(0) == 0x4d5a or uint32(0) == 0x464c457f }
rule both { condition: hidden and filesize > 100 and for any i in (1..4) : (uint8(i) != 0) }
'''
WRONG = {'word.yar': 'rule a { condition: nothing }', 'open.yar': 'rule a { strings: $a = "x condition: $a }', 'twice.yar': 'rule a { condition: true } rule a { condition: true }',
         'unused.yar': 'rule a { strings: $a = "x" condition: true }', 'module.yar': 'import "cuckoo"\nrule a { condition: true }', 'include.yar': 'include "none.yar"',
         'circle.yar': 'include "circle.yar"', 'slow.yar': 'rule a { strings: $a = /.*x/ $b = { 00 } condition: any of them }', 'empty.yar': ''}


def modules():
    """a rule file for each module of yara."""
    return {f'{module}.yar': f'import "{module}"\nimport "console"\n' + ''.join(f'rule {module}_{at} {{ condition: console.log({json.dumps(value + " ")}, {value}) }}\n'
                                                                               for at, value in enumerate(values)) for module, values in VALUES.items()}


def rules():
    """rule files by name."""
    return {name: text.encode() for name, text in {'rules.yar': RULES, **modules(), **WRONG}.items()}


# files that yara has a module for, and one without a format.
SEARCHED = ['pe32.exe', 'pe64.exe', 'imports.exe', 'arm64.exe', 'tiny', 'elf32', 'libexample.so', 'parts.elf', 'linked.macho', 'macarmv7.o', 'answer.dex', 'random.bin']


def searches():
    """what yara finds in a file and what it refuses, then rules that are made of the file."""
    found = ['yaraM', 'yaraMj', 'yaraMq', 'yaraMt', 'f-*', 'fsj']
    for name in SEARCHED:
        yield name, [Case('core', 'yara', f'yaral rules in {name}', command) for command in ('yaral rules.yar', *found, 'e yara.fastmode=true', 'yaral rules.yar', *found)]
        yield name, [Case('core', 'yara', f'yaral {module} in {name}', command) for module in VALUES for command in (f'yaral {module}.yar', 'yaraMq', 'f-*')]
        yield name, [Case('core', 'yara', f'yaram made of {name}', command) for command in (
            'yarac', 'e yara.date.format=day', 'yarasas text 8 @ 0', 'yarasab bytes 16 @ 0x40', 's entry0', 'yarasam masked 24', 'yarasau whole 24', 'yarasas far 8 @ 0x7fffffff0000',
            'yaras', 'yarasj', 'yarasq', 'yarast', 'yarama author me', 'yarama level 3', 'yarama md5', 'yaram', 'yaramj', 'yaramt', 'yarac made', 'yaramr author',
            'yarasr yara.rule.str.text', 'yarac again', 'yaraM')]
    yield 'random.bin', [Case('core', 'yara', 'yaral mistakes', command) for name in [*WRONG, 'nothing.yar'] for command in (f'yaral {name}', 'yaraMj', 'f-*')]


def linked(catalog):
    """what the plug-ins do that the official program does not have. catalog: their processors, as Laj names them."""
    for name, about in catalog.items():
        for bits, order in ((bits, order) for bits in about['bits'] for order in ('little', 'big')):
            chosen = f"e asm.arch={name}; e asm.bits={bits}; e cfg.bigendian={'true' if order == 'big' else 'false'}"
            asked = ['pi 300 @! 1024 @ 0', 'pd 60 @! 1024 @ 0', 'pdj 300 @! 1024 @ 0', 'aoj 100 @! 1024 @ 0', 'af @ 0', 'afbj @ 0', 'pdfj @ 0', 'af- @ 0']
            if name in CODE:
                asked += [f'e io.cache=true; wx {CODE[name]} @ 0', 'pd 12 @ 0', 'aoj 12 @ 0', 'af @ 0', 'afbj @ 0', 'agf @ 0', 'wcr']
            yield [Case('processor', name, f'{bits} {order}', command) for command in (chosen, *asked)]
    yield [Case('core', 'rz-svd', 'svd registers', command) for name in devices()
           for command in (f'svd {name}', 'flj', 'CClj', 'fs svd', 'f-*', 'fs-', 'CC-*')]
    yield [Case('core', 'rz-svd', 'svd a file that is not there', 'svd nothing.svd'), Case('core', 'rz-svd', 'svd twice', 'svd device.svd'),
           Case('core', 'rz-svd', 'svd twice', 'svd device.svd'), Case('core', 'rz-svd', 'svd twice', 'flj'), Case('core', 'rz-svd', 'svd twice', 'CClj')]


# each command and setting of the decompiler, on the functions of one program.
DECOMPILER = [
    *(Case('core', 'jsdec', command, command + ' @ main') for command in ('pdd', 'pdda', 'pddA', 'pddb', 'pddc')),
    Case('core', 'jsdec', 'pddc', 'pdf @ main'),
    *(Case('core', 'jsdec', command, command + ' @ main') for command in ('pddf', 'pddi', 'pddj', 'pddo', 'pddt')),
    *(Case('core', 'jsdec', 'jsdec.' + setting, command) for setting in ('asm', 'blocks', 'casts', 'debug', 'highlight', 'il', 'il.sh.fixed.bank', 'paddr', 'xrefs')
      for command in ('e jsdec.' + setting, f'e! jsdec.{setting}', 'pdd @@F', f'e! jsdec.{setting}')),
]


# the block as an open file.
OPENED = ['iIj', 'iHj', 'iH', 'iSj', 'iej', 'aa', 'aflj', 'pdfj @ entry0', 'pd 40 @ entry0', 'afbj @ entry0']


def sources():
    """each file is opened, read, changed, closed and read again. the last answer shows what the change left in the file."""
    for name, url in SOURCES:
        yield [Case('io', name, url, command) for command in (
            'e io.cache=false', 'o+ ' + url, 'olj', 'omj', 'px 64 @ 0', 'px 32 @ 0x100', 'wx 4142 @ 1', 'wx 4344 @ 0x102', 'p8 8 @ 0', 'p8 8 @ 0x100',
            'o--', 'o ' + url, 'olj', 'p8 64 @ 0', 'p8 64 @ 0x100')]
    # nobody opened this descriptor. on one core the release looks for strings in it until the memory is full.
    yield [Case('io', 'fd', 'fd://99', command) for command in ('e bin.strings=false', 'o fd://99', 'olj', 'px 64 @ 0', 'o--')]
    # the release crashes when it closes this one.
    yield [Case('io', 'dmp', 'dmp://plain.bin', command) for command in ('o dmp://plain.bin', 'olj', 'px 64 @ 0')]


# the parts of an object file that the reader makes up.
MADE_UP = [Case('io', 'vfile', name, command) for name in ('vfile://0/patched', 'vfile://0/reloc-targets')
           for command in ('o ' + name, 'olj', 'px 64 @ 0', 'p8 16 @ 0x40')]
