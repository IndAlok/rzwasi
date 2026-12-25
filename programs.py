"""samples with classes, data types and version strings. run it like fixtures.py, or import generate and NAMES."""
from argparse import ArgumentParser
from pathlib import Path
from struct import pack
from subprocess import run
from tempfile import TemporaryDirectory

NAMES = {'classes', 'classes-stripped', 'globals', 'layouts', 'templates', 'versions.exe'}

# distributions build other defaults into gcc.
FLAGS = ('-O0', '-no-pie', '-fno-stack-protector', '-fcf-protection=none')

CLASSES = """struct Shape {
    int id = 1;
    virtual int area(int scale) const { return scale; }
    virtual ~Shape() {}
};
struct Square : Shape {
    int side = 0;
    int area(int scale) const override { return side * side * scale; }
};
namespace geo {
int total(const Shape &shape, unsigned long count) {
    int sum = 0;
    for (unsigned long i = 0; i < count; i++) sum += shape.area((int) i);
    return sum;
}
}
int main(int argc, char **argv) {
    Square square;
    square.side = argc;
    return geo::total(square, 3);
}
"""

# gaps before wide members, bit fields that share an int, a union and a callback.
LAYOUTS = """#include <stdio.h>
enum shade { DARK = 1, PALE = 4 };
struct spot { short x; int y; };
typedef int (*handler)(struct spot *at, enum shade tone);
union number { unsigned char bytes[8]; double real; unsigned int word; };
struct entry {
    char tag;
    struct spot at;
    enum shade tone;
    unsigned int kind : 3, level : 5, code : 12;
    handler run;
    union number value;
    unsigned short codes[4];
    char last;
};
static int shift(struct spot *at, enum shade tone) { return at->x += tone; }
struct entry first = { 'a', { 3, -4 }, PALE, 5, 17, 1000, shift, { .real = 1.5 }, { 1, 2, 3, 4 }, 'z' };
char scratch[64] = "kept text";
int dispatch(struct entry *item) { return item->run(&item->at, item->tone) + item->codes[1]; }
int main(void) { char line[16]; return snprintf(line, sizeof line, "%d", dispatch(&first)) + scratch[0]; }
"""

# the same members with and without gaps, in variables that debug information describes.
GLOBALS = """struct pad { char tag; int x; short s; };
struct __attribute__((packed)) tight { char tag; int x; short s; };
struct point { int x; int y; };
struct pad padded = { 'p', 1, 2 };
struct tight packed[2] = { { 't', 3, 4 }, { 'u', 5, 6 } };
struct point points[2] = { { 7, 8 }, { 9, -10 } };
int count = 11;
int main(void) { return padded.x + packed[1].x + points[1].y + count; }
"""


# debug information with templates, a namespace, more variables than a table starts with and names outside of ascii.
TEMPLATES = """template <typename First, typename Second> struct couple { First first; Second second; };
namespace room {
struct __attribute__((packed)) sizes { char kind; int größe; short grüße; };
int measure(const sizes &from, int count) {
    couple<int, char> small = { from.größe, from.kind };
    couple<couple<int, char>, long> nested = { small, count };
    sizes copy = from;
    int total = 0, step = 2;
    unsigned char tag = small.second;
    long wide = nested.second;
    const char *text = "größe";
    for (int i = 0; i < count; i += step) total += copy.grüße + text[i & 3];
    return total + tag + (int) wide;
}
}
int main(int argc, char **) {
    room::sizes sizes = { 'a', argc, 3 };
    return room::measure(sizes, argc);
}
"""


def version_resource():
    def block(name, value=b'', children=(), text=False):
        # a length that counts itself, then the name and each part at a multiple of four.
        def padded(data):
            return data + bytes(-len(data) % 4)
        body = padded(bytes(6) + name.encode('utf-16-le') + b'\0\0') + value
        for child in children:
            body = padded(body) + child
        return pack('<HHH', len(body), len(value) // (2 if text else 1), int(text)) + body[6:]

    fixed = pack('<13I', 0xfeef04bd, 0x10000, 0x10002, 0x30004, 0x10002, 0, 0x3f, 0, 0x40004, 1, 0, 0, 0)
    strings = {'CompanyName': 'Example', 'FileDescription': 'version sample', 'FileVersion': '1.2.3.4',
               'LegalCopyright': 'none', 'ProductName': 'caf\u00e9 \u6771\u4eac', 'ProductVersion': '1.2'}
    table = block('040904b0', children=[block(name, (text + '\0').encode('utf-16-le'), text=True) for name, text in strings.items()])
    return block('VS_VERSION_INFO', fixed, [
        block('StringFileInfo', children=[table]),
        block('VarFileInfo', children=[block('Translation', pack('<HH', 0x409, 1200))]),
    ])


def versions_pe():
    code = b'\x31\xc0\xc3'
    info = version_resource()
    # one directory each for the type, the name and the language, then the place of the data.
    tree = b''.join(pack('<IIHHHHII', 0, 0, 0, 0, 0, 1, key, target)
                    for key, target in ((16, 0x80000018), (1, 0x80000030), (0x409, 72)))
    resource = tree + pack('<IIII', 0x2000 + 88, len(info), 0, 0) + info
    sections = b''.join(name.ljust(8, b'\0') + pack('<IIIIIIHHI', len(data), rva, 0x200 * -(-len(data) // 0x200), at, 0, 0, 0, 0, flags)
                        for name, data, rva, at, flags in ((b'.text', code, 0x1000, 0x400, 0x60000020),
                                                           (b'.rsrc', resource, 0x2000, 0x600, 0x40000040)))
    directories = bytearray(16 * 8)
    directories[16:24] = pack('<II', 0x2000, len(resource))
    optional = (pack('<HBBIIIIIQIIHHHHHHIIIIHHQQQQII', 0x20b, 14, 0, 0x200, 0x600, 0, 0x1000, 0x1000, 0x140000000, 0x1000, 0x200,
                     6, 0, 1, 2, 6, 0, 0, 0x3000, 0x400, 0, 3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16) + directories)
    header = (b'MZ' + bytes(58) + pack('<I', 0x40) + b'PE\0\0' + pack('<HHIIIHH', 0x8664, 2, 0, 0, 0, len(optional), 0x22)
              + optional + sections)
    return header.ljust(0x400, b'\0') + code.ljust(0x200, b'\0') + resource.ljust(0x200 * -(-len(resource) // 0x200), b'\0')


def generate(dest):
    dest.mkdir(parents=True, exist_ok=True)
    (dest / 'versions.exe').write_bytes(versions_pe())
    with TemporaryDirectory() as tmp:
        def build(*args):
            run(args, cwd=tmp, check=True)
        Path(tmp, 'classes.cpp').write_text(CLASSES)
        Path(tmp, 'templates.cpp').write_text(TEMPLATES)
        Path(tmp, 'layouts.c').write_text(LAYOUTS)
        Path(tmp, 'globals.c').write_text(GLOBALS)
        debug = (*FLAGS, '-g', '-fdebug-prefix-map=' + tmp + '=/fixture')
        build('g++', *debug, 'classes.cpp', '-o', dest / 'classes')
        build('strip', '-o', dest / 'classes-stripped', dest / 'classes')
        build('g++', *debug, 'templates.cpp', '-o', dest / 'templates')
        build('cc', *FLAGS, 'layouts.c', '-o', dest / 'layouts')
        build('cc', *debug, 'globals.c', '-o', dest / 'globals')


if __name__ == '__main__':
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    generate(parser.parse_args().directory.resolve())
