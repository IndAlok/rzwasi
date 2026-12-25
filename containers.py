"""Independent inputs for the object picker. Keep these outside the matrix directory."""
from pathlib import Path
from struct import pack, unpack_from
from subprocess import run
from tempfile import TemporaryDirectory
import sys
import debug_files
from fixtures import objects


def debug_companions(fixtures, output):
    companion = output / 'shapes.debug'
    stripped = output / 'shapes-stripped'
    run(['objcopy', '--only-keep-debug', fixtures / 'dwarf4', companion], check=True)
    run(['strip', '--strip-all', '-o', stripped, fixtures / 'dwarf4'], check=True)
    run(['objcopy', '--add-gnu-debuglink=' + str(companion), stripped], check=True)
    run(['objcopy', '--only-keep-debug', fixtures / 'optimized', output / 'other.debug'], check=True)


# programs that come with more files: two sources with one name, a library, and split debug information.
SOURCES = {
    'net/util.c': 'int net_size(int n) {\n  int bytes = n * 2;\n  return bytes;\n}\n',
    'ui/util.c': 'int ui_size(int n) {\n  int rows = n + 3;\n  return rows;\n}\n',
    'main.c': 'int net_size(int), ui_size(int);\nint main(int n, char **v) {\n  return net_size(n) + ui_size(n);\n}\n',
    'greet.c': 'int greet(int n) {\n  return n + 40;\n}\nint farewell(void) {\n  return 7;\n}\n',
    'greeter.c': 'int greet(int);\nint main(int n, char **v) {\n  return greet(n);\n}\n',
}


def several_files(output):
    with TemporaryDirectory() as tmp:
        for name, text in SOURCES.items():
            path = Path(tmp, name)
            path.parent.mkdir(exist_ok=True)
            path.write_text(text)

        def build(*args):
            run(['cc', '-O0', '-fdebug-prefix-map=' + tmp + '=/build', *args], cwd=tmp, check=True)

        utils = ['main.c', 'net/util.c', 'ui/util.c']
        build('-no-pie', '-gdwarf-4', *utils, '-o', output / 'two-utils')
        build('-shared', '-fPIC', '-Wl,-soname,libgreet.so', 'greet.c', '-o', output / 'libgreet.so')
        build('-no-pie', 'greeter.c', output / 'libgreet.so', '-o', output / 'greeter')
        build('-no-pie', '-gsplit-dwarf', '-gdwarf-4', '-c', 'greet.c', '-o', output / 'split.o')
        (output / 'split.o').unlink()


def generate(fixtures, output):
    output.mkdir(parents=True, exist_ok=True)
    run(['ar', 'rcSD', output / 'samples.a', fixtures / 'tiny', fixtures / 'elf32'], check=True)
    # The same high-address input is used by the port matrix and the browser.
    (output / 'high.elf').write_bytes((fixtures / 'high.elf').read_bytes())
    objects(output, [('intel.o', 'X86', 'x86_64-apple-macosx12.0', 'generic')])
    data = bytearray(pack('>II', 0xcafebabe, 2))
    payload = bytearray()
    for path in [fixtures / 'mac.o', output / 'intel.o']:
        obj = path.read_bytes()
        cpu, subtype = unpack_from('<II', obj, 4)
        data.extend(pack('>IIIII', cpu, subtype, 4096 + len(payload), len(obj), 12))
        payload.extend(obj)
        payload.extend(bytes(-len(payload) % 4096))
    (output / 'universal').write_bytes(data.ljust(4096, b'\0') + payload)
    debug_companions(fixtures, output)
    several_files(output)
    debug_files.generate(output)


if __name__ == '__main__':
    generate(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
