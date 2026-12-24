"""Independent inputs for the object picker. Keep these outside the matrix directory."""
from pathlib import Path
from struct import pack, unpack_from
from subprocess import run
import sys
from fixtures import objects


def debug_companions(fixtures, output):
    companion = output / 'shapes.debug'
    stripped = output / 'shapes-stripped'
    run(['objcopy', '--only-keep-debug', fixtures / 'dwarf4', companion], check=True)
    run(['strip', '--strip-all', '-o', stripped, fixtures / 'dwarf4'], check=True)
    run(['objcopy', '--add-gnu-debuglink=' + str(companion), stripped], check=True)
    run(['objcopy', '--only-keep-debug', fixtures / 'optimized', output / 'other.debug'], check=True)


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


if __name__ == '__main__':
    generate(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
