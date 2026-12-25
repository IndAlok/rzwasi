"""Build an optional data pack for RzWeb from signature and format files."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import zipfile

ROOT = Path(__file__).resolve().parent
# where rizin looks for a file below its share folder.
PLACE = re.compile(r'sigdb/\w[\w.-]*/\w[\w.-]*/\d{1,3}/\w[\w.+-]*\.(sig|pat)|format/\w[\w.+-]*', re.ASCII)
# what RzWeb accepts.
MAX_FILES = 1000
MAX_BYTES = 1 << 28


def collect(root, paths):
    found = {}
    for path in paths:
        start = root / path
        if not start.exists():
            raise ValueError(f'{start} does not exist')
        for file in [start] if start.is_file() else start.rglob('*'):
            if file.is_file():
                found[file.relative_to(root).as_posix()] = file.read_bytes()
    wrong = [name for name in sorted(found) if not PLACE.fullmatch(name)]
    if wrong:
        raise ValueError(f'{wrong[0]} is in the wrong place. signatures belong in sigdb/<format>/<processor>/<bits>, format files in format')
    if not 0 < len(found) <= MAX_FILES:
        raise ValueError(f'a pack holds between 1 and {MAX_FILES} files, not {len(found)}')
    if sum(map(len, found.values())) > MAX_BYTES:
        raise ValueError(f'the files are larger than {MAX_BYTES >> 20} MiB')
    return dict(sorted(found.items()))


def write(output, files, info):
    """the same files and names give the same bytes."""
    manifest = {'format': 'rzweb-data', 'schema': 1, **info, 'files': {
        name: {'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()} for name, data in files.items()}}
    with zipfile.ZipFile(output, 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as pack:
        for name, data in {'manifest.json': (json.dumps(manifest, indent=1) + '\n').encode(), **files}.items():
            entry = zipfile.ZipInfo(name)
            entry.compress_type = zipfile.ZIP_DEFLATED
            entry.external_attr = 0o644 << 16
            pack.writestr(entry, data)


def main(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('root', type=Path, help='the folder that holds sigdb or format, such as share/rizin')
    parser.add_argument('paths', nargs='+', help='files or folders below it, such as sigdb/elf/x86/64')
    for name in ('name', 'version', 'license'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--source', help='where the files come from')
    parser.add_argument('--engine', default=(ROOT / 'VERSION').read_text().strip(), help='the release of rizin that they are for')
    options = parser.parse_args(arguments)
    info = {key: getattr(options, key) for key in ('name', 'version', 'engine', 'license', 'source') if getattr(options, key) is not None}
    empty = [key for key, value in info.items() if not value.strip() or len(value) > 1000]
    if empty:
        parser.error(f'--{empty[0]} needs between 1 and 1000 characters')
    try:
        files = collect(options.root, options.paths)
        write(options.output, files, info)
    except (OSError, ValueError) as error:
        parser.exit(1, f'{parser.prog}: {error}\n')
    print(f'{options.output}: {len(files)} files, {options.output.stat().st_size} bytes')


if __name__ == '__main__':
    main()
