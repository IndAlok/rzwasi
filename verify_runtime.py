"""verify distribution contents before publishing a runtime or its ZIP."""
from build_plugins import pins as plugin_pins
from package_runtime import DATA, DATA_SECTION, LATER, LATER_FOLDER, LATER_START, LICENSES, TOOL_DATA, abi_manifest, build_inputs
from plugin_kit import KIT, add_file
import base64
import gzip
import hashlib
import json
from pathlib import Path
import re
from zipfile import ZipFile, ZIP_DEFLATED

TOOLS = 'rizin rz-bin rz-asm rz-ax rz-hash rz-diff rz-find'.split()
ASSETS = {f'{tool}.{ext}' for tool in TOOLS for ext in ('js', 'wasm')}
FILES = sorted(ASSETS | {'VERSION', 'manifest.json', LICENSES})
# the comparison with the native release, inventory.json packed with gzip. the name has no .gz, because servers unpack such a file on the way.
# it comes after the build, so a package can be without it.
INVENTORY = 'inventory.bin'
# sources and tools of a published build. COMMIT names the source, for build.sh too.
PINS = {(Path(__file__).parent / 'VERSION').read_text().strip(): {
    'source': (Path(__file__).parent / 'COMMIT').read_text().strip(),
    'compiler': '3.1.50',
    'plugins': plugin_pins(),
}}
WASM_TYPES = {'i32': 0x7f, 'utf8': 0x7f, 'bytes': 0x7f, 'f64': 0x7c}
# older packages carry the data as base64 in the script.
PACK_START = 'var Module = typeof Module !== "undefined" ? Module : {};\n(function (module, files) {'


def later_files(manifest):
    """places of the files that rizin reads when it needs them. packages from before have none."""
    return sorted({f"{LATER_FOLDER}/{entry['sha256']}" for entry in manifest.get('later', {}).values()})


def more_files(manifest):
    return later_files(manifest) + [KIT] * ('kit' in manifest)


def leb(data, position):
    """an unsigned leb128 number and the position behind it."""
    value = shift = 0
    while (part := data[position]) > 127:
        value |= (part & 127) << shift
        shift += 7
        position += 1
    return value | part << shift, position + 1


def exported_functions(module):
    position = 8

    def byte():
        nonlocal position
        position += 1
        return module[position - 1]

    def number():
        nonlocal position
        value, position = leb(module, position)
        return value

    def text():
        nonlocal position
        length = number()
        position += length
        return module[position - length:position].decode()

    def limits():
        for _ in range(1 + (number() & 1)):
            number()

    types, functions, exports = [], [], {}
    while position < len(module) and not exports:
        section, size = byte(), number()
        end = position + size
        if section in (1, 2, 3, 7):
            for _ in range(number()):
                if section == 1:
                    if byte() != 0x60:
                        raise ValueError('unsupported WebAssembly type')
                    types.append(tuple(tuple(byte() for _ in range(number())) for _ in range(2)))
                elif section == 3:
                    functions.append(number())
                elif section == 2:
                    text(), text()
                    kind = byte()
                    if kind == 0:
                        functions.append(number())
                    elif kind == 3:
                        byte(), byte()
                    else:
                        if kind == 1:
                            byte()
                        limits()
                else:
                    name, kind, index = text(), byte(), number()
                    if kind == 0:
                        exports[name] = types[functions[index]]
        position = end
    return exports


def verify_exports(module):
    abi = json.loads((Path(__file__).parent / 'session-abi.json').read_text())
    exports = exported_functions(module)
    for name, function in abi['functions'].items():
        expected = (tuple(WASM_TYPES[kind] for _, kind in function['parameters']), (WASM_TYPES[function['result']],))
        if exports.get(name) != expected:
            raise ValueError(f'session function missing or changed: {name}')


def split_section(module):
    found, rest, position = [], module[:8], 8
    while position < len(module):
        first, kind = position, module[position]
        size, start = leb(module, position + 1)
        position = start + size
        if kind == 0:
            length, start = leb(module, start)
            if module[start:start + length] == DATA_SECTION.encode():
                found.append(module[start + length:position])
                continue
        rest += module[first:position]
    return found, rest


def read_section(module, tool):
    found, _ = split_section(module)
    if len(found) != 1:
        raise ValueError(f'missing database pack: {tool}')
    data = found[0]
    position = 4 + int.from_bytes(data[:4], 'little')
    files = {}
    for folder, names, whole in json.loads(data[4:position]):
        end = position + names + whole
        entries, position = json.loads(data[position:position + names]), position + names
        for name, size, *later in entries:
            files[folder + name] = (data[position:position + size], *later) if later else data[position:position + size]
            position += size
        if position != end:
            raise ValueError(f'damaged database pack: {tool}')
    if position != len(data):
        raise ValueError(f'damaged database pack: {tool}')
    return files


def read_pack(script, tool):
    line, end, _ = script.partition(b'})(Module, ')[2].partition(b');\n')
    if not script.startswith(PACK_START.encode()) or not end:
        raise ValueError(f'missing database pack: {tool}')
    return {name: base64.b64decode(encoded, validate=True) for name, encoded in json.loads(line).items()}


def entries(database):
    """what a small database holds. the keys lie one after another in front of the first table."""
    found, at = {}, 1024
    while at < int.from_bytes(database[:4], 'little'):
        key, text = at + 4, at + 4 + database[at]
        at = text + int.from_bytes(database[at + 1:at + 4], 'little')
        found[database[key:text - 1].decode()] = database[text:at - 1].decode()
    return found


def compare_data(files, root, groups):
    installed = {path.relative_to(root).as_posix() for group in groups
                 for path in (root / group, *(root / group).rglob('*')) if path.is_file()}
    if installed != files.keys():
        raise ValueError(f'native resource inventory differs: {sorted(installed ^ files.keys())}')
    register = json.loads(Path(__file__).with_name('expected.json').read_text())
    corrected = {name: keys for entry in register.values() for name, keys in entry.get('data', {}).items()}
    for name, content in files.items():
        native = (root / name).read_bytes()
        if content != native and (name not in corrected or entries(content) != entries(native) | corrected[name]):
            raise ValueError(f'native resource content differs: {name}')
    print(f'matched {len(installed)} native resources')


def verify_provenance(manifest, check_sources, pinned):
    schema = manifest.get('schema', 1)
    if schema == 1 and not any(k in manifest for k in ('provenance', 'sessionAbi', 'databaseHashes')):
        if check_sources:
            raise ValueError('legacy artifact has no build provenance')
        return
    if schema != 2:
        raise ValueError('invalid manifest schema')
    if manifest.get('sessionAbi') != abi_manifest():
        raise ValueError('session ABI mismatch')
    provenance = manifest.get('provenance') or {}
    compiler = provenance.get('compiler') or {}
    if compiler.get('id') != 'emscripten' or not compiler.get('version') or not provenance.get('meson'):
        raise ValueError('missing toolchain identity')
    if not isinstance(provenance.get('subprojects'), dict) or not provenance['subprojects']:
        raise ValueError('missing dependency inventory')
    pins = PINS.get(manifest['version']) if pinned else None
    if pins and (manifest['source'] != pins['source'] or compiler['version'] != pins['compiler']):
        raise ValueError('source or compiler differs from the pinned release')
    plugins = provenance.get('plugins')
    required = set(plugin_pins()) if manifest['variant'] == 'full' else set()
    if not isinstance(plugins, dict) or set(plugins) != required or any(
            not re.fullmatch('[0-9a-f]{40}', rev) for rev in plugins.values()):
        raise ValueError('invalid plugin provenance')
    if pins and any(rev != pins['plugins'][name] for name, rev in plugins.items()):
        raise ValueError('plugin differs from the pinned release')
    inputs = provenance.get('inputs')
    if not isinstance(inputs, dict) or not {'build.sh', 'package_runtime.py', 'patches/rzweb_session_api.c'} <= inputs.keys():
        raise ValueError('missing build inputs')
    if check_sources and inputs.keys() != set(build_inputs()):
        raise ValueError('build inputs differ from this checkout')
    if check_sources or 'patches/series' in inputs:
        found = provenance.get('dependencies')
        if not re.fullmatch('[0-9a-f]{40}', provenance.get('tree') or '') or not isinstance(found, dict) or not found or any(
                not re.fullmatch('[0-9a-f]{40}([0-9a-f]{24})?', rev) for rev in found.values()):
            raise ValueError('missing source identity')
    for filename, digest in inputs.items():
        if not re.fullmatch(r'(?:[a-zA-Z0-9_-][a-zA-Z0-9._-]*/)*[a-zA-Z0-9_-][a-zA-Z0-9._-]*', filename) or not re.fullmatch('[0-9a-f]{64}', digest):
            raise ValueError('invalid build input')
        if check_sources and hashlib.sha256((Path(__file__).parent / filename).read_bytes()).hexdigest() != digest:
            raise ValueError(f'build input mismatch: {filename}')
    if not isinstance(manifest.get('databaseHashes'), dict) or sorted(manifest['databaseHashes']) != manifest['databases']:
        raise ValueError('missing database hashes')


def verify_inventory(packed, manifest, build):
    """the report has to be about this very package and without anything that got worse."""
    report = json.loads(gzip.decompress(packed))
    if report.get('schema') != 1 or report['build'] != build or any(report[name] != manifest[name] for name in ('version', 'source', 'variant')):
        raise ValueError(f'the native comparison belongs to another package. delete {INVENTORY} or give the right one with --inventory')
    if worse := [key for key, row in report['items'].items() if row['status'] == 'regression']:
        raise ValueError('the native comparison found regressions: ' + ', '.join(worse[:8]))
    print(f"native comparison of {len(report['items'])} items, {len(packed)} bytes")


def add_inventory(dist, report):
    # no time and no name, so that the same report gives the same bytes.
    packed = gzip.compress(report.read_bytes(), mtime=0)
    manifest = (dist / 'manifest.json').read_bytes()
    verify_inventory(packed, json.loads(manifest), hashlib.sha256(manifest).hexdigest())
    (dist / INVENTORY).write_bytes(packed)


def verify(read, native_data=None, check_sources=False, pinned=True):
    manifest = json.loads(read('manifest.json'))
    version = read('VERSION').decode().strip()
    if not version or manifest['version'] != version or manifest['variant'] not in ('full', 'stock'):
        raise ValueError('invalid version or variant')
    if not re.fullmatch('[0-9a-f]{40}', manifest['source']) or set(manifest['assets']) != ASSETS:
        raise ValueError('invalid source or tool inventory')
    verify_provenance(manifest, check_sources, pinned)
    # older packages carry data for rizin only, without the source commit.
    packs = manifest.get('toolData', {'rizin': sorted(DATA - {'gittip'})})
    if check_sources and packs != {tool: sorted(groups) for tool, groups in TOOL_DATA.items()}:
        raise ValueError('tool data differs from this checkout')
    section = manifest.get('dataSection')
    if section not in ((DATA_SECTION,) if check_sources else (DATA_SECTION, None)):
        raise ValueError('invalid data section')
    # packages from before the collection carry no licenses.
    terms = manifest.get('licenses')
    if terms or check_sources:
        text = read(LICENSES)
        if not text or terms != {'sha256': hashlib.sha256(text).hexdigest(), 'bytes': len(text)}:
            raise ValueError('licenses missing or changed')
    contents = {}
    for name in sorted(ASSETS):
        data = read(name)
        expected = manifest['assets'][name]
        if not data or len(data) != expected['bytes'] or hashlib.sha256(data).hexdigest() != expected['sha256']:
            raise ValueError(f'asset mismatch: {name}')
        if name.endswith('.wasm') and not data.startswith(b'\0asm\1\0\0\0'):
            raise ValueError(f'invalid module header: {name}')
        if name == 'rizin.wasm' and manifest.get('schema') == 2:
            verify_exports(data)
        tool, kind = name.split('.')
        if tool in packs and kind == ('wasm' if section else 'js'):
            contents[tool] = (read_section if section else read_pack)(data, tool)
        elif tool in packs and section and f'"{section}"'.encode() not in data[:4096]:
            raise ValueError(f'script does not mount its data: {tool}')
    later = manifest.get('later', {})
    if check_sources and not later:
        raise ValueError('signatures missing')
    for path, entry in later.items():
        if not re.fullmatch('[0-9a-f]{64}', entry['sha256']):
            raise ValueError(f'invalid digest: {path}')
        content = read(f"{LATER_FOLDER}/{entry['sha256']}")
        if len(content) != entry['bytes'] or hashlib.sha256(content).hexdigest() != entry['sha256']:
            raise ValueError(f'asset mismatch: {path}')
        for tool, found in contents.items():
            if found.get(path) == (content[:LATER_START], entry['sha256'], entry['bytes']):
                found[path] = content
    kit = manifest.get('kit')
    if kit or check_sources and manifest['variant'] == 'full':
        data = read(KIT)
        if kit != {'sha256': hashlib.sha256(data).hexdigest(), 'bytes': len(data)}:
            raise ValueError('kit for plugins missing or changed')
    files = contents.get('rizin', {})
    if wrong := [path for path, content in files.items() if isinstance(content, tuple) or bool(LATER.match(path)) != (path in later)]:
        raise ValueError(f'invalid entry: {wrong[0]}')
    for path, content in files.items():
        if path.split('/')[0] not in DATA or '\\' in path or set(path.split('/')) & {'', '.', '..'}:
            raise ValueError(f'invalid database path: {path}')
        if manifest.get('schema') == 2 and hashlib.sha256(content).hexdigest() != manifest['databaseHashes'].get(path):
            raise ValueError(f'database hash mismatch: {path}')
    for path in ('types/types-atomic.sdb', 'types/cc-x86-64.sdb'):
        if not files.get(path):
            raise ValueError(f'missing database: {path}')
    if 'gittip' in files and files['gittip'].decode() != manifest['source']:
        raise ValueError('source commit mismatch')
    for tool, groups in packs.items():
        wanted = [path for path in manifest['databases'] if path.split('/')[0] in groups]
        if sorted(contents[tool]) != wanted or any(files.get(path) != value for path, value in contents[tool].items()):
            raise ValueError(f'database inventory mismatch: {tool}')
    if native_data is not None:
        # the code of plugins is webassembly, the native one links it.
        # a package without plugins has none of their data, the native reference has it for both.
        without = {'plugins'} if manifest['variant'] == 'full' else {'plugins', 'ghidra', 'retdec'}
        compare_data({name: content for name, content in files.items() if not name.startswith('plugins/')}, native_data, set(packs['rizin']) - without)
    print(f"verified {version} {manifest['variant']}, {len(ASSETS)} assets, {len(files)} databases, {len(later)} of them for later")
    try:
        packed = read(INVENTORY)
    except (KeyError, FileNotFoundError):
        print('this package has no native comparison')
    else:
        verify_inventory(packed, manifest, hashlib.sha256(read('manifest.json')).hexdigest())


def compare_builds(first, second):
    # filecmp caches by path, size and mtime even with shallow=False. Rebuilt
    # files can retain both size and mtime on low-resolution filesystems.
    def equal(name):
        with (first / name).open('rb') as a, (second / name).open('rb') as b:
            while chunk := a.read(1024 * 1024):
                if chunk != b.read(len(chunk)):
                    return False
            return not b.read(1)
    if first.samefile(second):
        raise ValueError('expected two distinct build directories')
    for root in (first, second):
        verify(lambda name: (root / name).read_bytes())
    names = FILES + more_files(json.loads((first / 'manifest.json').read_bytes()))
    changed = [name for name in FILES if not equal(name)]
    if changed:
        raise ValueError('build outputs differ: ' + ', '.join(changed))
    print(f'matched all {len(names)} packaged files across two builds')


def verify_archive(path):
    with ZipFile(path) as release:
        manifest = json.loads(release.read('manifest.json'))
        names = release.namelist()
        if sorted(names) != sorted([name for name in FILES if 'licenses' in manifest or name != LICENSES]
                                   + more_files(manifest) + [INVENTORY] * (INVENTORY in names)):
            raise ValueError('unexpected or duplicate runtime ZIP entries')
        verify(release.read)


def archive(dist, target):
    # a new archive, so that no file of an older release stays in it.
    from tempfile import NamedTemporaryFile
    with NamedTemporaryFile(dir=target.parent, delete=False) as temp:
        staging = Path(temp.name)
    try:
        with ZipFile(staging, 'w', ZIP_DEFLATED) as output:
            more = more_files(json.loads((dist / 'manifest.json').read_bytes()))
            for name in FILES + more + [INVENTORY] * (dist / INVENTORY).exists():
                add_file(output, dist / name, name)
        verify_archive(staging)
        staging.chmod(0o644)
        staging.replace(target)
    finally:
        staging.unlink(missing_ok=True)


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument('dist', type=Path)
    parser.add_argument('output', type=Path, nargs='?')
    parser.add_argument('--native-data', type=Path, help='compare against native share/rizin')
    parser.add_argument('--compare', type=Path, help='verify and compare a second build directory')
    parser.add_argument('--check-sources', action='store_true', help='check recorded scripts and patches against this checkout')
    parser.add_argument('--unpinned', action='store_true', help='accept other compiler and plugin versions than the release')
    parser.add_argument('--inventory', type=Path, help='put this report of test-profile.sh into the package')
    args = parser.parse_args()
    dist = args.dist
    if dist.is_file():
        if args.output or args.native_data or args.compare or args.check_sources or args.unpinned or args.inventory:
            parser.error('repacking and native data comparison require a directory')
        verify_archive(dist)
        raise SystemExit(0)
    if args.inventory:
        add_inventory(dist, args.inventory)
    if args.compare:
        compare_builds(dist, args.compare)
    if not args.compare or args.native_data or args.check_sources:
        verify(lambda name: (dist / name).read_bytes(), args.native_data, args.check_sources, not args.unpinned)
    if args.output:
        archive(dist, args.output)
