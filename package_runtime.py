"""Add Rizin's installed data to each program. The classic glue mounts it before the first core starts."""
from build_plugins import data as plugin_data, folders, inputs as plugin_inputs, modules, plugins
import ast
from configparser import ConfigParser
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

from plugin_kit import KIT, SOURCES as KIT_SOURCES, write_kit


ROOT = Path(__file__).resolve().parent
# gittip is the source commit that every program prints as part of its version.
DATA = {"types", "syscall", "opcodes", "reg", "arch", "asm", "format", "flag", "cons", "magic", "fortunes", "hud", "sigdb", "ghidra", "retdec", "plugins", "gittip"}
# what each program reads.
TOOL_DATA = {
    "rizin": DATA,
    "rz-asm": DATA - {"cons", "format", "magic", "fortunes", "hud", "sigdb", "retdec"},
    "rz-ax": {"gittip"},
    "rz-bin": DATA - {"cons", "fortunes", "hud", "sigdb", "ghidra", "retdec", "plugins"},
    "rz-diff": DATA - {"cons", "fortunes", "hud", "retdec"},
    "rz-find": {"magic", "ghidra", "retdec", "plugins", "gittip"},
    "rz-hash": {"gittip"},
}
# these lie beside the programs under their digest and are read when rizin opens them. the module has the start of each, which names it in lists.
LATER = re.compile(r'sigdb/|plugins/|retdec/|ghidra/(?!.*\.ldefs$)')
LATER_FOLDER = 'data'
LATER_START = 384
LICENSES = 'LICENSES.txt'
LIBRARIES = ('compiler-rt', 'libcxx', 'libcxxabi', 'libunwind')
LICENSE_NAME = re.compile(r'(copying|copyright|licen[cs]e|notice|exceptions-client)(?!.*\.(sh|jinja2)$)', re.I)
# the data travels in a section of the module: the folders as json, each with the size of its list and of its files, then for each the list and the files.
# a list has names and sizes, for a file for later its digest and whole size too. a start reads the folders only.
DATA_SECTION = 'rizin-data'
# emscripten reads preRun in both node and the browser worker.
MOUNT = 'var Module = typeof Module !== "undefined" ? Module : {};' + f"""
(function (module) {{
  const previous = module.preRun || [];
  module.preRun = [function () {{
    const fs = module.FS;
    const [data] = WebAssembly.Module.customSections(module.compiled, "{DATA_SECTION}");
    delete module.compiled;
    const list = (at, size) => JSON.parse(new TextDecoder().decode(new Uint8Array(data, at, size)));
    const index = new DataView(data).getUint32(0, true), folders = list(4, index);
    const add = function (parent, folder, offset, [base, size, digest, whole]) {{
      const name = folder + base, file = parent.node_ops.mknod(parent, base, 0o100666, 0);
      file.contents = new Uint8Array(data, offset, size);
      file.usedBytes = size;
      if (!digest) return;
      const start = file.contents;
      const {{ write, allocate, ...ops }} = file.stream_ops;
      const complete = function (node, end) {{
        if (end <= size || node.contents !== start) return;
        let bytes;
        try {{
          bytes = module.readLater ? module.readLater(digest, name, whole) : require("fs").readFileSync(__dirname + "/{LATER_FOLDER}/" + digest);
        }} catch (error) {{
          const said = new TextEncoder().encode("ERROR: " + name + " could not be read: " + error.message + "\\n");
          fs.write(fs.getStream(2), said, 0, said.length);
        }}
        if (!bytes || bytes.length !== whole) throw new fs.ErrnoError(29);
        node.contents = bytes;
      }};
      file.usedBytes = whole;
      file.mode = 0o100444;
      file.stream_ops = {{
        ...ops,
        read(stream, buffer, to, length, position) {{
          complete(stream.node, Math.min(position + length, whole));
          return ops.read(stream, buffer, to, length, position);
        }},
        mmap(stream, ...rest) {{
          complete(stream.node, whole);
          return ops.mmap(stream, ...rest);
        }},
        close(stream) {{ stream.node.contents = start; }}
      }};
    }};
    // a folder gets its files when somebody looks into it.
    const share = "/usr/local/share/rizin/";
    for (const [folder] of folders) fs.mkdirTree(share + folder);
    let offset = 4 + index;
    for (const [folder, names, size] of folders) {{
      const parent = fs.lookupPath(share + folder).node, {{ node_ops: ops, contents }} = parent, at = offset;
      const fill = function () {{
        parent.node_ops = ops;
        Object.defineProperty(parent, "contents", {{ value: contents, writable: true }});
        let start = at + names;
        for (const file of list(at, names)) {{
          add(parent, folder, start, file);
          start += file[1];
        }}
        return contents;
      }};
      offset += names + size;
      parent.node_ops = {{ ...ops, lookup(_, name) {{ fill(); return fs.lookupNode(parent, name); }} }};
      Object.defineProperty(parent, "contents", {{ get: fill, configurable: true }});
    }}
  }}].concat(previous);
}})(Module);
"""
# the glue does not keep the module it starts.
KEPT_MODULE = (
    (r"""receiveInstance\(result\[["']instance["']\]\);""", "receiveInstance(result['instance'], result['module']);"),
    (r"function receiveInstance\(instance, module\) {", "function receiveInstance(instance, module) {\n  Module['compiled'] = module;"),
)


# memory starts as zeros, so runs of them stay out of the file. each part between two of them costs time at the start, and browsers take 100,000.
ZEROS = 128
PARTS = 100000


def leb(value):
    out = bytearray()
    while value > 127:
        out.append(value & 127 | 128)
        value >>= 7
    return bytes([*out, value])


def number(data, at):
    value = shift = 0
    while (byte := data[at]) > 127:
        value |= (byte & 127) << shift
        at, shift = at + 1, shift + 7
    return value | byte << shift, at + 1


def without_zeros(module):
    """the program with its memory in parts, cut where many zeros lie."""
    sections, at = [], 8
    while at < len(module):
        kind = module[at]
        size, at = number(module, at + 1)
        sections.append((kind, module[at:at + size]))
        at += size
    parts = []
    for data in (data for kind, data in sections if kind == 11):
        count, at = number(data, 0)
        for _ in range(count):
            if data[at:at + 2] != b'\0\x41':
                raise SystemExit('The program has data without a fixed place')
            place, at = number(data, at + 2)
            size, at = number(data, at + 1)
            parts.append((place, data[at:at + size]))
            at += size
    if not parts:
        return module
    first = min(place for place, _ in parts)
    memory = bytearray(max(place + len(data) for place, data in parts) - first)
    for place, data in parts:
        memory[place - first:place - first + len(data)] = data
    parts, at = [], 0
    for zeros in [*re.finditer(rb'\0{%d,}' % ZEROS, memory), None]:
        end = zeros.start() if zeros else len(memory)
        if at < end:
            # the instruction reads a number with a sign, which needs a free bit.
            place = leb(first + at)
            if place[-1] > 63:
                place = place[:-1] + bytes([place[-1] | 128, 0])
            parts.append(b'\0\x41' + place + b'\x0b' + leb(end - at) + memory[at:end])
        at = zeros.end() if zeros else end
    if len(parts) > PARTS:
        raise SystemExit(f'{len(parts)} parts of data are more than a browser takes, raise ZEROS')
    changed = {11: leb(len(parts)) + b''.join(parts), 12: leb(len(parts))}
    sections = [(kind, changed.get(kind, data)) for kind, data in sections]
    return module[:8] + b''.join(bytes([kind]) + leb(len(data)) + data for kind, data in sections)


def data_section(files):
    text = lambda value: json.dumps(value, separators=(',', ':')).encode()
    folders, index, parts = {}, [], []
    for name, content in files.items():
        start = content[:LATER_START] if LATER.match(name) else content
        folder, slash, base = name.rpartition('/')
        folders.setdefault(folder + slash, []).append(([base, len(start)] + [hashlib.sha256(content).hexdigest(), len(content)] * (start is not content), start))
    for folder, found in folders.items():
        names, contents = text([entry for entry, _ in found]), b''.join(start for _, start in found)
        index.append([folder, len(names), len(contents)])
        parts += [names, contents]
    index, name = text(index), DATA_SECTION.encode()
    body = leb(len(name)) + name + len(index).to_bytes(4, 'little') + index + b''.join(parts)
    return b'\0' + leb(len(body)) + body


def mounted(glue):
    for pattern, kept in KEPT_MODULE:
        glue, count = re.subn(pattern, kept, glue)
        if count != 1:
            raise SystemExit(f'Emscripten changed its glue: {pattern}')
    return MOUNT + glue


def smaller(glue, module):
    """both files of a program, after the compiler's own tools took out what a start only has to read."""
    def setting(name):
        value = subprocess.check_output([shutil.which('em-config'), name], text=True).strip()
        return ast.literal_eval(value)[0] if value.startswith('[') else value
    terser = Path(setting('EMSCRIPTEN_ROOT')) / 'node_modules/terser/bin/terser'
    subprocess.run([Path(setting('BINARYEN_ROOT')) / 'bin/wasm-opt', '-O2', '--enable-mutable-globals', '--enable-sign-ext', module, '-o', module], check=True)
    subprocess.run([setting('NODE_JS'), terser, glue, '--compress', 'defaults=false', '--mangle', '-o', glue], check=True)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def abi_manifest():
    abi = json.loads((ROOT / 'session-abi.json').read_text())
    # the contract is for readers. its text can change without another digest.
    del abi['contract']
    return {'version': abi['version'], 'functions': sorted(abi['functions']),
            'sha256': hashlib.sha256(json.dumps(abi, separators=(',', ':'), sort_keys=True).encode()).hexdigest()}


def abi_table():
    """the table of README.md, from the contract."""
    contract = json.loads((ROOT / 'session-abi.json').read_text())['contract']
    rows = ['| function | since | returns | contract |', '|---|---|---|---|']
    for name, entry in [*contract['functions'].items(), *contract['hooks'].items()]:
        rows.append(f"| `{name.removeprefix('rzweb_')}` | {entry['since']} | {entry['returns']} | {entry['about']} |")
    return '\n'.join(rows)


def build_inputs():
    """Files of this repository that shape a build."""
    patches = (ROOT / 'patches/series').read_text().split()
    return ['build.sh', 'package_runtime.py', 'session-abi.json', *plugin_inputs(), 'plugin_kit.py', *KIT_SOURCES, *(f'patches/{name}' for name in (
        'series', 'rzweb_session_api.c', 'rzweb_emscripten_stubs.c', 'rzweb_mmap.js', 'edit_sources.py',
        'patch_threads.py', 'rz_emscripten_thread_stubs.h', *patches))]


def build_folder(version, variant, *tools):
    """name of the patched copy. it differs with everything that shapes a build."""
    inputs = hashlib.sha256('\0'.join(tools).encode())
    for name in build_inputs():
        inputs.update((ROOT / name).read_bytes())
    return f'.rizin-build-{version}-{variant}-{inputs.hexdigest()[:8]}'


def revision(repository):
    return subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=repository, text=True).strip()


def between_releases(repository):
    """the date of a source without a release. every state of the dev branch has the version of the next one."""
    ask = lambda *args: subprocess.check_output(['git', *args], cwd=repository, text=True).strip()
    return {} if ask('tag', '--points-at', 'HEAD') else {'sourceDate': ask('log', '-1', '--format=%cs')}


def source_tree(build):
    """Git tree of the patched sources. Rizin ignores its dependencies and build folders."""
    env = {**os.environ, 'GIT_INDEX_FILE': str(build / 'source-index')}

    def git(*args):
        return subprocess.check_output(['git', *args], cwd=build.parent, env=env, text=True).strip()

    git('read-tree', 'HEAD')
    git('add', '-A')
    return git('write-tree')


def wrapped(source):
    """wrap section and folder of every unpacked dependency. a wrap without a source names a folder of rizin's own."""
    for path in sorted((source / 'subprojects').glob('*.wrap')):
        wrap = ConfigParser(interpolation=None)
        wrap.read(path)
        section = wrap[next(name for name in wrap.sections() if name.startswith('wrap-'))]
        folder = source / 'subprojects' / section.get('directory', path.stem)
        if folder.is_dir() and section.keys() & {'url', 'source_url'}:
            yield path.stem, section, folder


def dependencies(source):
    """Commit or archive hash of every unpacked dependency."""
    return {name: section['source_hash'] if section.name == 'wrap-file' else revision(folder)
            for name, section, folder in wrapped(source)}


def license_files(folder):
    """license texts of a project. amalgamated sources have them only in comments."""
    files = {path.relative_to(folder): path for path in sorted(folder.rglob('*')) if path.is_file()}
    # retdec/build.sh compiles there. a finished program is not compiled again, and its texts lie in the sources too.
    files = {name: path for name, path in files.items() if not name.parts[0].startswith('made-')}
    found = {name.as_posix(): path.read_text() for name, path in files.items()
             if LICENSE_NAME.match(name.name) or 'LICENSES' in name.parts}
    return {name: text for name, text in found.items() if text.strip()} or {
        f'{name.as_posix()} ({i})': comment for name, path in files.items() if name.suffix in ('.c', '.h')
        for i, comment in enumerate(re.findall(r'/\*.*?\*/', path.read_text(), re.S), 1)
        if 'Permission is hereby granted' in comment}


def holders(*folders):
    """spdx texts are templates, so the names come from the tags in the sources."""
    return {'copyright holders named in its sources': '\n'.join(sorted({
        name.strip(' */') for folder in folders for path in folder.rglob('*')
        if path.suffix in ('.c', '.h', '.cpp', '.inc', '.js') and path.is_file()
        for name in re.findall(r'SPDX-FileCopyrightText:(.*)', path.read_text(errors='replace'))}))}


def license_text(source, names, plugins, emscripten):
    """terms of rizin and everything linked with it. each distinct text appears once."""
    texts, external = {}, {**{name: folder for name, _, folder in wrapped(source) if name in names}, **plugins}
    owned = {name: source / 'subprojects' / name for name in names if name not in external}

    def add(project, files):
        for name, text in files.items():
            if text.strip():
                texts.setdefault(text.strip(), []).append(f'{project}: {name}')

    top = [source / name for name in ('COPYING', 'COPYING.LESSER', 'REUSE.toml')]
    add('rizin', {path.relative_to(source).as_posix(): path.read_text()
                  for path in (*top, *sorted((source / 'LICENSES').iterdir()))})
    add('rizin', holders(source / 'librz', source / 'binrz'))
    for name, folder in sorted({**owned, **external}.items()):
        # the signatures name their license in the readme only.
        files = {'README.md': (folder / 'README.md').read_text()} if name == 'sigdb' else license_files(folder)
        if not files and name in external:
            raise SystemExit(f'No license text found for {name}')
        add(name, {**files, **holders(folder)})
    add('emscripten', {name: (emscripten / name).read_text()
                       for name in ('LICENSE', 'system/lib/libc/musl/COPYRIGHT', *(f'system/lib/{part}/LICENSE.TXT' for part in LIBRARIES))})
    rule = '=' * 80
    return 'Licenses of the software in this package.\n' + ''.join(
        f'\n{rule}\n' + '\n'.join(sorted(where)) + f'\n{rule}\n\n{text}\n' for text, where in texts.items())


def plugin_folders(build, variant):
    return folders(build) if variant == 'full' else {}


def provenance(build, variant, version):
    def info(name):
        return json.loads((build / 'meson-info' / f'{name}.json').read_text())

    compiler = info('intro-compilers')['host']['c']
    subprojects = info('intro-projectinfo')['subprojects']
    return {
        'compiler': {key: compiler[key] for key in ('id', 'version')},
        'meson': info('meson-info')['meson_version']['full'],
        'subprojects': dict(sorted((dep['name'], dep['version']) for dep in subprojects)),
        'dependencies': dependencies(build.parent),
        'tree': source_tree(build),
        'inputs': {name: digest(ROOT / name) for name in sorted(build_inputs())},
        'plugins': {name: revision(folder) for name, folder in plugin_folders(build, variant).items()},
    }


def package(build, dist, variant):
    emcc = shutil.which('emcc')
    if not emcc:
        raise SystemExit('Put emcc on PATH. The package includes the license texts of its runtime libraries.')
    installed = json.loads(subprocess.check_output(
        ["meson", "introspect", "--installed", build], text=True))
    files = {}
    for source, target in sorted(installed.items()):
        if not isinstance(target, str) or "/share/rizin/" not in target:
            continue
        relative = target.split("/share/rizin/", 1)[1]
        if relative.split("/")[0] not in DATA:
            continue
        path = Path(source)
        if path.is_dir():
            for entry in sorted(path.rglob("*")):
                # Meson excludes build definitions from installed themes.
                if entry.is_file() and entry.name != "meson.build":
                    name = (Path(relative) / entry.relative_to(path)).as_posix()
                    files[name] = entry.read_bytes()
        else:
            files[relative] = path.read_bytes()
    if variant == 'full':
        files.update((name, path.read_bytes()) for name, path in plugin_data(build).items())
        files.update((name, path.read_bytes()) for name, path in modules(build).items())
    for required in ("types/types-atomic.sdb", "types/cc-x86-64.sdb"):
        if required not in files:
            raise SystemExit(f"Missing required Rizin database: {required}")

    later = {name: {'sha256': hashlib.sha256(data).hexdigest(), 'bytes': len(data)}
             for name, data in files.items() if LATER.match(name)}
    shutil.rmtree(dist / LATER_FOLDER, ignore_errors=True)
    (dist / LATER_FOLDER).mkdir()
    for name, entry in later.items():
        (dist / LATER_FOLDER / entry['sha256']).write_bytes(files[name])
    for tool, groups in TOOL_DATA.items():
        glue = dist / f"{tool}.js"
        script = glue.read_bytes().decode()
        if DATA_SECTION in script:
            raise ValueError(f"{glue.name} already mounts installed data")
        glue.write_bytes(mounted(script).encode())
        module = dist / f"{tool}.wasm"
        smaller(glue, module)
        module.write_bytes(without_zeros(module.read_bytes()) + data_section({name: files[name] for name in files if name.split("/")[0] in groups}))
    kit = dist / KIT
    kit.unlink(missing_ok=True)
    if variant == 'full':
        write_kit(installed, sorted(build.parent.glob('COPYING*')), kit)
    # built in another folder it would be another package.
    for name, data in [*files.items(), *((path.name, path.read_bytes()) for path in dist.iterdir() if path.suffix in (".wasm", ".js"))]:
        if str(ROOT).encode() in data:
            raise SystemExit(f"{name} names the folder that it was built in")
    version = (dist / "VERSION").read_text().strip()
    origin = provenance(build, variant, version)
    terms = dist / LICENSES
    terms.write_text(license_text(build.parent, origin['subprojects'], plugin_folders(build, variant), Path(emcc).resolve().parent))
    manifest = {
        "schema": 2,
        "version": version,
        "sessionAbi": abi_manifest(),
        "provenance": origin,
        "licenses": {"sha256": digest(terms), "bytes": terms.stat().st_size},
        "databaseHashes": {name: hashlib.sha256(files[name]).hexdigest() for name in sorted(files)},
        "source": revision(build),
        **between_releases(build),
        "variant": variant,
        "plugins": [{key: plugin[key] for key in ("name", "url", "commit", "license", "commands", "settings")}
                    for plugin in (plugins() if variant == "full" else [])],
        "databases": sorted(files),
        "dataSection": DATA_SECTION,
        "later": later,
        **({"kit": {"sha256": digest(kit), "bytes": kit.stat().st_size}} if kit.exists() else {}),
        "toolData": {tool: sorted(groups) for tool, groups in TOOL_DATA.items()},
        "assets": {p.name: {"sha256": digest(p), "bytes": p.stat().st_size}
                   for p in sorted(dist.iterdir()) if p.suffix in (".wasm", ".js")},
    }
    (dist / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")


if __name__ == "__main__":
    if sys.argv[1] == '--folder':
        print(build_folder(*sys.argv[2:]))
    elif sys.argv[1] == '--abi-table':
        print(abi_table())
    else:
        package(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3])
