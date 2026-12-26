"""Fetch, compile and link the plugins listed in plugins/. The package and the native reference take them from the same sources.

python3 build_plugins.py fetch                          gets every pinned commit, the only step that needs the network
python3 build_plugins.py compile <build> [jobs]         compiles them with the flags of a configured rizin, $CC and $CXX name the compilers
python3 build_plugins.py link <rizin source> <build>    adds them to the programs that can use them
python3 build_plugins.py data <build> <share folder>    copies what they read
"""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
CACHE = ROOT / '.plugins-src'
ARCHIVE = 'librz_plugins.a'
# c++ throws. the default of emscripten asks javascript at every call that could.
EXCEPTIONS = ['-fwasm-exceptions']
CODE = {'asm', 'analysis', 'parse', 'arch'}
FILES = {'bin', 'bin_xtr', 'demangler'}
OTHERS = {'io', 'crypto', 'hash', 'egg', 'lang'}
# the kinds that each program has a handler for. rz-find runs commands on its hits.
PROGRAMS = {
    'rizin': {'core'} | CODE | FILES | OTHERS,
    'rz-find': {'core'} | CODE | FILES | OTHERS,
    'rz-diff': CODE | FILES,
    'rz-asm': CODE - {'parse'},
    'rz-bin': FILES,
}


def plugins():
    """every plugin, in the order in which it is registered."""
    return [json.loads(path.read_text()) for path in sorted((ROOT / 'plugins').glob('*.json'))]


def inputs():
    """files of this repository that shape the plugins."""
    return ['build_plugins.py', *(f"plugins/{plugin['name']}.json" for plugin in plugins()),
            *(f"patches/plugins/{plugin['name']}/{patch}" for plugin in plugins() for patch in plugin.get('patches', []))]


def repositories(plugin, top):
    """each repository of a plugin with its folder. what it needs lies inside of it, as its own build expects."""
    return [(plugin, top), *((need, top / need['folder']) for need in plugin.get('needs', []))]


def pins():
    return {source['name']: source['commit'] for plugin in plugins() for source, _ in repositories(plugin, ROOT)}


def folders(build):
    """the patched sources of every repository, by name."""
    return {source['name']: folder for plugin in plugins()
            for source, folder in repositories(plugin, Path(build) / 'plugins' / plugin['name'])}


def git(folder, *args):
    return subprocess.check_output(['git', '-c', 'advice.detachedHead=false', *args], cwd=folder, text=True).strip()


def cached(source):
    return CACHE / f"{source['name']}-{source['commit'][:12]}"


def fetch():
    for plugin in plugins():
        for source, _ in repositories(plugin, ROOT):
            if not re.fullmatch('[0-9a-f]{40}', source['commit']):
                raise SystemExit(f"The commit of {source['name']} has to be a whole hash.")
            folder = cached(source)
            if (folder / '.git').is_dir() and git(folder, 'rev-parse', '--verify', '--quiet', 'HEAD^{commit}') == source['commit']:
                continue
            print(f"Fetching {source['name']} {source['commit']}", flush=True)
            shutil.rmtree(folder, ignore_errors=True)
            folder.mkdir(parents=True)
            git(folder, 'init', '--quiet')
            git(folder, 'fetch', '--quiet', '--depth', '1', source['url'], source['commit'])
            git(folder, 'checkout', '--quiet', 'FETCH_HEAD')


def prepare(plugin, top):
    """a patched copy with everything that the plugin generates. the downloads stay as they are."""
    for source, folder in repositories(plugin, top):
        shutil.rmtree(folder, ignore_errors=True)
        folder.parent.mkdir(parents=True, exist_ok=True)
        git(ROOT, 'clone', '--quiet', '--no-checkout', str(cached(source)), str(folder))
        if 'paths' in source:
            git(folder, 'sparse-checkout', 'set', '--no-cone', *source['paths'])
        git(folder, 'checkout', '--quiet')
        if git(folder, 'rev-parse', 'HEAD') != source['commit']:
            raise SystemExit(f"The source of {source['name']} is not {source['commit']}. Remove {cached(source)} to get it again.")
    for patch in plugin.get('patches', []):
        subprocess.run(['git', 'apply', str(ROOT / 'patches/plugins' / plugin['name'] / patch)], cwd=top, check=True)
    # these programs run here and not in the browser.
    env = {name: value for name, value in os.environ.items() if name not in ('AR', 'RANLIB', 'STRIP', 'CFLAGS', 'LDFLAGS')}
    for line in plugin.get('generate', []):
        subprocess.run(['bash', '-ec', line], cwd=top, env={**env, 'CC': 'cc', 'CXX': 'c++'}, stdout=sys.stderr, check=True)


def rizin_flags(build):
    """the headers and definitions that rizin compiles its own core with."""
    entry = next(entry for entry in json.loads((build / 'compile_commands.json').read_text()) if '/librz/core/' in
                 os.path.normpath(os.path.join(entry['directory'], entry['file'])))
    words, flags = iter(entry.get('arguments') or shlex.split(entry['command'])), []
    for word in words:
        if word.startswith('-D'):
            flags.append(word)
        elif word.startswith('-I') or word == '-isystem':
            option = '-I' if word.startswith('-I') else word
            path = os.path.normpath(os.path.join(entry['directory'], word[2:] if option == '-I' and word != '-I' else next(words)))
            flags += [option + path] if option == '-I' else [option, path]
    # without these a plugin leaves out the record that rizin loads it with.
    return [*flags, '-UCORELIB', '-URZ_PLUGIN_INCORE']


def in_browser():
    return Path(os.environ.get('CC', 'cc')).name == 'emcc'


def has_cxx():
    return any(not name.endswith('.c') for plugin in plugins() for group in plugin['sources'] for name in group['files'])


def add_runtime(archive):
    """the c++ library goes into the archive, so that a linker for c takes it."""
    script = [f'open {archive.name}']
    for name in ('libstdc++.a', 'libgcc_eh.a'):
        library = subprocess.check_output([os.environ.get('CXX', 'c++'), f'-print-file-name={name}'], cwd=archive.parent, text=True).strip()
        # a compiler in a container copies it to here.
        if Path(library).resolve() != (archive.parent / name).resolve():
            shutil.copy(library, archive.parent / name)
        script.append(f'addlib {name}')
    subprocess.run([os.environ.get('AR', 'ar'), '-M'], input='\n'.join([*script, 'save', 'end', '']), text=True, cwd=archive.parent, check=True)


def compile_all(build, jobs):
    build = Path(build).resolve()
    flags, objects, work = rizin_flags(build), build / 'plugins/objects', []
    shutil.rmtree(objects, ignore_errors=True)
    objects.mkdir(parents=True)
    for plugin in plugins():
        top = build / 'plugins' / plugin['name']
        prepare(plugin, top)
        for group in plugin['sources']:
            own = [f"-Drizin_plugin=rizin_plugin_{group['library']}"] if 'library' in group else []
            for name in group['files']:
                file = (Path(group.get('folder', '.')) / name).as_posix()
                compiler = [os.environ.get('CC', 'cc')] if file.endswith('.c') else [os.environ.get('CXX', 'c++'), *EXCEPTIONS * in_browser()]
                target = objects / (f"{plugin['name']}-{file}".replace('/', '-') + '.o')
                work.append((top, [*compiler, '-O2', f'-ffile-prefix-map={top}={plugin["name"]}', *own, *group.get('flags', []), *flags,
                                   '-c', file, '-o', str(target)]))
    for program, libraries in linked().items():
        table = build / 'plugins' / f'{program}.c'
        table.write_text('#include <rz_lib.h>\n\n' + ''.join(f'extern RzLibStruct rizin_plugin_{name};\n' for name in libraries)
                         + '\nconst RzLinkedPlugin rz_linked_plugins[] = {\n'
                         + ''.join(f'\t{{ "{name}", &rizin_plugin_{name} }},\n' for name in libraries) + '\t{ NULL, NULL }\n};\n')
        work.append((build / 'plugins', [os.environ.get('CC', 'cc'), '-O2', *flags, '-c', table.name, '-o', f'{program}.o']))
    with ThreadPoolExecutor(jobs) as pool:
        for done, (_, command) in zip(pool.map(lambda job: subprocess.run(job[1], cwd=job[0]), work), work):
            if done.returncode:
                raise SystemExit(f'{command[-3]} does not compile')
    archive = build / 'plugins' / ARCHIVE
    archive.unlink(missing_ok=True)
    subprocess.run([os.environ.get('AR', 'ar'), 'rcs', str(archive), *map(str, sorted(objects.iterdir()))], check=True)
    if has_cxx() and not in_browser():
        add_runtime(archive)
    print(f"Plugins: {', '.join(plugin['name'] for plugin in plugins())}")


def data(build):
    """what the plugins read, by its name below share/rizin."""
    found = {}
    for plugin in plugins():
        for pattern in plugin.get('data', {}).get('files', []):
            for path in sorted((Path(build) / 'plugins' / plugin['name']).glob(pattern)):
                if found.setdefault(name := f"{plugin['data']['folder']}/{path.name}", path) != path:
                    raise SystemExit(f'Two files want to be {name}')
    return found


def linked():
    """the libraries of each program that has any."""
    found = {program: [group['library'] for plugin in plugins() for group in plugin['sources'] if group.get('kind') in kinds]
             for program, kinds in PROGRAMS.items()}
    return {program: libraries for program, libraries in found.items() if libraries}


def link(source, build):
    # musl-gcc leaves out the table that finds the handlers of a static program.
    extra = [repr(flag) for flag in (EXCEPTIONS if in_browser() else ['-Wl,--eh-frame-hdr']) if has_cxx()]
    for program in linked():
        path = Path(source) / 'binrz' / program / 'meson.build'
        text = path.read_text()
        start = text.index(f"executable('{program}'")
        end = text.index('\n)', start)
        block, items = text[start:end], ', '.join([f"'{build}/plugins/{program}.o'", f"'{build}/plugins/{ARCHIVE}'", *extra])
        changed, count = re.subn(r'link_args: \[(.+)\]', lambda found: f'link_args: [{found[1]}, {items}]', block)
        if not count:
            changed, count = re.subn(r'\n  install: true,', f'\n  link_args: [{items}],\n  install: true,', block)
        if count != 1:
            raise SystemExit(f'No place for the plugins in {path}')
        path.write_text(text[:start] + changed + text[end:])


if __name__ == '__main__':
    action, *args = sys.argv[1:]
    if action == 'fetch':
        fetch()
    elif action == 'compile':
        compile_all(args[0], int(args[1]) if args[1:] else os.cpu_count())
    elif action == 'link':
        link(*args)
    elif action == 'data':
        for name, path in data(args[0]).items():
            (Path(args[1]) / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(path, Path(args[1]) / name)
    else:
        raise SystemExit(__doc__)
