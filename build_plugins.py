"""Fetch, compile and link the plugins listed in plugins/. The package and the native reference take them from the same sources.

python3 build_plugins.py fetch                          gets every pinned commit, the only step that needs the network
python3 build_plugins.py compile <build> [jobs]         compiles them with the flags of a configured rizin, $CC and $CXX name the compilers
python3 build_plugins.py link <rizin source>            adds them to the programs that can use them
python3 build_plugins.py data <build> <share folder>    copies what they read
python3 build_plugins.py offer <build> [jobs]           compiles the libraries and lists what files of plugins can use from each program
"""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys

from plugin_modules import crossing, dialed, EXCEPTIONS, forwarders, link_module, Module, offered, settled, table

ROOT = Path(__file__).resolve().parent
CACHE = ROOT / '.plugins-src'
ARCHIVE = 'librz_plugins.a'
# links files of plugins into a running program.
LOADER = 'rzweb_plugins'
# starts programs that lie beside the engine.
RUNNER = 'rzweb_programs'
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
    return ['build_plugins.py', 'plugin_modules.py', *(f'patches/{name}' for name in (f'{LOADER}.js', f'{LOADER}.c', f'{RUNNER}.js', f'{RUNNER}.h', f'{RUNNER}.c')), *(f"plugins/{plugin['name']}.json" for plugin in plugins()),
            *(f"patches/plugins/{plugin['name']}/{patch}" for plugin in plugins() for patch in plugin.get('patches', [])),
            *(path.relative_to(ROOT).as_posix() for path in sorted((ROOT / 'patches/plugins').glob('*/*.sh')))]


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
    # several plugins can come from one repository.
    return CACHE / f"{Path(source['url']).stem}-{source['commit'][:12]}"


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
        for source, _ in repositories(plugin, ROOT):
            for line in source.get('fetch', []):
                subprocess.run(['bash', '-ec', line], cwd=cached(source), check=True)


def prepare(plugin, top):
    """a patched copy with everything that the plugin generates. the downloads stay as they are."""
    for source, folder in repositories(plugin, top):
        shutil.rmtree(folder, ignore_errors=True)
        folder.parent.mkdir(parents=True, exist_ok=True)
        git(ROOT, 'clone', '--quiet', '--no-checkout', str(cached(source)), str(folder))
        # a folder, or patterns.
        if part := source.get('part'):
            git(folder, 'sparse-checkout', 'set', *(['--no-cone', *part] if isinstance(part, list) else [part]))
        git(folder, 'checkout', '--quiet')
        if git(folder, 'rev-parse', 'HEAD') != source['commit']:
            raise SystemExit(f"The source of {source['name']} is not {source['commit']}. Remove {cached(source)} to get it again.")
    for patch in plugin.get('patches', []):
        subprocess.run(['git', 'apply', str(ROOT / 'patches/plugins' / plugin['name'] / patch)], cwd=top, check=True)
    # these programs run here and not in the browser.
    env = {name: value for name, value in os.environ.items() if name not in ('AR', 'RANLIB', 'STRIP', 'CFLAGS', 'LDFLAGS')} | {'PATCHES': str(ROOT / 'patches')}
    for line in plugin.get('generate', []):
        subprocess.run(['bash', '-ec', line], cwd=top, env={**env, 'CC': 'cc', 'CXX': 'c++'}, stdout=sys.stderr, check=True)


def rizin_flags(build):
    """where the source of rizin is, and the headers and definitions that it compiles its own core with."""
    entry = next(entry for entry in json.loads((build / 'compile_commands.json').read_text()) if '/librz/core/' in
                 os.path.normpath(os.path.join(entry['directory'], entry['file'])))
    source = os.path.normpath(os.path.join(entry['directory'], entry['file'])).partition('/librz/core/')[0]
    words, flags = iter(entry.get('arguments') or shlex.split(entry['command'])), []
    for word in words:
        if word.startswith('-D'):
            flags.append(word)
        elif word.startswith('-I') or word == '-isystem':
            option = '-I' if word.startswith('-I') else word
            path = os.path.normpath(os.path.join(entry['directory'], word[2:] if option == '-I' and word != '-I' else next(words)))
            flags += [option + path] if option == '-I' else [option, path]
    # without these a plugin leaves out the record that rizin loads it with.
    return source, [*flags, '-UCORELIB', '-URZ_PLUGIN_INCORE']


def in_browser():
    return Path(os.environ.get('CC', 'cc')).name == 'emcc'


def has_cxx():
    return any(not name.endswith('.c') for plugin in plugins() for group in plugin['sources'] for name in group['files'])


def add_runtime(archive):
    """the c++ library goes into the archive, so that a linker for c takes it."""
    script = [f'open {archive.name}']
    for name in ('libstdc++.a', 'libgcc_eh.a'):
        library = subprocess.check_output([os.environ.get('CXX', 'c++'), *shlex.split(os.environ.get('CFLAGS', '')), f'-print-file-name={name}'], cwd=archive.parent, text=True).strip()
        # a compiler in a container copies it to here.
        if Path(library).resolve() != (archive.parent / name).resolve():
            shutil.copy(library, archive.parent / name)
        script.append(f'addlib {name}')
    subprocess.run([os.environ.get('AR', 'ar'), '-M'], input='\n'.join([*script, 'save', 'end', '']), text=True, cwd=archive.parent, check=True)


def modules(build):
    """the files of plugins by their name below share/rizin."""
    later = Path(build) / 'plugins/later'
    return {f'plugins/{path.name}': path for path in sorted([*later.glob('*.so'), *later.glob('*.wasm')])}


def run_lines(build, what, top):
    """the lines of a program that is built by its own build, in its folder."""
    env = {**os.environ, 'PATCHES': str(ROOT / 'patches')}
    if not in_browser():
        # the flags of the fuzzer are for what it calls itself.
        env = {name: value for name, value in env.items() if name not in ('CFLAGS', 'LDFLAGS')}
    for line in what['build']:
        subprocess.run(['bash', '-ec', line], cwd=top / what.get('folder', '.'), env=env, stdout=sys.stderr, check=True)


def built_program(plugin, build, one, top, lines, file):
    """a program of its own does not depend on rizin. a finished one stays beside the downloads, for the next build."""
    result = top / one.get('folder', '.') / file
    compilers = [subprocess.check_output([os.environ.get(name, other), '--version'], text=True) for name, other in (('CC', 'cc'), ('CXX', 'c++'))]
    made_of = hashlib.sha256(json.dumps([plugin, lines, compilers]).encode())
    for path in sorted((ROOT / 'patches/plugins' / plugin['name']).iterdir()):
        made_of.update(path.name.encode() + path.read_bytes())
    kept = CACHE / 'made' / made_of.hexdigest()
    if kept.is_file():
        print(f"{one['name']} is there from an earlier build")
        shutil.copy(kept, result)
        return result
    run_lines(build, {**one, 'build': lines}, top)
    kept.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(result, kept.with_suffix('.new'))
    kept.with_suffix('.new').rename(kept)
    return result


def kinds(plugin):
    """a file with c++ is made for each kind of exceptions, the loader takes the one that the browser can run."""
    later = [name for group in plugin['sources'] if group.get('later') for name in group['files']]
    return list(EXCEPTIONS) if any(not name.endswith('.c') for name in later) else [None] * bool(later)


def split(plugin, build, objects):
    """the later groups become a file of their own, the program gets a function for each call into it."""
    if not kinds(plugin):
        return
    first, *files = (sorted(folder.glob(f"{plugin['name']}-*.o")) for folder in (objects, *(build / f'plugins/later/{kind}' for kind in kinds(plugin))))
    later = files[0]
    libraries = sorted((build / 'plugins/later').glob(f"{plugin['name']}-*.a"))
    calls, source = crossing(first, later), objects.parent / f"{plugin['name']}-later.c"
    # longjmp comes back through the program.
    jumps = ['setThrew'] * any('saveSetjmp' in Module(path.read_bytes()).needs for path in later)
    source.write_text(forwarders(plugin['name'], calls))
    subprocess.run([os.environ['CC'], '-O2', '-c', str(source), '-o', str(objects / f"{plugin['name']}-later.o")], check=True)
    for kind, later in zip(kinds(plugin), files):
        link_module([*later, *libraries], [*calls, *jumps], build / 'plugins/later' / f"{plugin['name']}{'-js' * (kind == 'js')}.so", kind)


def make_library(library, top, jobs, later):
    """an archive that comes out of the own build of a source, with the compiler of rizin."""
    folder, compiler = top / library['folder'], os.environ.get('CC', 'cc')
    env = {**os.environ, 'CC': compiler + ' -fPIC' * bool(later), 'MAKEFLAGS': f'-j{jobs}', 'SOURCE_DATE_EPOCH': '0'}
    for line in library['build']:
        subprocess.run(['bash', '-ec', line], cwd=folder, env=env, stdout=sys.stderr, check=True)
    return (folder / library['file']).resolve()


def unpacked(archive):
    """its objects, for an archive that takes them in."""
    ar, objects = os.environ.get('AR', 'ar'), archive.parent / 'objects-of-the-archive'
    objects.mkdir()
    subprocess.run([ar, 'x', str(archive)], cwd=objects, check=True)
    names = subprocess.run([ar, 't', str(archive)], stdout=subprocess.PIPE, text=True, check=True).stdout.split()
    if sorted(names) != sorted(path.name for path in objects.iterdir()):
        raise SystemExit(f'{archive.name} has two objects of one name.')
    return [objects / name for name in names]


def compile_all(build, jobs):
    build = Path(build).resolve()
    (source, flags), objects, made, work = rizin_flags(build), build / 'plugins/objects', [], []
    # the ones of the caller, which the fuzzer needs. those of the package are fixed.
    if not in_browser():
        flags += shlex.split(os.environ.get('CFLAGS', ''))
    for folder in (objects, build / 'plugins/later'):
        shutil.rmtree(folder, ignore_errors=True)
    for folder in (objects, *(build / f'plugins/later/{kind}' for kind in (None, *EXCEPTIONS))):
        folder.mkdir(parents=True)
    for plugin in plugins():
        top = build / 'plugins' / plugin['name']
        prepare(plugin, top)
        # in the browser the others are part of a program beside the engine.
        for library in [one for one in plugin.get('libraries', []) if one.get('later') or not in_browser()]:
            later = in_browser()
            made_library = make_library(library, top, jobs, later)
            if later:
                shutil.copy(made_library, build / 'plugins/later' / f"{plugin['name']}-{made_library.name}")
            else:
                made += unpacked(made_library)
        for group in plugin['sources']:
            own = [f"-Drizin_plugin=rizin_plugin_{group['library']}"] if 'library' in group else []
            more = [flag.replace('{rizin}', source) for flag in group.get('flags', [])]
            for name in group['files']:
                file = (Path(group.get('folder', '.')) / name).as_posix()
                compiler = os.environ.get('CC', 'cc') if file.endswith('.c') else os.environ.get('CXX', 'c++')
                later = in_browser() and group.get('later')
                for kind in kinds(plugin) if later else [None]:
                    target = (build / f'plugins/later/{kind}' if later else objects) / (f"{plugin['name']}-{file}".replace('/', '-') + '.o')
                    linked_later = ['-fPIC', *EXCEPTIONS.get(None if file.endswith('.c') else kind, ())[:1]] if later else []
                    work.append((top, [compiler, '-O2', f'-ffile-prefix-map={top}={plugin["name"]}', *own, *linked_later, *more, *flags, f"-I{ROOT / 'patches'}",
                                       '-c', file, '-o', str(target)]))
    for program, libraries in linked().items():
        listing = build / 'plugins' / f'{program}.c'
        listing.write_text('#include <rz_lib.h>\n\n' + ''.join(f'extern RzLibStruct rizin_plugin_{name};\n' for name in libraries)
                         + '\nconst RzLinkedPlugin rz_linked_plugins[] = {\n'
                         + ''.join(f'\t{{ "{name}", &rizin_plugin_{name} }},\n' for name in libraries) + '\t{ NULL, NULL }\n};\n')
        work.append((build / 'plugins', [os.environ.get('CC', 'cc'), '-O2', *flags, '-c', listing.name, '-o', f'{program}.o']))
    if in_browser():
        work.append((build / 'plugins', [os.environ['CC'], '-O2', f'-ffile-prefix-map={ROOT}/=', *flags, '-c', str(ROOT / 'patches' / f'{LOADER}.c'), '-o', f'{LOADER}.o']))
    else:
        work.append((build / 'plugins', [os.environ.get('CC', 'cc'), '-O2', *flags, '-c', str(ROOT / 'patches' / f'{RUNNER}.c'), '-o', str(objects / f'{RUNNER}.o')]))
    with ThreadPoolExecutor(jobs) as pool:
        for done, (_, command) in zip(pool.map(lambda job: subprocess.run(job[1], cwd=job[0]), work), work):
            if done.returncode:
                raise SystemExit(f'{command[-3]} does not compile')
    for plugin in plugins():
        top = build / 'plugins' / plugin['name']
        if in_browser():
            split(plugin, build, objects)
            for one in plugin.get('programs', []):
                program = build / 'plugins/later' / f"{one['name']}.wasm"
                shutil.copy(built_program(plugin, build, one, top, one['build'], one['file']), program)
                program.write_bytes(settled(program.read_bytes()))
            continue
        # the native rizin starts these as processes, build.sh puts them into its share/rizin/plugins.
        for one in plugin.get('programs', []):
            if 'native' in one:
                (build / 'plugins/programs').mkdir(exist_ok=True)
                shutil.copy(built_program(plugin, build, one, top, one['native'], one['name']), build / 'plugins/programs')
    archive = build / 'plugins' / ARCHIVE
    archive.unlink(missing_ok=True)
    subprocess.run([os.environ.get('AR', 'ar'), 'rcs', str(archive), *map(str, [*sorted(objects.iterdir()), *made])], check=True)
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


def offer(build, jobs):
    build = Path(build).resolve()
    commands = {program: subprocess.check_output(['ninja', '-C', str(build), '-t', 'commands', f'binrz/{program}/{program}.js'], text=True).splitlines()[-1]
                for program in linked()}
    archives = {program: list(dict.fromkeys(word for word in shlex.split(command) if word.endswith('.a') and not word.endswith(ARCHIVE)))
                for program, command in commands.items()}
    objects = {program: [word for word in shlex.split(command) if word.endswith('.o') and not word.endswith('-offers.o')] for program, command in commands.items()}
    made = {name for names in [*archives.values(), *objects.values()] for name in names if not Path(name).is_absolute()}
    subprocess.run(['ninja', '-C', str(build), f'-j{jobs}', *sorted(made)], check=True)
    wanted = {name for path in modules(build).values() for name in Module(path.read_bytes()).wants}
    for program, names in archives.items():
        # plugins of one's own are for the shell only.
        headers = [build.parent / 'librz/include', build / 'librz/include'] if program == 'rizin' else None
        names = [build / name for name in names] + [build / 'plugins' / ARCHIVE]
        found = offered(names, wanted, headers)
        # a number costs time in each call, so what the files here call keeps a place of its own.
        groups = dialed({name: function for name, function in found.items() if name not in wanted}, names + [build / name for name in objects[program]])
        source = build / 'plugins' / f'{program}-offers.c'
        source.write_text(table(found, groups))
        subprocess.run([os.environ['CC'], '-O2', '-w', '-fno-builtin', '-c', str(source), '-o', str(source.with_suffix('.o'))], check=True)
        print(f'{program} offers {len(found)} names to plugins, {sum(map(len, groups.values()))} of them through {len(groups)} functions')


def linked():
    """the libraries of each program that has any."""
    found = {program: [group['library'] for plugin in plugins() for group in plugin['sources'] if group.get('kind') in handled]
             for program, handled in PROGRAMS.items()}
    return {program: libraries for program, libraries in found.items() if libraries}


def link(source):
    # meson puts the folders in, so the patched sources are the same in every folder.
    made = lambda name: f"meson.project_build_root() / 'plugins/{name}'"
    loader = [made(f'{LOADER}.o'), "'-sALLOW_TABLE_GROWTH=1'", "'-Wl,--export=__stack_pointer'",
              *(f"'--js-library=' + (meson.project_source_root() / '../patches/{name}.js')" for name in (LOADER, RUNNER))]
    # musl-gcc leaves out the table that finds the handlers of a static program.
    extra = loader if in_browser() else ["'-Wl,--eh-frame-hdr'"] * has_cxx()
    for program in linked():
        path = Path(source) / 'binrz' / program / 'meson.build'
        text = path.read_text()
        start = text.index(f"executable('{program}'")
        end = text.index('\n)', start)
        block, items = text[start:end], ', '.join([made(f'{program}.o'), made(ARCHIVE), *[made(f'{program}-offers.o')] * in_browser(), *extra])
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
    elif action == 'offer':
        offer(args[0], int(args[1]) if args[1:] else os.cpu_count())
    else:
        raise SystemExit(__doc__)
