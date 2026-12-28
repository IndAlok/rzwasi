"""Plugins in files of their own, which a running rizin links with patches/rzweb_plugins.js.

A group of plugins/<name>.json with "later" lies in such a file. For each call into it the program keeps a function that reads the file at its first use.
"""
from functools import lru_cache
from pathlib import Path
import re
import subprocess
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent
TYPES = {0x7f: 'int', 0x7e: 'long long', 0x7d: 'float', 0x7c: 'double'}
FLAGS = ['-O2', '-sSIDE_MODULE=2', '-sWASM_BIGINT=1', '-sEMULATE_FUNCTION_POINTER_CASTS=1', '-Wl,-Bsymbolic']
# a file brings what the compiler adds to it.
RUNTIME = ['libcompiler_rt']
# the two kinds of exceptions, and the c++ library for each. those of webassembly are fast, but not in every browser.
EXCEPTIONS = {
    'wasm': ('-fwasm-exceptions', ['libc++-except', 'libc++abi-except', 'libunwind-except']),
    'js': ('-fexceptions', ['libc++', 'libc++abi']),
}
# kinds of relocations: a place in the table of functions, and those with one number more.
SEATS = {1, 2, 12, 18, 19, 24}
ADDED = {3, 4, 5, 8, 9, 11, 14, 15, 16, 17, 21, 22, 23, 25}
# what the loader calls for exceptions of the second kind.
THROWING = ['__cxa_can_catch', '__cxa_is_pointer_type', '__cxa_increment_exception_refcount', '__cxa_decrement_exception_refcount', 'setThrew', 'setTempRet0']
# the c library as its own headers name it, and what compiler and c++ library use without a header.
LIBC_HEADERS = '''assert ctype wctype wchar math fenv stdio stdlib string strings time errno inttypes libgen search unistd sys/stat sys/mman sys/time
    dirent fcntl locale langinfo getopt fnmatch glob regex malloc iconv uchar'''.split()
LIBC_MORE = '''__cxa_atexit __small_printf __small_fprintf __small_sprintf __small_vfprintf __small_vsprintf iprintf fiprintf siprintf
    vfiprintf vsiprintf vsniprintf __ctype_b_loc __ctype_tolower_loc __ctype_toupper_loc __ctype_get_mb_cur_max pthread_mutex_lock pthread_mutex_trylock
    pthread_mutex_unlock pthread_mutex_init pthread_mutex_destroy pthread_mutexattr_init pthread_mutexattr_settype pthread_mutexattr_destroy
    pthread_cond_broadcast pthread_cond_signal pthread_cond_wait pthread_once strftime strftime_l abort exit gettimeofday __assert_fail'''.split()
# nothing here can start programs, wait for a signal or share memory.
LIBC_ABSENT = set('''execl execle execlp execv execve execvp execvpe fexecve alarm ualarm setitimer getitimer pause shm_open shm_unlink posix_openpt
    grantpt unlockpt ptsname ptsname_r brk sbrk'''.split())


class Module:
    """the names of a webassembly object or module: what it defines for others, what it needs."""

    def __init__(self, data):
        self.data, self.at = data, 8
        # the types of its functions by number, then by name.
        self.bodies, self.kinds = [], {}
        self.types, self.needs, self.wants, self.defines = [], {}, set(), {}
        # the symbols by number, and those of functions whose place in the table something asks for.
        self.names, self.functions, self.seated = [], {}, set()
        while self.at < len(data):
            kind, size = self.byte(), self.number()
            end = self.at + size
            if kind == 1:
                for _ in range(self.number()):
                    self.byte()
                    self.types.append(tuple(tuple(self.byte() for _ in range(self.number())) for _ in range(2)))
            elif kind == 2:
                self.imports()
            elif kind == 3:
                self.bodies = [self.types[self.number()] for _ in range(self.number())]
            elif kind == 0:
                about = self.text()
                if about == 'linking':
                    self.number()
                    while self.at < end:
                        part, stop = self.byte(), self.number() + self.at
                        if part == 8:
                            self.symbols()
                        self.at = stop
                elif about in ('reloc.CODE', 'reloc.DATA'):
                    self.relocations()
            self.at = end
        del self.data

    def byte(self):
        self.at += 1
        return self.data[self.at - 1]

    def number(self):
        value = shift = 0
        while True:
            byte = self.byte()
            value |= (byte & 127) << shift
            shift += 7
            if byte < 128:
                return value

    def text(self):
        size = self.number()
        self.at += size
        return self.data[self.at - size:self.at].decode()

    def imports(self):
        for _ in range(self.number()):
            source, name, kind = self.text(), self.text(), self.byte()
            if kind == 0:
                self.needs[name] = self.types[self.number()]
            elif kind == 3:
                self.at += 2
            else:
                if kind in (1, 4):
                    self.byte()
                if kind != 4:
                    for _ in range(1 + (self.number() & 1)):
                        self.number()
                else:
                    self.number()
            if kind == 0 or source.startswith('GOT.'):
                self.wants.add(name)

    def symbols(self):
        imported = list(self.needs)
        for _ in range(self.number()):
            kind, flags, name = self.byte(), self.number(), None
            defined = not flags & 16
            if kind != 1:
                index = self.number()
            if kind != 3 and (kind == 1 or defined or flags & 64):
                name = self.text()
            # a static function has its name for itself.
            self.names.append(None if flags & 2 else imported[index] if kind == 0 and name is None else name)
            if kind == 0 and defined:
                self.functions.setdefault(index, set()).add(self.names[-1])
            if kind == 1 and defined:
                for _ in range(3):
                    self.number()
            # neither local nor hidden.
            if defined and kind in (0, 1) and not flags & 6:
                self.defines[name] = kind == 0
                if kind == 0 and self.bodies:
                    self.kinds[name] = self.bodies[index - len(imported)]

    def relocations(self):
        self.number()
        for _ in range(self.number()):
            kind, _, symbol = self.number(), self.number(), self.number()
            if kind in ADDED:
                self.number()
            if kind in SEATS:
                self.seated.add(self.names[symbol])


def members(path):
    """the objects of an archive. a thin one only names them."""
    data, at, long = path.read_bytes(), 8, b''
    thin = data[:7] == b'!<thin>'
    while at < len(data):
        name, size = data[at:at + 16].strip(), int(data[at + 48:at + 58])
        at += 60
        inside = not thin or name in (b'/', b'//')
        if name == b'//':
            long = data[at:at + size]
        elif name != b'/':
            if not inside and name[:1] == b'/':
                # gnu ar ends the field with a slash.
                name = long[int(name[1:].rstrip(b' /')):].split(b'\n')[0]
            yield data[at:at + size] if inside else (path.parent / name.rstrip(b'/').decode()).read_bytes()
        at += size + (size & 1) if inside else 0


@lru_cache(None)
def read(path):
    """the objects of an archive, or the one that the file is."""
    path = Path(path)
    return [Module(data) for data in ([path.read_bytes()] if path.suffix == '.o' else members(path)) if data[:4] == b'\0asm']


def defined(paths, about='defines'):
    found = {}
    for path in paths:
        for module in read(path):
            found = getattr(module, about) | found
    return found


def seated(modules):
    """functions that have a place in the table for the program itself, under each of their names."""
    found = {name for module in modules for name in module.seated}
    for names in (names for module in modules for names in module.functions.values()):
        if names & found - {None}:
            found |= names
    return found - {None}


def crossing(first, later):
    """the functions that the program calls in the file, with their types."""
    first, later = ([Module(path.read_bytes()) for path in objects] for objects in (first, later))
    inside = {name for module in later for name in module.defines}
    return {name: kind for module in first for name, kind in sorted(module.needs.items()) if name in inside}


def forwarders(plugin, calls):
    """c functions that stand in the program for those of the file."""
    lines = ['extern void *rzweb_later(const char *plugin, const char *name);']
    for name, (takes, gives) in calls.items():
        back, types = TYPES[gives[0]] if gives else 'void', ', '.join(TYPES[kind] for kind in takes) or 'void'
        named = ', '.join(f'{TYPES[kind]} a{i}' for i, kind in enumerate(takes)) or 'void'
        lines += ['', f'{back} {name}({named}) {{', f'\tstatic {back} (*real)({types});', f'\tif (!real && !(real = rzweb_later("{plugin}", "{name}"))) {{',
                  f'\t\treturn{" 0" if gives else ""};', '\t}', f'\t{"return " if gives else ""}real({", ".join(f"a{i}" for i in range(len(takes)))});', '}']
    return '\n'.join(lines) + '\n'


# how many numbers stand behind an instruction.
NUMBERS = {**dict.fromkeys([2, 3, 4, *range(6, 10), 12, 13, 16, 18, 24, *range(32, 39), *range(63, 67), 208, 210], 1), **dict.fromkeys([17, 19, *range(40, 63)], 2)}
# those with 252 in front, which have a number of their own.
MORE_NUMBERS = {8: 2, 9: 1, 10: 2, 11: 1, 12: 2, 13: 1, 14: 2, 15: 1, 16: 1, 17: 1}

EMPTY_TRY = b'\x06\x40'


def settled(data):
    """a call whose exception goes elsewhere than that of the next one has a block of its own. clang writes it in front of the block of the next call
    or inside, as its objects happen to lie in memory, so two builds differ. here it is always in front."""
    if EMPTY_TRY * 2 not in data:
        return data
    data, at = bytearray(data), 8

    def number():
        nonlocal at
        value = shift = 0
        while True:
            byte = data[at]
            at, value, shift = at + 1, value | (byte & 127) << shift, shift + 7
            if byte < 128:
                return value

    while at < len(data):
        section, at = data[at], at + 1
        stop = number() + at
        for _ in range(number() if section == 10 else 0):
            end, blocks = number() + at, []
            for _ in range(2 * number()):
                number()
            while at < end:
                begin, code = at, data[at]
                at += 1
                if code == 14:
                    count = number() + 1
                elif code == 28:
                    count = number()
                elif code == 252:
                    count = MORE_NUMBERS.get(number(), 0)
                else:
                    count = NUMBERS.get(code, 0)
                    at += {67: 4, 68: 8}.get(code, 0)
                for _ in range(count):
                    number()
                if code in (2, 3, 4, 6):
                    blocks.append(SimpleNamespace(start=begin, front=at, inner=[], leaves=False))
                elif code in (7, 9, 12, 13, 14, 25) and blocks:
                    blocks[-1].leaves = True
                elif code in (11, 24) and blocks:
                    block, made = blocks.pop(), []
                    start, around = block.start, blocks[-1] if blocks else SimpleNamespace(start=0, front=0, leaves=False)
                    if code == 24:
                        for one, last in block.inner:
                            # one block less stands around it.
                            data[start:last] = data[one:last - 1] + bytes([data[last - 1] - 1]) + EMPTY_TRY
                            made.append((start, last - 2))
                            start = last - 2
                        made.append((start, at))
                    for one, last in made:
                        if one == around.front and data[one:one + 2] == data[around.start:around.start + 2] == EMPTY_TRY and data[last - 2] == 24 and data[last - 1] and not (last == at and block.leaves):
                            around.inner.append((one, last))
                            around.front = last
                        else:
                            around.leaves = True
                    around.leaves |= block.leaves
            if at != end:
                raise SystemExit('A function of the file cannot be read')
        at = stop
    return bytes(data)


def link_module(objects, exports, target, exceptions=None, run=subprocess.run):
    """a file of its own from position independent objects. c++ names the kind of its exceptions."""
    flag, more = EXCEPTIONS.get(exceptions, (None, []))
    libraries = RUNTIME + more
    run(['embuilder', '--pic', 'build', *libraries], check=True)
    cache = Path(subprocess.check_output(['em-config', 'CACHE'], text=True).strip()) / 'sysroot/lib/wasm32-emscripten/pic'
    names = [*exports, *THROWING * (exceptions == 'js')]
    run(['em++' if flag else 'emcc', *FLAGS, *[flag] * bool(flag), f"-sEXPORTED_FUNCTIONS={','.join('_' + name for name in names)}",
         *map(str, objects), *(str(cache / f'{name}.a') for name in libraries), '-o', str(target)], check=True)
    if flag:
        # it asks for weak functions that it has itself.
        merge = Path(subprocess.check_output(['em-config', 'BINARYEN_ROOT'], text=True).strip()) / 'bin/wasm-merge'
        # with bulk memory it writes a section that safari 14 refuses, and nothing in the file uses it.
        run([str(merge), '--all-features', *['--disable-bulk-memory'] * (exceptions == 'js'), str(target), 'env', '-o', str(target)], check=True)
    target.write_bytes(settled(target.read_bytes()))


def system(*names):
    folder = Path(subprocess.check_output(['em-config', 'CACHE'], text=True).strip()) / 'sysroot/lib/wasm32-emscripten'
    return [folder / f'{name}.a' for name in names] if names else [path for path in sorted(folder.glob('*.a')) if '-' not in path.name or 'noexcept' in path.name]


def offered(archives, wanted, headers=None):
    """names of the program for its files. with headers every public name of rizin and of the c library too, for plugins of one's own."""
    libc, rizin = defined(system('libc', 'libdlmalloc')), defined(archives)
    names = set(wanted)
    if headers:
        words = lambda paths: {word for path in paths for word in re.findall(r'[A-Za-z_]\w*', path.read_text(errors='replace'))}
        names |= words(path for folder in headers for path in Path(folder).rglob('*.h')) & rizin.keys()
        include = system('libc')[0].parents[2] / 'include'
        names |= (words(include / f'{name}.h' for name in LIBC_HEADERS) & libc.keys()) - LIBC_ABSENT | set(LIBC_MORE)
    known = {name: True for name in LIBC_MORE} | libc | rizin
    return {name: known[name] for name in sorted(names) if name in known}


def dialed(names, archives):
    """the functions that only files of plugins ask for, by type. each has a number there, a place in the table for each would slow every start."""
    kinds, taken = defined([*archives, *system('libc', 'libdlmalloc')], 'kinds'), seated([module for path in [*archives, *system()] for module in read(path)])
    groups = {}
    for name, function in names.items():
        # the number takes one of the sixteen values of a call.
        if function and name not in taken and kinds.get(name) and len(kinds[name][0]) < 16:
            groups.setdefault(kinds[name], []).append(name)
    return groups


def table(names, groups):
    """the names and where each lies, as c: addresses of objects and places of functions, then for each group the function that calls one by its number."""
    dialed = {name for group in groups.values() for name in group}
    plain = {name: function for name, function in names.items() if name not in dialed}
    lines = [f'extern {f"void {name}(void)" if function else f"char {name}[]"};' for name, function in plain.items()]
    for number, ((takes, gives), group) in enumerate(groups.items()):
        back, types = TYPES[gives[0]] if gives else 'void', [TYPES[kind] for kind in takes]
        lines += [f'extern {back} {name}({", ".join(types) or "void"});' for name in group]
        # the type of each call through the table, so it needs no function in front of it and no way to call it for javascript.
        lines += [f'static long long dial{number}({", ".join(["long long at", *(f"long long v{i}" for i in range(15))])}) {{']
        lines += [f'\t{kind} a{i};\n\t__builtin_memcpy(&a{i}, &v{i}, sizeof(a{i}));' for i, kind in enumerate(types)]
        lines += [*[f'\t{back} given;', '\tlong long result = 0;'] * bool(gives), '\tswitch ((int)at) {']
        call = f'({", ".join(f"a{i}" for i in range(len(types)))})'
        lines += [f'\tcase {at}: {"given = " if gives else ""}{name}{call}; break;' for at, name in enumerate(group)]
        lines += ['\tdefault: __builtin_unreachable();', '\t}', *['\t__builtin_memcpy(&result, &given, sizeof(given));', '\treturn result;'] * bool(gives), *['\treturn 0;'] * (not gives), '}']
    text = '\n\n'.join('\n'.join(group) for group in [plain, *groups.values()]).replace('\n', '\\n"\n\t"')
    return '\n'.join([*lines, 'const void *const rzweb_plugin_addresses[] = {', *(f'\t{"(void *)" if function else ""}{name},' for name, function in plain.items()),
                      *(f'\t(void *)dial{number},' for number in range(len(groups))), '};', f'const char rzweb_plugin_names[] =\n\t"{text}";', ''])
