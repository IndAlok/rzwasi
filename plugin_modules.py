"""Plugins in files of their own, which a running rizin links with patches/rzweb_plugins.js.

A group of plugins/<name>.json with "later" lies in such a file. For each call into it the program keeps a function that reads the file at its first use.
"""
from pathlib import Path
import re
import subprocess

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
        self.types, self.needs, self.wants, self.defines = [], {}, set(), {}
        while self.at < len(data):
            kind, size = self.byte(), self.number()
            end = self.at + size
            if kind == 1:
                for _ in range(self.number()):
                    self.byte()
                    self.types.append(tuple(tuple(self.byte() for _ in range(self.number())) for _ in range(2)))
            elif kind == 2:
                self.imports()
            elif kind == 0 and self.text() == 'linking':
                self.number()
                while self.at < end:
                    part, stop = self.byte(), self.number() + self.at
                    if part == 8:
                        self.symbols()
                    self.at = stop
            self.at = end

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
        for _ in range(self.number()):
            kind, flags, name = self.byte(), self.number(), None
            defined = not flags & 16
            if kind != 1:
                self.number()
            if kind != 3 and (kind == 1 or defined or flags & 64):
                name = self.text()
            if kind == 1 and defined:
                for _ in range(3):
                    self.number()
            # neither local nor hidden.
            if defined and kind in (0, 1) and not flags & 6:
                self.defines[name] = kind == 0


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


def defined(archives):
    found = {}
    for path in archives:
        for member in members(Path(path)):
            if member[:4] == b'\0asm':
                found = Module(member).defines | found
    return found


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


def link_module(objects, exports, target, exceptions=None, run=subprocess.run):
    """a file of its own from position independent objects. c++ names the kind of its exceptions."""
    flag, more = EXCEPTIONS.get(exceptions, (None, []))
    libraries = RUNTIME + more
    run(['embuilder', 'build', '--pic', *libraries], check=True)
    cache = Path(subprocess.check_output(['em-config', 'CACHE'], text=True).strip()) / 'sysroot/lib/wasm32-emscripten/pic'
    names = [*exports, *THROWING * (exceptions == 'js')]
    run(['em++' if flag else 'emcc', *FLAGS, *[flag] * bool(flag), f"-sEXPORTED_FUNCTIONS={','.join('_' + name for name in names)}",
         *map(str, objects), *(str(cache / f'{name}.a') for name in libraries), '-o', str(target)], check=True)
    if flag:
        # it asks for weak functions that it has itself.
        merge = Path(subprocess.check_output(['em-config', 'BINARYEN_ROOT'], text=True).strip()) / 'bin/wasm-merge'
        run([str(merge), '--all-features', str(target), 'env', '-o', str(target)], check=True)


def offered(archives, wanted, headers=None):
    """names of the program for its files. with headers every public name of rizin and of the c library too, for plugins of one's own."""
    sysroot = Path(subprocess.check_output(['em-config', 'CACHE'], text=True).strip()) / 'sysroot'
    libc = defined(sysroot / 'lib/wasm32-emscripten' / name for name in ('libc.a', 'libdlmalloc.a'))
    rizin = defined(archives)
    names = set(wanted)
    if headers:
        words = lambda paths: {word for path in paths for word in re.findall(r'[A-Za-z_]\w*', path.read_text(errors='replace'))}
        names |= words(path for folder in headers for path in Path(folder).rglob('*.h')) & rizin.keys()
        names |= (words(sysroot / f'include/{name}.h' for name in LIBC_HEADERS) & libc.keys()) - LIBC_ABSENT | set(LIBC_MORE)
    known = {name: True for name in LIBC_MORE} | libc | rizin
    return {name: known[name] for name in sorted(names) if name in known}


def table(names):
    """the names and where each lies, as c. a function has a number in the table of functions, an object an address."""
    return '\n'.join([*(f'extern {f"void {name}(void)" if function else f"char {name}[]"};' for name, function in names.items()),
                      'const void *const rzweb_plugin_addresses[] = {', *(f'\t{"(void *)" if function else ""}{name},' for name, function in names.items()), '};',
                      'const char rzweb_plugin_names[] =', *(f'\t"{name}\\n"' for name in names), '\t"";', ''])
