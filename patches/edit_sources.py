#!/usr/bin/env python3
"""small edits that emscripten needs in the released sources. README.md says what each is for.

an edit whose text is gone stops the build, so none is lost with a new release.
"""
from pathlib import Path
import re
import sys

RANDOM = '''#include <stdlib.h>
#include <time.h>
#include "zipint.h"

static int seeded = 0;

ZIP_EXTERN bool
zip_secure_random(zip_uint8_t *buffer, zip_uint16_t length) {
    if (!seeded) { srand((unsigned)time(NULL)); seeded = 1; }
    for (zip_uint16_t i = 0; i < length; i++) {
        buffer[i] = (zip_uint8_t)(rand() & 0xFF);
    }
    return true;
}

ZIP_EXTERN zip_uint32_t
zip_random_uint32(void) {
    if (!seeded) { srand((unsigned)time(NULL)); seeded = 1; }
    return ((zip_uint32_t)rand() << 16) | (rand() & 0xFFFF);
}
'''

SECURE_COPIES = '''
#ifdef __EMSCRIPTEN__
#include <string.h>
#ifndef memcpy_s
#define memcpy_s(dest, destsz, src, count) memcpy(dest, src, count)
#endif
#ifndef strncpy_s
#define strncpy_s(dest, destsz, src, count) strncpy(dest, src, count)
#endif
#ifndef strerror_s
#define strerror_s(buf, bufsz, errnum) (strncpy(buf, strerror(errnum), bufsz), buf[(bufsz)-1] = '\\0', 0)
#endif
#endif
'''

BACKTRACE = '''#ifdef __EMSCRIPTEN__
	char buf[1024];
	int len = emscripten_get_callstack(EM_LOG_C_STACK | EM_LOG_JS_STACK, buf, sizeof(buf));
	if (len > 0) { eprintf("%s\\n", buf); }
	return;
#else
#warning TODO: rz_sys_backtrace : unimplemented
#endif'''

SHORT_READS = '''rz_buf_set_overflow_byte(mmo->buf, io->Oxff);
	st64 n = rz_buf_read(mmo->buf, buf, count);
	return n >= 0 && (ut64)n < count && !io->ff ? -1 : (int)n;'''

THREADS = '#error Threading library only supported for pthread and w32\n'

# name: file, then pairs of a pattern and its replacement. every pattern has to be found.
# a plain text stands for itself. an empty one is the start of the file, None its whole content.
EDITS = {
    'host-features': ('meson.build', [
        (re.compile(r'(have_lrt = not \[[^\]]+)\]'), r"\1, 'emscripten']"),
        (re.compile(r'(have_ptrace = not \[[^\]]+)\]'), r"\1, 'emscripten']")]),
    'zip-random': ('subprojects/libzip-*/lib/zip_random_unix.c', [(None, RANDOM)]),
    'zip-clone': ('subprojects/libzip-*/lib/zip_source_file_stdio_named.c', [
        ('#include <sys/attr.h>\n', ''),
        ('#ifdef HAVE_CLONEFILE', '#if 0')]),
    'zip-ftello': ('subprojects/libzip-*/lib/compat.h', [
        ('#ifndef HAVE_FTELLO\n', '#if !defined(HAVE_FTELLO) && !defined(__EMSCRIPTEN__)\n')]),
    'zip-copies': ('subprojects/libzip-*/lib/zipint.h', [(re.compile(r'\Z'), lambda _: SECURE_COPIES)]),
    'static-demangler': ('subprojects/*libdemangle*/meson.build', [
        ('both_libraries(', 'static_library('),
        ('libdemangle.get_static_lib()', 'libdemangle'),
        ('libdemangle.get_shared_lib()', 'libdemangle')]),
    'backtrace': ('librz/util/sys.c', [
        ('', '#ifdef __EMSCRIPTEN__\n#include <emscripten.h>\n#endif\n'),
        ('#include <execinfo.h>', '#ifndef __EMSCRIPTEN__\n#include <execinfo.h>\n#endif'),
        ('#if HAVE_BACKTRACE', '#if HAVE_BACKTRACE && !defined(__EMSCRIPTEN__)'),
        ('#warning TODO: rz_sys_backtrace : unimplemented', BACKTRACE)]),
    'file-buffer': ('librz/io/p/io_default.c', [
        ('mmo->buf = rz_buf_new_mmap(mmo->filename, mmo->perm, mmo->mode, io);',
         'mmo->buf = NULL; /* MEMFS file buffer */')]),
    'short-reads': ('librz/io/p/io_default.c', [
        ('return (int)rz_buf_read(mmo->buf, buf, count);', SHORT_READS)]),
    'shared-memory': ('librz/io/p/io_shm.c', [
        ('#if HAVE_HEADER_LINUX_ASHMEM_H || HAVE_HEADER_SYS_SHM_H || __WINDOWS__\n',
         '#if (HAVE_HEADER_LINUX_ASHMEM_H || HAVE_HEADER_SYS_SHM_H || __WINDOWS__) && !defined(__EMSCRIPTEN__)\n'),
        ('shm->id = atoi(ptr);', 'shm->id = atoi(name);'),
        ('rz_str_djb2_hash(ptr);', 'rz_str_djb2_hash(name);')]),
    'thread-types': ('librz/util/thread.h', [
        (THREADS, f'#ifdef __EMSCRIPTEN__\n#include <rz_emscripten_thread_stubs.h>\n#else\n{THREADS}#endif\n'),
        (re.compile(r'^struct rz_th_t \{.*?^\};', re.M | re.S), r'#ifndef __EMSCRIPTEN__\n\g<0>\n#endif')]),
}

# the same for what meson writes into the build folder.
GENERATED = {
    'no-threads': ('build.ninja', [
        (' -pthread', ''),
        (re.compile(r' -sPTHREAD_POOL_SIZE=[0-9]*'), '')]),
    'tool-stubs': ('build.ninja', [
        (re.compile(r'^(build binrz/rz-.*\.js: c_LINKER .*?) \| ', re.M),
         r'\1 binrz/rizin/rizin.js.p/rzweb_emscripten_stubs.c.o | ')]),
    'host-calls': ('rz_userconf.h', [
        (re.compile(rf'#define HAVE_{name}\b.*'), f'#define HAVE_{name} 0')
        for name in ('PTHREAD', 'FORK', 'OPENPTY', 'FORKPTY', 'LOGIN_TTY')]),
}


def change(text, pattern, replacement):
    """the changed text, or nothing when the pattern is not in it."""
    if pattern is None:
        return replacement
    if isinstance(pattern, re.Pattern):
        changed, count = pattern.subn(replacement, text)
        return changed if count else None
    if pattern == '':
        return replacement + text
    return text.replace(pattern, replacement) if pattern in text else None


def apply(tree, edits):
    for name, (place, pairs) in edits.items():
        found = list(Path(tree).glob(place))
        if len(found) != 1:
            raise SystemExit(f'edit {name}: {len(found)} files match {place}')
        text = found[0].read_text()
        for pattern, replacement in pairs:
            changed = change(text, pattern, replacement)
            if changed is None:
                raise SystemExit(f'edit {name}: {found[0].name} has no {getattr(pattern, "pattern", pattern).strip()!r}')
            text = changed
        found[0].write_text(text)
        print(f'edited {found[0].name} ({name})')


if __name__ == '__main__':
    if sys.argv[1] == '--generated':
        apply(sys.argv[2], GENERATED)
    else:
        apply(sys.argv[1], EDITS)
