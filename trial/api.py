"""what a plugin can use: every public function and object of rizin and of the c library that a header names, as a table of names and addresses."""
import re
import sys
from pathlib import Path


def number(data, at):
    value = shift = 0
    while True:
        byte = data[at]
        at += 1
        value |= (byte & 127) << shift
        if byte < 128:
            return value, at
        shift += 7


def symbols(data):
    """name -> is it a function, of the symbols that a wasm object gives to others."""
    at, found, imports = 8, {}, []
    while at < len(data):
        kind = data[at]
        size, at = number(data, at + 1)
        end = at + size
        if kind == 0:
            length, body = number(data, at)
            name, body = data[body:body + length], body + length
            if name == b'linking':
                _, body = number(data, body)
                while body < end:
                    part = data[body]
                    size, body = number(data, body + 1)
                    if part == 8:
                        read_table(data, body, found)
                    body += size
        at = end
    return found


def read_table(data, at, found):
    count, at = number(data, at)
    for _ in range(count):
        kind = data[at]
        flags, at = number(data, at + 1)
        defined, name = not flags & 16, None
        if kind == 3:
            _, at = number(data, at)
            continue
        if kind != 1:
            _, at = number(data, at)
        if kind == 1 or defined or flags & 64:
            length, at = number(data, at)
            name, at = data[at:at + length].decode(), at + length
        if kind == 1 and defined:
            for _ in range(3):
                _, at = number(data, at)
        # neither local nor hidden
        if defined and kind in (0, 1) and not flags & 6:
            found[name] = kind == 0


def members(path):
    """the objects of an archive, also of a thin one, which only names them."""
    data, at, long = path.read_bytes(), 8, b''
    thin = data[:7] == b'!<thin>'
    while at < len(data):
        name, size = data[at:at + 16].strip(), int(data[at + 48:at + 58])
        at += 60
        inside = not thin or name in (b'/', b'//')
        body = data[at:at + size] if inside else None
        if name == b'//':
            long = body
        elif name != b'/':
            if not inside:
                if name[:1] == b'/':
                    name = long[int(name[1:]):].split(b'\n')[0]
                body = (path.parent / name.rstrip(b'/').decode()).read_bytes()
            yield body
        if inside:
            at += size + (size & 1)


def defined(paths):
    found = {}
    for path in paths:
        for member in members(Path(path)):
            if member[:4] == b'\0asm':
                found |= symbols(member)
    return found


if __name__ == '__main__':
    out, *rest = sys.argv[1:]
    cut = rest.index('--')
    archives, folders = rest[:cut], rest[cut + 1:]
    words = set()
    for folder in folders:
        for header in [Path(folder)] if Path(folder).is_file() else sorted(Path(folder).rglob('*.h')):
            words |= set(re.findall(r'[A-Za-z_]\w*', header.read_text(errors='replace')))
    leave = set(sys.stdin.read().split())
    known = {name: function for name, function in sorted(defined(archives).items()) if name in words and name not in leave}
    print(len(known), 'of', len(defined(archives)), file=sys.stderr)
    lines = [f'extern {"void " + name + "(void)" if function else "char " + name + "[]"};' for name, function in known.items()]
    lines.append('const void *const rzweb_plugin_addresses[] = {' + ', '.join(('(void *)' if function else '') + name for name, function in known.items()) + '};')
    lines.append('const char rzweb_plugin_names[] =\n' + '\n'.join(f'"{name}\\n"' for name in known) + ';')
    Path(out).write_text('\n'.join(lines) + '\n')
