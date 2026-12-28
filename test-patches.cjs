// one check for each engine patch in patches/series, and for the session api. each fails on a runtime built without it.
const { strict: assert } = require('node:assert');
const { execFile, execFileSync, spawnSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const fs = require('node:fs');
const { dirname, join, resolve } = require('node:path');
const { constants, deflateRawSync, inflateRawSync, inflateSync } = require('node:zlib');
const { readFileSync } = fs;

const [directory = 'dist', sample = 'tiny', only] = process.argv.slice(2);
const manifest = JSON.parse(readFileSync(join(directory, 'manifest.json'), 'utf8'));

const signatures = '/usr/local/share/rizin/sigdb';

// struct file { int (*read)(int); double (*scale)(double); };
// int (*hook)(int); long (*seek)(long); struct file file;
// _Bool ready; unsigned count; char letter; _Complex double wave;
// void run(int n, long at, double by) { hook(n + 1); seek(at + 2); file.read(n + 3); file.scale(by + by); ready = 1; count = n; letter = n; wave = 0; }
// void _start(void) { run(1, 2, 3); }
const callbacks = 'pVdNbBtFFJ7ZP2/qZO0kNbVboji0pRRqOymhPykJSRPaBCoKNEFBFQrr9Tq2st6NdtetU1SCFFRRVZFSqUhBgrYSEaciVRygHKCVigoSB8QNblyQIsSFCARSD+bNesZxtnGNxEie9+Z775s3++bN7Hr++RPHOIwRaxwaQGQ0gQe98SDFf2qqugB2CPHQh1HI8xVRbRvcIN+hUzMJJK+RoVRrbx3cIP2zMd4rv7oZCf33Rmlo4tTowu/Ri/dHL/61Fmod2SUvzuNy5HMwjy6e58qRFdAW3+LLkUugrIXC4LEWmrxTjizA+J5oQI8vdqRBvNcxSVjfiv10blD7mLrwTfT0G3chFLDD4jaAvuagu02ecrVULpfBQ75bXZ08eHx4uC/+xIiezqtmvKc3uT/Zneg5vJeqaJ+3JZ6r16/ShCzWedyDHNkO7Dlv6YCug3E3Y/Ky8DOIYJQkCmP5dZBNH0AXsYi56TPonlzwJhByIMhPJB1qFsS86SKJMIQkdMRLJAqSXLK9n5KFB8g0TfwtuqfCDejIT7xRiS6uENcrxHX7d57rTeoqfUQsZF3c0894luvUgkm18YG/PXCZgjzmrhLb90Tf1o6J7QqzCYEgsd0i+s6UZ1uq8qR7tBgRf+RFz8YqkA/zP4Joue0FldiBiNPc4Q+XwV2ZpTAZcHgC93B4HO/nsBpcScpskxEK2UUTYUFiu1CozhIwkUJS2kayCr+A6qJHSH66SfIJkJ5DXSSzx+E3TObjaMx/KjE5ByO5mWLNXAU7wyE5wpZMMYdH4d0UIyu8PPmJnPS6x8hSehGv9HXhI8HDwbH252IcZJ8bQ1z0bVD4XSgYHAjyCuxiBO+JjbXjdthHEY2BkEIo2CUTLSDCrpI5ugQyCbfti6NwBuRRfB4T/6YWGqILE/Mh2JctrXi30h7kO3d0tuK2QBjcg+2YV4LBviBZCaE10+CQz5Ykfi4Gc3i2PTFCGYyeixEvhUSZByXk+ch+Hyhx4gFP+qV3Z8ledjHG95UWInClEEDp9M4Phzu5ELd+WMTdqIlj+xeRsLhHktukZ8VexAlYyopHQXJXxXEQ/JKYByGsiRYR4Ot60hXP0fG8J7PiBUyBS5giSwx5H8uTk3GxXeoSIy+IOyU5y8HJZtfoVvjBdVLGCJfCzQF5iRr2Ubu/0IaU8AVuSIku8CNKN5dRogAMKTJ6lN2PvvIeUcKnwYzOqmd0ZOtqZg4VTSc/beqZODn52byho+MvTcSHew7SyyqeKLhFU++f1k3dzmswVG0t1186dCBxoDeemI4nTvbEE1nTSqjOnKnlbMu0ik6iaJ7Nm5mEq6YN3QG7lk3M2para27eMvtNy9QBzNq67riqmcmb08jR9RlvTWjqqGUZyLDMaW9ROcuaQY6mwtIM3XV1G00ByXaRllNtpFlF8NGswqyhl+IZqwgBETgbTlJDqZxV0FOwENWwZlJJTdVyeso+lwChzaTOWvZMyp2b1ROaoTqO7qTcwmzKQidpJa03AW3FE8LWGXxKmCmsX0JVawyPCzEDvyYYBeFjPH6tCqtCrMBdnmz0PsOe+x9lP05ez63wVmY3W+3rluDsVmPvwwjFr/vwTu8qwg/Uw3bPh3/g/fw4nYfd8SwXT1H8pg/vpjhLjEDxAzSuv2776sQdovgdH36Mzr/sy0N1o2lheHXtFfHUVNpxaJ1UCoiUV6VYyK09pWdUVwVhZuhBQElnrgD1CtK1KzLHNFcvuShpWx4nCTOjJFRcQYfJkhk9XZyeUm3VnNYdNsybWatqSqdt/QwbGXlTZ3rWVgvVAcSq9dkwtjQj77gO+r9tR803Wu19skrHi5vUZW3rolgbHZdoPZWoo+zzl31yL9V55Ps+xL7vQt93HmtJGr/bhzN+Z531M3lwk2ci7Rper+OHPf+xOvwfKHiEezj/1Tr8LfTA/NYg/pt1+H9S/lcN+EYd/i36sZ+rs3+szdXJf5wW1C8N8v9uHT4KVMRAA/6VOusfoPxTDZ4fVz+8N7Zlyn+ZEhTqx54/WnMf85vwV6njiQbxW+vwe+n/sJUG/H8B';

// the parts of a webassembly module that lies in the place of a plugin.
const sideModule = {
  part: (bytes) => [...(bytes.length < 128 ? [bytes.length] : [bytes.length & 127 | 128, bytes.length >> 7]), ...bytes],
  text: (word) => sideModule.part([...Buffer.from(word)]),
  section: (id, items) => [id, ...sideModule.part([items.length, ...items.flat()])],
  from: (name, ...kind) => [...sideModule.text('env'), ...sideModule.text(name), ...kind],
  code: (...bytes) => sideModule.part([0, ...bytes, 0x0b]),
  // sixteen 64-bit integers in, one out.
  wide: [0x60, 16, ...Array(16).fill(0x7e), 1, 0x7e],
  start: (seats) => [0, 0x61, 0x73, 0x6d, 1, 0, 0, 0, 0, ...sideModule.part([...sideModule.text('dylink.0'), 1, ...sideModule.part([0, 0, seats, 0])])],
  // it answers when yara starts. a last section without a meaning makes it as long as the manifest says.
  yara(rz, bytes) {
    const file = new Uint8Array(manifest.later['plugins/yara.so'].bytes), rest = file.length - bytes.length - 6;
    file.set([...bytes, 0, ...[0, 7, 14, 21].map((bits) => rest >> bits & 127 | 128), rest >> 28]);
    rz.later((digest, name) => name === 'plugins/yara.so' ? file : readFileSync(join(directory, 'data', digest)), () => {});
    rz.raw('/code', [0xc3], 'x86', 64, '0');
    rz.fs.writeFile('/first.yar', 'rule first { condition: true }');
    for (let time = 0; time < 3; time++) {
      const { status, error } = rz.run('yaral /first.yar');
      assert.notEqual(status, 0);
      assert.match(error, /Cannot allocate yara compiler/);
    }
  },
};

function engine(mod) {
  const c = (name, result, ...types) => mod.cwrap('rzweb_' + name, result, types);
  const number = 'number', string = 'string';
  const checked = c('cmd_checked', number, number, string, number);
  const id = mod._rzweb_create_session();
  assert.ok(id > 0);
  return {
    fs: mod.FS,
    own: () => mod.ownPlugins,
    linked: () => mod.linkedPlugins,
    heap: () => mod.HEAPU8.length,
    memory: () => mod.HEAPU8,
    // the memory at address 0 can be read and is zero, so reading through a null pointer goes unnoticed. 255 makes it trap.
    null(value) { mod.HEAPU8.fill(value, 0, 16); },
    malloc: mod._malloc,
    free: mod._free,
    // answers the engine's question whether to stop.
    stop(answer) { mod.breakRequested = answer; },
    held(told) { mod.programMemory = told; },
    later(read) { mod.readLater = read; },
    next() {
      assert.equal(mod._rzweb_close_session(id), 1);
      return engine(mod);
    },
    complete: (text, cursor = text.length) => JSON.parse(c('autocomplete', string, number, string, number, number)(id, text, cursor, 100)),
    // the file system keeps the memory of a buffer, so it gets a copy.
    open(name, bytes, write = 0) {
      mod.FS.writeFile(name, Uint8Array.from(bytes));
      assert.equal(c('open_file', number, number, string, number, number)(id, name, write, 1), 1);
    },
    raw(name, bytes, arch, bits, address, big = 0) {
      mod.FS.writeFile(name, Uint8Array.from(bytes));
      assert.equal(c('open_raw64', number, number, string, string, number, number, string, number)(
        id, name, arch, bits, big, address, 1), 1);
    },
    // a file of any size, zero except for its start and what is written to it.
    sparse(name, size, write = 0, start = []) {
      const blocks = new Map(), length = 1 << 16, empty = new Uint8Array(length);
      blocks.set(0, empty.slice());
      blocks.get(0).set(start);
      mod.FS.writeFile(name, '');
      const { node } = mod.FS.lookupPath(name);
      node.usedBytes = size;
      const each = (at, count, visit) => {
        for (let done = 0; done < count;) {
          const from = (at + done) % length, part = Math.min(length - from, count - done);
          visit((at + done - from) / length, from, part, done);
          done += part;
        }
      };
      node.node_ops = { ...node.node_ops, setattr(_, { size: next }) { if (next !== undefined) node.usedBytes = next; } };
      node.stream_ops = {
        ...node.stream_ops,
        read(_, heap, to, count, at) {
          const all = Math.max(0, Math.min(count, node.usedBytes - at));
          each(at, all, (block, from, part, done) => {
            heap.set((blocks.get(block) ?? empty).subarray(from, from + part), to + done);
          });
          return all;
        },
        write(_, heap, start, count, at) {
          each(at, count, (block, from, part, done) => {
            const bytes = Buffer.from(heap.buffer, heap.byteOffset + start + done, part);
            if (!blocks.has(block) && !Buffer.compare(bytes, empty.subarray(0, part))) return;
            if (!blocks.has(block)) blocks.set(block, new Uint8Array(length));
            blocks.get(block).set(bytes, from);
          });
          node.usedBytes = Math.max(node.usedBytes, at + count);
          return count;
        },
        mmap() { throw new mod.FS.ErrnoError(43); },
      };
      assert.equal(c('open_file', number, number, string, number, number)(id, name, write, 1), 1);
    },
    unlock: (on) => assert.equal(c('set_write_mode', number, number, number)(id, on), 1),
    commit: () => c('commit_changes', number, number)(id),
    run(command, limit = 1 << 24) {
      const pointer = checked(id, command, limit) >>> 0;
      const size = mod._rzweb_get_output_size(id);
      return {
        size,
        status: mod._rzweb_get_command_status(id),
        text: Buffer.from(mod.HEAPU8.subarray(pointer, pointer + Math.min(size, limit))).toString(),
        error: c('get_last_error', string, number)(id),
      };
    },
    text(command) {
      const { status, text, error } = this.run(command);
      assert.equal(status, 0, command + ': ' + error);
      return text;
    },
    log(command) { return this.logged(() => this.run(command)); },
    logged(action) {
      const { write } = process.stderr;
      let text = '';
      process.stderr.write = (chunk) => { text += chunk; return true; };
      action();
      process.stderr.write = write;
      return text;
    },
    restore(name, change = (text) => text) {
      assert.equal(c('save_project', number, number, string, number)(id, '/saved.rzdb', 0), 1);
      mod.FS.writeFile('/saved.rzdb', change(mod.FS.readFile('/saved.rzdb', { encoding: 'utf8' })));
      this.open(name, mod.FS.readFile(name));
      assert.equal(c('apply_project', number, number, string)(id, '/saved.rzdb'), 1);
    },
  };
}

function object() {
  const bytes = Buffer.alloc(104);
  [0xfeedfacf, 0x01000007, 3, 1, 1, 72, 0, 0, 0x19, 72].forEach((value, i) => bytes.writeUInt32LE(value, i * 4));
  bytes.writeUInt32LE(7, 88);
  bytes.writeUInt32LE(7, 92);
  return bytes;
}

// a fat mach-o file with a slice for x86 and one for arm, each with strings of its own.
function fat() {
  const slice = (cpu, text) => {
    const bytes = Buffer.alloc(0x200 + text.length);
    const put = (at, ...values) => values.forEach((value, i) => bytes.writeUInt32LE(value, at + i * 4));
    put(0, 0xfeedfacf, cpu, 3, 2, 1, 152, 0, 0, 0x19, 152);
    bytes.write('__TEXT', 40);
    put(56, 0, 1, bytes.length, 0, 0, 0, bytes.length, 0, 5, 5, 1);
    bytes.write('__cstring', 104);
    bytes.write('__TEXT', 120);
    put(136, 0x200, 1, text.length, 0, 0x200, 0, 0, 0, 2);
    bytes.write(text, 0x200);
    return bytes;
  };
  const parts = [[0x01000007, 'first words\0second words\0'], [0x0100000c, 'other words\0']].map((part) => slice(...part));
  const file = Buffer.alloc(0x3000);
  [0xcafebabe, 2, 0x01000007, 3, 0x1000, parts[0].length, 12, 0x0100000c, 0, 0x2000, parts[1].length, 12]
    .forEach((value, i) => file.writeUInt32BE(value, i * 4));
  parts.forEach((part, i) => part.copy(file, 0x1000 * (i + 1)));
  return file;
}

// a 32-bit elf for x86 whose only segment starts at 0x1000 in the file: push the address of the first string, ret, two strings.
function segment(address, flags = 5) {
  const bytes = Buffer.alloc(0x1200);
  const put = (at, ...values) => values.forEach((value, i) => bytes.writeUInt32LE(value, at + i * 4));
  bytes.write('\x7fELF\x01\x01\x01', 'latin1');
  put(16, 0x30002, 1, address, 52, 0x1100, 0, 0x200034, 0x280001, 0x30004);
  put(52, 1, 0x1000, address, address, 0x29, 0x29, flags, 0x1000);
  bytes.writeUInt8(0x68, 0x1000);
  put(0x1001, address + 0x10);
  bytes.writeUInt8(0xc3, 0x1005);
  bytes.write('first words\0second words\0', 0x1010);
  bytes.write('\0.text\0.rodata\0.shstrtab\0', 0x1040);
  put(0x1128, 1, 1, 6, address, 0x1000, 0x10, 0, 0, 1);
  put(0x1150, 7, 1, 2, address + 0x10, 0x1010, 0x19, 0, 0, 1);
  put(0x1178, 15, 3, 0, 0, 0x1040, 32, 0, 0, 1);
  return bytes;
}

// a 190-byte core file that claims a table of a hundred million mapped files.
function core() {
  const bytes = Buffer.alloc(190);
  bytes.write('\x7fELF\x02\x01\x01', 'latin1');
  for (const [at, value] of [[16, 0x3e0004], [20, 1], [32, 64], [52, 0x380040], [56, 1], [64, 4], [72, 120], [96, 70], [112, 4],
    [120, 5], [124, -1], [128, 0x46494c45], [140, 1e8], [148, 1], [156, 0x400000], [164, 0x401000]]) bytes.writeInt32LE(value, at);
  bytes.write('CORE', 132);
  bytes.write('/bin/true', 180);
  return bytes;
}

// x86-64: while (item->value != key) item = item->next; return item->result;
function walker() {
  return require('node:zlib').gunzipSync(Buffer.from('H4sIAAAAAAAC/+3KuQ2AMBBE0TUCyeF2Y5wgJxwB5UDsAlwWTRECRkgcOdF/yWg0E9uxK4yRSyGN5KYh9yBfQer9cy7Ht3qt91SVR4oKAAAAAAD4mXeTHVK03s1r6stlA91uCPsQEAAA', 'base64'));
}

function debugFile(abbreviations, entries) {
  const header = [4, 0, 0, 0, 0, 0, 8];
  const info = Buffer.from([0, 0, 0, 0, ...header, ...entries]);
  info.writeUInt32LE(info.length - 4, 0);
  const names = Buffer.from('\0.debug_info\0.debug_abbrev\0.shstrtab\0');
  const elf = Buffer.alloc(64);
  elf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]);
  elf.writeUInt16LE(2, 16); elf.writeUInt16LE(62, 18); elf.writeUInt32LE(1, 20);
  elf.writeUInt16LE(64, 52); elf.writeUInt16LE(64, 58); elf.writeUInt16LE(4, 60); elf.writeUInt16LE(3, 62);
  const parts = [info, Buffer.from([1, 0x11, 1, 0, 0, ...abbreviations, 0]), names], sections = [Buffer.alloc(64)];
  let offset = 64;
  for (const [i, part] of parts.entries()) {
    const section = Buffer.alloc(64);
    section.writeUInt32LE([1, 13, 27][i], 0); section.writeUInt32LE(i === 2 ? 3 : 1, 4);
    section.writeBigUInt64LE(BigInt(offset), 24); section.writeBigUInt64LE(BigInt(part.length), 32); section.writeBigUInt64LE(1n, 48);
    sections.push(section); offset += part.length;
  }
  elf.writeBigUInt64LE(BigInt(offset), 40);
  return Buffer.concat([elf, ...parts, ...sections]);
}

const word = (value) => [value & 255, (value >>> 8) & 255, (value >>> 16) & 255, value >>> 24];
const times = (levels, part) => Array.from({ length: levels }, (_, i) => part(i)).flat();

function pointers(levels) {
  const start = 12;
  return debugFile([2, 0x0f, 0, 0x49, 0x13, 0, 0, 3, 0x24, 0, 0x03, 0x08, 0x0b, 0x0b, 0x3e, 0x0b, 0, 0,
    4, 0x34, 0, 0x03, 0x08, 0x49, 0x13, 0x02, 0x18, 0, 0],
  [1, ...times(levels, (i) => [2, ...word(start + (i + 1) * 5)]), 3, ...Buffer.from('int\0'), 4, 5,
    4, ...Buffer.from('deep\0'), ...word(start), 9, 3, 0, 0x10, 0, 0, 0, 0, 0, 0, 0]);
}

const dimensions = (count) => debugFile([2, 0x24, 0, 0x03, 0x08, 0x0b, 0x0b, 0x3e, 0x0b, 0, 0, 3, 0x01, 1, 0x49, 0x13, 0, 0, 4, 0x21, 0, 0x2f, 0x0b, 0, 0,
  5, 0x34, 0, 0x03, 0x08, 0x49, 0x13, 0x02, 0x18, 0, 0],
[1, 2, ...Buffer.from('int\0'), 4, 5, 3, ...word(12), ...times(count, () => [4, 3]), 0,
  5, ...Buffer.from('grid\0'), ...word(19), 9, 3, 0, 0x10, 0, 0, 0, 0, 0, 0, 0]);

// an apple kernel cache with the given list of extensions.
function kernelCache(list) {
  const info = Buffer.from(`<dict><key>_PrelinkInfoDictionary</key>${list}</dict>\0`);
  const segment = (name, part, address, offset, size) => {
    const bytes = Buffer.alloc(152), start = 0xfffffff000000000n + BigInt(address);
    for (const [at, value] of [[0, 0x19], [4, 152], [56, 5], [60, 5], [64, 1], [120, offset], [124, 2]]) bytes.writeUInt32LE(value, at);
    for (const [at, value] of [[24, start], [32, size], [40, offset], [48, size], [104, start], [112, size]]) bytes.writeBigUInt64LE(BigInt(value), at);
    for (const [at, value] of [[8, name], [72, part], [88, name]]) bytes.write(value, at);
    return bytes;
  };
  const commands = Buffer.concat([segment('__TEXT', '__text', 0x7004000, 0x1000, 0x100), segment('__PRELINK_TEXT', '__text', 0x5000000, 0x2000, 0x1000),
    segment('__PRELINK_DATA', '__data', 0x6000000, 0x3000, 0x1000), segment('__PRELINK_INFO', '__info', 0x8000000, 0x4000, info.length),
    Buffer.from([...word(5), ...word(288), ...word(6), ...word(68), ...Array(272).fill(0)])]);
  const header = Buffer.from([0xfeedfacf, 0x0100000c, 0, 2, 5, commands.length, 0x200000, 0].flatMap(word));
  const file = Buffer.alloc(0x4000 + info.length);
  header.copy(file); commands.copy(file, 32); info.copy(file, 0x4000);
  return file;
}

// records (0x13) or functions (0x2e) inside each other.
const entries = (tag, levels) => debugFile([2, tag, 1, 0x03, 0x08, 0, 0],
  [1, ...times(levels, (i) => [2, ...Buffer.from(`e${i}\0`)]), ...Array(levels + 1).fill(0)]);

// a windows program with resource directories inside each other.
function resources(levels) {
  const bytes = Buffer.alloc(0x210 + levels * 24);
  bytes.write('MZ');
  for (const [at, value] of [[0x3c, 0x40], [0x40, 0x4550], [0x44, 0x18664], [0x54, 0x2200f0], [0x58, 0x20b], [0x68, 0x1000], [0x6c, 0x1000],
    [0x70, 0x400000], [0x78, 0x1000], [0x7c, 0x200], [0x80, 6], [0x88, 6], [0x90, 0x1000000], [0x94, 0x200], [0x9c, 3], [0xc4, 16],
    [0xd8, 0x1000], [0xdc, bytes.length - 0x200], [0x150, bytes.length - 0x200], [0x154, 0x1000], [0x158, bytes.length - 0x200],
    [0x15c, 0x200], [0x16c, 0x40000040], [bytes.length - 16, 0x1000], [bytes.length - 12, 4]]) bytes.writeUInt32LE(value, at);
  bytes.write('.rsrc', 0x148);
  for (let i = 0; i < levels; i += 1) {
    bytes.set([...word(0x10000), ...word(1), ...word((i + 1 < levels ? 0x80000000 : 0) + (i + 1) * 24)], 0x20c + i * 24);
  }
  return bytes;
}

const bytesOf = (big) => (size, ...values) => values.flatMap((value) => {
  const all = Array.from({ length: size }, (_, i) => Number(BigInt.asUintN(64, BigInt(value)) >> BigInt(8 * i) & 255n));
  return big ? all.reverse() : all;
});

// an elf file. without `base` an object file, else a program that is loaded there. the first section is at 0x40, where rizin puts it to 0x8000040.
function elf({ machine, bits, big, flags = 0, base, entry = 0, sections, symbols }) {
  const wide = bits === 64, word = wide ? 8 : 4, put = bytesOf(big), loaded = base !== undefined;
  const names = ['', '.symtab', '.strtab', ...sections.flatMap(({ name, relocs }) => relocs ? [name, `.rel${name}`] : [name]), ...symbols.map(([name]) => name)];
  const texts = Buffer.from(names.join('\0') + '\0'), named = (name) => name ? texts.indexOf(`\0${name}\0`) + 1 : 0;
  const parts = [], headers = [Array(wide ? 64 : 40).fill(0)];
  let end = 64;
  const add = (name, type, flag, bytes, link, info, entrySize) => {
    const address = loaded && flag ? base + end : 0;
    headers.push([...put(4, named(name), type), ...put(word, flag, address, end, bytes.length), ...put(4, link, info), ...put(word, 8, entrySize)]);
    parts.push(...bytes, ...Array(-bytes.length & 7).fill(0));
    end += bytes.length + (-bytes.length & 7);
  };
  for (const { name, type = 1, flag = 6, bytes } of sections) add(name, type, flag, [...bytes], 0, 0, 0);
  const symbol = (name, section, value, type) => wide ? [...put(4, named(name)), 0x10 | type, 0, ...put(2, section), ...put(8, value, 8)]
    : [...put(4, named(name), value, 8), 0x10 | type, 0, ...put(2, section)];
  const table = sections.length + 1;
  add('.symtab', 2, 0, [...Array(wide ? 24 : 16).fill(0), ...symbols.flatMap(([name, value, type = 0, section = 1]) => symbol(name, section, value, type))], table + 1, 1, wide ? 24 : 16);
  add('.strtab', 3, 0, [...texts], 0, 0, 0);
  sections.forEach(({ name, relocs }, index) => {
    if (!relocs) return;
    const addends = relocs.some(([, , , addend]) => addend !== null);
    add(`.rel${name}`, addends ? 4 : 9, 0, relocs.flatMap(([at, type, to, addend]) => {
      const number = typeof to === 'number' ? to : symbols.findIndex(([name]) => name === to) + 1;
      return [...put(word, at, wide ? BigInt(number) << 32n | BigInt(type) : number << 8 | type), ...(addends ? put(word, addend) : [])];
    }), table, index + 1, word * (addends ? 3 : 2));
  });
  const segment = wide ? [...put(4, 1, 5), ...put(8, 0, base ?? 0, base ?? 0, end, end, 4096)] : [...put(4, 1, 0, base ?? 0, base ?? 0, end, end, 5, 4096)];
  const start = [0x7f, 0x45, 0x4c, 0x46, wide ? 2 : 1, big ? 2 : 1, 1, ...Array(9).fill(0), ...put(2, loaded ? 2 : 1, machine), ...put(4, 1),
    ...put(word, entry, loaded ? end : 0, end + (loaded ? segment.length : 0)), ...put(4, flags),
    ...put(2, wide ? 64 : 52, wide ? 56 : 32, loaded ? 1 : 0, wide ? 64 : 40, headers.length, table + 1)];
  return Uint8Array.from([...start, ...Array(64 - start.length).fill(0), ...parts, ...(loaded ? segment : []), ...headers.flat()]);
}

// a 64-bit mach-o object file with the section __text at address 0. a relocation: place, type, symbol, size, relative, and whether the symbol is one.
function machObject({ cpu, text, symbols, relocs, table }) {
  const put = bytesOf(false), name = (value) => [...Buffer.from(value.padEnd(16, '\0'))], from = 0x140;
  const texts = Buffer.from(`\0${symbols.map(([name]) => name).join('\0')}\0`), places = from + text.length, list = places + relocs.length * 8;
  const segment = [...put(4, 0x19, 152), ...name(''), ...put(8, 0, text.length, from, text.length), ...put(4, 7, 7, 1, 0),
    ...name('__text'), ...name('__TEXT'), ...put(8, 0, text.length), ...put(4, from, 4, table ?? places, relocs.length, 0x80000400, 0, 0, 0)];
  const start = [...put(4, 0xfeedfacf, cpu, 3, 1, 2, segment.length + 24, 0, 0), ...segment, ...put(4, 2, 24, list, symbols.length, list + symbols.length * 16, texts.length)];
  return Uint8Array.from([...start, ...Array(from - start.length).fill(0), ...text,
    ...relocs.flatMap(([at, type, to, size, relative, external = 1]) => put(4, at, (typeof to === 'string' ? symbols.findIndex(([name]) => name === to) : to) & 0xffffff | relative << 24 | size << 25 | external << 27 | type << 28)),
    ...symbols.flatMap(([name, value]) => [...put(4, texts.indexOf(`\0${name}\0`) + 1), 0x0f, 1, ...put(2, 0), ...put(8, value)]), ...texts]);
}

// the same for a machine with 32 bits. relocs are [place, type, symbol, length, relative, external].
function machObject32({ cpu, big = false, text, symbols, relocs }) {
  const put = bytesOf(big), name = (value) => [...Buffer.from(value.padEnd(16, '\0'))], from = 0x100;
  const texts = Buffer.from(`\0${symbols.map(([name]) => name).join('\0')}\0`), places = from + text.length, list = places + relocs.length * 8;
  const start = [...put(4, 0xfeedface, cpu, 0, 1, 2, 148, 0), ...put(4, 1, 124), ...name(''), ...put(4, 0, text.length, from, text.length, 7, 7, 1, 0),
    ...name('__text'), ...name('__TEXT'), ...put(4, 0, text.length, from, 2, places, relocs.length, 0x80000400, 0, 0), ...put(4, 2, 24, list, symbols.length, list + symbols.length * 12, texts.length)];
  const info = (to, type, size, relative, external) => big ? to * 256 + (relative << 7 | size << 5 | external << 4 | type) : (to | relative << 24 | size << 25 | external << 27 | type << 28) >>> 0;
  return Uint8Array.from([...start, ...Array(from - start.length).fill(0), ...text,
    ...relocs.flatMap(([at, type, to, size, relative = 0, external = 1]) => put(4, at, info(external ? symbols.findIndex(([name]) => name === to) : 0xffffff, type, size, relative, external))),
    ...symbols.flatMap(([name, value, mode = 0]) => [...put(4, texts.indexOf(`\0${name}\0`) + 1), 0x0f, 1, ...put(2, mode), ...put(4, value)]), ...texts]);
}

// a java class whose only method has code inside its code, and a constant that names itself.
function java(levels) {
  const half = (value) => [(value >>> 8) & 255, value & 255];
  const code = (size, attributes) => [0, 1, 0, 1, ...half(0), ...half(size), 0xb2, 0, 8, 0xb1, 0, 0, 0, attributes];
  const text = (value) => [1, ...half(value.length), ...Buffer.from(value)];
  const nested = times(levels, (i) => [...code(4, 1), 0, 2, ...word((levels - i) * 22 - 6).reverse()]);
  return Uint8Array.from([0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52, 0, 9, 7, 0, 3, ...text('Code'), ...text('a'), ...text('()V'), 7, 0, 7, 7, 0, 6,
    ...text('B'), 12, 0, 8, 0, 8, 0, 0x21, 0, 1, 0, 5, 0, 0, 0, 0, 0, 1, 0, 9, 0, 3, 0, 4, 0, 1, 0, 2,
    ...word(nested.length + 16).reverse(), ...nested, ...code(4, 0), 0, 0]);
}

// compiled lua 5.3 with functions inside each other.
function lua(levels) {
  const start = [...Array(9).fill(0), 0, 2, 2, ...word(1), ...word(0x800026), ...word(0), ...word(0)];
  return Uint8Array.from([0x1b, 0x4c, 0x75, 0x61, 0x53, 0, 0x19, 0x93, 13, 10, 0x1a, 10, 4, 8, 4, 8, 8, 0x78, 0x56, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0x28, 0x77, 0x40, 1, ...times(levels, () => [...start, ...word(1)]), ...start, ...word(0), ...Array((levels + 1) * 12).fill(0)]);
}

// python 3.13: two functions with the same constants, a closure over two variables, and one more function.
const sharedPython = Buffer.from(
  '8w0NCgEAAACSrg9WYiwifuMAAAAAAAAAAAAAAAABAAAAAAAAAPMcAAAAlQBTABoAcgBTARoAcgFTAhoAcgJTAxoAcgNnBCkFYwEAAAAAAAAAAAAAAAQAAAADAAAA8xQAAACVAFUAUwEtBQAAUwJTA1MENAQkAKkF' +
  'TmcAAAAAAAD4Py5sBQAAACMB3huvJjwrNBJsAwAAAAByC1QEAKkAqQHaAXhzAQAAACDaCXNoYXJlZC5wedoFc2NhbGVyCAAAAAEAAADzFgAAAIAA2AsMiHOJN5BD0BkusArQCzrQBDrzAAAAAGMBAAAAAAAAAAAA' +
  'AAAEAAAAAwAAAPMUAAAAlQBVAFMBLQUAAFMCUwNTBDQEJAByAwAAAHIEAAAAcgUAAABzAQAAACByBwAAANoFYWdhaW5yDAAAAAUAAAByCQAAAHIKAAAAYwIAAAAAAAAAAAAAAAIAAAADAAAA8xgAAABeAF4BlQBV' +
  'AFUBNAJTARoAaghuAlUCJAApAk5jAQAAAAAAAAAAAAAABAAAABMAAADzFgAAAD4ClQBUAVQCVQBTATsAAABTAjQEJAApA06+AgAAANoDb25l2gN0d2/5AAAAAAAAAAAAAAAAAAAEQHIEAAAAKQPaAWPaAWHaAWJz' +
  'AwAAACCAgHIHAAAA2gVpbm5lctoUb3V0ZXIuPGxvY2Fscz4uaW5uZXIKAAAAcxcAAAD4gADYDxCQIZBRmC7RFSioJNAPLtAILnIKAAAAcgQAAAApA3IUAAAAchUAAAByFgAAAHMDAAAAYGAgcgcAAADaBW91dGVy' +
  'chgAAAAJAAAAcw8AAAD5gAD2AgEFL/AGAAwRgExyCgAAAGMBAAAAAAAAAAAAAAAEAAAAAwAAAPMUAAAAlQBVAFMBOwAAAFMCUwNTBDQEJAApBU5yDwAAAHISAAAA9AIAAADDqXMCAAAAAAFyBAAAACkB2gFkcwEA' +
  'AAAgcgcAAADaBGxhc3RyHAAAABAAAABzFgAAAIAA2AsMkA7RCx6gBKBkqEfQCzPQBDNyCgAAAE4pBHIIAAAAcgwAAAByGAAAAHIcAAAAcgQAAAByCgAAAHIHAAAA2gg8bW9kdWxlPnIdAAAAAQAAAHMZAAAA8AMB' +
  'AQHyAgEBO/IIAQE78ggEARHzDgEBNHIKAAAA',
  'base64');

// python 3.8: one function for each entry of `functions`, all in the constants of the module. a number stands for the function with that index.
function linkedPython(functions) {
  const name = (flag) => [0x7a | flag, 1, 0x66];
  const code = (constants, flag) => [0x63 | flag, ...Array(24).fill(0), 0x73, ...word(2), 0x53, 0, ...constants, ...times(4, () => [0x29, 0]), ...name(0), ...name(0), ...word(1), 0x73, ...word(0)];
  const all = functions.map((constants) => code([0x28, ...word(constants.length), ...constants.flatMap((index) => [0x72, ...word(index)])], 0x80));
  return Uint8Array.from([0x55, 13, 13, 10, ...Array(12).fill(0), ...code([0x28, ...word(all.length), ...all.flat()], 0)]);
}

// compiled python 3.8 with tuples inside each other as constant.
const python = (levels) => Uint8Array.from([0x55, 13, 13, 10, ...Array(12).fill(0), 0x63, ...Array(24).fill(0), 0x73, ...word(0),
  ...times(levels, () => [0x29, 1]), 0x4e, ...times(4, () => [0x29, 0]), 0x7a, 1, 0x61, 0x7a, 1, 0x61, ...word(1), 0x73, ...word(0)]);

// compiled python 3.13 with two local names and one or more constants. its code lies at 42.
function modern({ names = [0x29, 2, 0x7a, 1, 0x61, 0x7a, 1, 0x62], count = 1, constant = [0x4e], code = [0x95, 0, 0x67, 0] }) {
  const text = [0x7a, 1, 0x74], string = (bytes) => [0x73, ...word(bytes.length), ...bytes];
  return Uint8Array.from([0xf3, 13, 13, 10, ...Array(12).fill(0), 0x63, ...word(0), ...word(0), ...word(0), ...word(1), ...word(0), ...string(code),
    0x29, count, ...constant, 0x29, 0, ...names, ...string([0x20, 0x20]), ...text, ...text, ...text, ...word(1), ...string([]), ...string([])]);
}

// compiled luajit code. each function is a constant of the next one, or all lie side by side.
// a dex: class A is below class B, which has the code of the method they share. `count` more methods of A are in no other class.
function methods(count) {
  const long = (...values) => values.flatMap(word), short = (...values) => values.flatMap((value) => [value & 255, value >> 8]);
  const strings = ['LA;', 'LB;', 'Ljava/lang/Object;', 'V', 'answer', 'other'];
  const ids = [[0, 4], [1, 4], ...Array.from({ length: count }, () => [0, 3])];
  const at = [0x70, 0x88, 0x98, 0xa4, 0xac];
  const classes = 0xac + ids.length * 8, texts = classes + 64;
  const data = strings.flatMap((text) => [text.length, ...Buffer.from(text), 0]);
  while ((texts + data.length) % 4) data.push(0);
  const starts = strings.map((_, i) => texts + strings.slice(0, i).reduce((sum, text) => sum + text.length + 2, 0));
  const code = texts + data.length;
  data.push(...short(1, 1, 0, 0), ...long(0, 2), ...short(0x0e, 0));
  const below = texts + data.length;
  data.push(0, 0, 0, 1, 0, 1, 0);
  const above = texts + data.length;
  data.push(0, 0, 0, 1, 1, 1, ...[code & 127 | 128, code >> 7 & 127 | 128, code >> 14]);
  return Buffer.from([...Buffer.from('dex\n035\0'), ...Array(24).fill(0),
    ...long(texts + data.length, 0x70, 0x12345678, 0, 0, 0, 6, at[0], 4, at[1], 1, at[2], 1, at[3], ids.length, at[4], 2, classes, data.length, texts),
    ...long(...starts), ...long(0, 1, 2, 3), ...long(3, 3, 0), ...short(0, 0), ...long(5), ...ids.flatMap(([own, name]) => [...short(own, 0), ...long(name)]),
    ...long(0, 1, 1, 0, 0xffffffff, 0, below, 0), ...long(1, 1, 2, 0, 0xffffffff, 0, above, 0), ...data]);
}
const luajit = (count, nested) => Uint8Array.from([0x1b, 0x4c, 0x4a, 2, 2, ...times(count, (i) => {
  const child = nested && i > 0 ? 1 : 0;
  return [11 + child, 0, 0, 2, 0, child, 0, 1, ...word(0x1004b), ...Array(child).fill(0)];
}), 0]);

// two type names that stand for a pointer to each other, or for an array of each other, and a variable.
function ring(array) {
  const size = array ? 8 : 5, first = 26;
  const target = (to) => (array ? [5, ...word(to), 6, 1, 0] : [3, ...word(to)]);
  return debugFile([2, 0x16, 0, 0x03, 0x08, 0x49, 0x13, 0, 0, 3, 0x0f, 0, 0x49, 0x13, 0, 0, 4, 0x34, 0, 0x03, 0x08, 0x49, 0x13, 0x02, 0x18, 0, 0,
    5, 0x01, 1, 0x49, 0x13, 0, 0, 6, 0x21, 0, 0x2f, 0x0b, 0, 0],
  [1, 2, ...Buffer.from('a\0'), ...word(first), 2, ...Buffer.from('b\0'), ...word(first + size), ...target(19), ...target(12),
    4, ...Buffer.from('v\0'), ...word(12), 9, 3, 0, 0x10, 0, 0, 0, 0, 0, 0, 0]);
}

// a function that takes and returns pointers to itself, and a variable that holds one.
const selfish = () => debugFile([2, 0x15, 1, 0x49, 0x13, 0, 0, 3, 0x05, 0, 0x49, 0x13, 0, 0, 4, 0x0f, 0, 0x49, 0x13, 0, 0,
  5, 0x34, 0, 0x03, 0x08, 0x49, 0x13, 0x02, 0x18, 0, 0],
[1, 2, ...word(28), 3, ...word(28), 3, ...word(28), 0, 4, ...word(12), 5, ...Buffer.from('call\0'), ...word(28), 9, 3, 0, 0x10, 0, 0, 0, 0, 0, 0, 0]);

// a 32-bit windows program with a chain of classes, the last one first.
function classes(count) {
  const image = 0x400000, size = 112, code = [0xc3, ...Array(15).fill(0xcc)], tables = [];
  const text = 0x200 * Math.ceil((17 + count * 6) / 0x200), rdata = 0x1000 * Math.ceil(text / 0x1000) + 0x1000;
  const at = (i, part) => image + rdata + (count - 1 - i) * size + part;
  for (let i = count - 1; i >= 0; i -= 1) {
    code.push(0xc7, 1, ...word(at(i, 4)));
    tables.push(...[at(i, 60), image + 0x1000, 0, 0, i ? 2 : 1, at(i, 24), at(i, 32), i ? at(i - 1, 32) : 0,
      at(i, 80), 0, 0, -1, 0, 0, at(i, 8), 0, 0, 0, at(i, 80), at(i, 8), image + 0x1000, 0].flatMap(word), ...Buffer.from(`.?AVc${i}@@`.padEnd(24, '\0')));
  }
  const bytes = Buffer.alloc(0x400 + text + 0x200 * Math.ceil(tables.length / 0x200));
  const data = bytes.length - 0x400 - text;
  bytes.write('MZ');
  for (const [to, value] of [[0x3c, 0x40], [0x40, 0x4550], [0x44, 0x2014c], [0x54, 0x10200e0], [0x58, 0x10b], [0x68, 0x1010], [0x6c, 0x1000], [0x70, rdata],
    [0x74, image], [0x78, 0x1000], [0x7c, 0x200], [0x80, 6], [0x88, 6], [0x90, rdata + 0x1000 * Math.ceil(data / 0x1000)], [0x94, 0x400], [0x9c, 3], [0xb4, 16],
    [0x140, text], [0x144, 0x1000], [0x148, text], [0x14c, 0x400], [0x15c, 0x60000020],
    [0x168, data], [0x16c, rdata], [0x170, data], [0x174, 0x400 + text], [0x184, 0x40000040]]) bytes.writeUInt32LE(value, to);
  bytes.write('.text', 0x138);
  bytes.write('.rdata', 0x160);
  bytes.set([...code, 0xc3], 0x400);
  bytes.set(tables, 0x400 + text);
  return bytes;
}

// a 32-bit windows program that calls the function 104 of userenv.dll, which has no name in the file.
function numbered() {
  const image = 0x400000, bytes = Buffer.alloc(0x400);
  bytes.write('MZ');
  for (const [to, value] of [[0x3c, 0x40], [0x40, 0x4550], [0x44, 0x1014c], [0x54, 0x10200e0], [0x58, 0x10b], [0x68, 0x1000], [0x6c, 0x1000], [0x70, 0x1000],
    [0x74, image], [0x78, 0x1000], [0x7c, 0x200], [0x80, 6], [0x88, 6], [0x90, 0x2000], [0x94, 0x200], [0x9c, 3], [0xb4, 16], [0xc0, 0x1040], [0xc4, 40],
    [0x140, 0x100], [0x144, 0x1000], [0x148, 0x200], [0x14c, 0x200], [0x15c, 0xe0000020],
    [0x240, 0x1080], [0x24c, 0x1070], [0x250, 0x1090], [0x280, 0x80000068], [0x290, 0x80000068]]) bytes.writeUInt32LE(value, to);
  bytes.write('.text', 0x138);
  bytes.write('userenv.dll', 0x270);
  bytes.set([0x6a, 2, 0x6a, 1, 0xff, 0x15, ...word(image + 0x1090), 0x83, 0xc0, 7, 0xc3], 0x200);
  return bytes;
}

// a program database from before 2005: names start with their length instead of ending with a zero.
// its first list of members ends with more lists inside each other, and then a function takes and returns itself.
// without them it also has struct Shape { int marks[2][3]; struct Point corners[4]; struct Shape *next; };
function database(lists = 0, more = []) {
  const page = lists || more.length ? 0x8000 : 512;
  const number = (size) => (...values) => values.flatMap((value) => Array.from({ length: size }, (_, i) => (value >>> (i * 8)) & 255));
  const half = number(2), word = number(4);
  const name = (text) => [text.length, ...Buffer.from(text)];
  const even = (bytes) => [...bytes, ...[0xf3, 0xf2, 0xf1].slice(3 - (-bytes.length & 3))];
  const record = (bytes) => [...half(even([0, 0, ...bytes]).length - 2), ...even([0, 0, ...bytes]).slice(2)];
  const member = (type, at, text) => even([...half(0x1405, 3), ...word(type), ...half(at), ...name(text)]);
  const struct = (list, size, text) => record([...half(0x1005, 2, list ? 0 : 0x80), ...word(list, 0, 0), ...half(size), ...name(text)]);
  const array = (type, size) => record([...half(0x1003), ...word(type, 0x75), ...half(size), 0]);
  const members = [...member(0x74, 0, 'first'), ...member(0x74, 4, 'second')];
  const types = [...record([...half(0x1203), ...members, ...times(lists, () => half(0x1203))]),
    ...struct(0x1000, 8, 'Point'),
    ...(lists ? [...record([...half(0x1201), ...word(2, 0x1003, 0x1003)]), ...record([...half(0x1008), ...word(0x1003, 0x20000, 0x1002)])] : [
      ...array(0x74, 12), ...array(0x1002, 24), ...struct(0, 0, 'Point'), ...array(0x1004, 32),
      ...record([...half(0x1203), ...member(0x1003, 0, 'marks'), ...member(0x1005, 24, 'corners'), ...member(0x1008, 56, 'next')]),
      ...struct(0x1006, 64, 'Shape'), ...record([...half(0x1002), ...word(0x1007, 0x1000c)])]), ...more.flatMap(record)];
  const streams = [[], [...word(20000404, 1, 1), ...Array(16).fill(1)],
    [...word(20040203, 56, 0x1000, (lists ? 0x1004 : 0x1009) + more.length, types.length, -1, 4, 0x3ffff, 0, 0, 0, 0, 0, 0), ...types],
    [...word(-1, 19990903, 1), ...half(-1, 0, -1, 0, -1, 0), ...word(0, 0, 0, 0, 0, 0, 22, 0), ...half(0, 0x14c), ...word(0), ...Array(22).fill(255)]];
  const directory = word(4, ...streams.map((bytes) => bytes.length), 3, 4, 5);
  const head = [...Buffer.from('Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0'), ...word(page, 1, 8, directory.length, 0, 7)];
  return Uint8Array.from([head, [], [], ...streams.slice(1), directory, word(6)]
    .flatMap((bytes) => [...bytes, ...Array(page - bytes.length).fill(0)]));
}

// a program database with a directory of the given size, the numbers fill its pages.
const container = (size, ...pages) => Uint8Array.from([
  [...Buffer.from('Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0'), ...[4096, 1, pages.length + 2, size, 0, 2].flatMap(word)], [],
  ...pages.map((numbers) => numbers.flatMap(word))].flatMap((bytes) => [...bytes, ...Array(4096 - bytes.length).fill(0)]));

// the sample with one section turned into a compressed .debug_str that claims the given size.
function packed(type, size, payload) {
  const file = readFileSync(sample);
  const headers = Number(file.readBigUInt64LE(0x28));
  const strings = Number(file.readBigUInt64LE(headers + file.readUInt16LE(0x3e) * 64 + 24));
  const name = file.indexOf('\0.fini_array\0', strings) + 1;
  file.write('.debug_str\0', name);
  let header = headers;
  while (file.readUInt32LE(header) !== name - strings) header += 64;
  file.writeUInt32LE(1, header + 4);
  file.writeBigUInt64LE(0x800n, header + 8);
  file.writeBigUInt64LE(BigInt(file.length), header + 24);
  file.writeBigUInt64LE(BigInt(24 + payload.length), header + 32);
  const compression = Buffer.alloc(24);
  compression.writeUInt32LE(type);
  compression.writeBigUInt64LE(BigInt(size), 8);
  return Buffer.concat([file, compression, payload]);
}

const tool = (name, ...args) => execFileSync(process.execPath, [join(__dirname, 'run-tool.cjs'), directory, name, '--', ...args]);

const leb = (value) => (value > 127 ? [(value & 127) | 128, ...leb(value >>> 7)] : [value]);
const section = (id, body) => [id, ...leb(body.length), ...body];

// const char text[] = "a text of its own"; int word = 7; volatile char port; void put(const char *s) { while (*s) port = *s++; } int next(int n) { return word + n; }
// int _start(void) { put(text); return next(3); } for several processors, and a switch with eight cases (0 to 7) in the other files.
const small = {
  calls: 'q3f1cWNkZGSAAUYGZgYEj4GhA8oxAZMaDJwMHAyhnU+b34hkgARe/Pn//7/hgZOHgWJhwd2lHM1veLIEwKKdBSxunYcjosKymMF8ZmeW3tQf0XGxhz1Sc3LydRSCMqsy8xS5GDAAsv0sDB//I8sxM7AysEPZIkAsBFTNiyQvABUHYR2ovCSavBwanyE3P0UvmaG4JLGohKGgKDOvJJshKb8kgyE3MTuVoQREgO1kZGJg4AHSTCwMDEogmo2BwQhEgyT1iitzSxKTgHRJEYTOgLGKUnP0SlIrShj0UhJLEhn0koqLgYL5IA5ItaGeIQPRQB4aPmwMiHhxwBJ20kDMiSSnAZRQgOpjBIcrAzAmGRhUoXxmqLoSHHGhDVVPSJ0BlG2EpI4fTR0MMyGJtwBxAwMknJmh7hOA+oEZOT0ANSpjsVcQTZ0HUMIeizoA',
  be: 'rVQxb9NAFH6OnaQBCSWRqjLRQ1RQBhxTO02MhBQkQB0yABMTxbm4atokruwLLaoq+AEsnVg6MMKWDSEVEbb+gfIP2GFgjMydc3bOdhox8CTfd+/5fXfv3bt7bx41H2cyEkSSgc90nBhQ6YRbGxOQh1yrQ5aOBchTLUc/JeaHEgjS1TjCAt9DAVFQAkHaiWMROC/L7V0eZxwBnsQx4uU473Tifz2O03iyIa9Nfj6d8v5dLETsA4KcLdQhHnL2+0HSDfMMwCgocHwJYLgh5c3VxUb9zPerI3nzBz2U4cLXB19opJeZPj789mkZyecfjvziWIbjX77//iW8fTY+/P7xj+8v0SXzzU5/13bvoWbzIVrT1btqFa1W8LaNd50BqXgurnS7r3p39lxnx8YkUJBmVas1026tG2ZbX9cNy8S6ZuF6Tdc1DeM10zC2LK2m3Z6f4k0F/N8z7FJwi+L1YHJjeq+k5wm7nKhDaFe4fSTYr5TT67MbUy6l/dl+BcH/HUwvxLVSel/GXxL8T4T1lVI6/jKorM6gYqfXs/t00vI8UL1tj7jEatFZiK97AbpO2yIWqMEIKwcQ0Pts2BvQz3EJbHrEorDvuG1YaUNr0OkSFcP/kkpUhyjPMB8hr3RNxXmo5+J1kJLvDxLviklN4CfOXzqd4Z/Ui7x/iHxeb2k0I94kPy/81xJphvwXF+TP8FZ0binJ8M4lIR5jTuh3TFj/W4ziTonM+yXcn3P+y3P4R3yiXsT/Cw==',
  be8: 'lVRPTxNREJ/ZLYUiMVtSojYEF6NNDbJd+4daDwaiEg41EeOBg9G8bpdQod1m91XqSTQcetRv4AfwK2iMn4CPoNYmKiejNw/rvL5XKKQXX/Kbmfdm3sy8mdl9cbe8ihrC0dIgTRQB41vE8wC6PbanCcmEKOnOQIzOo30dKgB8VIgoSIc4kDAlIXSG0mCaYkgAPFIYG9LvA85LSJ9jMq4BVd5bh9FL5AVNGfUPUQmg3CVUfkZexjA2FK8q3hacmdxtc9PbNGs8ML3dhnBqHPQA1rtzYQY781oXYe8rmstdMD710Dj4JnR/wzBJ+i/7cdIbQveG7rz8LM5gbfFHAoHuLXcPw/BQh7ddWHv//XcY/iTv4ytECsxllVo/94XbWcsuQXRyfGUCY9pZiON0JIEzcE4/jxcwqc3hJUxhudbYdv2bZrl8x8zmrOtWwUxnnC3X2fZaPBP4TmZn51l9sel7T12H9zemzQqFYsmtLOVL1dxSLs9KTs5mzo1iLmfbjpMt5fObzC7aV0fV92hQIhD+IhZT/RNLJ0yp/bVpuTeofx1xLy77N0PSQ+IJpU8O+huXvbmo5m5W6VOAmCA+HReTaa08uGe57Vq1DZbvVRlnYIlWgSXlShBIG8a5X6u0uEt7x6vX3QbZBM/rnFWIbwXcl5LkUGnVdrjlwGUGzRaHpudzaAi/u55fhScBZ3TQD/Q/C9UcvlIzOJhD/aiEck2pumryrfK9I2qeUHJU1hgH3w2c8pdUdrqsLe4P6YbtRC4Tyo56hJ3h/g7JV5rHOYOyWxphV1CyrY4/EHl8yk7gVv+txz+cWSKvCZOqNhGQP4FVOBFXe0dkY0Tc+yftdHF/4bTdPw==',
  tbb: 'lVPNbtNAEJ51nJ/+CJJARSkCuaVC4VDHxE5CemoKNBJKQUQcIg6AszFKaFJb9hYCFyTegtfgAVAfgSM3TkgcQxUhbmXWu05M2gsjfZ75ZmZ3Z2fHHx409wghEIkCBeAsmSNgof6qhM6kBRqkMLYAadQQxiwgIY7R5lAlZruRECqqENyVFd6Q4xkcLeQcyVi8jZ/2OgkBct+UjD/5wbpwjqRmp3oT1BO0OLJi2bS+rDzjmdTpws1vZG9J+/6TjDfUxeX02vW8O14Br/F48t7zGhc1r7F70s4en2B2b2Yn18nLDMbc8VPMffT7yw6uGJ8aXgOgvoMb247d6QOpoHmvpBs1SFLXZ85oa2hCajG9n4EF5QLkSF69TFbgSmKVXCVryg2yQW6RZv/wwPG3tWbzvlYy9Tt6WSsUac+hB+4RKwY+LQ4Gb4Zbnu++digLiWbY5XK15nQqVq1rVkzLrlHTsOndqmkaBqWlmmW9so2qcfts7y7FbBV+nWZAvE80FWEPY5zHV2M8mhn+jnnkSyDej/c7BwkAvd7a151RvzsCHVvAQKfucOgcotEJAhG2GfP7nSPmIA96AfOZ3UEr0u+GXMOLgNk+g00Gb12/C5tdQPfA0Sn8hxA5Jx+ncyJmRJn2QMiyzE3JfvC5bf3TKyHXELwnCXnvNpnF4nmayPEiP8+rz9UFYQ+FbUj+Ccnzs/XDbqxmLn+I2Dwj/ydV3suQtUXSw0UPzzl3ey7vsyLuNp/3Fw==',
  tbh: 'lZJLT8JAEIBnEcpDRAQf0VNjMMEDpdICQryQ+LjAQX+Auiw1IBRIuxg96Y/Cmz/Bowdvnkw88hOcLVsxyMVJvp3Xdqa7s48n9VNCCPgSgCwI7zlJwESdCXjBkAkqBDEXhhAoGDI9iMcT2oKgZFaNeIxxHcscJKdRL4Y9BEdoC0Iyf/7JW7BAFKnD2e33j6/kJAIxiEMCP0nBOmzCsjo8iyMrSAJZRZLIGpJC0kgtgwWoRZsdIDuiJxs43LrP2QYosXAjAtHALql3+l3Lqar1+rFaMLQDrahm86xtse5gxPOuw/K93p2dGzqDW4txz1F1WiyWK1azZFZaRskwaYUZOmWHZcPQdcYKFdO8oXpZ3/97LiLvwvfEPb388pU5P4rr6y8/LuclJCWqaXgiDlrtoqFRzp1Oc8QtFzQ2sG2rjwn3wea0ibrtcmdqTTVkOHDItIS+cjl1OPxDiETxZyvn6kvQnx+yBDD04xNkb66OkC1p69LfQOdyQT/Ve6Iz4Ri8lv8Rkn3xWeHr9fr+yBvuqy7oW5jbl8Di6QX7vgE=',
  ldrls: 'rZO9TuNAEMdnQ74IXw4g4ChOFqIIBY6JHULoInFUQYJ7AO42ayMChCB7QVDBG0BHgwRPQBVRU/AgIIR0ooKOjpu1xySCFFfcSD//57873rHX6+Mf1WXGGEQRgxwo19IY2Kh3sWAwYYMOcZxLQQKSOGQHsIATzBVxor0aC2ip9WgOtHC0RT0UfzBXJGh+7Uk60CWSpClYfYTXy/NxgOd7dT/ygrwhkGWQRjRkAumDq8fv7/mHftIB0kHSIVKNNEs6TDpCGvY8PVM98TmeU0ga6UUySB/SjwwE+f/pWfmGL8tdXqsDG1Lvn0lV0qw3NsWq9d1t11vUq9UlvWAZc0ZRz+XFpiu2m/sy73siv7Nz0Jjd85pbrpCB0U1eLJbKbm3eLjvWvGXzsrBMLhZKlmWaQhTKtr3BzZI582Xfo/MQOfUdbzs87gXcd/hMR72GPouay7Y9GNI9lGBUfq4YXEqvXtuXrg+GaDYa7i5O+EcNyWuom770wixUmOYw7ajrL19yTwJ3HB/+NRiRjM4enbso4h/nC6AHYC8av8CbJj+to2KccpP8DZr1Lv304Bdqxyia3/Qc0T+jqT0K+36ExLrFLn0Ln+qusW6sS91f',
  riscv64: 'rVXNbtNAEJ5N4v4gQG2R+DtURi1Ve6jr2GnT9IAaRJGQcqA3ToTN2lFN4zjYm7ZwoWpfoDwAl0pInDgCQkhc4S16KGdAnCqBytqZbWw3JUJiJO838+3MaHY9Hj9fqdzNEAJSMvATQuvzaIdbRv51roNKxC3CgFjPwZBAgFzMbxlIAu9jaolD6EcwriskgftoSoSR7q4S38c6Jd5Cd4nxuLDWA4w7uEESKGtRUnGrX7k1AP8uWYBWmPOQ9N7nKZRuVOX2Fle9uurwQPU2m7C7osCLL4pSnCIwkXk7HtqK8vtoZ/vdTQK7r5Tx2Zc72+XRgcOiQuCSolz79v3414WV/UdlcvRpUOQsB2LxnYBtAHHCs44o/sZCwTFa+aprtPQqDbW60TKqVriwkHvmsMDvKHW7yWwn0l233ciHCqWu11EafsAijdEOWAKg4jTXbX9JrVTuqIap5bV5dXqOrdls3WvzucBnc43Ghjvb8r3HNuORoep0fr5YsmsLhZJlLpgFWmKmTtli0TR1nTGjVCjUqV7UZ/5y71PRu/xxnOYJdrfsEyka8h/O4N+k+AnMtkd68dmTfkryOTjsyZ+u86J4xmJ1Xkd+TDyjsTwy2zD6f0T/88iPR/7ZU/19Bf3l930V+Vzk3z3X2MlFhP0IGvNc124KJagFAWhRN2mUc9+ptbktmGAt4D6nNaFJfOp20KKcihAvQpjcgihlM1xabfF4PodqwKmATc+3YNKCWttpcI2BVtFV+B9yD+8sg7Y85x6B5HlT32PcljMkMXdIat6czNGk3Mb4LKTmD4HE+wHobY/g7JTxsg/kfCF96r+MMyl9LzKe94kfRE5P8Q/woA/PiJe41ONOQnmP5Brp9vNw7D8h+3M6dva4qHhRq33qN86If4LxZp/4Pw==',
  riscv64o: 'pVS/b9NAFH5O4tCkIfQHAlSgsiBiqKiVBkQXhmQIdIgYQCwsrmM7xWDHln1JSxeSdoGFlQWkComdCWb+FCQkZsTCVs72uT5eznTgpHffvU/fe/d8vncvu717BUmCdEjwCzIvG0elBGVq7XjVhnmqPOzKMP0qy5tlgOvwOfZlefrtYPKFSg8/yrD+/mDSWSx/36T+sizDWxr7YwJwtvthuyNdLALsQBF0hVh7RPEGik1CxdsdUtUZap2HdArs0BiDtEWXpQU5GN+5bbf8Dc1t+U1Nj1aDlt/SzGgyIm7fNsIgWQysoWHZ8dp1R86G34R/jn60B/w8xnxyJoUZ/WvGX8rha4jX4rk0k0c7OV0RX87h52b489SWuDpXGEb1LXJ50n98julTXVrvk1if1ZNWfJXpbzD/GsNqrM++awnF3aRW5Oqc4+qrCvhb6LvSuq4gfS1Hf4Hblz/tFQ5rAh7nWWV4GelXc/RrXL66gMd6lctfF/BY32K4TK0i4LG+zennBTzW16vQ2AM1sBxdjToShtHkj6h5AQEtJDoFNeyHIVVFfanqhAR2f0Qsygw9Yqn3HzxepzrjOaiOM3Y13TSD0N6BXS8woWFCf2Q7RDVoFhIQvU/xhZugqROdpvUS7DUV+N/xDN27k/vJLsUbYZ9no8K4cs65biEevxAlZm3EbzPhJynrnwJ3/9P3ZMr2x3lfoT7Lq3+fcfgM3qH+hBy/wWrC8Uc5+2H/roDj4+GU+LVkbz8v/tEp8b0ovnfsUZjw/ELp7/9VzYkPhK8+wG+GT6UsriL4f38A',
  riscv32: 'jVTNbtNAEJ5t7ZQifppQFYlDZdRSFQkc13YaUnEgKEFFyqUvQLRZO6ppHFv2pi3tgap9Ag5IvAAvwIFekRBIPAh3KnrpAZXZ9ToJVQ6MNPPNtzOeHXt3/LbZekEIgVym4DcI9qhIwEX8MA2gI7pgQAFW4TpcQwQZc4FI/YK+UE3pqBqRWkAQKmIwl63KNdxD6FPkQvWxeANN4z6RqqlYQcW3fnIPJkhBIbYcb46agEOleW/U4P4+N6KuEfDUiPb6cNLU4d0PXa+uEFjSPs8Lrut/Lo6PTh8QOPnYnDffHx/Vi4XvVZ3AHb15+6J6s/npWZ18OwWYwZr1AzRJkLJdILHYa05Pdh07sOO1dmjHVpsKr2vHdtsThom1g4ClSeZ0/T7zA+mH4aC3JhxKwyhzeknKpMdoBl4GXQRoBf0dP9kwWq2GYTvmmlkxVsts22c70YCX04SVe73d8HGcRK99xiUxLFqpVGt+Z92tec6649IacyzKnlQdx7IYs2uu26VW1Xo46TuvjPkanF3K8yyS4Q0y0S5e4aUxvoT2fHhLiOTinPPTE3xzyDXJR3J2eUvtd0/UxXollS+eKGL+LKKB8RsqvqjqazI+DXfV/V5QcU31U5JxrGKK+wEmi8LQ76OTdtIUTHm6JuU8CToD7uNKup3yhNMOejm+CTP0KKf4SCQRlvdBluwLEw9Qo4RDO+UUYS9KPFj2oDMIetxkYLYsA/5XXqo7PaXe4Vy+E/wzgaNJzGZEzh3JZm4095k8V3nT6ps18rkdnkYmOIb4J8jyxLcX80Ym7Lug5jFfF3mHE/JmlG8p/hXJqyt5QjfGehWyjOQX4qxSTfW2qnrLZR7J1oR97St5PhJnQt5f',
  mips64: 'rVW/b9NAFH53TtNIBEijIlVFqG4UpILANU3aJKhDhlIJKSAQEiPUv5qGJnFkO7RMRGXpwNCRgaHi/6joyNiRjSwsTLAjhXPsc+6uTtqBJ/m+d++9z/G9e+/l/aPaJsYIIsGQImtgQNleaK0GMDXX831VKMM0Wa9BmhiT5ElwcUhAQIc8Rr+RAFaQgIDnecxQ71Rol8Pv5BHgM48RLxnyToP4HI8AlL9Ieab38/mId3np+JmMzof6AQgIsCRgivAkhvctjOcRYE5Aks8qxhiQmE0UvvkYYGHsx6Ivp5rsWfuebG/LDc+V7b126Do6IFmoDu8ZzA+A1slbTT87KF0miADly8cHub6pATrSAWarg78gz92W+sM7hvPx6fLHxdzp0J/PLNZPBr8HXyEVF5eGjUMzj1MEP5kJkhecgR8k1ufWT4JLJTIdd6RedLaoJkS5BX5OUHbrAn8vxpeh/lqjvWs5D+VabUNeKSgPlFV5adnYsYxdu+stu46x3Gy+bd3vOPYby/CGG1nVVldLFUtfK1bMwlqhqFWMgqoZ5VKhoKqGsVIpFrc1taTemVxi+QQM/sTYb5LKS9J7ZexXsrSuRjnx+/P6DM0hyvWZ2kky8VtMfyzM0P4b9Y0fN8vE05yt+7uZoKaJhlOhPQuKX2+g1G2yGHarZbWJorsuKE8eP3uh2B2vYbfpTtMb202tTrYd0wHF3XE9x9N0olF81xqiY5uap4ESrC3T0rt1n71WBBj+YNtfOl3y2I4Hr11P86HegT3bMUHvNpqeYsB/kSXSy3ejqcr177k+BmYuUvs84V8V+H1unozmhsj37S+ZSYr5/DP3ALETmOp0n+TrBotzlu0LKq8YvsTXC2brZhx/mvIzI/5ZyD+LiRf3N5h8SHx9437MeUW+GeMHgQ8T8le6BF+cPWw+0gxf5cOkKpPjcf+gT6N7PyfScah8h6DGpJj6W2fs4mfuh4oz4fybE/i/QuXeOP4/',
  sparc64: 'rVRPbxJBFH87wIKWRMA2MdHE4WTFuGy7UEqjSQ/WeCBRbz2pw7BNaYElu0NbT9VvQP1z9FBPHusn0EQ/AZ/ARDRcjWeDM8vsdndLiQdf8uY3788P3sybt4cbtfsIKeALglt8nTgy2a/Suz6BWFdaq5Dg6wVIckvlGg/lZSIIypUwQkr+RxyCkokgKDthdAOCl5D+lqwzjAAHYfR5quQNJ+58GE/rSXi8Bvvx+JT370IwMw8YtrZwkznY2u9w3+AiwIv3zwA9gDlRTB9hZYHjG3SM3hZO0oPC8cjLyT0c/xHxl1++pUTuZa6vEEGvC930AJFhH62nROxoDcO7758eLfH4iZqHj5qePhyPf/bV/CbH30cjHOOhZK3Z2TXtNVyr3cPLhraklfFikW6bdNfqsaJj02Krtde+3bWtHZMy18A6KZcrVbO+Uqo2jBWjRKrU0AldrRiGrlO6XC2Vtohe0W/Ovgoch/GvKf65nHht4b7d4Xop6/Uhkx95D0H0IJD/Qfqvcb3K82NT+jgfyPfeMRa/lfXft7Ip/TnQRL9Ao1a7bXb4pu44oDnbDrMZqfOdh8/bLtpWgzACmruCy+2IpdvjatkMnjqMcNi37AbUe80W0yj8Hyn68+mfzztH4DxhUSJ7z1bD969E5wcicyGkEuBH7l0ZTsmP2hk5/0G+7LMymlJv1E4GbD2S5vGfnMMXeMO/tzPCJ3Min2WNKPC9EiK+Xwt+3Wck5uXdnVH/9Rn8DblZPI//Fw==',
  loongarch: 'rVTLbtNAFL12nggknKiVKrpghHg4qDimdpoGCckSr403iAVdAc7EVdImcWVPWliRRdgj8QMs6HdgCRX1M1jAByCxNxPnDpkYQoXElWaO75lzopu5M/P6gftQVRQQocIs+1KZcQ7yb3MzvJdy21Dg8zkoQZHneUnngLKAa/jTAsuoU9A3D2UB9zAVCNp8tcDHGPkx1ilwgnKBsi+tVZ3l+SvKIqK8kPE9/sY6Rfj38AjzXzIS7JIei0hwNFyiewNw8/0GOJN8rF4HuPSZnPIKnZwYJwC1qWa6/vFH8ogAuPL6Ne451k7VYxjrHzQNsus0TlSPxLWvSbI+eXGiJu+Sp/kL4xzndOrEavIpeVLidbi94b4f3iGue59sWsZto0H0Ou36dD8YsXoU0nq/fzi4dRAGez5laUJMr9Fotvz2lt3qWFuW7bWoZXp0u2lZpknpZsu2dz2zadb+sk8k3fvvSZY/z0eVn0bRVxv5i3xUuKOMfRPHo4j6GPUryK+n+txvfV5BvTjnV6XTV+HzDt6JqijImPYTDBoMBv6Qf7SjCIyoG7GQeW3+JfDVIMUw6HjMAyOdIfUOp9PBiI8gZPA8Yh6HoyDsQHvU6zODwn+IOv4HPOa//scOblQ1o1f+kIu7snC/lMy9kvonRxP9+FzM913cu4w+m2v4Rgi/6HNZXV6vHCXkzAwv/M+W+AXekPZOji6SMczfMVV6z9YQV6Xa5dCRvHtG/ZeX+H0k9TP8PwE=',
  ppc64le: 'rVS/b9NAFH52SGpoEUnUShUsV1QkM+CYOmkcFIkKyg+JFITE0InUuaQkbRJHtkOLFNQoZWBg6MjMUDEyBIk/hREGpK5IDB2QzNl5F1w3aYTEk+6e33ffd3p3fu/27hXui4IA3ESYAy/6loC4F68gfhTh6x6mQ5TN03AeYiw+F+AxHw/6edyaewl5AuoCFg/6LeRzz1e9MMpGC/EW5sl9H+l9OK3zcl0UB/Hi1cEK9zNIvxjSPf3hlGPw72YQp7LrEHOT1BybmDvN4bkL+S8Hd3SA/bfsBmQCvTUGb/AhdXvvBdh/5639cnsrBLqPg/t6+l2md91e/vfem+7s5XKnP0U7YR7fz+M/ZPxDUep8dxeOXbeUV0E4VotUf+26jyKwoRNY0OMgHB1GpM5HhoXPMsWG/GFwI4Vac7ti3SKFwipZ0pSbSobIKVqt0G2z7aRsi6bq9ZeNGy3L3KpQxw+IamQy2VyltJzOlbVlLW3kqKYaVM9qmqpSupRLpzcNNateP+M+iV8vP90wLvtFGR3mx22ajeSGOKwLXp+X2EiwSlDxv/PyiiH/E/JlxK/4/MiwTnjNziKf98lqoK4TbF4XBniSJ6R49QDKC5NN1Gw0Kk32UbKMJq0W696nbYNiV23HcowS++L+VcP3llk2HAMUfwZ/r6Y3tdpsmJYDRdsxmNsxrTKU2rW6o1BQnj25q8B/sdt4Nmyf4fnW8QKTIb4wIuY9eKJvhVC/hh4Dbg9Qj8/Q3/7FhEJvyal4LqSXUS+Lo88rjeiBs/TSBD1BjOt5/ani+PsK2gxiagjn+udj9NxnA/8uaAcIfsX4AubI859Hfy2Qe9CqCK5NyD81Rv8ZQWWC/g8=',
  ppc64: 'rVW/b9NAFH520tSCSiRVKyFYLpWQUgSOqZMmQRkiUVCGAAUxwELqnF2SNokj26EgRWqUMnTowsbA1KEzAyN/CGJHYkViyGbOzl1iH05g4Em+773v7jvfj/fs4/u1B6IowNREWCetTyRhI0PZygTikj+iAkVYIu0KXCJxwusIjktySKa7GkaQ6DviELAkh2TIQRj9Hk+3RPn2hE2FkNhZGKe6BNWNJ2w6hMSeU3zBdLrz/clM9++mIcd44yBzH7UcG5lHXcKdngBkyI4fjgDtkfjDaCidnYDgcZWR++vREFBwjvLIdYfvjscD/draAC9/5vsHkngxTrvvyw3XHQswLOJ6sgrJzeIexIpp6P0QIDmQYheEuxW1xtm5nVc5/uMc/ksEvzzrP6/WWt1Dw7qLarUdtKXKd+Q8ymRx08CHZt/J2hbOttuvO7d7lnlgYMcPkKLl84WS0djOlXR1W81pJawqGi4WVFVRMN4q5XL7mlJQNhcfOYqD+zOCz5CMTUSs+/IqQIy7f4U8V1J0TyT/d1kiejkwG7/BUtS7j+spmseEp/nux2uB8ayOyt5cqWl9CSzfVkH28gXkVyZpsNnpGF3iNCyti5v1tufaNshmTwfZbtqO5WgN4jF82/HRMnXN0UD2W/An7HpNr08e03KgbjsagSPT0qHRb7UdGYP87PE9Gf6D7bDvhv+NCO0vsM+wCZzP4kS4ngW+riFwzsxuBPTcvQrsfqucXgr4tT/17D7FSsT7+Hg9Qk/fJ1bnnJnE1dHf9NICPQrEsXD+irsR583HK4FYCQ+b6l/O0Qs0t8XobYqfqPPVqzu2vsB6vf/CzQDPWeyUOk8XrD+3QP+NOvI8/W8=',
  gp: 'pVTNTxNBFH8D3YIkGFqMURPjopBAlO3SD0pNNBBFPTRR/wHX6ewWVrof2Z0CeqFAvJt40IsXox6Nnjx68+OgZ64meiMR48kD0f2YsdsRbIwv3fm9/c37Td/uvvfW5quXehACbj3wHcK7N5mYm2X8uBSjFHEzkA7WAegPECCViJsF1IHX2NEc+1kcYrq2oQ68x245wlB7V0ruszw5XmHhHJO6MNctptsaQR14hIUfFXTXv1A9Df9uvQBu+Hw7aO99KiAP25yXYP29JJ3aeNkKfUna/bHR2nyKWpOPNlpzmfTn8hiCYenu8a87a7uD849vzqEPrzj3YATg/vqndes1lqmxSmWnLpvUl50VOzi7L7jm/GDxTJ8sAzLDbzAkecvTRTPvTmlW3lU1HHr1vJvX9HAhIXfHJL4XO3XDJoYZ+ZbVbEyFDsaWEzsNzyeRR3AMegBQNe0lwzsrV6sX5XxBmVJK8niOLBpkyWnSnO+RXKOxbE26nnPLIDS6kVVcKpUrRm26WNEL04UirpCCislMuVBQVULylWKxjtWyOtHlO8R19u2nyKfZLq8bbgcY/0TgDzL+ocAPM/6jwJ9g3cTri9tJVh3bAj8WrSnYEfjxaP0z/9PBlU3kf5jxueDKJM7hpxVZ/DMWz/uwEsW38+E9eZ7FP8909seFKL79XNlEv4XxfG5w/mrUSsH5E0IjKGF9gqJjikHxGdR8H5SoOhVMqWfWmtQIGOJYlmEH0f5ti+JagIs+9WIvRlhwFQKjq6BUVZkvLvGMhrZoqjCqt39uk4LreBTsMIEVx9PBwqYNUT6aT3GwpWkLDaeGG5rrmDY1vFH4X0OJGdQxt5Awr37P4U7rY/peEOYX02f3+L+kDQp6/r23WWBKiBfvD7Ga4XpeX3y+oS7/f4zNRPG9cD3toj/DOFXgdfaibuyj51ja452G9o6RL1C7/wcS/cHr/lzi2ZO2mmrX+d/yv7yP/i3T4y76Xw==',
  avr: 'jVM9bxNBEJ29fNgIKbEjaKDI2VgiILg7cucYRwKERAKFC0h6VufzBZvYXnO3JiQNNgQpJVEwNX+Bn0GfnjRENEhxRQMys+t1fLZcsNKbmbczt7M3s/N2rbBOCIHB0mATBEskCTiob00BfEDtgA4zsAQXIAazkgsQiS9oC0wrDE8jEqcoT5UPEv3dnwIJIrGKtsBMxJ9GkU4RCQ05XkPmFf5nP3gJJqxZpV2d+2+4zrb0Cg91tlPHvT+k1W5ZD8++k9ZRJpX83Eb2l3z7He/oh+mUdXgt9W7+aDHe2f/18WTuEz94fyJ0+yDeiUGhUt/2g1W9UHikL9vGHSOrL5le2fe2WZObYeCZ1err2u1GwF76HpdEt9xsNpf3iytOvmSv2I6b92zL9e7mbNuyPG857zhbrpWzbkz4DzNiT0O3tz7i7fY2Rmrc7b1C+SDCyyjvRzhFeS/CL6raX0G9gNWdR53BOoszk5hR1FHD/s8p/02A8z4ksROX1PtYUH7x3TH0eRJ1LnJbbBdcHeNgiP6A4bFaza+jUQxDMMJyyAPuFtEa6N2a1AErudwFQ0qQ39aFaDQRLOBAQ+4KRUuMelXfDag4cYcFJSg2K1VueMrHGrtUnkIprzVo4L+gFO09P2DnZPMpLQyMJ31jY+0xpfDfy1T90VRdjmWdYGQqhtPRf7dyFtQcDHvfXzkVN6X6IGZDm3CeqG1cxYl+Zkj0nQztmLItxUXc87E4geswmmcfN89Ujpi6n8h5WeUcLK5F39sw7+JY3FeM25sQ9w8=',
  s390x: 'rVTdatRAFD752c2KLe6WVgQVhyLaXpiNzW63KwgqKl7sjXfFCzU7m9JtN5slmbV6U1+iiG/QRxDv8gg+giIFoYVaELwQNj1JJ+kku1Uv+sHMN+fkfJkzc2bm/ZPWU1mWIIUMl7GPHRJUvnLvgxNSPnJrBQrYXwANrSI2VYyTcoyjK1mGEp9DBQFSjnG0keVy8rnA/QOeZ4YRH7Kc6op8kaUTx3yGhXwKia7D9p6f6v4fFmH2W0bcNdJlPnG3+tz/HQjAzkEJN3YUYFqlZ49wFvRKkReuwza35dieS20ltqdTW4Wdh4SoB8XwG2xrI40j/ue1F6QMn2dhXhvtH/4cwM3dP+HrgITh70/BXhiGwe4iKPuHR2VQg19o/4hT01rd/qbt3SOt1mOyZOp39TpZqNJ1m266Q1b1PVrt9d44dwaeu2FTFhvEsOr1RtNuL9eaHXPZrFlNahoWXWmYpmFQutSs1dYso2Es/nvLcEnh0QT/xZnoVGbru4rtUoXXC+s3JRydohD/BU4PwFWMVybUe1aIT877rcispPdAWuX+GdCjuoJOXcex+zho+z7o/rrPPGa1cZTwOydmz+1YzAI97iHW9qNuMMTmegxe+cxC2nK9DrSH3R7TKZwPqsJVkrPrENaThZy7jom+mN1/KX/PQNjnBA1Bn9t3OX/fYIJd5u+EqOd1lqfGnorx/DXhu5ELS/Qvc3rxCbqd+5+oT9Yf8Bxl4V2LEL1zc0ne41CSfO6fMX+EG3/RO3ywcJb+GA==',
  s390xcase: 'rVM7T+NAEB47TmKBopCIRzpWNECBY3BCCBUFUKWho4JzNkY8khjZy6uB+xlX0pxS3C+gQQhRUiJqJHTSCdJQ0eHbxLvG3hAkJD7J/r6d3dndmZ05W6msyrIEAWQYpf+uQYLMObMu+RTT2WgB4vSvQoKOOp8SXicJTFUuytTTP0OBECSBqfoV5SE+HWf28/A9Q/c9jXLgl2BBIt8wEeEQFO5XI3/X3v2+BgmyOXava8b3jB8Y37J1fP0As7f5Hu0JWEyeXYxC9jkDMUhdIc97vXvM0oiUlgqDyZeW6j1dDANKvrXU2D+uIO2rmxRNNgqs8Zs0HeeoUrnN++Or3+n2ZWDzfAVQ2WnuWc4iqlSW0ZyhzWpFNJXH2xbesw9I3nVwvl4/bMzsO/auhUl3gHSzWCyVrep8oVwz5o2CWcaGbuKFkmHoOsZz5UJhy9RL+vTn6Usp4L18lNZsp0p731vN0AIV3lMBjVjHBDRsNxpWk4qq64LmbrvEIWaVKs4njS47ds0kJsCmS0yHwJHt1IBO1C0NwzchHypxFoe0zkJbj/ZbAFVoE+6fiOZBEuufY0jQfD8hXzKK1r/YD10kQ+fr0WWB/0ZPK7zzJI+7F/JPJn6wc2Qh/k4/jfB7f+D/wESpz/kdjPf3j40xMdLP/z8=',
  python: '+8zLy8XIwMAQfGc2Q/raGeseMyABRij9WQBITGUIZpBiKGIIZgSSjOlMmszJjEhqmaH4swVELWMeYyiDMIOHIANDHlOEUBADJtDlBcox+gozMHAzKDCEMqowaDL5vQTJaDLeYk3OL80r0WS+xZpZkppbfIsx7xYLmAWyREFB4RZ7cUZ+gV5B5S3WkvySxJwiTqiDixWBRAPDDQ7OBsfbAqIdLEBWf1RnVCd/F+NHZgZBsQfcPA0en0HWoHiACeYBLrAHIhh0gTTQSYx+K4FEERvIaJB6hSIOIAm0tTwzObUI6AUGdpAUJ8RWbp5O0wafIpAZfppMYEeB1RTxgAiQMEQ7h01ufkppTqpdER/M3fxA4gMzIyPjJyYWRt7PPIyMgmANAA==',
};
const openSmall = (rz, name) => rz.open('/' + name, inflateRawSync(Buffer.from(small[name], 'base64')));

// runs single instructions: [bytes, registers before, registers after]. without the last one the machine has to stop.
function calculates(rz, [arch, bits, big = 0, cpu = ''], rows) {
  for (const [code, before, after, steps = 1] of rows) {
    rz.raw('/step', Buffer.from(code.padEnd(512, '0'), 'hex'), arch, bits, '0x1000', big);
    if (cpu) rz.text('e asm.cpu=' + cpu);
    rz.text('e io.cache=true; ' + Object.entries(before).map(([name, value]) => `ar ${name}=${value}`).join('; ') + '; aezi @ 0x1000');
    const given = `${code} ${Object.entries(before).map(([name, value]) => `${name}=${value}`)}`;
    // without a result the step has to fail.
    if (!after) { assert.notEqual(rz.run('aezsej ' + steps).status, 0, given); continue; }
    rz.text('aezsej ' + steps);
    const { PC: pc, ...values } = JSON.parse(rz.text('aezvj'));
    values.pc = pc;
    for (const [name, value] of Object.entries(after)) assert.equal(BigInt(values[name]), BigInt(value), `${given}: ${name}`);
  }
}

// a module with one function per body, and the file offset of each body's first instruction.
function wasm(...bodies) {
  const code = [...leb(bodies.length)];
  const starts = bodies.map((body) => {
    code.push(...leb(body.length + 2), 0);
    code.push(...body, 0x0b);
    return code.length - body.length - 1;
  });
  const head = [0, 0x61, 0x73, 0x6d, 1, 0, 0, 0, ...section(1, [1, 0x60, 0, 0]),
    ...section(3, [...leb(bodies.length), ...bodies.map(() => 0)]), ...section(5, [1, 0, 1])];
  const bytes = [...head, ...section(10, code)];
  return { bytes: Uint8Array.from(bytes), starts: starts.map((start) => bytes.length - code.length + start), code: head.length };
}

// for 32 bits: struct rec { char name[16]; int x, y; long id; };
// struct rec *find(struct rec *list, int count, long id) { for (int i = 0; i < count; i++) if (list[i].id == id) return &list[i]; return 0; }
const find = inflateRawSync(Buffer.from('jVXNb9xUEJ+x327cOLv5MFETJVCvtIWqrbe7bShNN+FDgbYrVaASVUJqq63X691YJHZke9MGEFRESKBQidyROHPhxLGHqDlxLH8Ah1ZFqhCg3pHKjD/AtfbQp33vzW/m92bmzXvP+8V7ly8gIqRNAhlStED9H5HKOtmOgQqj/9nhjlC43yORe4F1EwBXHoddGNKKsfm5trp7uTq2e7068dUvn5/YfbeqNH79Y7p29+dX2Xh3C3bu487+/OKDsLz40czg6bWDxNTYv3bwJIqJUYayTsPLLI1wYpTVUhJB+LYF84jKDaaXaEDUWAa8DZVPOSfchioLL6HThZNfkjQDxZCmDfbHwzhIYiSqDxZ/o0kRBccNSVmYInRojr1Jpd8zofF7RqNPIssrLEt7oD6K4DEONsad4qG0EEcEKLGu7JBqhRmvR/mPi2jDWAJZOV/BZgUX1ZZ2TiWHVVDVN1W5TNufxKNlTZWPzB2ZxKnixGHat4ayoqrn1aa6qKIW7V0uxzBeX0RsaWwZqUBLO0UaJfGo0J5q+NZsyn9ttqWx37dnPpnlBaOFjCuJUlefU1D0sQKnm1GUVLxKU3khpx8fp5AtLbk68IwaAn6mjAnxNV20+fSqJWV9p6zsSN7oQVlcUldoHLiB03ftrs7H4ZobNqx7bj9CPcftwsX3r+orjTf0xkLtdK2uGxtnTtMQDlx7uW+7tu9YBE3fWlt2zp47qxt9+rmeYQbGumdtOfYtIxhsbnp+GOu3TN8xO+s2W83Q8VyDOYFufEBue9HCbdda8z3XGwTGwL1FORghryBOz+oZm74X2havXHY9144XBaFpfZyaPD9Wbjo2WGumD5Y3oN2sO0EIy9GNj5+kgOPSnhDHl/AKydPSniKm67gq6g0WG00Sm0skRsb6D2K6gR/SPc46AHHo1JB3ihlZwNNnSqb+U2TlN3TvO6HEZ4Ywm8N6DkcnUbPiA2m3O0HQph37IbTtrhmaNJEeasH2BlWK5tCP57VUCu3bIdS6dmfQbztuz0tls9Px7a0U9Xw+/gTQ0lSko+LiBSn23X6MX7TNJTUpJnW4Q/NSxp5+0yq52vE38c8hdTVyvB8JPBzCa+Z430rxN/n/s4nbpYRXT/A+8f7K+eO+mvP3k0zvaUhcK8f7m3jaEB5G/xeZfCihm/w5TPQiqQ1jOcPrkuHoEH+TOd43xAuG8P4F', 'base64'));

// int one(int); int go(int a) { return one(a) + 1; } as a library, with one still to be found.
const library = inflateRawSync(Buffer.from('vVQ9bxNBEH17l5gLQcIgEG5QXGDJILEkiEghQsEifLiggYaPBl3iiy9S7g7ZiyAVkfynKJFCkZKfQBMlkVKkgQaJhUtm8N7gSygQr3m3s/d2ZnZm9v2Dxw89pcDwsYDhCmgRf/Bd2xzG0cIZTB7+O45yNL0iV8me6yqOfU5wVQkmnXeC7gBFDoifbJtOBX8P9vd023TGjvEXqCIrJ07PyfMXNjic3P797Ytj/Y85MbjIzzuPCqrk/xxvdDNkaYQW1emUE4sLOzuvANu4o4CzUy3YRr6O8629L9ba9mA/2N2x1g4+qvbgU7BJuq8/bJbzczqUa75Fa77bDVqfFvc/SVz73WfUF/7wvtz9CxjmkeMS8WeF/wKur0SF7I8WF+frzfvR0mqY1mdu6Zt6+vrM7av0Ceh+3Dc9Ey5Bd9M3Og77MXRnPe2vJ0dsetC9aC3Ur9cMtIneGegofrXSC5Po8I8wWV2G7mbm6I/lLEmi1Pyr/PJ6fLM24zS5rsxXUKxLIPQX6QxP1J257dRZOXqu72Xa80QfMQcj+t5Fg2bknugL5poT/8QI/9eKs4kDVeR6yXvAfEPoeR7/mMuS+GfJ5pW8kxLyPu6Sb1/0a1O8g77Qc/xt8i/nsOaPzj+Q7ynpp+XckH6qJH+X/RF5PiPjyxPu7yc=', 'base64'));

const x86 = [
  [64, 'lea rax, [rdi+rdi]', '488d043fc3', 'rax = rdi * 2; return rax;'],
  [64, 'lea rax, [rdi+rdi*2]', '488d047fc3', 'rax = rdi * 3; return rax;'],
  [64, 'lea rax, [rdi+rdi*4]', '488d04bfc3', 'rax = rdi * 5; return rax;'],
  [64, 'lea rax, [rdi+rdi*8]', '488d04ffc3', 'rax = rdi * 9; return rax;'],
  [64, 'lea rax, [rdi+rdi+1]', '488d443f01c3', 'rax = rdi * 2 + 0x01; return rax;'],
  [64, 'lea rax, [rdi+rdi*2+1]', '488d447f01c3', 'rax = rdi * 3 + 0x01; return rax;'],
  [64, 'lea rax, [rdi+rdi*4-1]', '488d44bfffc3', 'rax = rdi * 5 - 0x01; return rax;'],
  [64, 'lea rax, [rdi+rdi*8+0x1234]', '488d84ff34120000c3', 'rax = rdi * 9 + 0x1234; return rax;'],
  [64, 'lea rax, [rdi+rdi*2-0x80]', '488d447f80c3', 'rax = rdi * 3 - 0x80; return rax;'],
  [64, 'lea rax, [rdi+rsi*2]', '488d0477c3', 'rax = rdi+rsi*2; return rax;'],
  [64, 'lea rax, [rdi+rsi*2+1]', '488d447701c3', 'rax = rdi+rsi*2+0x01; return rax;'],
  [64, 'lea rax, [rdi*4+8]', '488d04bd08000000c3', 'rax = rdi*4+0x08; return rax;'],
  [64, 'lea rax, [rdi*2]', '488d047d00000000c3', 'rax = rdi*2; return rax;'],
  [64, 'lea rax, [rdi]', '488d07c3', 'rax = rdi; return rax;'],
  [64, 'lea rax, [rdi+8]', '488d4708c3', 'rax = rdi+0x08; return rax;'],
  [64, 'lea rax, [rdi-8]', '488d47f8c3', 'rax = rdi-0x08; return rax;'],
  [64, 'lea rax, [rsp+8]', '488d442408c3', 'rax = &arg_8h; return rax;'],
  [64, 'lea rax, [rsp+rcx*2+8]', '488d444c08c3', 'rax = rsp+rcx*2+0x08; return rax;'],
  [64, 'lea rax, [rbp+rbp*2+1]', '488d446d01c3', 'rax = rbp * 3 + 0x01; return rax;'],
  [64, 'lea rax, [r8+r8*2+1]', '4b8d444001c3', 'rax = r8 * 3 + 0x01; return rax;'],
  [64, 'lea rax, [r12+r12*4]', '4b8d04a4c3', 'rax = r12 * 5; return rax;'],
  [64, 'lea rax, [rdi+r8*8-3]', '4a8d44c7fdc3', 'rax = rdi+r8*8-0x03; return rax;'],
  [64, 'lea rax, [0x1000]', '488d042500100000c3', 'rax = fcn_00001000; return rax;'],
  [64, 'lea rax, [rip+0x100]', '488d0500010000c3', 'rax = 0x00001107; return rax;'],
  [64, 'lea edx, [rdi+rdi*2+1]; mov eax, edx', '8d547f0189d0c3', 'edx = rdi * 3 + 0x01; eax = edx; return eax;'],
  [64, 'lea edx, [rdi+rdi*4-1]; mov eax, edx', '8d54bfff89d0c3', 'edx = rdi * 5 - 0x01; eax = edx; return eax;'],
  [64, 'lea edx, [edi+edi*2+1]; mov eax, edx', '678d547f0189d0c3', 'edx = edi * 3 + 0x01; eax = edx; return eax;'],
  [64, 'lea edx, [edi+edi*8]; mov eax, edx', '678d14ff89d0c3', 'edx = edi * 9; eax = edx; return eax;'],
  [64, 'lea edx, [rdi+rsi*2+1]; mov eax, edx', '8d54770189d0c3', 'edx = rdi+rsi*2+0x01; eax = edx; return eax;'],
  [64, 'lea rdi, [rdi+rdi*2+1]; mov eax, dword ptr [rdi]', '488d7c7f018b07c3', 'rdi = rdi * 3 + 0x01; eax = *(rdi); return eax;'],
  [64, 'lea rdi, [rdi+rdi*2+1]; mov edi, dword ptr [rdi]; mov eax, edi', '488d7c7f018b3f89f8c3', 'rdi = rdi * 3 + 0x01; edi = *(rdi); eax = edi; return eax;'],
  [32, 'lea eax, [eax+eax*2+1]', '8d444001c3', 'eax = eax * 3 + 0x01; return eax;'],
  [32, 'lea eax, [ebx+ebx*4-1]', '8d449bffc3', 'eax = ebx * 5 - 0x01; return eax;'],
  [32, 'lea eax, [ecx+edx*8+3]', '8d44d103c3', 'eax = ecx+edx*8+0x03; return eax;'],
  [16, 'lea ax, [bx+si+3]', '8d4003c3', 'ax = bx+si*1+0x03; return ax;'],
  [16, 'lea ax, [di]', '8d05c3', 'ax = di; return ax;'],
  [16, 'lea ax, [bp+di-2]', '8d43fec3', 'ax = bp+di*1-0x02; return ax;'],
  [64, 'stosb', 'aac3', '*(rdi) = al; rdi++;'],
  [64, 'rep stosb', 'f3aac3', 'do { *(rdi) = al; rcx--; rdi++; } while (rcx != 0);'],
  [64, 'stosw', '66abc3', '*(rdi) = ax; rdi += 2;'],
  [64, 'rep stosw', '66f3abc3', 'do { *(rdi) = ax; rcx--; rdi += 2; } while (rcx != 0);'],
  [64, 'stosd', 'abc3', '*(rdi) = eax; rdi += 4;'],
  [64, 'rep stosd', 'f3abc3', 'do { *(rdi) = eax; rcx--; rdi += 4; } while (rcx != 0);'],
  [64, 'stosq', '48abc3', '*(rdi) = rax; rdi += 8;'],
  [64, 'rep stosq', 'f348abc3', 'do { *(rdi) = rax; rcx--; rdi += 8; } while (rcx != 0);'],
  [64, 'lodsb', 'acc3', 'al = *(rsi); rsi++;'],
  [64, 'rep lodsb', 'f3acc3', 'do { al = *(rsi); rcx--; rsi++; } while (rcx != 0);'],
  [64, 'lodsw', '66adc3', 'ax = *(rsi); rsi += 2;'],
  [64, 'rep lodsw', '66f3adc3', 'do { ax = *(rsi); rcx--; rsi += 2; } while (rcx != 0);'],
  [64, 'lodsd', 'adc3', 'eax = *(rsi); rsi += 4;'],
  [64, 'rep lodsd', 'f3adc3', 'do { eax = *(rsi); rcx--; rsi += 4; } while (rcx != 0);'],
  [64, 'lodsq', '48adc3', 'rax = *(rsi); rsi += 8;'],
  [64, 'rep lodsq', 'f348adc3', 'do { rax = *(rsi); rcx--; rsi += 8; } while (rcx != 0);'],
  [64, 'movsb', 'a4c3', '*(rdi) = *(rsi); rsi++; rdi++;'],
  [64, 'rep movsb', 'f3a4c3', 'do { *(rdi) = *(rsi); rcx--; rsi++; rdi++; } while (rcx != 0);'],
  [64, 'movsw', '66a5c3', '*(rdi) = *(rsi); rsi += 2; rdi += 2;'],
  [64, 'rep movsw', '66f3a5c3', 'do { *(rdi) = *(rsi); rcx--; rsi += 2; rdi += 2; } while (rcx != 0);'],
  [64, 'movsd', 'a5c3', '*(rdi) = *(rsi); rsi += 4; rdi += 4;'],
  [64, 'rep movsd', 'f3a5c3', 'do { *(rdi) = *(rsi); rcx--; rsi += 4; rdi += 4; } while (rcx != 0);'],
  [64, 'movsq', '48a5c3', '*(rdi) = *(rsi); rsi += 8; rdi += 8;'],
  [64, 'rep movsq', 'f348a5c3', 'do { *(rdi) = *(rsi); rcx--; rsi += 8; rdi += 8; } while (rcx != 0);'],
  [32, 'rep stosd', 'f3abc3', 'do { *(edi) = eax; ecx--; edi += 4; } while (ecx != 0);'],
  [16, 'rep stosd', '66f3abc3', 'do { *(di) = eax; cx--; di += 4; } while (cx != 0);'],
  [32, 'rep movsb', 'f3a4c3', 'do { *(edi) = *(esi); ecx--; esi++; edi++; } while (ecx != 0);'],
  [16, 'rep movsb', 'f3a4c3', 'do { *(di) = *(si); cx--; si++; di++; } while (cx != 0);'],
  [32, 'rep lodsw', '66f3adc3', 'do { ax = *(esi); ecx--; esi += 2; } while (ecx != 0);'],
  [16, 'rep lodsw', 'f3adc3', 'do { ax = *(si); cx--; si += 2; } while (cx != 0);'],
  [64, 'neg dword ptr [rdi]', 'f71fc3', '*(rdi) = -*(rdi);'],
  [64, 'not qword ptr [rdi+8]', '48f75708c3', '*(rdi+0x08) = ~*(rdi+0x08);'],
  [64, 'cmp edi, esi; sete byte ptr [rdx]', '39f70f9402c3', '*(rdx) = (edi == esi) ? 1 : 0;'],
  [64, 'bt dword ptr [rdi], 3; setb al', '0fba27030f92c0c3', 'al = (((*(rdi) >> 0x03) & 1) != 0) ? 1 : 0; return al;'],
  [64, 'fnstsw word ptr [rdi]', 'dd3fc3', '*(rdi) = fp_status;'],
  [64, 'fnstsw ax', 'dfe0c3', 'ax = fp_status;'],
  [64, 'mov eax, dword ptr fs:[0x28]', '648b042528000000c3', 'eax = *(fs:0x28); return eax;'],
  [64, 'mov eax, dword ptr cs:[rdi]', '2e8b07c3', 'eax = *(rdi); return eax;'],
  [64, 'mov eax, dword ptr ss:[rdi]', '368b07c3', 'eax = *(rdi); return eax;'],
  [64, 'lock add dword ptr [rdi], 1', 'f0830701c3', '*(rdi) += 0x01;'],
  [64, 'fadd st(1), st', 'dcc1c3', 'fp_stack[1] += fp_stack[0];'],
  [64, 'fadd st, st(1)', 'd8c1c3', 'fp_stack[0] += fp_stack[1];'],
  [64, 'fsub st, st(2)', 'd8e2c3', 'fp_stack[0] -= fp_stack[2];'],
  [64, 'fsubr st, st(1)', 'd8e9c3', 'fp_stack[0] = fp_stack[1] - fp_stack[0];'],
  [64, 'fsubr dword ptr [rdi]', 'd82fc3', 'fp_stack[0] = *(rdi) - fp_stack[0];'],
  [64, 'fdivr qword ptr [rdi]', 'dc3fc3', 'fp_stack[0] = *(rdi) / fp_stack[0];'],
  [64, 'fdivrp st(1), st', 'def1c3', 'fp_stack[1] = fp_stack[0] / fp_stack[1]; fp_stack++;'],
  [64, 'fsubrp st(1), st', 'dee1c3', 'fp_stack[1] = fp_stack[0] - fp_stack[1]; fp_stack++;'],
  [64, 'fmulp st(1), st', 'dec9c3', 'fp_stack[1] *= fp_stack[0]; fp_stack++;'],
  [64, 'fld st(1)', 'd9c1c3', '*(fp_stack--) = fp_stack[1];'],
  [64, 'fld tbyte ptr [rdi]', 'db2fc3', '*(fp_stack--) = *(rdi);'],
  [64, 'fstp tbyte ptr [rdi]', 'db3fc3', '*(rdi) = fp_stack[0]; fp_stack--;'],
  [64, 'fstp st(1)', 'ddd9c3', 'fp_stack[1] = fp_stack[0]; fp_stack--;'],
  [64, 'fld1; fcomip st, st(1); seta al', 'd9e8dff10f97c0c3', '*(fp_stack--) = 1.0; fp_stack--; al = (fp_stack[0] > fp_stack[1]) ? 1 : 0; return al;'],
  [64, 'fucomi st, st(1); jne 1f; mov edx, 1; 1: mov eax, edx', 'dbe97505ba0100000089d0c3', 'if (fp_stack[0] == fp_stack[1]) { edx = 0x01; } eax = edx; return eax;'],
  [64, 'fld dword ptr [rdi]; fld dword ptr [rsi]; fdivp st(1), st; fstp dword ptr [rdx]', 'd907d906def9d91ac3', '*(fp_stack--) = *(rdi); *(fp_stack--) = *(rsi); fp_stack[1] /= fp_stack[0]; fp_stack++; *(rdx) = fp_stack[0]; fp_stack--;'],
];
// the conditions by their number in the code: as a jump over an instruction, and as set and cmov, where those are known.
// 2, 3, 6 and 7 compare without a sign.
const conditions = [null, null, ['>=', '<'], ['<', '>='], ['!=', '=='], ['==', '!='], ['>', '<='], ['<=', '>'], null, null, null, null, ['>=', '<'], ['<', '>='], ['>', '<='], ['<=', '>']];
conditions.forEach((pair, number) => {
  if (!pair) return;
  const digit = number.toString(16), sort = [2, 3, 6, 7].includes(number) ? '(uint32_t) ' : '';
  const [jump, take] = pair.map((sign) => `${sort}edi ${sign} ${sort}esi`);
  x86.push([64, `jump ${digit}`, `39f77${digit}05ba0100000089d0c3`, `if (${jump}) { edx = 0x01; } eax = edx; return eax;`],
    [64, `set ${digit}`, `39f70f9${digit}c0c3`, `al = (${take}) ? 1 : 0; return al;`],
    [64, `cmov ${digit}`, `39f70f4${digit}c2c3`, `if (${take}) { eax = edx; } return eax;`]);
});
const powerpc = [
  [32, 'cmpwi cr0, r3, 5; bt lt', '2c03000541800008386000014e800020', 'if (r3 >= 5) { r3 = 1; } return r3;'],
  [32, 'cmpwi cr0, r3, 5; bt gt', '2c03000541810008386000014e800020', 'if (r3 <= 5) { r3 = 1; } return r3;'],
  [32, 'cmpwi cr0, r3, 5; bt eq', '2c03000541820008386000014e800020', 'if (r3 != 5) { r3 = 1; } return r3;'],
  [32, 'cmpwi cr0, r3, 5; bt un', '2c03000541830008386000014e800020', '__asm ("bt un, 0x100c"); return;'],
  [32, 'cmpwi cr7, r3, 5; bt 4*cr7+eq', '2f830005419e0008386000014e800020', 'if (r3 != 5) { r3 = 1; } return r3;'],
  [32, 'cmpwi cr0, r3, 5; bf lt', '2c03000540800008386000014e800020', 'if (r3 < 5) { r3 = 1; } return r3;'],
  [32, 'cmpwi cr0, r3, 5; bf gt', '2c03000540810008386000014e800020', 'if (r3 > 5) { r3 = 1; } return r3;'],
  [32, 'cmpwi cr0, r3, 5; bf eq', '2c03000540820008386000014e800020', 'if (r3 == 5) { r3 = 1; } return r3;'],
  [32, 'cmpwi cr0, r3, 5; bf un', '2c03000540830008386000014e800020', '__asm ("bf un, 0x100c"); return;'],
  [32, 'cmpwi cr7, r3, 5; bf 4*cr7+eq', '2f830005409e0008386000014e800020', 'if (r3 == 5) { r3 = 1; } return r3;'],
  [32, 'cmpwi cr0, r3, 5; bt+ lt', '2c03000541e00008386000014e800020', 'if (r3 >= 5) { r3 = 1; } return r3;'],
  [32, 'cmpwi cr0, r3, 5; bt+ gt', '2c03000541e10008386000014e800020', 'if (r3 <= 5) { r3 = 1; } return r3;'],
  [32, 'cmpwi cr0, r3, 5; bt+ eq', '2c03000541e20008386000014e800020', 'if (r3 != 5) { r3 = 1; } return r3;'],
  [32, 'cmpwi cr0, r3, 5; bt+ un', '2c03000541e30008386000014e800020', '__asm ("bt+ un, 0x100c"); return;'],
  [32, 'cmpwi cr7, r3, 5; bt+ 4*cr7+eq', '2f83000541fe0008386000014e800020', 'if (r3 != 5) { r3 = 1; } return r3;'],
  [32, 'cmpwi cr0, r3, 5; bf- lt', '2c03000540c00008386000014e800020', 'if (r3 < 5) { r3 = 1; } return r3;'],
  [32, 'cmpwi cr0, r3, 5; bf- gt', '2c03000540c10008386000014e800020', 'if (r3 > 5) { r3 = 1; } return r3;'],
  [32, 'cmpwi cr0, r3, 5; bf- eq', '2c03000540c20008386000014e800020', 'if (r3 == 5) { r3 = 1; } return r3;'],
  [32, 'cmpwi cr0, r3, 5; bf- un', '2c03000540c30008386000014e800020', '__asm ("bf- un, 0x100c"); return;'],
  [32, 'cmpwi cr7, r3, 5; bf- 4*cr7+eq', '2f83000540de0008386000014e800020', 'if (r3 == 5) { r3 = 1; } return r3;'],
  [32, 'cmpwi r3, 5; andi. r0, r3, 1; bt eq', '2c0300057060000141820008386000014e800020', 'r0 = r3 & 1; if (r0 != 0) { r3 = 1; } return r3;'],
  [32, 'bt eq without a comparison', '41820008386000014e800020', '__asm ("bt eq, 0x1008"); r3 = 1; return r3;'],
];

function padded(program, size) {
  const whole = Buffer.alloc(size), rest = size - program.length - 6;
  program.copy(whole);
  whole.set([0, ...[0, 7, 14, 21, 28].map((shift, i) => (rest >>> shift) & 127 | (i < 4 ? 128 : 0))], program.length);
  return whole;
}

// a 32-bit elf for x86 with the tables that go 1.12 leaves in a program: functions, and structs with the offsets of their fields.
// each source file has a name that begins one letter later in that of the first function.
function goProgram(functions, structs, sources = 0) {
  // the tables of lines: functions, what each of them has, the files, and names. functions of one name share it.
  const about = 20 + functions.length * 8, files = about + functions.length * 36, names = {};
  let room = files + 8 + sources * 4;
  for (const name of new Set(functions)) { names[name] = room; room += name.length + 1; }
  const base = 0x10000, members = structs.reduce((sum, [, , fields]) => sum + fields.length, 0);
  const tail = (0x1800 + functions.length * 16 + room + members * 48 + 0xfff) & ~0xfff, bytes = Buffer.alloc(tail + 0x200), at = {};
  let end = 0x80;
  const put = (place, ...values) => values.forEach((value, i) => bytes.writeUInt32LE(value >>> 0, place + i * 4));
  const take = (size) => { const place = end; end = (end + size + 15) & ~15; return place; };
  const text = (words) => { const place = take(words.length + 1); bytes.write(words, place, 'latin1'); return place; };
  const named = (words) => { const place = take(words.length + 3); bytes.set([0, words.length >> 8, words.length & 255], place); bytes.write(words, place + 3, 'latin1'); return place; };
  bytes.write('\x7fELF\x01\x01\x01', 'latin1');
  put(16, 0x30002, 1, base + 0x80, 52, tail + 0x100, 0, 0x200034, 0x280001, 0x40005);
  put(52, 1, 0, base, base, tail, tail, 7, 0x1000);
  const code = take(functions.length * 16), stop = end;
  for (let i = 0; i < functions.length; i++) bytes.set([0x31, 0xc0, 0xc3], code + i * 16);
  text('go1.12.17');
  const lines = take(room);
  put(lines, 0xfffffffb, 0x04010000, functions.length);
  functions.forEach((name, i) => {
    const entry = about + i * 36, words = names[name];
    put(lines + 12 + i * 8, base + code + i * 16, entry);
    put(lines + entry, base + code + i * 16, words);
    bytes.write(name, lines + words, 'latin1');
  });
  put(lines + 12 + functions.length * 8, base + stop, files);
  put(lines + files, 1 + sources);
  for (let i = 0; i < sources; i++) put(lines + files + 4 + i * 4, names[functions[0]] + i);
  const types = take(16);
  const type = (kind, size, name, ...more) => {
    const place = take(32 + more.length * 4);
    put(place, size, 0, 0, (kind << 24) | 4, 0, 0, named(name) - types, 0, ...more);
    return place;
  };
  Object.assign(at, { int8: type(3, 1, 'int8'), int32: type(5, 4, 'int32'), string: type(24, 8, 'string') });
  at.ints = type(17, 12, '[3]int32', base + at.int32, 0, 3);
  for (const [name, size] of structs) {
    at[name] = type(25, size, 'main.' + name, 0, 0, 0, 0);
    at['*' + name] = type(22, 4, '*main.' + name, base + at[name]);
  }
  for (const [name, , fields] of structs) {
    const list = take(fields.length * 12);
    fields.forEach(([field, kind, offset], i) => put(list + i * 12, base + named(field), base + at[kind], offset * 2));
    put(at[name] + 36, base + list, fields.length, fields.length);
  }
  const links = take(structs.length * 4), data = take(144);
  put(links, ...structs.map(([name]) => at[name] - types));
  put(data, base + lines, room, room, base + lines + 12, functions.length + 1, functions.length + 1);
  put(data + 40, base + code, base + stop, base + code, base + stop);
  put(data + 100, base + types, base + data);
  put(data + 120, base + links, structs.length, structs.length);
  bytes.write('\0.text\0.gopclntab\0.data\0.shstrtab\0', tail, 'latin1');
  [[1, 1, 6, base + code, code, stop - code], [7, 1, 2, base + lines, lines, room], [18, 1, 3, base + types, types, end - types], [24, 3, 0, 0, tail, 34]]
    .forEach((part, i) => put(tail + 0x128 + i * 40, ...part, 0, 0, 1));
  return { bytes, lines, links: data + 120, fields: at[structs[0][0]] + 36, array: at.ints + 32, at };
}

// decompiles each piece as a function of its own. arguments that only get their names are left out.
function decompile(rz, arch, big, pieces) {
  const wrong = [];
  for (const [bits, name, hex, expected] of pieces) {
    const bytes = new Uint8Array(64);
    bytes.set(Buffer.from(hex, 'hex'));
    rz.raw('/piece', bytes, arch, bits, '0x1000', big);
    rz.text('af @ 0x1000');
    const text = rz.text('pdd @ 0x1000');
    const body = text.slice(text.indexOf('{') + 1, text.lastIndexOf('}')).replace(/\s+/g, ' ').trim().replace(/^(?:\w+ = arg\d; )+/, '');
    if (body !== expected) wrong.push(`${name}: ${body}`);
    rz = rz.next();
  }
  assert.deepEqual(wrong, []);
}

// the text of pdg of a function at 0x1000, on one line. what is behind it can call it or be called.
function decompiled(rz, [arch, bits, big = 0, cpu = ''], hex, { others = [], at = 0x1000, before = [] } = {}) {
  const bytes = Buffer.alloc(256);
  Buffer.from(hex.replace(/\s+/g, ''), 'hex').copy(bytes);
  rz.raw('/piece', bytes, arch, bits, `${at}`, big);
  if (cpu) rz.text(`e asm.cpu=${cpu}`);
  for (const address of [...others, at]) rz.text(`af @ ${address}`);
  for (const command of before) rz.text(command);
  return rz.text(`pdg @ ${at}`).trim().replace(/\s+/g, ' ');
}

// the example of rz-libmc7, an organization block of a step 7 controller.
const step7 = Buffer.from(`70700101010800010000008e00000000034a1228373002e16c8c2c71001c000600140024c10049300000d080c10049b10000f080c2005400c3006c004c005382
3003000d4b806500010000140000000205020502050205020502050505050505050e052001002200000000000000000000000000000000000000000000000000
000010004de50000000000000000`.replace(/\n/g, ''), 'hex');

// eight bundles: a branch, a call, a jump back, one that no processor takes, registers of 256 bits.
const kvx = '009e00e00c0204b8158d040041010088400009710800009800f0037f0000d00f42000df54c000f27fdffff170c0204b80c020438842004810400053e0000d00f'
  + '';

function unzip(archive, name) {
  for (let at = archive.readUInt32LE(archive.length - 6); ; at += 46 + archive.readUInt16LE(at + 28)) {
    if (archive.toString('latin1', at + 46, at + 46 + archive.readUInt16LE(at + 28)) != name) continue;
    const place = archive.readUInt32LE(at + 42);
    const start = place + 30 + archive.readUInt16LE(place + 26) + archive.readUInt16LE(place + 28);
    return inflateRawSync(archive.subarray(start, start + archive.readUInt32LE(at + 20)));
  }
}

const checks = {
  'callable-index'(rz) {
    rz.open('/tiny', readFileSync(sample));
    rz.text('aa');
    const signature = rz.text('afs @ main');
    assert.match(signature, /argc.*argv.*envp/);
    rz.restore('/tiny');
    assert.equal(rz.text('afs @ main'), signature);
  },
  'flag-size'(rz) {
    rz.open('/tiny', readFileSync(sample));
    assert.match(rz.text('f wide 0x1234 @ 0x10; flt~wide'), /^0x0*10 +4660 .*\bwide +wide\s*$/);
    assert.match(rz.text('f part 3 @ main+1; fx part'), /^0x0*401116\n- offset -.*\n0x0*401116 +48 ?89 ?e5 +H\.\.\s*$/);
  },
  'report-text'(rz) {
    rz.open('/tiny', readFileSync(sample));
    rz.text('aa');
    const [block] = JSON.parse(rz.text('afbj @ main'));
    const row = rz.text('afbt @ main').trim().split('\n').pop().trim().split(/\s+/);
    assert.deepEqual([Number(row[0]), Number(row[1])], [block.addr, block.size]);
    assert.match(rz.text('it'), /^block +0x100$/m);
    // a text of about thirty letters lost its middle.
    for (let size = 1; size < 20; size++) {
      const name = 'e'.repeat(size);
      rz.text(`td "enum ${name} {A = 1};"`);
      assert.equal(rz.text('tec ' + name), `enum ${name} {\n\tA = 0x1\n};\n`);
    }
  },
  'purity-depth'(rz) {
    // every function calls the next one.
    const depth = 15000;
    rz.raw('/chain', Uint8Array.from({ length: depth * 6 }, (_, i) => [0xe8, 1, 0, 0, 0, 0xc3][i % 6]), 'x86', 64, '0x1000');
    rz.text('af @ 0x1000; aac');
    assert.equal(+rz.text('aflc'), depth);
    assert.equal(JSON.parse(rz.text('afij @ 0x1000'))[0]['is-pure'], true);
    // a circle of calls: a list asks for each function once.
    const count = 4000;
    const circle = Buffer.alloc(count * 6, Buffer.of(0xe8, 1, 0, 0, 0, 0xc3));
    circle.writeInt32LE(1 - count * 6, count * 6 - 5);
    rz = rz.next();
    rz.raw('/circle', circle, 'x86', 64, '0x1000');
    rz.text('af @ 0x1000; aac');
    const started = performance.now();
    const functions = JSON.parse(rz.text('aflj'));
    assert.ok(performance.now() - started < 5000, 'too slow');
    assert.equal(functions.length, count);
    assert.ok(functions.every((item) => item['is-pure']));
    // the first one reads data and calls the second, which calls it. the third calls the second, the last one itself.
    const mixed = Buffer.alloc(0x60);
    mixed.set([0xe8, 0x0b, 0, 0, 0, 0x48, 0x8b, 5, 0x34, 0, 0, 0, 0xc3]);
    mixed.set([0xe8, 0xeb, 0xff, 0xff, 0xff, 0xc3], 0x10);
    mixed.set([0xe8, 0xeb, 0xff, 0xff, 0xff, 0xc3], 0x20);
    mixed.set([0xe8, 0xfb, 0xff, 0xff, 0xff, 0xc3], 0x30);
    rz = rz.next();
    rz.raw('/mixed', mixed, 'x86', 64, '0x1000');
    rz.text('af @ 0x1000; af @ 0x1010; af @ 0x1020; af @ 0x1030');
    assert.deepEqual(JSON.parse(rz.text('aflj')).map((item) => item['is-pure']), [false, false, false, true]);
  },
  security(rz) {
    rz.fs.writeFile('/kept', 'kept');
    rz.open('/tiny', readFileSync(sample));
    rz.text('cp /kept /copy');
    rz.text('mv /copy /moved');
    assert.equal(rz.fs.readFile('/moved', { encoding: 'utf8' }), 'kept');
    rz.run('cp /missing /kept');
    assert.equal(rz.fs.readFile('/kept', { encoding: 'utf8' }), 'kept');
    rz.fs.mkdir('/folder');
    assert.notEqual(rz.run('cp /folder /kept').status, 0);
    assert.equal(rz.fs.readFile('/kept', { encoding: 'utf8' }), 'kept');
    rz.fs.writeFile('/old.pdb', database());
    assert.match(rz.text('idpi /old.pdb'), /struct Point {\n\tint32_t first;\n\tint32_t second;\n};/);
    rz.open('/core', core());
  },
  'trace-state'(rz) {
    // type analysis steps the first of these two. an earlier session that did so marked it here as well.
    const report = (session) => {
      session.raw('/zero', Uint8Array.of(0x31, 0xc0, 0xc3), 'x86', 64, '0x1000');
      session.text('af; aaft');
      return JSON.parse(session.text('afbj'));
    };
    const first = report(rz);
    assert.equal(first[0].traced, false);
    assert.deepEqual(report(rz.next()), first);
  },
  'header-status'(rz) {
    rz.open('/tiny', readFileSync(sample));
    rz.fs.writeFile('/mixed.h', 'struct first { int a; };\n/* note */\nAPI int broken(int a);\nstruct second { int b; };\n');
    const { status, error } = rz.run('to /mixed.h');
    assert.notEqual(status, 0);
    assert.match(error, /line 3/);
    assert.match(rz.text('ts'), /first[^]*second/);
    // the failures of an unfinished declaration once added up to zero.
    rz.fs.writeFile('/cut.h', 'struct whole { int a; };\nstruct { int ');
    assert.notEqual(rz.run('to /cut.h').status, 0);
  },
  'type-constants'(rz) {
    rz.open('/tiny', readFileSync(sample));
    rz.fs.writeFile('/values.h', "enum level { LOW = 1 << 4, NEXT, BOTH = LOW | 1, LETTER = 'a', NEGATIVE = -(1 << 1) - 1 };\n");
    rz.text('to /values.h');
    assert.equal(rz.text('te level'), 'LOW = 0x10\nNEXT = 0x11\nBOTH = 0x11\nLETTER = 0x61\nNEGATIVE = 0xfffffffffffffffd\n');
    // a backslash at the end of a line comment continues it.
    rz.fs.writeFile('/note.h', 'struct shown { int a; // old \\\n int hidden;\n int b; };\n');
    rz.text('to /note.h');
    assert.equal(rz.text('tsc shown'), 'struct shown {\n\tint a;\n\tint b;\n};\n');
    // values on both sides of 32 bits need 64, like in gcc.
    rz.text('td "enum signed_wide { FIRST = -1, LAST = 0xf0000000 };"; td "enum narrow { ONLY = 0xf0000000 };"');
    rz.text('avga wide "enum signed_wide" @ 0x10; avga narrow "enum narrow" @ 0x20');
    assert.deepEqual(['wide', 'narrow'].map((name) => JSON.parse(rz.text('avglj ' + name))[0].size), [8, 4]);
    // above the largest signed number the type is kept, because the stored values have a sign.
    rz.text('td "enum above { TOP = 0xfffffffffffffffe, ONE = 1 };"; td "enum below { LOW = -2 };"');
    assert.equal(rz.text('tc above'), 'enum above : unsigned long long {\n\tTOP = 0xfffffffffffffffe,\n\tONE = 0x1\n};\n');
    assert.deepEqual(['above', 'below'].map((name) => JSON.parse(rz.text('tj ' + name)).size), [64, 32]);
    rz.text('td "struct flags { enum below first : 3; enum below second : 4; };"; td "union flag { enum below first : 3; int all; };"');
    assert.equal(rz.text('tc flags'), 'struct flags {\n\tenum below first : 3;\n\tenum below second : 4;\n};\n');
    assert.equal(rz.text('tc flag'), 'union flag {\n\tenum below first : 3;\n\tint all;\n};\n');
    // sizes of types and casts, as the system headers use them.
    rz.fs.writeFile('/sizes.h', `
      typedef unsigned short port;
      struct even { port a; char b[2]; int c; };
      struct holes { char a; int b; };
      struct sizes {
        char pointers[sizeof(void *) * 2 - sizeof (port)];
        char records[sizeof(struct even) + sizeof(even_t)];
        long set[(1024 / (8 * sizeof (unsigned long int)))];
        char casts[(unsigned char) -1 - (int) 200];
        char unknown[sizeof(struct holes)];
        char negative[sizeof(int) - 5];
        int last;
      };
      enum casts { ALL = (unsigned int) -1, LOW_BYTE = (signed char) 0x1ff };
    `.replace('struct holes {', 'typedef struct even even_t; struct holes {'));
    rz.text('to /sizes.h');
    assert.equal(rz.text('tsc sizes').replace(/\s+/g, ' '), 'struct sizes { char pointers[14]; char records[16]; long set[16]; '
      + 'char casts[55]; char unknown[]; char negative[]; int last; }; ');
    assert.equal(rz.text('te casts'), 'ALL = 0xffffffff\nLOW_BYTE = 0xffffffffffffffff\n');
    // a print format has one length for each field, whatever the number of dimensions.
    rz.text('td "struct board { int marks[2][3]; char rest; };"');
    assert.equal(rz.text('ts board'), 'pf "[6]d4c marks rest"\n');
    assert.match(rz.text('tp board @ 0x401000'), /^0x00401000 : marks = \[( -?\d+,?){6} \].*\n0x00401018 : +rest = /);
    // an enumerator keeps the type of its value, and a finished enum gives its own type to all of them.
    let asked = 0;
    const length = (expression) => {
      const name = 'length' + ++asked;
      rz.fs.writeFile('/length.h', `struct ${name} { char x[${expression}]; };`);
      rz.text('to /length.h');
      return Number(rz.text('tsc ' + name).match(/x\[(\d*)]/)[1]);
    };
    rz.fs.writeFile('/unsigned.h', 'enum high { TOP = 1u << 31, REST = ~TOP, ALL_ONES = 0xffffffff, NONE = ALL_ONES + 1, SMALL = 1 };'
      + 'enum wide { FAR = 1LL << 40 }; struct loop { struct loop inner; int value; };');
    rz.text('to /unsigned.h');
    assert.equal(rz.text('te high'), 'TOP = 0x80000000\nREST = 0x7fffffff\nALL_ONES = 0xffffffff\nNONE = 0x0\nSMALL = 0x1\n');
    assert.equal(length('(-1 < SMALL) + 5'), 5);
    assert.deepEqual([length('(-1 < ONE) + 5'), length('(-3 < LOW) + 5')], [5, 6]);
    assert.equal(length('(-1 < (1 ? 0 : 0u)) + 5'), 5);
    assert.equal(length('(port) -65530 + (unsigned) 2 + sizeof(unsigned) + ((signed) -1 < 0)'), 13);
    assert.equal(length('((port) -1 >> 12) + (port) (1 + 1)'), 17);
    assert.deepEqual(['sizeof(enum high)', 'sizeof(enum wide)', 'sizeof(signed long)', 'sizeof(pid_t)', 'sizeof(struct loop)'].map(length), [4, 8, 8, 0, 0]);
    // a field cannot be wider than its type.
    for (const kind of ['struct', 'union']) {
      assert.match(rz.log(`td "${kind} wide_${kind} { int a : 3; unsigned int b : 40; };"`), /bit-field width: 40/);
      rz.text(`td "${kind} full_${kind} { unsigned a : 32; long long b : 40; char c : 8; };"`);
      assert.match(rz.text(`${kind === 'struct' ? 'tsc' : 'tuc'} full_${kind}`), /b : 40;/);
    }
    // records inside of records, deeper than the stack.
    rz.fs.writeFile('/chain.h', 'struct n0 { char c; };' + Array.from({ length: 9000 }, (_, i) => `struct n${i + 1} { struct n${i} m; };`).join('\n'));
    rz.text('to /chain.h');
    assert.equal(length('sizeof(struct n9000)'), 0);
    // long and wchar_t of windows, and a processor whose int has 16 bits.
    const model = () => ['sizeof(long)', 'sizeof(int)', 'sizeof(wchar_t)', 'sizeof(void *)', '~0UL >> 28'].map(length);
    assert.deepEqual(model(), [8, 4, 4, 8, 2 ** 36 - 1]);
    rz.text('e asm.os=windows');
    assert.deepEqual([...model(), length('sizeof(ULONG_PTR)')], [4, 4, 2, 8, 15, 8]);
    rz.raw('/avr', new Uint8Array(4), 'avr', 8, '0');
    assert.deepEqual(model().slice(0, 4), [4, 0, 0, 2]);
    // arrays and members from debug information, dwarf 2 and 5.
    // struct board { char cells[8][5]; int marks[2][3][4]; long last; };
    // int sum(struct board *p, int (*rows)[6], int n) { int row[n]; row[0] = n; return p->cells[1][2] + rows[1][2] + row[0]; }
    // struct list { int used; char rest[0]; }; int used(struct list *a) { return a->used; }
    rz.open('/layouts', inflateRawSync(Buffer.from('xVZLbxNXFP7OTDweexzHiWkJQpRJoaUsxg6PEmgEuEVpJyrqI1UkKrWE8Xhsj2LPWDNjEpAQlaKiWhYSYdVFF1U3iK5YoaoLGkq7qNRFfgALFkVKHwtYtEXdpNx5EGPipkiVehb3nvPd893zuHce5yeOv84RIRIOR7BmAYVwXhI7sYPgUEASCd83BqzDCOapcLNoRiaY3r3rlQT8ewlpmFZbd9WF30bV1rkVtdW805q+rbbuqK2b7Ynbqr6sLvxCamv6gfqpenHTx4zwFWOqCyuk0vINpn/NUPXPP9TZpYy6+zvGXlji1ZsrnHrzDqe2Ju6p7Yl77enbrYzanlgZuF6ID9xYVtsTzG+4XRDpW98BtKy2fvzhlp9R69wDtT3xoI0Pbx0l1kUmol8z7SLgGwDXwpa8RoW1dv/1sLZLRKIJgE8QQPQM07kd4Ed888WLvvkS/yvbjMavMc8dnxD6LgA4z/rPhrg/9kEQ4wMECCTcY/ZVAFcjH/JHzh95xPtipuVBEGPsFEVym3UQF6OrPXLdTECiAeI2M41bPJH8ne3JyYpvvpOwQFyOsbnF45Jjz4G4sX0E8IunBKREJcqH+fs5xJAStxHQz9C0n9ViVQC+9NdI/J4hYwRsY/GFjnyi63CC7fkTAX1E4hRLh22enfIbv5eA5973uxILa20AYO2Nm0H7g2ZxQbNExiUuNrVOIPrsCoCExsq/4pdYRVLM+UuD9EI6K/HprelBGqKMAHBZ4tOS9Io0Lh2SKAvw/eDTgTmZPZj0853MspXYCCazeQkQdkKSjkh8GoiHqgiIOTqa4sWAuis1mWUhCgJjJmKIFiazXBJIxjqCMEDa3+WRGoAkTWaBfhYeSPvBk6wIP8ERGh8hP0UJ4NYS4sMSt2/dPkhD8cxmoK+7xNha0kJUXJztPyYFZWyJktu1xS8jXhg+u+XJQoaBZJQmsOnhHV9dXV0l0HwmFRcvhe+RneG5RBf1cmi/ms5c4I71C9zFVFzcgF9Y55wj/psBHW+8NS0f2zMm79mf25sblZW617SMwxXDMhxTl5W65ujVw/MHDygH9stKRVYqpTnNKSt7ZaXieo6pe4oPyMrbo7JStmzFmNeNhmfalhvYjueZgaa5Zyy96tiW3XSVpjVnWiXF04o1I/R0PU2fVRqO7Rm6ZzuyUtbLkWna1mHLtgxZKZcdw3A9zSqZVgX5ql038qZV0mr2bD6na3rVyDtnFb1q6LN5r97Iu1q9UTPcfYdQ01wPelVz4NhzLoq25pRQs62KzB4d3ajV3MBsWq5ZsYySj9c1Z9aFXSvldDRdowTHcL2nbFvQs5f/rybVTNd79JajRx/COTHS+9awTKQvPsJOZyL9cgcXTyfkh7m/2o3He+D9D8MNgZ64v0Mh3v1cPOv7EKYGC4/t83wPfHeIn+jCw5O2jLnovNlnY2am6Lozrqc5HmaMkuZpmDGsEpBzz9Q9rYic6znBXI00z5j3kCsZxWZlxrTKdqRrxaJjnI6ssqPVjchwPSdSa7aO/0K2hr0Xut4n10L7i3XOqVNG1sE6/3fu0z/zlR78Y3wwf7ABf7wH//Pwnn7UhXffSzXkj3bhcvhT93OP+NH8Xo/4iXgwn9qgf4Tob+lxaYT8pY68+Y78h6M4Id4to6FjboP4gz34J0P+yQ34fwM=', 'base64')));
    rz.text('aaa');
    const layouts = () => rz.text('tsc board; tsc list; tsl board~marks,last; afvl @ dbg.sum~row').replace(/\s+/g, ' ');
    const shown = 'struct board { char cells[8][5]; int marks[2][3][4]; long int last; }; struct list { int used; char rest[]; }; '
      + 'marks: int [2][3][4] (size = 96, offset = 40) last: long int (size = 8, offset = 136) '
      + 'arg int (*)[6] rows @ stack + 0x0 var int [0] row @ ... ';
    assert.equal(layouts(), shown);
    rz.restore('/layouts');
    assert.equal(layouts(), shown);
    // a program database has the size of an array in bytes, and each struct once.
    rz.fs.writeFile('/old.pdb', database());
    assert.match(rz.text('idpi /old.pdb'), /struct Shape {\n\tint32_t marks\[2]\[3];\n\tstruct Point corners\[4];\n\tstruct Shape \*next;\n};/);
    assert.equal(rz.text('td "typedef enum far { FAR = 0x10000000000 } far_t;"; td "struct wide { far_t x : 41; int y; };"; tsc wide'),
      'struct wide {\n\tfar_t x : 41;\n\tint y;\n};\n');
  },
  wasm32(rz) {
    const bytes = new Uint8Array(4096);
    bytes[4000] = 0x48;
    rz.raw('/high', bytes, 'x86', 64, '0xffff800000001000');
    assert.match(rz.text('/x 48'), /^0xffff800000001fa0 /);
    rz.raw('/ebc', Uint8Array.from([0xf7, 0x31, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11]), 'ebc', 64, '0');
    assert.match(rz.text('pi 1'), / 1234605616436508552$/m);
    // the constant of a natural index, and a target that is computed in 64 bits.
    assert.equal(rz.text('pad a805860000000000008086000000000000801122 @ 0').split('\n')[0], 'movqq r5(-0, -134), r0');
    rz.raw('/or1k', Uint8Array.from([0, 0, 0, 4]), 'or1k', 32, '0x1000', 1);
    assert.equal(rz.text('pi 1').trim(), 'l.j 0x1010');
    // lua writes the size of size_t of its machine into the file.
    rz.open('/answer.luac', readFileSync(join(dirname(sample), 'answer.luac')));
    assert.equal(JSON.parse(rz.text('iIj')).guid, 'answer.lua');
    rz.text('aa');
    assert.deepEqual(JSON.parse(rz.text('Cdlj')).filter((row) => row.name === 'LuaUpvalue').map((row) => row.size), [8]);
    // a count in a project that wraps when it is multiplied by the size of an entry.
    rz.open('/tiny', readFileSync(sample));
    rz.text(`td "int many(${Array.from({ length: 60 }, (_, i) => 'int a' + i).join(', ')});"`);
    rz.restore('/tiny', (text) => text.replace('func.many.args=0x3c', 'func.many.args=0x40000001'));
    assert.equal(rz.text('tf many'), '');
    const filler = Array(1024).fill(0x41414141);
    for (const bytes of [container(0x100000, [3, ...Array(255).fill(4)], [0x40000001, ...filler.slice(1)], filler),
      container(0x400008, [4, ...filler.fill(5).slice(1)], [5], [1, 0xfffffffe, ...filler.fill(6).slice(2)], filler, filler),
      database(0, [[1, 0x12, ...word(0x40000001), ...Array(28000).fill(0x41)]])]) {
      rz.open('/counts.pdb', bytes);
      rz.run('idpi /counts.pdb');
      assert.equal(rz.text('echo alive'), 'alive\n');
    }
    for (const [names, rows] of [[2, 2], [0x80000001, 0]]) {
      const library = resources(40);
      const table = [0, 0, 0, 0, 1, 2, names, 0x1160, 0x1180, 0x1190];
      for (const [to, value] of [[0xc8, 0x1100], [0xcc, 0x100], ...table.map((value, i) => [0x300 + i * 4, value]),
        [0x360, 0x1000], [0x364, 0x1010], [0x380, 0x11a0], [0x384, 0x11a8], [0x390, 0x10000]]) library.writeUInt32LE(value, to);
      library.write('one\0    two\0', 0x3a0);
      rz.open('/library.dll', library);
      assert.equal(JSON.parse(rz.text('iEj')).length, rows);
    }
  },
  'pipe-status'(rz) {
    rz.open('/tiny', readFileSync(sample));
    for (const command of ['s | cat', '!ls']) {
      const { status, error } = rz.run(command);
      assert.notEqual(status, 0, command);
      assert.match(error, /Cannot start/);
    }
    rz.text('s > /seek');
    assert.equal(rz.fs.readFile('/seek', { encoding: 'utf8' }), rz.text('s'));
  },
  tasks(rz) {
    rz.open('/tiny', readFileSync(sample));
    rz.run('& s');
    rz.run('&&');
    assert.match(rz.text('&'), /done/);
    assert.match(rz.text('s'), /^0x/);
    // closing a session with unfinished tasks once ended the engine.
    for (let round = 0; round < 6; round++) {
      for (const command of ['& pd 5', '& aaa', '&t pd 5']) rz.run(command);
      rz = rz.next();
      rz.open('/tiny', readFileSync(sample));
      assert.match(rz.text('pi 1 @ main'), /^push rbp$/m);
    }
  },
  'grep-scope'(rz) {
    rz.open('/tiny', readFileSync(sample));
    rz.text('aa');
    const row = rz.text('afl~main');
    assert.match(row, /^0x\S+ .* main\n$/);
    assert.equal(rz.text('p8 1 @ main; afl~main; p8 1 @ main'), `55\n${row}55\n`);
    // a loop that prints only when it ends is filtered as a whole.
    for (const [command, counts] of [['b~? @@F', '10'], ['3b~?', '3'], ['b~?@@s:0 4 1', '4'], ['b~? @@= 0 1 2', '1 1 1'],
      ['b~? @@F @@= 0 1', '10 10'], ['b~?; b~? @@F; b~?', '1 10 1']]) {
      assert.equal(rz.text(command).trim().replace(/\n/g, ' '), counts, command);
    }
  },
  'analysis-commands'(rz) {
    rz.open('/functions.elf', readFileSync(join(dirname(sample), 'functions.elf')));
    rz.text('aa');
    assert.match(rz.log('aesb'), /cannot step back/);
    rz.text('aei; aeim; aeip @ main');
    rz.text('aessu 0x40020b @ main');
    assert.equal(Number(rz.text('ar rip').trim().split(/\s+/).pop()), 0x40020b);
    rz.text('aessue rip,0x400212,= @ main');
    assert.equal(Number(rz.text('ar rip').trim().split(/\s+/).pop()), 0x400212);
    rz.text('ar rdi=8; aef sym.half');
    const half = rz.text('ar rax');
    assert.match(half, /0x0*4$/m);
    rz.text('ar rdi=6; aef sym.half');
    assert.match(rz.text('ar rax'), /0x0*3$/m);
    rz.text('afbe 0x40022a 0x400232 @ main; afbc 0x40022a 0xff @ main');
    const block = JSON.parse(rz.text('afbj @ main')).find((one) => one.addr === 0x40022a);
    assert.deepEqual([block.switch_op.cases[0].jump, block.colorize], [0x400232, 255]);
    assert.match(rz.log('afbe 1 2'), /No basic block/);
    assert.ok(rz.text('arF st0').trim());
    const functions = () => JSON.parse(rz.text('aflj')).map((one) => [one.offset, one.size].join());
    const whole = functions();
    rz.text('af- @ sym.half; axd 0x4002a0 @ 0x400232; aad');
    assert.deepEqual(functions().sort(), whole.sort());
    rz = rz.next();
    rz.open('/functions.elf', readFileSync(join(dirname(sample), 'functions.elf')));
    const blocks = () => rz.text('afbq @ sym.choose').trim().split(/\s+/).length;
    rz.text('e analysis.jmp.tbl=false; af @ sym.choose');
    assert.equal(blocks(), 3);
    assert.equal(rz.log('afj 0x400300 4 @ 0x400257').trim(), '');
    assert.equal(blocks(), 7);
    assert.match(rz.text('fl~case.0x400257.3'), /0x00400272/);
  },
  'command-crashes'(rz) {
    // a function with more variables than a table starts with, when its project was opened again.
    rz.open('/templates', readFileSync(join(dirname(sample), 'templates')));
    rz.text('aaa');
    const listed = JSON.parse(rz.text('aflj'));
    assert.ok(listed.some((fn) => fn.stackvars?.length > 8), 'the sample has no function with many variables');
    rz.restore('/templates');
    assert.deepEqual(JSON.parse(rz.text('aflj')), listed);
    rz.open('/tiny', readFileSync(sample));
    rz.text('aaa');
    rz.text('fl=');
    assert.equal(rz.text('pb 8 65536 @ main - 8192').trim(), '01010101');
    for (const command of ['cu 0x10', 'abll', '?**', 'aaS', 'aaS', 'afb- @ 0']) rz.run(command);
    // without a trace the list of its instructions was taken from the first bytes of the memory.
    assert.match(rz.log('dte-*'), /no ESIL trace/);
    // a trace session without a checkpoint, and one that knows only the first kind of registers.
    const words = (...numbers) => Buffer.from(Uint32Array.from(numbers).buffer);
    const database = (key = '', text = '') => {
      if (!key) return words(...Array(256).fill(1024));
      const mark = [...Buffer.from(key)].reduce((sum, letter) => (Math.imul(sum, 33) ^ letter) >>> 0, 5381);
      const body = Buffer.concat([Buffer.from([key.length + 1, text.length + 1, (text.length + 1) >> 8, 0]), Buffer.from(`${key}\0${text}\0`)]);
      const table = Buffer.alloc(16);
      table.set(words(mark, 1024), 8 * ((mark >>> 8) % 2));
      const heads = Array.from({ length: 256 }, (_, slot) => 1024 + body.length + (slot > (mark & 255) ? 16 : 0));
      return Buffer.concat([words(...heads), body, table]);
    };
    for (const folder of ['/trace', '/copy']) rz.fs.mkdir(folder);
    for (const file of ['session', 'registers', 'memory', 'checkpoints']) rz.fs.writeFile(`/trace/${file}.sdb`, database());
    assert.match(rz.log('dtsf /trace'), /no checkpoint to go back to/);
    rz.fs.writeFile('/trace/checkpoints.sdb', database('0x0', '{"registers":[{"arena":0,"bytes":"AAECAwQFBgc=","size":8}],"snaps":[]}'));
    rz.null(255);
    rz.text('dtsf /trace; dtst /copy');
    rz.null(0);
    const saved = Buffer.from(rz.fs.readFile('/copy/checkpoints.sdb')).toString('latin1');
    assert.deepEqual(JSON.parse(saved.match(/\{"registers".*?\]\}/)[0]).registers.map(({ arena, size }) => [arena, size]), [[0, 8]]);
    rz.text('dts-');
    rz.raw('/two', Uint8Array.from([0, 255]), 'x86', 64, '0');
    for (const kind of '0Fpz') {
      for (const command of [`p=${kind} 3`, `p==${kind} 3`]) assert.ok(rz.text(command), command);
    }
    rz.open('/tiny', readFileSync(sample));
    rz.text('aaa');
    // a function that went into another one was used once more.
    rz.open('/dwarf4', readFileSync(join(dirname(sample), 'dwarf4')));
    rz.text('aas');
    const functions = JSON.parse(rz.text('aflj')).map((fn) => fn.offset), last = functions.pop();
    for (const address of functions) rz.text(`afm ${address} @ ${last}`);
    assert.deepEqual(JSON.parse(rz.text('aflj')).map((fn) => fn.offset), [last]);
    // the condition of a z80 call changes places with its target.
    rz.raw('/call', Uint8Array.from([0xcc, 0xe2, 0x3c, 0xe4, 0x8d, 0x57]), 'z80', 8, '0');
    assert.deepEqual(JSON.parse(rz.text('aoj 2')).map((op) => op.pseudo), ['call 0x3ce2', 'call 0x578d']);
    rz.open('/tiny', readFileSync(sample));
    rz.text('aaa');
    // a removed flag must not leave its old name in the table.
    rz.text('fa entry0 other; f- @ entry0');
    rz.text('f two 1 @ 0x100');
    // listing a block's types once kept that block alive.
    rz.run('afbet main none');
    rz.text('af-*; af @ main');
    assert.match(rz.text('afb @ main'), /^0x/);
    // the last instruction of a block ends in the next one.
    const code = new Uint8Array(512).fill(0x90);
    code.set([0x48, 0x89, 0xd8], 255);
    rz.raw('/code', code, 'x86', 64, '0x1000');
    // the first byte of "ldi a" alone. the operand came from behind it.
    assert.equal(rz.text('pad b5 @a:lh5801').trim(), 'invalid');
    assert.match(rz.text('e search.in=range; e search.from=0x1000; e search.to=0x1200; /ae rbx,rax'), /^0x000010ff .* rbx,rax,=\n$/);
    // the registers of 64 bits were freed at the hint and used behind it.
    rz.raw('/bits', code.slice(0, 64), 'x86', 64, '0x1000');
    rz.text('ahb 32 @ 0x1008; aei; aeim; aeip @ 0x1000');
    assert.equal(rz.text('pdeQ 24'), 'nop\n'.repeat(24));
    // a pushed state comes back after the hint, so it needs room for the new registers too.
    rz.text('ara+; ara+; e asm.bits=64');
    const rooms = new Map();
    for (const row of rz.text('ara').trim().split('\n')) {
      const [kind, room] = row.split(' ').slice(-2);
      rooms.set(kind, (rooms.get(kind) ?? new Set()).add(room));
    }
    for (const [kind, all] of rooms) assert.equal(all.size, 1, `${kind}: ${[...all]}`);
    // a step back after the hint put r15 into ebx, because the saved bytes were those of 64 bits.
    rz.raw('/bits', new Uint8Array(64).fill(0x90), 'x86', 64, '0x1000');
    rz.text('aei; aeim; aeip @ 0x1000; ar r15=0x41414141; aets+; aes; aes; e asm.bits=32; aesb');
    assert.match(rz.text('ar ebx'), /= 0x00000000$/m);
    // steps over a hint for another processor went on with the machine of the first one, which was freed.
    rz.raw('/two', Uint8Array.from([0x90, 0x90, 0x90, 0x90, ...Array(8).fill([0, 0, 0xa0, 0xe1]).flat()]), 'x86', 64, '0x1000');
    rz.text('aha arm @ 0x1004; ahb 32 @ 0x1004; aei; aeip @ 0x1000; aezi; aezs 6');
    assert.match(rz.text('aezv PC'), /PC: 0x0*100c$/m);
    rz.raw('/bits', Uint8Array.from([0x13, 0, 0, 0, 0x73, 0, 0, 0]), 'riscv', 64, '0x1000');
    assert.match(rz.log('/as'), /names no register for the number of a system call/);
    assert.match(rz.text('fl'), /^0x00001004 .*syscall/m);
    const small = Uint8Array.from({ length: 16 }, () => 0x90);
    rz.raw('/small', small, 'x86', 64, '0x1000');
    assert.equal(JSON.parse(rz.text('pDj 16')).length, 16);
    // a count that passes the end of the block listed the memory behind it.
    const opcodes = JSON.parse(rz.text('pdj 40 @! 16')).map((row) => row.opcode);
    assert.deepEqual([...new Set(opcodes.slice(0, 16)), ...new Set(opcodes.slice(16))], ['nop', 'invalid']);
    // the last number of eight bytes took the ones that were missing from behind the block.
    assert.match(rz.text('pxdq 12'), /^0x00001000 +-8029759185026510704 +\.{12}$/m);
    // sixteen bytes make sixteen columns without any 0xff in them.
    assert.doesNotMatch(rz.text('p==F 16'), /#/);
    rz.raw('/power', small, 'ppc', 64, '0x1000');
    assert.match(rz.text('aoma'), /\w/);
    rz.open('/object', object());
    assert.ok(JSON.parse(rz.text('ihj')).length > 0);
    // a function with a block outside the section that `afM` and `aau` map.
    rz.open('/tiny', readFileSync(sample));
    rz.text('aa; s main; afb+ $F $S+0x90000000 16');
    assert.match(rz.text('afb'), /^0x9/m);
    assert.match(rz.text('afM'), /F=/);
    rz.text('aau');
    rz.open('/dwarf4', readFileSync(join(dirname(sample), 'dwarf4')));
    rz.text('aaa; td "typedef second first;"; td "typedef first second;"; td "enum round { ONE };"; afvt a first @ dbg.area');
    rz.run('afvd @ dbg.area');
    rz.restore('/dwarf4', (text) => text.replace(/^round=enum$/m, '$&\nenum.round.@type=enum round'));
    rz.text('afvt a "enum round" @ dbg.area');
    rz.run('afvd @ dbg.area');
    // the debug info a project refers to can be gone when it is opened again.
    rz.open('/dwarf4', readFileSync(join(dirname(sample), 'dwarf4')));
    rz.text('aaa');
    rz.restore('/dwarf4', (text) => text.replace(/"dw_var":\d+/g, '"dw_var":7'));
    assert.match(rz.text('afvl @ dbg.area'), /Point \*a/);
    rz.restore('/dwarf4', (text) => {
      assert.doesNotMatch(text, /dw_var/);
      return text;
    });
    // the name of the file was freed before it was opened again.
    rz.text('ooc');
    assert.match(rz.text('ol'), /\/dwarf4/);
    // the extensions of a kernel cache as other values and as references.
    const doubled = times(24, (i) => [i ? `<array ID="${i}"><array IDREF="${i - 1}"/><array IDREF="${i - 1}"/></array>` : '<array ID="0"><string>b</string></array>']);
    for (const list of ['<array></array>', '<string>AAAAAAAAAAAAAAAA</string>', '<integer>1094795585</integer>', '<array><string>AAAAAAAAAAAAAAAA</string></array>',
      '<array><dict ID="0"><key>a</key><string>b</string></dict><dict IDREF="0"/></array>',
      '<array><array ID="0"><string>b</string></array><array IDREF="0"/></array>']) {
      rz.open('/kernel', kernelCache(list));
      assert.match(rz.text('iS'), /__PRELINK_INFO/, list);
    }
    // values without a key and references that double with each line are refused.
    for (const list of ['<array><dict><string>AAAA</string></dict></array>', `<array>${doubled.join('')}</array>`,
      '<array><dict><key>k</key><string>A</string><string>B</string></dict></array>']) {
      rz.open('/kernel', kernelCache(list));
      assert.equal(rz.run('iS').status, 2, list.slice(0, 60));
    }
    // an archive with many empty symbol tables before its only member.
    const member = (name, body) => `${name.padEnd(16)}${'0'.padEnd(12)}${'0'.padEnd(6)}${'0'.padEnd(6)}${'644'.padEnd(8)}${String(body.length).padEnd(10)}\`\n${body}`;
    rz.fs.writeFile('/many.a', `!<arch>\n${member('/', '').repeat(20000)}${member('one.o/', 'text')}`);
    rz.text('o ar:///many.a');
    assert.match(rz.text('ol'), /0x00000004 ar:\/\/\/many\.a\/\/one\.o/);
    // a python file whose names are no tuple, and one whose number has more digits than the file.
    for (const odd of [{ names: [0x7a, 16, ...Buffer.from('abcdefghijklmnop')] }, { names: [0x4e] }, { constant: [0x6c, ...word(0x11111112)] }]) {
      rz.open('/odd.pyc', modern(odd));
      rz.text('pi 2 @ 42');
    }
    // the operand of a comparison is more than its index, and a constant can hold others.
    rz.open('/compare.pyc', modern({ code: [0x3a, 0x12, 0x3a, 0x77, 0x3a, 0x84, 0x3a, 0xff, 0x53, 0], constant: [0x29, 2, 0x69, ...word(7), 0x29, 1, 0x4e] }));
    assert.deepEqual(rz.text('pi 5 @ 42').trim().split('\n').map((line) => line.split(/ +/)[1]), ['bool(<)', 'bool(!=)', '>', undefined, '(7,(None))']);
    // the strings of a python file are listed again when a setting of the search changes.
    rz.open('/answer.pyc', readFileSync(join(dirname(sample), 'answer.pyc')));
    const strings = rz.text('izj');
    assert.ok(JSON.parse(strings).length > 1);
    rz.text('e search.str.max_length=1024; e search.str.max_length=512');
    assert.equal(rz.text('izj'), strings);
    rz.restore('/answer.pyc');
    assert.equal(rz.text('izj'), strings);
    // reopening replaces the debug info that the variables of functions came from.
    rz.open('/dwarf4', readFileSync(join(dirname(sample), 'dwarf4')));
    rz.text('aaa');
    const variables = rz.text('afvll @ dbg.area');
    rz.text('oob');
    assert.equal(rz.text('afvll @ dbg.area'), variables);
    // a listing that is stopped has no lines to draw for its jumps.
    rz.open('/tiny', readFileSync(sample));
    rz.text('aaa');
    const looped = 'pdf @ ' + JSON.parse(rz.text('aflj')).find((fn) => fn.nbbs > 2).offset, listing = rz.text(looped);
    let asked = 0;
    rz.stop(() => { asked += 1; return false; });
    rz.text(looped);
    const questions = asked;
    assert.ok(questions > 10, 'the listing asks ' + questions + ' times');
    for (let count = 1; count <= questions; count += 1) {
      asked = 0;
      rz.stop(() => ++asked === count);
      rz.null(255);
      rz.run(looped);
      rz.null(0);
      rz.stop();
      assert.equal(rz.text(looped), listing, 'listing stopped at ' + count);
    }
    // the value of an int in a register is the one of the emulated registers.
    rz.open('/tiny', readFileSync(sample));
    rz.text('aaa');
    rz.text('afvt arg1 int @ sym.inc');
    rz.text('ar rdi=entry0');
    const entry = JSON.parse(rz.text('iej'))[0].vaddr;
    assert.equal(parseInt(rz.text('afvd arg1 @ sym.inc').match(/= 0x(\w+)/)[1], 16), entry);
    // the space that was pushed goes by its new name, in a project too.
    rz.text('fs one; fss+ two; fs one; fsr the_new_name_of_it');
    assert.match(rz.text('fssl'), /^0  the_new_name_of_it$/m);
    rz.restore('/tiny');
    assert.match(rz.text('fssl'), /^0  the_new_name_of_it$/m);
    // the stack of a function was measured up to the program counter, wherever that was.
    rz.text('aei; aeim; ar rip=0xffffffff80000000; aat');
    rz.raw('/last', new Uint8Array(0x1fff).fill(0x90), 'x86', 64, '0xffffffffffffe000');
    assert.equal(JSON.parse(rz.text('aoj 2 @ 0xffffffffffffffe0')).length, 2);
    rz.text('b 0x100');
    rz.text('e search.in=range; e search.from=0xffffffffffffff00; e search.to=0xfffffffffffffffe');
    let blocks = 0;
    rz.stop(() => ++blocks > 500);
    rz.run('/P 4');
    rz.stop();
    assert.ok(blocks <= 500, 'the search for similar blocks starts again at 0');
    // a width that x86 does not have.
    rz.raw('/width', Uint8Array.from([0x48, 0x83, 0xec, 0x08, 0x48, 0x89, 0xd8]), 'x86', 64, '0');
    rz.text('ahb 48 @ 4');
    assert.deepEqual(rz.text('pi 2').trim().split('\n').map((line) => line.split(' ')[0]), ['sub', 'mov']);
  },
  'table-order'(rz) {
    // the first two share a group of sixteen slots with the third. groups of eight move the first behind it.
    rz.open('/tiny', readFileSync(sample));
    rz.text('e asm.os=windows');
    assert.deepEqual(rz.text('tt').match(/^(?:PCACTCTXW|ULONG32|ULARGE_INTEGER)\b/gm), ['PCACTCTXW', 'ULONG32', 'ULARGE_INTEGER']);
  },
  'wasm-extents'(rz) {
    // a branch over a nested end, a trap before the last end and bodies that start with a block or a nop.
    const { bytes, starts } = wasm(
      [0x02, 0x40, 0x0c, 0, 0x0b, 0x01], [0x41, 1, 0x1a, 0x00], [0x03, 0x40, 0x0b], [0x01]);
    rz.open('/extents.wasm', bytes);
    rz.text('aa');
    const sizes = Object.fromEntries(JSON.parse(rz.text('aflj')).map((row) => [row.offset, row.realsz]));
    assert.deepEqual(sizes, { [starts[0]]: 7, [starts[1]]: 5, [starts[2]]: 4, [starts[3]]: 2 });
    // a branch table of 300 entries.
    const table = wasm([0x02, 0x40, 0x41, 0, 0x0e, ...leb(300), ...Array(301).fill(0), 0x0b, 0x01]);
    rz.open('/table.wasm', table.bytes);
    rz.text('aa');
    assert.equal(JSON.parse(rz.text('aflj'))[0].realsz, 311);
  },
  'wasm-opcodes'(rz) {
    const { bytes, starts } = wasm(
      [0xc0], [0xfc, 0], [0xfc, 10, 0, 0], [0x11, 0x80, 0x80, 0x80, 0x80, 0, 0x80, 0x80, 0x80, 0x80, 0], [0xd1]);
    rz.open('/newer.wasm', bytes);
    const rows = starts.map((start) => JSON.parse(rz.text('aoj 1 @ ' + start))[0]);
    assert.deepEqual(rows.map((row) => row.size), [1, 2, 4, 11, 1]);
    const names = starts.map((start) => rz.text('pi 1 @ ' + start).trim().split(' ')[0]);
    assert.deepEqual(names, ['i32.extend8_s', 'i32.trunc_sat_f32_s', 'memory.copy', 'call_indirect', 'ref.is_null']);
    // bulk memory needs the number of data segments in front of the code.
    const blocks = wasm([0x02, 0x7f, 0x41, 1, 0x0b, 0x1a], [0x02, 0x40, 0x0b], [0x02, 0, 0x0b]);
    rz.open('/count.wasm', Uint8Array.from([...blocks.bytes.slice(0, blocks.code), ...section(12, [0]), ...blocks.bytes.slice(blocks.code)]));
    assert.deepEqual(JSON.parse(rz.text('iSj')).map((row) => row.name), ['type', 'function', 'memory', 'datacount', 'code']);
    assert.deepEqual(blocks.starts.map((start) => rz.text('pi 1 @ ' + (start + 3)).trim()), ['block (result i32)', 'block', 'block (type 0)']);
    // exceptions, tail calls, threads and the select of any type.
    const bodies = [
      [0x06, 0x40, 0x10, 0, 0x07, 0, 0x1a, 0x19, 0x09, 0, 0x0b],
      [0x06, 0x7f, 0x41, 0, 0x18, 0],
      [0x02, 0x69, 0x1f, 0x40, 2, 1, 0, 0, 2, 1, 0x10, 0, 0x0b, 0x12, 0, 0x0b, 0x0a],
      [0x08, 0], [0x13, 0, 0], [0x14, 0], [0x15, 0], [0x1c, 1, 0x6f],
      [0xfe, 0, 2, 0], [0xfe, 1, 2, 8], [0xfe, 2, 3, 8], [0xfe, 3, 0], [0xfe, 0x48, 2, 4], [0xfe, 0x12, 0, 1]];
    const more = wasm(...bodies);
    rz.open('/more.wasm', more.bytes);
    rz.text('e asm.sub.names=false');
    const text = more.starts.map((start, i) => rz.text(`pI ${bodies[i].length} @ ${start}`).trim().split('\n').map((line) => line.trim()));
    assert.deepEqual(text, [
      ['try', 'call 0', 'catch 0', 'drop', 'catch_all', 'rethrow 0', 'end'],
      ['try (result i32)', 'i32.const 0', 'delegate 0'],
      ['block (result exnref)', 'try_table (catch_ref 0 0) (catch_all 1)', 'call 0', 'end', 'return_call 0', 'end', 'throw_ref'],
      ['throw 0'], ['return_call_indirect 0 0'], ['call_ref 0'], ['return_call_ref 0'], ['select (result externref)'],
      ['atomic.notify 2 0'], ['i32.atomic.wait 2 8'], ['i64.atomic.wait 3 8'], ['atomic.fence'], ['i32.atomic.rmw.cmpxchg 2 4'], ['i32.atomic.load8_u 0 1']]);
    rz.text('aa');
    const sizes = new Map(JSON.parse(rz.text('aflj')).map((fn) => [fn.offset, fn.realsz]));
    assert.deepEqual(more.starts.map((start) => sizes.get(start)), bodies.map((body) => body.length + 1));
    const jump = (at) => JSON.parse(rz.text('aoj @ ' + at))[0];
    const [caught, delegated, table] = more.starts;
    // the first handler, the next one, the end of the block, and the label of the first clause.
    assert.deepEqual([[caught, 0], [caught, 4], [caught, 7], [delegated, 0], [table, 2]].map(([start, at]) => jump(start + at).jump - start), [4, 7, 10, 4, 15]);
    assert.equal(jump(table + 13).jump, caught);
    // a table that starts a body, and a second handler that only the first one leads to.
    const handlers = wasm([0x1f, 0x40, 1, 2, 0, 0x10, 0, 0x0b], [0x02, 0x40, 0x06, 0x40, 0x10, 0, 0x07, 0, 0x0c, 1, 0x19, 0x0c, 1, 0x0b, 0x0b]);
    const [first, second] = handlers.starts;
    rz.open('/handlers.wasm', handlers.bytes);
    assert.equal(jump(first).jump, first + 8);
    assert.equal(jump(second + 6).jump, second + 10);
    rz.text('aa');
    assert.ok(JSON.parse(rz.text(`afbj @ ${second}`)).some((block) => block.addr === second + 11), 'the second handler is no block');
  },
  'string-limit'(rz) {
    // this encoding takes another path through the scan, which a session widens to the whole file.
    rz.open('/tiny', readFileSync(sample));
    const count = JSON.parse(rz.text('izj')).length;
    assert.ok(count > 0);
    rz.text('e str.encoding=utf8; oo');
    assert.equal(JSON.parse(rz.text('izj')).length, count);
  },
  'string-scan'(rz) {
    // eight seconds without the patch.
    const blank = Buffer.alloc(16 * 1024 * 1024);
    blank.write('middle of nowhere', 8 * 1024 * 1024);
    rz.raw('/blank', blank, 'x86', 64, '0');
    const started = performance.now();
    assert.equal(JSON.parse(rz.text('izzj')).length, 1);
    assert.ok(performance.now() - started < 1000);
  },
  'hint-bits'(rz) {
    rz.open('/tiny', readFileSync(sample));
    const rows = () => JSON.parse(rz.text('pdj 6 @ entry0')).map((row) => row.opcode);
    const before = rows();
    rz.text('ahb 32 @ main');
    assert.deepEqual(rows(), before);
    // the mask of an arm call hides its offset.
    rz.raw('/calls', Uint8Array.from({ length: 64 }, (_, i) => [2, 0, 0, 0xeb][i % 4]), 'arm', 32, '0x1000');
    assert.equal(JSON.parse(rz.text('aoj 1 @ 0x1000'))[0].mask, '0000f0ff');
    // lanai has no analysis of its own, the one of x86 needs five bytes here and gets the four of the instruction.
    rz.raw('/lanai', [0xbb, 0x78, 0x0a, 0x2c, 0x78, 0x90, 0x1d, 0x3f], 'x86', 32, '0');
    rz.text('e asm.arch=lanai');
    assert.equal(JSON.parse(rz.text('aoj 1 @ 0'))[0].mask, 'ffffffff');
    // hexagon decodes packets, not single instructions.
    rz.open('/hexagon.o', readFileSync(join(dirname(sample), 'hexagon.o')));
    rz.text('aa');
    assert.deepEqual(JSON.parse(rz.text('pdj 4 @ sym.inc')).map((row) => row.opcode[0]), ['[', '[', '/', '\\']);
  },
  'operand-tables'(rz) {
    rz.raw('/moves', Uint8Array.from([0x54, 0x33, 0x12, 0xea]), 'snes', 16, '0');
    assert.equal(rz.text('pi 2'), 'mvn 0x33,0x12\nnop\n');
    // a jump, a move and a branch whose condition or register has no name.
    rz.raw('/names', Uint8Array.from([0xef, 0x17, 0xe0, 0x13, 0x00, 0x00]), 'cr16', 16, '0');
    assert.equal(rz.text('pi 1'), 'j(null) (r8,r7)\n');
    rz.raw('/gap', Uint8Array.from([0xa0, 0xfc, 0, 1, 0x10, 0x3c, 0, 0]), 'propeller', 32, '0', 1);
    assert.match(rz.text('pi 2'), /^mov .*\ninvalid\n$/);
    rz.raw('/words', Uint8Array.from([98, 98]), 'malbolge', 32, '0');
    assert.equal(rz.text('pi 2'), 'jmp [d]\nout a\n');
    rz.raw('/lua', Uint8Array.from([0x20, 0, 0, 1, 0x63, 0, 0, 0]), 'luac', 32, '0');
    assert.equal(rz.text('e asm.cpu=5.0; pi 1'), 'setlisto r1 0\n');
    assert.equal(rz.text('e asm.cpu=5.1; pi 1 @ 4'), 'close r1\n');
  },
  'target-types'(rz) {
    rz.open('/tiny', readFileSync(sample));
    rz.text('af @ main');
    for (const hint of ['ahb 32 @ main+4', 'aha arm @ main+8']) {
      rz.text('afs int main(int number) @ main');
      rz.text('tn puts');
      rz.text(hint);
      rz.text('pd 4 @ main');
      assert.match(rz.text('afs @ main'), /int number/, hint);
      assert.match(rz.text('tn'), /^puts$/m, hint);
    }
    rz.text('e asm.bits=32');
    assert.match(rz.text('tl'), /atomic size_t \(0x20\)/);
  },
  'source-paths'(rz) {
    rz.open('/dwarf4', readFileSync(join(dirname(sample), 'dwarf4')));
    const file = () => JSON.parse(rz.text('ixj'))[0].file;
    assert.equal(file(), 'shapes.c');
    rz.text('e asm.debuginfo.abspath=true');
    assert.equal(file(), '/fixture/shapes.c');
    const bytes = readFileSync(join(dirname(sample), 'dwarf4'));
    for (let at; (at = bytes.indexOf('/fixture')) >= 0;) bytes.write('\\fix"ure', at);
    rz.open('/windows', bytes);
    rz.text('e asm.debuginfo.abspath=true');
    assert.equal(file(), '\\fix"ure/shapes.c');
  },
  'debug-base'(rz) {
    const report = () => {
      rz.text('aaa');
      return { lines: JSON.parse(rz.text('ixj')), area: rz.text('afs @ dbg.area'), listing: rz.text('pdf @ dbg.area') };
    };
    const bytes = readFileSync(join(dirname(sample), 'dwarf4'));
    rz.open('/dwarf4', bytes);
    const own = report();
    rz.raw('/dwarf4', bytes, '', 0, '0x900000');
    const moved = report();
    assert.deepEqual(moved.lines, own.lines.map((row) => ({ ...row, addr: row.addr + 0x500000 })));
    assert.equal(moved.area, own.area);
    assert.match(own.listing, /shapes\.c:5/);
    assert.match(moved.listing, /shapes\.c:5/);
    const ranges = () => [...(rz.text('aaa'), rz.text('afvll @@F')).matchAll(/\((0x[0-9a-f]+), \d+\):/g)].map(([, at]) => Number(at));
    const code = readFileSync(join(dirname(sample), 'optimized'));
    rz.open('/optimized', code);
    const places = ranges();
    assert.ok(places.length);
    rz.raw('/optimized', code, '', 0, '0x900000');
    assert.deepEqual(ranges(), places.map((at) => at + 0x900000));
    rz.raw('/find', find, '', 0, '0x10000000');
    rz.text('aa; afvn wanted arg_ch @ sym.find; aaa');
    assert.match(rz.text('afvl @ dbg.find'), / wanted @ ebx\n/);
  },
  'tool-parity'() {
    assert.equal(tool('rz-ax', '-s', '41').toString(), 'A');
    assert.equal(tool('rz-asm', '-d', '90c3').toString(), 'nop\nret\n');
  },
  'wasm-analysis-speedup'(rz) {
    // finding a branch target needs the block structure of the whole function.
    const depth = 4000;
    const { bytes, starts } = wasm([
      ...Array(depth).fill([0x02, 0x40]).flat(), ...Array(depth).fill([0x0c, 0]).flat(), ...Array(depth).fill(0x0b)]);
    rz.open('/blocks.wasm', bytes);
    rz.text('aa');
    const [branch] = JSON.parse(rz.text('aoj @ ' + (starts[0] + depth * 2)));
    assert.equal(branch.jump, starts[0] + depth * 4);
    // 4,000 branches out of one block.
    rz.open('/exits.wasm', wasm([0x02, 0x40, ...Array(4000).fill([0x41, 0, 0x0d, 0]).flat(), 0x0b]).bytes);
    const start = performance.now();
    rz.text('aa');
    assert.ok(performance.now() - start < 10000, 'too slow');
    assert.equal(JSON.parse(rz.text('aflj'))[0].nbbs, 4001);
    rz.open('/broken.wasm', wasm([0x02, 0x40, ...Array(4000).fill([0x41, 0, 0x0d, 0]).flat(), 0xff, 0x0b]).bytes);
    const again = performance.now();
    rz.text('aa');
    assert.ok(performance.now() - again < 10000, 'too slow');
    // a target follows the bytes, also when an edit is taken back.
    const { bytes: edited, starts: [at] } = wasm([0x02, 0x40, 0x41, 0, 0x0d, 0, 0x01, 0x0b]);
    rz.open('/edited.wasm', edited);
    const target = () => JSON.parse(rz.text('aoj @ ' + (at + 4)))[0].jump - at;
    assert.deepEqual([target(), target()], [7, 7]);
    for (const undo of ['wc-*', `wc- ${at} ${at + 8}`, 'e io.cache=false']) {
      rz.text(`e io.cache=true; wx 0b @ ${at + 6}`);
      assert.equal(target(), 6);
      rz.text(undo);
      assert.equal(target(), 7, undo);
    }
    rz.text('e io.cache=true');
    assert.equal(target(), 6);
    // a listing reads each row more than once, and raw code has no table that says where a body starts.
    const body = [0x02, 0x40, 0x03, 0x40, 0x41, 0, 0x0d, 1, 0x0c, 0, 0x0b, 0x0b];
    const { bytes: listed, starts: [first] } = wasm(body);
    for (const [open, from] of [[() => rz.open('/listed.wasm', listed), first], [() => rz.raw('/body', [...body, 0x0b], 'wasm', 32, '0'), 0]]) {
      open();
      const jumps = () => JSON.parse(rz.text(`pDj 13 @ ${from}`)).filter((row) => 'jump' in row).map((row) => [row.offset - from, row.jump - from]);
      const expected = [[0, 11], [6, 11], [8, 2]];
      assert.deepEqual([jumps(), jumps()], [expected, expected]);
      rz.text(`af @ ${from}`);
      const [{ size, nbbs }] = JSON.parse(rz.text(`afij @ ${from}`));
      assert.deepEqual([size, nbbs, jumps()], [13, 4, expected]);
    }
  },
  'nested-sizes'(rz) {
    rz.open('/tiny', readFileSync(sample));
    const twice = (kind) => Array.from({ length: 50 }, (_, at) => `${kind} ${kind[0]}${at + 1} { ${kind} ${kind[0]}${at} a; ${kind} ${kind[0]}${at} b; };\n`).join('');
    rz.fs.writeFile('/twice.h', `struct s0 { int a; };\n${twice('struct')}union u0 { int a; };\n${twice('union')}typedef struct s4 list[3];\nstruct all { list a; list b; };\n`);
    rz.text('to /twice.h');
    // measuring s50 without the patch takes 2 ** 50 steps.
    const size = (name) => JSON.parse(rz.text(`tj ${name}`)).size;
    assert.deepEqual(['s3', 's20', 'u50', 'all'].map(size), [32 * 2 ** 3, 32 * 2 ** 20, 32, 2 * 3 * 32 * 2 ** 4]);
    // tj has 32 bits for a size, the list has all of them.
    assert.match(rz.text('tl~s50'), /^struct s50 \(0x80000000000000\)$/m);
  },
  'nesting-limit'(rz) {
    rz.open('/tiny', readFileSync(sample));
    const nest = (open, text, close, levels = 20000) => open.repeat(levels) + text + close.repeat(levels);
    // each of these once ended the engine.
    for (const command of [
      `%v ${nest('(', '1', ')')}`, `%v "${nest('-(', '1', ')')}"`, `pa ${nest('(', 'nop', ')')}`,
      `td "int ${nest('*', 'deep;', '')}"`, `td "struct deep { int a[${nest('(', '1', ')')}]; };"`,
    ]) {
      assert.match(rz.log(command), /nested too deeply/, command.slice(0, 20));
    }
    assert.equal(rz.text(`%v "${nest('(', '7', ')', 900)}"`), '0x7\n');
    for (const operator of ['@ 0', '@e:asm.bits=64', '@x:90', '@(0 4)', '@@= 0']) {
      const command = (count) => `echo kept${` ${operator}`.repeat(count)}`;
      assert.equal(rz.text(command(200)), 'kept\n', operator);
      assert.match(rz.log(command(20000)), /nested too deeply/, operator);
    }
    rz.fs.writeFile('/deep.h', `struct before { int a; };\nint ${'*'.repeat(20000)}deep;\nstruct after { int b; };\n`);
    assert.match(rz.run('to /deep.h').error, /line 2 is nested too deeply/);
    const known = rz.text('ts').split('\n');
    assert.ok(known.includes('before') && known.includes('after'));
    rz.fs.writeFile('/deep.json', nest('[', '1', ']'));
    rz.run('cat /deep.json~{[0]}');
    rz.fs.writeFile('/chain.h', Array.from({ length: 6000 }, (_, i) => `struct s${i} { ${i ? `struct s${i - 1}` : 'int'} a; };\n`).join(''));
    rz.text('to /chain.h');
    rz.text('ts s5999');
    for (const levels of [900, 20000]) {
      const few = levels === 900;
      rz.open('/pointers', pointers(levels));
      assert.equal(rz.text('avgl').includes('*'.repeat(levels)), few);
      // the names of these grow with each level.
      rz.open('/records', entries(0x13, Math.min(levels, 8000)));
      assert.ok(rz.text('ts').includes('e899\n'));
      rz.open('/functions', entries(0x2e, Math.min(levels, 8000)));
      rz.open('/resources.exe', resources(levels));
      assert.equal(JSON.parse(rz.text('iRj')).length, few ? 1 : 0);
      rz.open('/code.class', java(levels));
      assert.match(rz.text('pd 2 @ entry0'), /getstatic/);
      rz.open('/nested.lua', lua(levels));
      assert.equal(rz.run('iS~?').text > 900, few);
      for (const nested of [true, false]) {
        rz.open('/nested.luajit', luajit(levels, nested));
        assert.ok(rz.text('iS~.code?') >= levels);
      }
      const linked = [0x28, ...word(levels), 0xa9, 1, 0x4e, ...times(levels - 1, (i) => [0xa9, 1, 0x72, ...word(i)]), 0x72, ...word(levels - 1)];
      rz.open('/linked.pyc', modern({ count: 2, constant: linked, code: [0x53, 1] }));
      assert.equal(rz.text('pi 1 @ 42').split('(').length > levels, few);
      rz.open('/dimensions', dimensions(levels));
      assert.equal(rz.text('avgl').split('[4]').length > levels, few);
      rz.text('aaa');
      rz.open('/nested.pyc', python(levels));
      assert.equal(JSON.parse(rz.text('iSj')).length, few ? 1 : 0);
      const nested = [times(levels, (i) => [0x30, 0x84, ...word((levels - i) * 6 - 4).reverse()]), times(levels, () => [0x30, 0x80])];
      nested[1].push(...Array(levels * 2).fill(0));
      for (const bytes of nested) {
        rz.raw('/certificate', Uint8Array.from([...bytes, 5, 0]), 'x86', 64, '0');
        rz.text(`pFa @! ${bytes.length + 2}`);
      }
      const messages = [[8, 1]];
      for (let i = 0, size = 2; i < levels; i += 1) {
        messages.unshift([0x0a, ...leb(size)]);
        size += messages[0].length;
      }
      rz.raw('/message', Uint8Array.from(messages.flat()), 'x86', 64, '0');
      assert.match(rz.log(`pFb @! ${messages.flat().length}`), /maximum nesting depth/);
    }
    const pointer = (levels) => `iD msvc "?f@@YAX${'PA'.repeat(levels)}H@Z"`;
    for (const levels of [200, 500]) assert.equal(rz.text(pointer(levels)).split('*').length, levels + 1);
    // a name that is too deep is not shown at all, never a shortened one.
    for (const levels of [150, 300]) {
      const shown = rz.run(`iD msvc "?f@@YAX${nest('V?$A@', 'H', '@@', levels)}@Z"`).text;
      assert.equal(shown.split('class A<').length, levels === 150 ? 151 : 1);
    }
    const repeats = (count) => {
      let name = '_D1aFHiQb', last = 5;
      const back = (from) => `Q${from >= 26 ? String.fromCharCode(64 + Math.floor(from / 26)) : ''}${String.fromCharCode(97 + from % 26)}`;
      for (let i = 0; i < count; i += 1) {
        const start = name.length;
        name += 'H';
        name += back(name.length - last);
        name += back(name.length - last);
        last = start;
      }
      return rz.run(`iD dlang "${name}Zv"`).text.length;
    };
    assert.ok(repeats(10) > 20000);
    assert.ok(repeats(16) < 200);
    const deep = (levels) => rz.run(`iD dlang "_D1a${'P'.repeat(levels)}i"`).text.split('*').length;
    assert.deepEqual([deep(900), deep(20000)], [901, 1]);
    let template = 'i';
    for (let i = 0; i < 20000; i += 1) template = `${template.length + 2}A$${template}`;
    for (const command of [pointer(20000), `iD msvc "?f@@YAX${nest('V?$A@', 'H', '@@')}@Z"`, `iD c++ "@f$q${template}"`]) rz.run(command);
    // debug information whose frame base is an offset from the frame base.
    rz.open('/base', debugFile([2, 0x2e, 1, 0x03, 0x08, 0x11, 0x01, 0x40, 0x18, 0, 0, 3, 0x34, 0, 0x03, 0x08, 0x02, 0x18, 0, 0],
      [1, 2, 0x66, 0, ...Array(8).fill(0), 2, 0x91, 0, 3, 0x76, 0, 2, 0x91, 0x70, 0, 0]));
    rz.fs.writeFile('/deep.sig', Uint8Array.from([...Buffer.from('IDASGN\n\0'), ...Array(8).fill(255), ...Array(21).fill(0),
      10, 0, 0, 0, 32, 0, 0, 0, ...times(20000, () => [1, 1, 0, 0x55])]));
    assert.match(rz.log('Fd /deep.sig'), /nested too deeply/);
    rz.open('/tiny', readFileSync(sample));
    assert.throws(() => rz.restore('/tiny', (text) => `${text}/${'a/'.repeat(20000)}a\nb=1\n`), { code: 'ERR_ASSERTION' });
    assert.match(rz.log(`k ${'a/'.repeat(20000)}b=1`), /find namespace/);
    const links = new Uint8Array(128);
    for (const at of [64, 72]) links.set(word(80), at);
    for (const at of [80, 88]) links.set(word(64), at);
    rz.raw('/links', links, 'x86', 64, '0');
    rz.text('pfn two "?(two)?(two)x4 a b y"; pfn node "*?(node)*?(node) next prev"; pfn one "?(one)x4 a b"');
    assert.equal(rz.text('pfs one'), '128\n');
    assert.ok(rz.text('pfs two') > 128);
    assert.match(rz.text('pf ?(node) @ 64~?'), /^\d+\n$/);
    for (const levels of [900, 20000]) {
      rz.raw('/records', times(levels, (i) => [1, ...word((levels - 1 - i) * 5)]), 'x86', 64, '0');
      rz.text('pfn tlv.t.1 record; pfn record "V(t=u1,l=u4,d=t) v"');
      const shown = Number(rz.text(`pf ?(record) @! ${levels * 5}~tag=?`));
      assert.ok(levels === 900 ? shown === 900 : shown >= 900 && shown < 20000, String(shown));
    }
    // types that lead back to themselves.
    rz.open('/ring.obj', Buffer.from('700a0000044331363620563100f0070021020100008000f00a00220100800002000000008a02000000', 'hex'));
    for (const array of [false, true]) {
      rz.open('/ring', ring(array));
      for (const command of ['aa', 'avgp', 'avga', 'tp a @ 0', 'tsl', 'aaa']) rz.run(command);
      assert.match(rz.text('avgl'), /v/);
    }
    rz.fs.writeFile('/deep.pdb', database(10000));
    assert.match(rz.text('idpi /deep.pdb'), /Point/);
    rz.run('idp /deep.pdb');
    rz.open('/selfish', selfish());
    assert.match(rz.text('avgl'), /void \* \(\*\w+\)\(void \*\w+, void \*\w+\) call/);
    rz.open('/classes.exe', classes(1200));
    rz.text('aa; avrr');
    const bases = rz.text('acl').trim().split('\n').sort();
    assert.deepEqual(bases, Array.from({ length: 1200 }, (_, i) => (i ? `[c${i}: c${i - 1}]` : '[c0]')).sort());
    rz.fs.writeFile('/ring.magic', '0\tname\tring\n>0\tuse\tring\n0\tstring\t\\177ELF\tfound\n>0\tuse\tring\n');
    rz.open('/tiny', readFileSync(sample));
    assert.match(rz.text('/m /ring.magic @! 16 @ 0x400000'), /found/);
    // the place of a variable is an expression, and here it jumps back to its start for ever.
    // int first(int n) { char big[100000]; big[n] = 1; return big[n + 1]; }
    const jump = inflateRawSync(Buffer.from('rVTPaxNBFH5v82tLapo0go1FuoWqF3dtpdTW0hopagKiiPQmxM3ubLLazNbdiSZ6UKkWSi/VgxQRvIjgrSdvSkEQBA/+Ez0UPNT+AY3s7izGNSEefId5876Z772Zbx7z6OKVSwIiBCbAPPyOAPLBJNqOTYMAeegD0dsbA+jA8P0ujwIPad9d32F6HP7dOA0WC2s7hSc/plcR1j7ebB601p+5Y2Hzy9PYreZBC/14ZRsLmwMffGzg0/bXzy+9g6LoXdKtfOwUT7nFjzrTVi7iDoixux3W8bWLRikgDniz59/2m7GyWQHEXMMDvu83IR6NmZRB4gUArAOA6A5vVhEARQ9EjL/18o1BMjmfjKQAhAweT2WTkZHhkQwOJtJHACIKns9FUueSs8mZ5MlcMesu5Ice5DALEI1BRPSXillhCCA2GQLiPLkIkEAsZl2WOArF7Glf/cMA0Gq1WgjYSPcnxA3++GNdxLmQSq8KC4firD/hSWmYtsPg8tVFaWHirDQxqZxRxiW5xuqUzFUIJbapSXJNtbXqXGN6Sp6alOSKJF8bl2SDWrLqNKlWtS1q1R25Tu+bVJeZWl4ijr/uMFW7Iy/bFiMas2xJNjQjCE2LzlGLEkk2DJsQh6lUN2kFlixakerUMSuU6JL7BFpVtXv1F3ot/rMVxkWv9xB20/k/cFe3QcC/9DnaZf8ox/dCONyu15YVDUqlsuOUHKbajGtaIrrKVCgRqgMoTrPG1DIoDrN9Xw1mjDQYKDop1yslkxpWMFfLZZvcCyLDVmskCBxmw3+yYa5dPNQvWzye6aBzWBfskDf4L1714Mtd+CscfNiDP9uFD0Lo/2vrh3YrcP54CM9z/vsu9du90KH8Hgc3eJzg+4L6Q9z3BZ9VyB5z8ESP+2e68N9x8EYP/i8=', 'base64'));
    jump.set([0x31, 0x28, 0xfc, 0xff], 0x155);
    rz.open('/jump', jump);
    assert.match(rz.text('aaa; afvl @ dbg.first'), /int n @ stack/);
    // jumps that lead back to each other.
    rz.raw('/jumps', Uint8Array.from([0xe8, 3, 0, 0, 0, 0xc3, 0x90, 0x90, 0xe9, 0, 0, 0, 0, 0xe9, 0xf6, 0xff, 0xff, 0xff]), 'x86', 64, '0');
    rz.text('e analysis.rnr=true; aaa');
    // a chain of twelve thousand calls.
    rz.raw('/calls', Uint8Array.from(times(12000, () => [0xe8, 1, 0, 0, 0, 0xc3]).concat(0xc3)), 'x86', 64, '0');
    rz.text('af @ 0; aac');
    assert.equal(JSON.parse(rz.text('agCi json')).nodes.length, 12001);
    rz.next();
  },
  'emulated-writes'(rz) {
    // mov dword [rip + 6], 77; ret
    rz.raw('/store', Uint8Array.from([0xc7, 5, 6, 0, 0, 0, 77, 0, 0, 0, 0xc3, ...Array(53).fill(0)]), 'x86', 64, '0x1000');
    rz.text('e io.cache=true; af; wx 90 @ 0x1030');
    const edits = rz.text('wc');
    assert.equal(edits.trim().split('\n').length, 1);
    for (const command of ['aaft', 'aft', 'aat', '/Rg']) {
      rz.text(command);
      assert.equal(rz.text('wc'), edits, command);
    }
    rz.text('wc-*; e io.cache=false; /Rg');
    assert.equal(rz.text('e io.cache').trim(), 'false');
    // mov byte [rdi], 77; add byte [rdi], 1; ret. the second gadget begins behind the first write.
    rz.raw('/kept', Uint8Array.from([0xc6, 7, 77, 0x80, 7, 1, 0xc3, ...Array(57).fill(0)]), 'x86', 64, '0x1000');
    const written = address => rz.text(`/Rg ${address}`).match(/Initial Value: \w+ New Value: \w+/g);
    assert.deepEqual(written('0x1000'), ['Initial Value: 0xff New Value: 0x4d', 'Initial Value: 0x4d New Value: 0x4e'], 'an instruction reads what the one before it wrote');
    assert.deepEqual(written('0x1003'), ['Initial Value: 0xff New Value: 0x0'], 'a gadget reads nothing that another one wrote');
    // struct a { virtual int f(int) { return 1; } };
    // struct b : a { int f(int x) override { return x; } };
    // int g(int n) { b m; a *p = &m; return p->f(n); }
    const virtual = inflateRawSync(Buffer.from('q3f1cWNiZGSAASYGOwYQbwODA5jvABU3YIIrAYpZANU5MLAxsILVsjIgAwcUWgBqNIxmEIBQgU9LUtgYiAdQbQyhHp1PPZrfKHTWvtnBwejA4NHp+sGjF4g7XX94dIMwg0c3R3foGxCn85pH5/H/F08eBuvqrP3RWfql2/VL7GFM85/B3Y0dgJzPwvDxP7o4yA+KwND4AdUvARXnBWIloC6YuTD3i4PZTAwCgqj2KQOxEFA9LNzNoOKaONQb4BBnKNNLTmaIjwoJM0wCUn6GSYZprpkM8fFJxcXxxSWJRSVAUcN0oEhqSmJJIpDKS2Fg0CuuzC1JTALSJUUQOgPGKkmtKGHQK8oHq6YcSEPDEhb3MP9ugPLd0NQzofEVofph4rBw/wHlS6Cp58ASj0zY0hc0fR6A8lmg6jjQzOUEYmYs+i9A9ZtisQ8ZCOLQz8qEiG98+gE=', 'base64'));
    rz.open('/virtual', virtual, 1);
    rz.text('aa; wx 90 @ sym.g_int');
    const kept = rz.text('wc');
    rz.text('avD');
    assert.equal(rz.text('wc'), kept);
    rz.open('/virtual', virtual, 1);
    rz.text('e io.cache=false; aa; avD');
    assert.equal(rz.text('e io.cache').trim(), 'false');
    assert.ok(virtual.equals(rz.fs.readFile('/virtual')), 'the file has changed');
    rz.raw('/plain', Uint8Array.from([0x4e, 0x71, 0x4e, 0x75]), 'm68k', 32, '0x1000', 1);
    rz.run('/Rg');
    assert.equal(rz.text('pi 1').trim(), 'nop');
  },
  'open-and-write'(rz) {
    const works = command => assert.equal(rz.run(command).status, 0, command);
    const fails = (command, reason) => {
      assert.match(rz.log(command), reason);
      assert.notEqual(rz.run(command).status, 0, command);
    };
    const bytes = Buffer.from(Array.from({ length: 256 }, (_, at) => at));
    const hex = (from, to) => bytes.subarray(from, to).toString('hex');
    rz.fs.writeFile('/four', Buffer.from('01020304', 'hex'));
    // these did what they should and ended with an error.
    rz.open('/bytes', bytes, 1);
    for (const command of ['oon', 'oon+', 'oonn', 'oonn+']) works(command);
    rz.open('/bytes', bytes, 1);
    works('o /four 0x1000');
    works('opr');
    works('b 16; woE xor 01 @ 0');
    assert.equal(rz.text('p8 4 @ 0').trim(), '01000302');
    works('woD xor 01 @ 0');
    assert.equal(rz.text('p8 4 @ 0').trim(), '00010203');
    // back at a program that was unlocked after it was opened, its virtual files are not opened once more.
    rz.open('/debug-pie', readFileSync(join(dirname(sample), 'debug-pie')));
    rz.unlock(1);
    rz.text('o malloc://64 0x900000');
    const opened = () => JSON.parse(rz.text('olj')).length;
    const before = opened();
    works('op 3');
    assert.equal(opened(), before);
    assert.match(rz.text('ol'), /^ 3 \* .*debug-pie$/m);
    // with changes that wait, a block was read as far as it holds such bytes, so nothing was left to write.
    rz.open('/bytes', bytes, 1);
    rz.text('e io.pcache=true');
    works('b 16; wo2 @ 0');
    assert.equal(rz.text('p8 4 @ 0').trim(), '01000302');
    assert.equal(rz.text('p8 4 @ 0x10').trim(), hex(16, 20));
    rz.text('wcpi; e io.pcache=false');
    works('yf 2 /four @ 1');
    assert.equal(rz.text('yq').trim(), '0203');
    works('yfa /four @ 0x80');
    assert.equal(rz.text('yq').trim(), '01020304');
    works('ywx 90cc');
    assert.equal(rz.text('yq').trim(), '90cc');
    fails('ywx zz', /not made of hexadecimal bytes/);
    fails('yf 4 /four @ 0x80', /it has 0x4/);
    fails('yfa /none', /cannot open '\/none'/);
    assert.equal(rz.text('yq').trim(), '90cc');
    // a move of a given length was always refused.
    for (const cache of [false, true]) {
      rz.open('/bytes', bytes, 1);
      rz.text('e io.cache=' + cache);
      works('wes 2 4 @ 0x10');
      assert.equal(rz.text('p8 8 @ 0x10').trim(), '1011' + hex(16, 20) + '1617');
      fails('wes -0x20 4 @ 0x10', /out of the file/);
    }
    // the place in the file was taken from the address, and pieces between two segments could not be saved.
    const file = readFileSync(sample);
    rz.open('/tiny', file, 1);
    const [{ vaddr, paddr }] = JSON.parse(rz.text('iej'));
    assert.notEqual(vaddr, paddr);
    for (const cache of [false, true]) {
      rz.open('/tiny', file, 1);
      rz.text('e io.cache=' + cache);
      const saved = () => Buffer.from(rz.fs.readFile('/tiny'));
      rz.text(`wx 90cc @ ${vaddr}`);
      const changed = Buffer.from(file);
      changed.write('90cc', paddr, 'hex');
      works(`r+ 16 @ ${vaddr}`);
      assert.equal(rz.commit(), 1);
      assert.ok(Buffer.concat([changed.subarray(0, paddr), Buffer.alloc(16), changed.subarray(paddr)]).equals(saved()), 'r+');
      works(`r- 16 @ ${vaddr}`);
      assert.equal(rz.commit(), 1);
      assert.ok(changed.equals(saved()), 'r-');
      fails(`r- ${file.length} @ ${vaddr}`, /bytes follow/);
      assert.ok(changed.equals(saved()), 'refused');
    }
  },
  'cached-edits'(rz) {
    // an edit belongs to the address it was made for, whatever io.va says when it is saved.
    const file = readFileSync(sample);
    rz.open('/tiny', file, 1);
    const [{ vaddr, paddr }] = JSON.parse(rz.text('iej'));
    assert.notEqual(vaddr, paddr);
    for (const [first, at, bytes] of [['true', vaddr, 'ccf4'], ['false', paddr, '90cc']]) {
      rz.text(`e io.va=${first}; wx ${bytes} @ ${at}; e io.va=${first !== 'true'}`);
      assert.equal(rz.commit(), 1);
      file.write(bytes, paddr, 'hex');
      assert.ok(file.equals(rz.fs.readFile('/tiny')), first);
    }
    // the same for a write that is taken back.
    rz.text(`e io.va=true; wx 0102 @ ${vaddr}; wci; e io.va=false; wc- ${vaddr} ${vaddr + 2}`);
    assert.ok(file.equals(rz.fs.readFile('/tiny')), 'taken back');
    // an edit that is taken back over another one writes nothing.
    rz.text(`e io.va=true; wx 0102 @ ${vaddr}; wx 0304 @ ${vaddr + 1}; wc- ${vaddr + 2} ${vaddr + 3}; wc-*`);
    assert.ok(file.equals(rz.fs.readFile('/tiny')), 'taken back in two steps');
    // a reset of the settings keeps the cache on for the rest of the line.
    rz.text(`wx 0102 @ ${vaddr}; e-; wx 0304 @ ${vaddr}`);
    assert.equal(rz.commit(), 1);
    file.write('0304', paddr, 'hex');
    assert.ok(file.equals(rz.fs.readFile('/tiny')), 'reset');
  },
  'limit-file-size'(rz) {
    // a program with data behind it was copied whole, and a dos program of this size not recognized.
    const dos = Buffer.from('4d5a900001000000040000000000ffff'.padEnd(120, '0') + '80000000', 'hex');
    const pe = Buffer.alloc(512);
    dos.copy(pe);
    pe.write('504500004c01', 128, 'hex');
    pe.write('e00002010b01', 148, 'hex');
    [[180, 0x400000], [184, 4096], [188, 512], [208, 4096], [212, 512], [220, 3], [244, 16]].forEach(([at, value]) => pe.writeUInt32LE(value, at));
    for (const [start, size, type] of [[pe, 2 ** 30, 'PE32'], [dos.subarray(0, 60), 3 * 2 ** 30, 'MZ']]) {
      rz.sparse('/large.exe', size, 0, start);
      assert.equal(JSON.parse(rz.text('ij')).bin.class, type);
      assert.ok(rz.heap() < 2 ** 29, `${type}: ${rz.heap() / 2 ** 20} MiB`);
      rz = rz.next();
    }
    // 2.25 gib with an end that is not zero.
    const size = 9 * 2 ** 28;
    rz.sparse('/large', size, 1);
    assert.equal(JSON.parse(rz.text('oblj'))[0].size, size);
    rz.text(`wx cafe @ ${size - 2}; wci`);
    // a move changes the file itself, so nothing of it stays in the write cache.
    for (const cache of [true, false]) {
      rz.text('e io.cache=' + cache);
      for (const [command, now] of [['r+', size + 2], ['r-', size]]) {
        rz.text(command + ' 2 @ 0x10');
        assert.equal(+rz.text('r'), now);
        assert.equal(rz.text('p8 2 @ ' + (now - 2)).trim(), 'cafe', command);
      }
      assert.ok(rz.heap() < 2 ** 30, `${rz.heap() / 2 ** 20} MiB`);
    }
    // inserted bytes damaged what follows them, and near the start of a file it took for ever.
    const bytes = Buffer.from(Array.from({ length: 3000 }, (_, at) => at * 37 + (at >> 8) & 255));
    for (const [at, count] of [[700, 2], [2990, 2], [2900, 300], [0, 10]]) {
      rz.open('/small', bytes, 1);
      rz.text(`wen ${count} @ ${at}`);
      const expected = Buffer.concat([bytes.subarray(0, at), Buffer.alloc(count), bytes.subarray(at)]);
      assert.ok(expected.equals(rz.fs.readFile('/small')), `wen ${count} @ ${at}`);
    }
    rz.open('/small', bytes);
    assert.match(rz.log('wes 5 @ 0x10'), /open for reading only/);
    assert.match(rz.log('wen 5 @ 0x10'), /Cannot extend the file/);
    assert.notEqual(rz.run('wes 5 @ 0x10').status, 0);
    // a refused move is no success, also when the cache is full of earlier moves.
    rz = rz.next();
    rz.text('e io.cache=true');
    rz.sparse('/middle', 3 * 2 ** 29, 1);
    assert.match(rz.log('wes 5 @ 0x10'), /cannot hold the 1536 MiB that would move/);
    assert.notEqual(rz.run('wes 5 @ 0x10').status, 0);
    rz.sparse('/half', 5 * 2 ** 27, 1);
    rz.text('wes 5 @ 0x10');
    assert.match(rz.log('wes 5 @ 0x10'), /cannot hold the 640 MiB that would move/);
  },
  // a section without a size at address 0 stood for the whole address space, so a search in it never ended.
  'empty-sections'(rz) {
    const head = Buffer.alloc(48);
    head.write('MENUET01');
    [1, 48, 60, 0x100000, 0x100000].forEach((value, i) => head.writeUInt32LE(value, 8 + i * 4));
    rz.open('/menuet', Buffer.concat([head, Buffer.from('e801000000c3b82a000000c3', 'hex')]));
    assert.ok(JSON.parse(rz.text('iSj')).some((section) => !section.vaddr && !section.vsize));
    rz.text('e search.in=bin.sections');
    assert.match(rz.text('/x b82a'), /^0x00000036 .*\n$/);
  },
  'limit-strings'(rz) {
    // nobody opened this descriptor, so nothing says where it ends.
    rz.open('/small', Buffer.from('small file'));
    rz.text('o fd://99');
    assert.deepEqual(JSON.parse(rz.text('olj')).map((row) => row.size), [10, -1]);
    rz.text('o-- ');
    // a file above 100 mib, with a string at each end and one across two pieces of the scan.
    const file = Buffer.alloc(101 << 20), places = [0, (16 << 20) - 6, file.length - 12];
    for (const at of places) file.write('found here', at);
    rz.open('/large', file);
    for (const list of ['izj', 'izzj']) {
      assert.deepEqual(JSON.parse(rz.text(list)).map((row) => [row.paddr, row.string]), places.map((at) => [at, 'found here']), list);
    }
    let asked = 0;
    rz.stop(() => ++asked > 1);
    assert.ok(JSON.parse(rz.text('izzj')).length < places.length);
    rz.stop();
    // the strings of the session are read again by such a setting, and stay cut after a stop. one encoding asks once for each region.
    for (const [setting, before] of [['e str.encoding=utf8', 0], ['e str.encoding=guess', 1]]) {
      asked = 0;
      rz.stop(() => ++asked > before);
      assert.match(rz.log(setting), /stopped, the list of strings is not complete/, setting);
      rz.stop();
      rz.text(setting);
      assert.equal(JSON.parse(rz.text('izj')).length, places.length);
    }
    // a region of this size may fill 64 mib with its strings.
    file.fill('a long enough word\0');
    rz.fs.writeFile('/large', file);
    assert.match(rz.log('oob'), /the strings before 0x[0-9a-f]+ take 6\d MiB, the rest is not searched/);
    const count = +rz.text('izq~?');
    assert.ok(count > 100000 && count < file.length / 19, count + ' strings');
    // a single encoding is searched in another way.
    assert.match(rz.log('e str.encoding=utf8; oob'), /the strings before 0x[0-9a-f]+ take 6\d MiB, the rest is not searched/);
    assert.equal(+rz.text('izq~?'), count);
  },
  'dos-last-page'(rz) {
    // a dos program whose only page is full: the search for the next header stayed where it was.
    const program = Buffer.alloc(512);
    ['MZ'.charCodeAt(0) | 'MZ'.charCodeAt(1) << 8, 0, 1, 0, 2, 0, 0xffff].forEach((value, i) => program.writeUInt16LE(value, i * 2));
    program.write('b82a00cd20', 32, 'hex');
    rz.open('/full.exe', program);
    assert.equal(JSON.parse(rz.text('ij')).bin.class, 'MZ');
    assert.match(rz.text('pi 1 @ entry0'), /^mov +ax, 0x2a/);
  },
  'absurd-arguments'(rz) {
    rz.open('/program', readFileSync(sample));
    // enough steps for more than five questions, few enough to end without an answer to them.
    for (const command of ['p8 1 @i:0x100000', 'p8 1 @i:-0x100000', 'so 0x100000', 'so -0x100000']) {
      rz.run('s entry0');
      let asked = 0;
      rz.stop(() => ++asked === 5);
      const { text } = rz.run(command);
      rz.stop();
      assert.ok(asked >= 5 && asked < 100, `${command} asked ${asked} times`);
      assert.equal(text.trim(), '', `${command} ran at another address`);
    }
    assert.match(rz.text('p8 1 @ entry0').trim(), /^[0-9a-f]{2}$/);
  },
  'damaged-input'(rz) {
    const known = (name) => readFileSync(join(__dirname, 'fuzz/found', name));
    const write = (name, data) => rz.fs.writeFile(name, data);
    const works = (after) => assert.match(rz.text('p8 1 @ 0').trim(), /^[0-9a-f]{2}$/, `the session ends after ${after}`);
    rz.open('/text', Buffer.from('xxaaaabbaaaaccaa word and aaaa more'));
    for (const rules of [known('magic/pattern-of-no-length'), known('magic/use-of-nothing'), '0 search\n', '0 regex\n', '0 name a\n>0 byte x n\n0 byte x b\n>0 use\n']) {
      write('/rules', rules);
      rz.run('/m /rules');
      works(`the pattern ${rules.toString().slice(0, 20)}`);
    }
    write('/rules', '0 string xxaa two\n');
    assert.match(rz.text('/m /rules'), /two/);

    const places = (command) => rz.text(command).match(/^0x[0-9a-f]+/gm);
    assert.deepEqual(places('/z "|aaaa" e'), places('/z aaaa e'));
    assert.equal(places('/z aaaa e').length, 3);

    for (const name of ['pascal __$_$_', 'c++ _222222222222222222222222222222222222222', `c++ _D2st__${'3'.repeat(64)}ZN`, 'c++ foo__FiiN2999999999_0']) {
      rz.run(`iD ${name}`);
      works(name);
    }
    assert.equal(rz.text('iD c++ foo__3barPCc').trim(), 'bar::foo(const char *)');

    for (const name of ['chunk-of-no-size', 'count-of-texts', 'count-of-attributes']) {
      rz.open('/broken.xml', known(`contents/axml-${name}`));
      let asked = 0;
      rz.stop(() => ++asked > 20);
      const log = rz.log('b $s; pFA');
      rz.stop();
      assert.match(log, /Invalid Android Binary XML/, name);
    }
    rz.open('/module.obj', known('bin/omf-checksum'));
    assert.equal(JSON.parse(rz.text('ij')).core.format, 'omf');
    rz.open('/entry.exe', known('bin/ne-entry-without-a-segment'));
    assert.equal(JSON.parse(rz.text('iej')).length, 1);
    write('/hunks', known('file/hunk-count'));
    assert.match(rz.log('o /hunks'), /too short for its \d+ hunks/);
    rz.open('/parts', known('file/sep64-kernel-behind-the-end'));
    assert.equal(rz.text('iA').match(/^0x/gm).length, 3);
    write('/members.pdb', known('pdb/members-of-another-kind'));
    rz.null(255);
    rz.run('idpi /members.pdb');
    rz.null(0);
    works('a type whose members are another type');
    write('/rules', known('magic/strength-of-nothing'));
    rz.null(255);
    rz.run('/m /rules');
    rz.null(0);
    works('a strength without a pattern');
    // a number of the rules that is nothing in the size of the type, and the smallest number by -1.
    write('/rules', '0 ubeshort/65536 x divided\n0 ubyte%256 x divided\n0 bequad/0xffffffffffffffff x turned\n');
    rz.open('/numbers', Uint8Array.from([0x80, 0, 0, 0, 0, 0, 0, 0, 0, 1]));
    assert.match(rz.text('/m /rules @ 0'), /turned/);
    works('a division by nothing');
    // each argument is a function that takes the one before it eight times.
    const doubled = `?f@@YAXP6AX${'H'.repeat(8)}@Z${times(9, (level) => [`P6AX${String(level).repeat(8)}@Z`]).join('')}@Z`;
    const before = Date.now();
    assert.equal(rz.run(`iD msvc "${doubled}"`).text.trim(), doubled);
    assert.ok(Date.now() - before < 10000, 'a name that doubles takes too long');
    assert.match(rz.text('iD msvc "?f@@YAXP6AXHH@ZP6AX00@Z@Z"'), /^void __cdecl f\(void \(__cdecl \*\)\(int, int\), /);
    // each method without code was looked for among all the others: a minute for 60000 of them.
    const start = Date.now();
    rz.open('/methods.dex', methods(60000));
    assert.ok(Date.now() - start < 20000, 'the methods of a dex take too long');
    const [[own], [shared]] = ['A', 'B'].map((name) => rz.text('is').split('\n').filter((line) => line.includes(` ${name}   void answer()`)).map((line) => line.split(/ +/)[2]));
    assert.ok(shared && own === shared, 'a method has the code of the class above');
    for (const name of ['drivers', 'pages']) {
      rz.open('/crash.dmp', known(`bin/crash-${name}-without-an-end`));
      works(`${name} without an end`);
    }
    // a function of 18 bytes that wants 268 million variables.
    const heap = rz.heap();
    rz.open('/variables.wasm', known('bin/wasm-more-variables-than-bytes'));
    assert.ok(rz.heap() - heap < 1 << 28, 'memory for more variables than the file has bytes');
    // each page of a dump lies at its address, the bits of the last ones do not fill a byte.
    const crash = (kind, words, at, start) => {
      const file = Buffer.alloc(start + 4 * 0x1000);
      file.write('PAGEDU64');
      file.writeUInt32LE(0x8664, 0x30);
      file.writeUInt32LE(kind, 0xf98);
      words.forEach((word, index) => file.writeBigUInt64LE(BigInt(word), at + 8 * index));
      for (let page = 0; page < 4; page++) file.fill(page + 1, start + page * 0x1000, start + (page + 1) * 0x1000);
      return file;
    };
    const bitmap = crash(6, [0x3000, 4, 10, 0b1100000110], 0x2020, 0x3000);
    bitmap.write('SDMPDUMP', 0x2000);
    for (const file of [crash(1, [2, 4, 1, 2, 8, 2], 0x88, 0x2000), bitmap]) {
      rz.open('/whole.dmp', file);
      assert.deepEqual(['0x1000', '0x2fff', '0x8000', '0x9fff'].map((place) => rz.text(`p8 1 @ ${place}`).trim()), ['01', '02', '03', '04']);
    }
    rz.open('/tiny', readFileSync(sample));
    rz.text('af @ main');
    rz.text('Ps /unnamed.rzdb');
    const project = rz.fs.readFile('/unnamed.rzdb', { encoding: 'utf8' });
    const unnamed = project.replace(/"name":"main",?/, '');
    assert.notEqual(unnamed, project);
    write('/unnamed.rzdb', unnamed);
    rz.run('Po /unnamed.rzdb');
    works('a function without a name');
    write('/two.zip', known('archive/zip-saved-twice'));
    rz.run('o+ zip:///two.zip//one.bin');
    rz.run('wx 414243 @ 0');
    rz.run('r 40');
    rz.run('r 10');
    rz.run('o zip:///two.zip//one.bin');
    assert.equal(rz.text('p8 12 @ 0').trim(), '41424303040506070809ffff');
    assert.notEqual(rz.run('r 40').status, 0, 'a file that is open for reading is not saved');
    // its file says it has 2 gb and has 48 bytes.
    write('/size.zip', known('archive/zip-size-that-is-not-there'));
    rz.run('o zip:///size.zip//one.bin');
    assert.match(rz.text('i~size'), /^size +0x30$/m);
    assert.equal(rz.text('p8 4 @ 0x2c').trim(), '2c2d2e2f');
    for (const [open, name] of [['ar', 'ar-entry-of-a-size-below-zero'], ['ar', 'ar-names-of-a-size-below-zero'], ['ihex', 'hex-record-of-an-unknown-type'], ['titxt', 'titxt-without-its-end']]) {
      write('/broken', known(`archive/${name}`));
      rz.run(`o ${open}:///broken`);
      works(name);
    }
    // the last byte is saved too, and a long run of lines with 15 bytes is read.
    write('/short.srec', known('archive/srec-saved-without-its-last-byte'));
    rz.run('o+ srec:///short.srec 0x7000000');
    rz.run('wx ff @ 0x7000100');
    rz.run('o srec:///short.srec 0x8000000');
    assert.equal(rz.text('p8 18 @ 0x8000100').trim(), 'ff0102030405060708090a0b0c0d0e0f10ff');
    assert.equal(rz.text('p8 1 @ 0x8000200').trim(), '61');
    const line = (at) => {
      const row = Buffer.concat([Buffer.from([20, at >>> 24, at >>> 16, at >>> 8, at]), Buffer.alloc(15, 7)]);
      return `S3${row.toString('hex')}${(~row.reduce((sum, byte) => sum + byte, 0) & 255).toString(16).padStart(2, '0')}`;
    };
    write('/long.srec', [...Array(4400).keys()].map((n) => line(n * 15)).join('\n') + '\nS70500000000FA\n');
    rz.run('o srec:///long.srec 0x9000000');
    assert.equal(rz.text('p8 2 @ 0x9001000').trim(), '0707');

    // hexagon: p2 = tlbmatch(r3:2, r8)
    rz.open('/match', Buffer.from('62e802d200000000', 'hex'));
    rz.text('e asm.arch=hexagon; ar R3=0x87ffffff; ar R8=0x07ffffff; aezi; aezs 1');
    assert.match(rz.text('aezv P2'), /0xff/);
    // usat16 r0, #0, r6 leaves nothing of the value.
    rz.open('/none', known('decode/arm-saturated-to-no-bits').subarray(2));
    rz.text('e asm.arch=arm; e asm.bits=16; e cfg.bigendian=true; ar r0=5; ar r6=7; aezi; aezs 1');
    assert.match(rz.text('aezv r0'), /0x0+$/m);
    // a section name of eight letters has no end, the numbers behind it were read as letters.
    write('/eight.pdb', known('pdb/section-name-of-eight-letters'));
    const [, , { gvars }] = JSON.parse(rz.text('idpij /eight.pdb'));
    assert.deepEqual(gvars.map((symbol) => symbol.section_name), ['.data', '.textbss', '.textbss']);
    // what is encrypted or encoded comes back whole: a zero byte ended a block of rc2, base91 had room for 32768 letters, base85 took bytes above 127 as negative.
    const plain = Buffer.from([...Array(70000).keys()].map((at) => at * at >> 3));
    rz.raw('/plain', Buffer.concat([plain, Buffer.alloc(20000)]), 'x86', 64, '0');
    rz.text('e io.cache=true');
    const kept = rz.text('ph sha1 @! 70000');
    for (const [name, key, size] of [['rc2', '5a', 70000], ['base91', '00', 85860], ['base85', '00', 87500]]) {
      rz.text(`woE ${name} ${key} @! 70000`);
      assert.notEqual(rz.text('ph sha1 @! 70000'), kept, name);
      const { error } = rz.run(`woD ${name} ${key} @! ${size}`);
      assert.equal(rz.text('ph sha1 @! 70000'), kept, `${name} ${error}`);
    }
    // the last block of rc2 is cut, not written behind the end.
    rz.text('woE rc2 5a @! 3');
    assert.equal(rz.text('p8 3 @ 3'), `${plain.subarray(3, 6).toString('hex')}\n`);
    assert.match(rz.text('ph mod255'), /^[0-9a-f]{2}000000$/m);
    // a command of a traced step traces none of its own.
    rz.open('/tiny', readFileSync(sample), 1);
    rz.text('aa');
    assert.match(rz.log('e cmd.esil.step="aaft;#"; aeip; aes; e cmd.esil.step='), /Cannot call recursively/);
    assert.equal(rz.run('aaft').status, 0);
  },
  'short-code'(rz) {
    // a call of the c166 whose last two bytes are behind its block. what the memory there had before is no part of the target.
    rz.raw('/call', [0xda, 0x1d, 0x9b, 0xff, 0xff, 0xff, 0xff, 0xff], 'c166', 16, '0');
    rz.run('af+ 0 f; afb+ 0 0 2');
    // every second one stays, so the free ones do not join and the next small piece of memory is one of them.
    Array.from({ length: 4096 }, () => rz.malloc(8)).forEach((place, i) => {
      rz.memory().fill(255, place, place + 8);
      if (i % 2) rz.free(place);
    });
    const [call] = JSON.parse(rz.text('pdfj @ 0')).ops;
    assert.deepEqual([call.opcode, call.jump, call.ptr], ['.word 0xda1d .word 0x0000', 0x1d0000, 0x1d0000]);
  },
  'damaged-commands'(rz) {
    rz.open('/tiny', readFileSync(sample), 1);
    // a length above the block shows the file, not the memory behind the block.
    const sized = (block, command) => {
      rz.text(`b 1024; s 0; b ${block}; s entry0`);
      return rz.text(command);
    };
    const lengths = ['pc', 'pca', 'pcA', 'p8j', 'p2', 'pu', 'puw', 'prc', 'pxb', 'pxe', 'pxs', 'pxa', 'pv1', 'pv8'];
    for (const command of [...lengths.map((name) => `${name} 64`), `cx ${'.'.repeat(128)}`]) {
      assert.equal(sized(16, command), sized(1024, command), command);
    }
    for (const command of ['pc -1', 'pu 0x7fffffff', 'pxe 0x7fffffff', 'pxX 0x20000001', 'pxX -2', 'pda 3000000000', 'pB 3000000000', 'pB -3000000000']) assert.match(rz.log(command), /Size exceeds max size/, command);
    for (const command of ['wox 9', 'pox 9', 'wm 9', 'aex 9']) {
      assert.match(rz.log(command), /Cannot convert '9' to hex data/, command);
    }
    assert.match(rz.log('Cs8 $$-$$-1'), /Cannot allocate a string/);
    // a length above 4 gb is not cut to 32 bits.
    for (const [command, said] of [['p8 0x100000002', /cannot allocate 4294967298/], ['p2 0x100000010', /Size exceeds max size/], ['wr 0x100000002', /at most 2147483647 random bytes/],
      ['w0 0x100000010', /Cannot allocate 4294967312 bytes/], ['wd 0 0x100000008', /between 0 and 2147483647/]]) {
      assert.match(rz.log(command), said, command);
    }
    // a file that is shorter than the block has only its own bytes to compare.
    rz.fs.writeFile('/two', Buffer.from(rz.text('p8 2 @ entry0').trim(), 'hex'));
    assert.match(rz.text('b 8; cf /two @ entry0; b 256'), /Compare 2\/2 equal bytes/);
    assert.equal(rz.text('pcn 1 @ entry0').trim(), `var byteArray = new Buffer('${Buffer.from(rz.text('p8 1 @ entry0').trim(), 'hex').toString('base64')}', 'base64');`);
    rz.text('Cd 4 @ entry0+9');
    const item = rz.text('pv4 1 @ entry0+9').trim();
    assert.equal(rz.text('pDq 5 @ entry0+9').split('\n')[0].replace(/^\S+ /, ''), `.dword ${item}`);
    rz.text('Cd- @ entry0+9; aaa');
    for (const graph of ['agF', 'agCi']) {
      const { nodes } = JSON.parse(rz.text(`${graph} json @ main`));
      const titles = rz.text(`${graph} * @ main`).match(/^agn ".*"$/gm);
      assert.deepEqual(titles, nodes.map(({ address }) => `agn "0x${address.toString(16)}"`), graph);
    }
    // a loop whose command deletes what it walks over still visits every place.
    rz.text('CC one @ main; CC two @ entry0; CC three @ entry0+4');
    for (const [command, left] of [['CC- @@C', 'CCl'], ['af- @@F', 'afl'], ['om-* @@om', 'oml']]) {
      assert.notEqual(rz.text(left).trim(), '', left);
      rz.text(command);
      assert.equal(rz.text(left).trim(), '', command);
    }
    // `oc` makes a new core, also in a filter, a macro, a loop and with temporary settings.
    for (const command of ['oc /tiny~nothing', '(again; oc /tiny); .(again)', 'oc /tiny @e:asm.bits=16', 'oc /tiny @x:9090', 'oc /tiny @@=1 2']) {
      rz.run(command);
      assert.match(rz.text('ol'), /tiny/, command);
    }
    // what was printed before stays, and the filter ends with its command.
    for (const command of ['echo a; oc /tiny~nothing; echo b', '(kept; echo a; oc /tiny; echo b); .(kept)']) {
      assert.equal(rz.text(command), 'a\nb\n', command);
    }
    // the commands of hits run when their search has ended.
    rz.run('oc /tiny @@/x 7f454c46');
    assert.match(rz.text('ol'), /tiny/);
    rz.run('e cmd.hit="oc /tiny"');
    assert.doesNotMatch(rz.log('/x 7f454c46'), /assertion/);
    assert.match(rz.text('ol'), /tiny/);
    // the letters of a line for sh were counted in one byte.
    const sh = (line) => execFileSync(process.execPath, [join(__dirname, 'run-tool.cjs'), directory, 'rz-asm', '--', '-a', 'sh', line], { timeout: 20000 }).toString();
    assert.match(sh('mov r1, r2'), /^[0-9a-f]{4}\n$/);
    assert.equal(sh(`mov r1,${' '.repeat(300)}r2`), sh('mov r1, r2'));
    // enough steps for more than five questions, few enough to end without an answer to them.
    for (const command of ['pxe 0x100000', 'pxa 0x100000', 'pCx 0x4000', 'Cd 1 0x100000', 'Cd- 1 0x100000', '%s 0 0x100000 1', 'pDt 0x10000', 'pds 0x10000', 'pdj 0x10000', '/o 0x10000', '/p 0x10 @e:search.in=range,search.from=0,search.to=0x1000000', 'ccd entry0 @!0x100000', 'pxj 0x400000', 'sleep 5', '100000echo a', 'pf 4096xxxx']) {
      const start = Date.now();
      let asked = 0;
      rz.stop(() => ++asked >= 5);
      rz.run(command);
      rz.stop();
      assert.ok(asked >= 5 && asked < 100, `${command} asked ${asked} times`);
      assert.ok(Date.now() - start < 4000, `${command} took ${Date.now() - start} ms`);
    }
    assert.match(rz.log(`pf 4096${'x'.repeat(530000)}`), /no memory for 2170880000 values/);
    // a long format is written once, not copied again for each of its lines.
    const start = Date.now();
    assert.equal(rz.text(`pf 4096${'?'.repeat(32)}`).trim().split('\n').length, 4096 * 32);
    assert.ok(Date.now() - start < 6000, `a long format took ${Date.now() - start} ms`);
    rz.text('pfn held "[4096]?(held) a"');
    assert.match(rz.log('pf. held'), /max depth for 'held'/);
    rz.text('pfn wide "x1[3]?(wide) a b"');
    assert.equal(rz.text('pfs wide').trim(), '2147483647');
    assert.doesNotMatch(rz.log('pf. wide~?'), /cannot allocate/);
    rz.text('pfn many "v(4096)[64]b8[255]x4?(many)?(many)?(many) a b c d e f"');
    const began = Date.now();
    assert.match(rz.log('pf. many~?'), /too many elements in 'many'/);
    assert.ok(Date.now() - began < 15000, `many values took ${Date.now() - began} ms`);
    // the names of flags inside of a named format, and a second definition of it.
    rz.text('oc malloc://64; w \\x03\\x01\\x02');
    rz.text('pfn bits "x4 a"');
    rz.text('pfn bits "B1(READ=1,WRITE=2)x1 a b"');
    rz.text('pfn tlv.kinds.3 bits');
    assert.equal(rz.text('pfs bits').trim(), '2');
    assert.match(rz.text('pfc "[2]?(bits) x"'), /0x00000003 : READ \| WRITE[^]*0x00000002 : WRITE/);
    assert.match(rz.text('pf "V(t=u1,l=u1,d=kinds) r"'), /tag=0x3 len=1\n +0x00000002 : a = 0x00000002 : WRITE/);
    rz.text('pfw bits.a 2');
    assert.equal(rz.text('p8 3').trim(), '020102');
    // a count that the data do not have, its memory was not checked.
    rz.text('w \\xff\\xff\\xff\\xff');
    assert.match(rz.text('pf "u4[@a]t(unix32) a b"'), /unix32.*1970-01-01 .* UTC/);
    rz.text('oc /tiny');
    const file = join(__dirname, 'fuzz/found/bin/omf-checksum');
    const found = execFileSync(process.execPath, [join(__dirname, 'run-tool.cjs'), directory, 'rz-find', file, '--', '-X', '-x', readFileSync(file).subarray(-4).toString('hex'), '/input/0']);
    assert.equal(found.toString().match(/^.*0x[0-9a-f]{8}/gm).length, 1);
    // no blocks, a negative number of rounds and a start behind the end never ended.
    for (const [tool, args, reason] of [['rz-find', ['-n', '-b', '0', '-x', '90'], /must be above 0, not '0'/], ['rz-hash', ['-i', '-1', '-a', 'md5'], /argument must be > 0/],
      ['rz-find', ['-m', '-f', '1000000'], /Cannot search from 0xf4240 to 0x/]]) {
      const { status, stderr } = spawnSync(process.execPath, [join(__dirname, 'run-tool.cjs'), directory, tool, file, '--', ...args, '/input/0'], { timeout: 20000 });
      assert.equal(status, 1, tool);
      assert.match(stderr.toString(), reason);
    }
    // a search that ignores read errors ends with the file, not with the number for its end.
    const far = spawnSync(process.execPath, [join(__dirname, 'run-tool.cjs'), directory, 'rz-find', file, '--', '-n', '-t', '0x8000000000000000', '-x', readFileSync(file).subarray(0, 4).toString('hex'), '/input/0'], { timeout: 20000 });
    assert.match(far.stdout.toString(), /0x0+$/m);
    assert.equal(far.status, 0);
    assert.match(rz.text('p8 1 @ entry0').trim(), /^[0-9a-f]{2}$/);
    // a step of -1 stood still for ever, the longest pattern took 2 gb.
    assert.equal(rz.run('p=2 0x7fffffffffffffff').status, 2);
    const before = rz.heap();
    rz.text('e io.cache=true');
    rz.run('wD 0x7ffffffe');
    assert.ok(rz.heap() - before < 1 << 28, 'a pattern takes the memory of its longest length');
    // the second side was disassembled at the place of the first, and wide columns were padded behind their buffer.
    rz.open('/jumps', Buffer.concat([Buffer.alloc(32, 0x90), Buffer.from('4889e5eb02', 'hex'), Buffer.alloc(32, 0x90)]));
    for (const setting of ['asm.arch=x86', 'asm.bits=64', 'hex.cols=100']) rz.run(`e ${setting}`);
    assert.match(rz.text('ccd 0x20 @ 0!0x10'), /nop {190,}! 0x0+23  jmp 0x27\n/);
    // this pattern reads to the end of the file from each of its places.
    rz.open('/letters', Buffer.concat([Buffer.alloc(300000, 'a'), Buffer.from('xb')]));
    rz.text('e io.va=false; e str.encoding=utf8');
    const begin = Date.now();
    let asked = 0;
    rz.stop(() => ++asked >= 5);
    rz.run('/z "(?:|a*b)" e');
    rz.stop();
    assert.ok(asked >= 5 && Date.now() - begin < 4000, `a pattern asked ${asked} times in ${Date.now() - begin} ms`);
    assert.match(rz.text('/z "ax" e'), /^0x0+493df /m);
    // fbld never ended: its ten bytes are read from the last digits down to place 0.
    const packed = Buffer.concat([Buffer.from('df20', 'hex'), Buffer.alloc(14), Buffer.from('90785634120000000080', 'hex'), Buffer.alloc(38)]);
    rz.raw('/packed', packed, 'x86', 64, '0');
    rz.text('aezi; ar rax=0x10; aezs 1');
    assert.match(rz.text('ar st0'), /0xc01d932c05a400000000$/m, 'minus 1234567890');
    // more operands than an instruction of lua has: they were written behind the list.
    rz.raw('/lua', Buffer.from('ffffffff', 'hex'), 'luac', 32, '0');
    for (const [model, code] of [['5.0', 'cc000101'], ['5.1', '4cc00001'], ['5.2', null], ['5.3', null], ['5.4', 'a2000203'], ['5.5', 'a2000203']]) {
      rz.text(`e asm.cpu=${model}`);
      const plain = rz.text('pa add 1 2 3').trim();
      if (code) assert.equal(plain, code);
      assert.equal(rz.text(`pa add 1 2 3 ${'7 '.repeat(200)}`).trim(), plain);
      assert.equal(rz.text(`pa add 1 2 3 ${'7'.repeat(200)}`).trim(), plain);
    }
    // the last numbers of an operation of 5.1 have no meaning, they were looked up behind the table.
    assert.match(rz.text('e asm.cpu=5.1; pi 1'), /invalid/);
    // the state of these two belongs to the assembler, and lm32 has no analysis that takes the place of theirs.
    rz.raw('/code', Buffer.from('0b2a0000ea000000', 'hex'), '6502', 8, '0');
    rz.text('aezi; e asm.arch=lm32; ao; e asm.arch=hexagon; ao; e asm.arch=lm32; ao; pd 2');
    assert.match(rz.text('e asm.arch=6502; ao'), /opcode: anc #0x2a/);
    assert.match(rz.log('y 3000000000'), /Size exceeds max size \(52428800\)/);
    assert.notEqual(rz.run('y 3000000000').status, 0);
    // two lists that went on after a stop. each of these jumps is a place where the cycles can end.
    rz.raw('/jumps', Buffer.alloc(4096, 0x74), 'x86', 64, '0');
    for (const [command, count] of [['pxW 4096', 2], ['aoc 1', 2000]]) {
      let times = 0;
      rz.stop(() => ++times > count);
      const lines = rz.text(command).split('\n').length;
      rz.stop();
      assert.ok(times > count && times < count + 100 && lines < 200, `${command} asked ${times} times, ${lines} lines`);
    }
    // every frame on this stack is one to throw away, so the return goes on for the whole file.
    rz.raw('/frames', Buffer.concat([Buffer.from('4e734e71', 'hex'), Buffer.alloc((1 << 20) - 4, 0x10)]), 'm68k', 32, '0', 1);
    rz.text('e asm.cpu=68040; aezi; ar sr=0x2000; ar a7=0x10');
    let steps = 0;
    rz.stop(() => ++steps >= 5);
    const halfway = rz.log('aezs 1');
    rz.stop();
    assert.match(halfway, /interrupted inside of the instruction at 0x0+\n/);
    assert.ok(steps < 100, `asked ${steps} times`);
    assert.equal(Number(rz.text('ar pc').match(/0x[0-9a-f]+/)[0]), 0, 'the next step goes on with it');
    // a name is no format, and its call is listed under this name.
    rz.open('/tiny', readFileSync(sample), 1);
    rz.text('aaa');
    const [call] = JSON.parse(rz.text('pifcj @ main'));
    rz.text(`afn %s%s @ ${call.addr}`);
    assert.equal(JSON.parse(rz.text('pifcj @ main'))[0].dest, '%s%s');
    // lists, iterators and searches that went on after a stop.
    rz.raw('/nops', Buffer.alloc(8192, 0x90), 'x86', 64, '0');
    rz.text('aezi');
    for (const command of ['ao 8000', 'aos 8000', 'aoe 8000', 'ad 8000 2', 'aea 8000', '/aI', `/+ ${'/'.repeat(255)}`, `echo x @@= ${'1 '.repeat(500)}`]) {
      let times = 0;
      rz.stop(() => ++times >= 5);
      rz.run(command);
      rz.stop();
      assert.ok(times >= 5 && times < 100, `${command.slice(0, 20)} asked ${times} times`);
    }
    for (const [command, said] of [['aea 0x7fffffff', /Size exceeds max size/], ['ad 1 2000', /Depth can be 1024 at most/], ['wfx 0 0x7fffffff', /cannot copy more than 0x10000000 bytes/]]) {
      assert.match(rz.log(command), said, command);
    }
    // more instructions back than there are end at the first one.
    assert.deepEqual(JSON.parse(rz.text('/oj -2147483649 @ 0x100')), [0]);
    assert.equal(Number(rz.text('/O 2147483649 @ 0x100')), 0);
    // the number of a line was read again in each comparison, minutes for 40000 lines that nothing could end.
    rz.text('Cd 1 5000');
    const [up, down] = ['', '!'].map((order) => rz.text(`Cdl ~$${order}`).trim().split('\n').map((line) => Number(line.split(' ')[0])));
    assert.deepEqual(up, up.map((_, i) => i));
    assert.deepEqual(down, up.toReversed());
    let read = 0;
    rz.stop(() => ++read > 100);
    const unsorted = rz.log('Cdl ~$');
    rz.stop();
    assert.match(unsorted, /The lines are not sorted: interrupted/);
    // each flag moves once, also into the range of those that move.
    rz.text('f one @ 0x10; f two @ 0x20; fR 0 0x10 0xffff');
    for (const [name, address] of [['one', 0x20], ['two', 0x30]]) assert.equal(Number(rz.text(`%v ${name}`)), address, name);
    // an expression that ends the machine or closes the file it runs in.
    rz.text('aei');
    for (const command of ['aei', 'aei-', 'oc /tiny']) assert.match(rz.log(`ae "#!${command}"`), /ESIL runs this command/, command);
    assert.match(rz.text('ae 1,2,+'), /0x3/);
    // ten words are the most of a filter, and it goes on after a pipe.
    assert.equal(rz.text('echo zz~a,b,c,d,e,f,g,h,i,j').trim(), '');
    assert.equal(rz.text('ae "#!px 16~offset;echo x|H;px 16~offset"').match(/offset/g).length, 2);
    assert.equal(rz.run('b 1; psp 9').status, 2);
    // the pattern has 62 letters in groups of three.
    assert.equal(rz.text('ppd 300000').trim().length, 2 * 62 ** 3);
    assert.match(rz.log('ppd 300000'), /ends after 238328 bytes/);
    rz.text('e bin.strings=false');
    rz.run('ooc @@r');
    assert.equal(rz.text('echo still here').trim(), 'still here');
    // what is behind the cursor is not completed.
    for (const [text, cursor, start, name] of [['e asm.arch=x', 10, 2, 'asm.arch'], ['pd @a:arm:32', 9, 6, 'arm']]) {
      const { start: from, end, options } = rz.complete(text, cursor);
      assert.deepEqual([from, end, options.includes(name)], [start, cursor, true], text);
    }
    // a listing that emulates itself ends when it is told to.
    rz.open('/tiny', readFileSync(sample), 1);
    rz.text('aa');
    let times = 0;
    rz.stop(() => ++times > 200);
    rz.text('e cmd.esil.step="pdeq;#"; aeip; aes');
    rz.stop();
    assert.ok(times < 5000, `asked ${times} times`);
    rz.text('e cmd.esil.step=');
    assert.match(rz.text('echo still here'), /still here/);
  },
  'python-constants'(rz) {
    rz.open('/shared.pyc', sharedPython);
    const functions = () => rz.text('is~FUNC').trim().split('\n').map((line) => line.trim().split(/ +/)).map((row) => [row[1], row.at(-1)]);
    assert.deepEqual(functions().map(([, name]) => name.replace('<module>', 'module')), ['module', 'module.scale', 'module.again', 'module.outer', 'module.outer.inner', 'module.last']);
    // the operands python itself gives.
    const operands = (index) => rz.text(`pi 12 @ ${functions()[index][0]}`).split('\n').filter((line) => /^LOAD_(CONST|DEREF)/.test(line)).map((line) => line.split(/ +/)[1]);
    assert.deepEqual(operands(1).slice(0, 3), ['1.5', 'Ellipsis', '0x123456789abcdef0123']);
    assert.deepEqual(operands(2), operands(1));
    assert.deepEqual(operands(4), ['a', 'b', '(one,two)', '0+2.5j']);
    assert.deepEqual(operands(5).slice(0, 3), ['(one,two)', '0+2.5j', "'\u00e9'"]);
    assert.doesNotMatch(rz.log('o /shared.pyc'), /not implemented|Undefined type/);
    // python 2.7: the name of a function that calls itself is a reference to the text among its names.
    const old = (names, name, constants) => [0x63, ...Array(16).fill(0), 0x73, ...word(1), 0x53, ...constants, ...names, ...times(3, () => [0x28, ...word(0)]), 0x73, ...word(1), 0x61, ...name, ...word(1), 0x73, ...word(0)];
    const text = (value) => [0x74, ...word(value.length), ...Buffer.from(value)];
    rz.open('/old.pyc', Uint8Array.from([3, 0xf3, 13, 10, ...word(0), ...old([0x28, ...word(0)], text('main'), [0x28, ...word(1), ...old([0x28, ...word(1), ...text('fact')], [0x52, ...word(0)], [0x28, ...word(0)])])]));
    assert.deepEqual(functions().map(([, name]) => name), ['main', 'main.fact']);
    // functions that name the one before twice: each is listed once.
    rz.open('/doubled.pyc', linkedPython([[], ...times(40, (i) => [[i, i]])]));
    assert.equal(functions().length, 42);
    // thousands behind each other are refused like nested ones.
    rz.open('/linked.pyc', linkedPython([[], ...times(5000, (i) => [[i]])]));
    assert.match(rz.log('o /linked.pyc'), /nested too deeply/);
    // a tuple of a list that ends early is named again.
    const nothing = [0x29, 0];
    rz.open('/freed.pyc', Uint8Array.from([0x55, 13, 13, 10, ...Array(12).fill(0), 0x63, ...Array(24).fill(0), 0x29, 2, 0xa9, 2, 0x4e, 0x4e, 0x3f, 0x72, ...word(0),
      ...times(4, () => nothing), 0x7a, 1, 0x61, 0x7a, 1, 0x66, ...word(1), 0x73, ...word(0)]));
    assert.equal(functions().length, 1);
  },
  'analysis-stops'(rz) {
    const look = () => JSON.parse(rz.text('aflj')).map((fn) => [fn.offset, fn.realsz, fn.nbbs]);
    const stopped = (command, count) => {
      let asked = 0;
      rz.stop(() => ++asked === count);
      rz.run(command);
      rz.stop();
      return asked;
    };
    // without symbols the first function is asked for by its address alone.
    for (const name of [join(dirname(sample), 'stripped'), sample]) {
      rz = rz.next();
      rz.open('/program', readFileSync(name));
      const questions = stopped('aa');
      const functions = look();
      assert.ok(questions > 20 && functions.length > 5);
      for (let count = 1; count < questions; count += Math.ceil(questions / 40)) {
        rz = rz.next();
        rz.open('/program', readFileSync(name));
        stopped('aa', count);
        if (count % 2) rz.restore('/program');
        rz.text('aa');
        assert.deepEqual(look(), functions, `${name} stopped at ${count}`);
      }
    }
    // a stopped emulation gives back the registers that it kept for each block on the way.
    const kept = rz.text('ara').split('\n').length;
    const steps = stopped('aaef');
    assert.ok(steps > 40);
    for (let count = 1; count < steps; count += Math.ceil(steps / 40)) {
      stopped('aaef', count);
      assert.equal(rz.text('ara').split('\n').length, kept, 'emulation stopped at ' + count);
    }
    // a function that calls itself leaves the whole depth to the others it calls.
    const chain = Buffer.alloc(0x100, 0x90);
    chain.set([0x55, 0xe8, 0xfa, 0xff, 0xff, 0xff, 0xe8, 0x05, 0, 0, 0, 0x5d, 0xc3]);
    for (let at = 0x10; at < 0xa0; at += 0x10) chain.set([0xe8, 0x0b, 0, 0, 0, 0xc3], at);
    chain[0xa0] = 0xc3;
    const chained = () => {
      rz = rz.next();
      rz.raw('/chain', chain, 'x86', 64, '0x1000');
    };
    chained();
    const asked = stopped('af @ 0x1000');
    const whole = look();
    assert.equal(whole.length, 11);
    for (let count = 1; count < asked; count++) {
      chained();
      stopped('af @ 0x1000', count);
      rz.text('af @ 0x1000');
      assert.deepEqual(look(), whole, 'a chain of calls stopped at ' + count);
    }
  },
  'search-answers'(rz) {
    const json = (command) => JSON.parse(rz.text(command));
    rz.raw('/twice', Buffer.from('0102030405060708'.repeat(4) + '90'.repeat(8), 'hex'), 'x86', 64, '0');
    assert.deepEqual(json('/pj 8')[0], { bytes: '0102030405060708', addresses: [0, 8, 16, 24] });
    assert.match(rz.text('/p 8'), /^0102030405060708 4\n  0x00000000\n  0x00000008\n/);
    assert.equal(rz.text('/pq 8').split('\n')[1], '0x00000008');
    assert.match(rz.text('/pt 8'), /0x0*8 +0102030405060708 +4/);
    assert.equal(rz.text('/mb'), '');
    assert.equal(json('/+j \\x01\\x02').length, 4);
    for (const [listed, plain] of [['/amj nop', '/am nop'], ['/atj nop', '/at nop'], ['/afj cpu', '/af cpu']]) {
      const lines = rz.text(plain).trim().split('\n');
      assert.ok(lines.length > 2, plain);
      assert.deepEqual(json(listed).map((hit) => hit.addr), lines.map((line) => Number(line.split(' ')[0])), listed);
    }
    assert.ok(json('/alj').includes('mov'));
    assert.match(rz.text('/al'), /^mov\b/m);
    rz.text('fs one; fss+ two');
    assert.deepEqual(json('fsslj').map((row) => row.name), ['one', 'two']);
    rz.text('fs *');
    assert.equal(rz.text('fsl~?*'), rz.text('fsl~?'));
    rz.text('fs- one');
    // the hits of the searches have a space of their own.
    assert.deepEqual(json('fslj').map((row) => row.name), ['search', 'two']);
    assert.match(rz.run('fs- one').error, /Cannot find flag space 'one'/);
    rz.text('fz zone @ 0x10');
    assert.match(rz.text('fzl'), /^0x00000010 /);
    rz.open('/tiny', readFileSync(sample));
    rz.text('aa; f. here @ main');
    assert.deepEqual(json('f.l*j').map((row) => Object.keys(row)), [['main']]);
    assert.notEqual(rz.text('/g main main+1').length, 0);
    const files = rz.text('oblj');
    assert.match(rz.text('/mb'), /^0x00000000  elf64\n/);
    assert.equal(rz.text('oblj'), files);
    rz.raw('/module', Buffer.from('ffffffffffffffff0061736d01000000', 'hex'), 'x86', 64, '0');
    assert.equal(rz.text('/mb'), '0x00000008  wasm\nsize 8\n');
  },
  'pdb-load-status'(rz) {
    rz.open('/tiny', readFileSync(sample));
    rz.fs.writeFile('/small.pdb', database(4));
    assert.doesNotMatch(rz.text('ts'), /^Point$/m);
    rz.text('idp /small.pdb');
    assert.match(rz.text('ts'), /^Point$/m);
  },
  'signed-remainder'(rz) {
    const all = (1n << 64n) - 1n;
    calculates(rz, ['riscv', 64], [[7, 2, 1n], [7, -2, 1n], [-7, 2, all], [-7, -2, all]].map(([x, y, a0]) => ['3365b502', { a0: BigInt(x) & all, a1: BigInt(y) & all }, { a0 }]));
  },
  'results-mips'(rz) {
    const high = '0xffffffff80000000';
    calculates(rz, ['mips', 32, 1], [
      ['0085102a', { a0: 1, a1: 2 }, { v0: 1 }], ['0085102a', { a0: 2, a1: 1 }, { v0: 0 }],
      ['00a41004', { a0: 1, a1: 33 }, { v0: 2 }], ['00a41006', { a0: 4, a1: 33 }, { v0: 2 }], ['00a41007', { a0: '0x80000000', a1: 33 }, { v0: '0xc0000000' }],
      ['0085001a', { a0: 7, a1: '0xfffffffe' }, { lo: '0xfffffffd', hi: 1 }], ['0085001a', { a0: '0xfffffff9', a1: 2 }, { lo: '0xfffffffd', hi: '0xffffffff' }], ['0085001a', { a0: 7 }],
      ['00851020', { a0: 3, a1: 4 }, { v0: 7 }], ['00851020', { a0: '0x7fffffff', a1: 1 }], ['00851022', { a0: '0x80000000', a1: 1 }],
      ['04910010', { a0: '0xffffffff' }, { ra: '0x1008', pc: '0x1004' }], ['00850034', { a0: 1, a1: 1 }], ['00850034', { a0: 1, a1: 2 }, { pc: '0x1004' }], ['0000000c', {}],
      ['7c820fc0', { a0: 1 }], ['74000001', {}],
      ['0413c02c', {}, { ra: '0x1008', pc: '0xffff10b4' }, 2], ['46201006', {}],
    ]);
    // a program of mips makes its global pointer read-only for the analysis, code writes it all the same.
    rz.raw('/pointer', Buffer.from('279c0008279c0008'.padEnd(512, '0'), 'hex'), 'mips', 32, '0x1000', 1);
    rz.text('e analysis.roregs=zero,gp; e io.cache=true; ar gp=5; ar zero=5; aezi @ 0x1000; aezsej 2');
    assert.deepEqual(rz.text('ar gp; ar zero').match(/0x\w+/g).map(Number), [21, 0]);
    calculates(rz, ['mips', 64, 1], [
      ['00851021', { a0: '0x7fffffff', a1: 1 }, { v0: high }], ['3c028000', {}, { v0: high }], ['00041000', { a0: '0x180000000' }, { v0: high }],
      ['00850018', { a0: '0x7fffffff', a1: 4 }, { hi: 1, lo: '0xfffffffffffffffc' }], ['0085102d', { a0: '0x7fffffff', a1: 1 }, { v0: '0x80000000' }],
    ]);
    // jr is a jalr there that links nothing.
    calculates(rz, ['mips', 32, 1, 'mips32r6'], [['03e00009', { ra: '0x1080' }, { ra: '0x1080' }], ['0100f809', { t0: '0x1080' }, { ra: '0x1008' }],
      ['f80fe0b9', { t7: '0x4000' }, { ra: '0x1004', pc: '0x20b9' }], ['d80fe0b9', { t7: '0x4000' }, { pc: '0x20b9' }]]);
    calculates(rz, ['mips', 32, 1, 'mips32r6'], [['7c851260', { a0: '0x11223344', a1: '0x55667788' }, { v0: '0x66778811' }], ['e8000004', {}, { ra: '0x1004', pc: '0x1014' }], ['20040010', { a0: 1 }, { ra: '0x1004', pc: '0x1004' }],
      // the code that jr had before release 6.
      ['00800009', { a0: '0x2000' }, { pc: '0x2000' }, 2], ['00800008', { a0: '0x2000' }]]);
    // relative to the instruction, from the manual: the emulator has none of them.
    calculates(rz, ['mips', 64, 1, 'mips64r6'], [
      ['75018a64', {}, { at: '0xffffffff8a640000' }], ['0546c112', { t2: 1 }, { t2: '0xffffc11200000001' }], ['ed1f1234', {}, { t0: '0x12340000' }], ['ed1e8000', {}, { t0: '0xffffffff80001000' }],
      ['ed000001', {}, { t0: '0x1004' }], ['ed08000180000000', {}, { t0: high }], ['ed10000180000000', {}, { t0: '0x80000000' }], ['ed180001000000008000000000000001', {}, { t0: '0x8000000000000001' }], ['74103089', {}],
    ]);
  },
  'results-x86'(rz) {
    calculates(rz, ['x86', 64], [
      ['67488d042500000080', {}, { rax: 0x80000000 }],
      ['d0c8', { rax: 1 }, { rax: 128, cf: 1, of: 1 }], ['d0c8', { rax: 3, cf: 1 }, { rax: 129, cf: 1, of: 1 }], ['d0c8', { rax: 128, cf: 1 }, { rax: 64, cf: 0, of: 1 }],
      ['d3e0', { rax: 1, cf: 1, of: 1 }, { rax: 1, cf: 1, of: 1 }], ['d3c8', { rax: 1, cf: 1, of: 1 }, { rax: 1, cf: 1, of: 1 }], ['d3f8', { rax: 1, of: 1 }, { rax: 1, of: 1 }],
      ['d9c1', { st0: 2, st1: 1 }, { st0: 1, st1: 2 }], ['d8f1', { st1: 1 }, { st0: 0 }], ['d8c1', { st1: 1, cwd: '0x37f' }, { st0: 1 }], ['d8c1', { st1: 1, cwd: '0x27f' }],
      ['d815000000000000c07f', {}, { swd: '0x4500' }], ['dbe2', { swd: '0x5583' }, { swd: '0x5500' }], ['df250000000012', {}, { st0: '0x4002c000000000000000', swd: '0x3800' }], ['dfe0', {}],
      ['d81500000000000080bf', {}, { swd: 0 }], ['df25000000001200000000000000000001', {}, { st0: '0x4002c000000000000000' }],
      ['dbf1', { of: 1, sf: 1, af: 1 }, { zf: 1, of: 0, sf: 0, af: 0 }], ['67488d4001', { rax: '0xffffffff' }, { rax: 0 }],
      ['664183c001', { r8: '0x1ffff' }, { r8: '0x10000' }], ['41fec0', { r8: '0x1ff' }, { r8: '0x100' }], ['488b0501000000', { rax: 5 }, { rax: 0 }], ['498b02', { r10: '0x1000' }, { rax: '0x28b49' }],
      ['d9e9', { cwd: '0x37f' }, { st0: '0x4000d49a784bcd1b8afe' }], ['d9eb', { cwd: '0x37f' }, { st0: '0x4000c90fdaa22168c235' }], ['d9eb', { cwd: '0xf7f' }, { st0: '0x4000c90fdaa22168c234' }], ['d9ec', { cwd: '0x37f' }, { st0: '0x3ffd9a209a84fbcff799' }],
      ['d92dfaffffff', {}, { cwd: '0x0d59' }], ['648b00', {}], ['64488d4001', {}, { rax: 1 }],
      ['f20f10db', {}], ['f20fc2db02', {}], ['f2440f58c1', {}], ['f20f58c1', { xmm0: '0x3ff0000000000000', xmm1: '0x3ff0000000000000' }, { xmm0: '0x4000000000000000' }], ['0fa2', {}],
      ['f7d8', { rax: 0 }, { zf: 1, pf: 1, cf: 0 }], ['f7d8', { rax: 1 }, { rax: '0xffffffff', sf: 1, af: 1, cf: 1, zf: 0 }], ['f6d8', { rax: 128 }, { rax: 128, of: 1, cf: 1 }],
      ['83c8ff', { rax: 0 }, { rax: '0xffffffff', sf: 1 }], ['83d0ff', { rax: 1, cf: 1 }, { rax: 1, cf: 1 }], ['83d8ff', { rax: 1 }, { rax: 2, cf: 1 }], ['4883e0f0', { rax: '0x1ff' }, { rax: '0x1f0' }],
      ['0f44c1', { rax: '0x100000005', rcx: 7 }, { rax: 5 }], ['0f92c3', { rbx: '0x1ff', cf: 1 }, { rbx: '0x101' }], ['0f9fc4', { rax: '0xff00', sf: 1 }, { rax: 0 }], ['8ed8', {}], ['ff18', { rax: '0x2000' }], ['0f20d8', {}],
      ['cd80', {}], ['f4', {}], ['ec', {}], ['e620', {}], ['dbe3', { swd: 5 }, { cwd: '0x37f', swd: 0 }],
      // where a branch may land, a pause, fences and hints change nothing.
      ...['f30f1efa', 'f390', '0faee8', '0faef0', '0f1808'].map((code) => [code + 'b002', { rax: '0x3000' }, { rax: '0x3002' }, 2]),
      // the count follows the size of the number, a quotient that is too large and a selector of 16 bits.
      ['48d2f8', { rax: 128, rcx: 32 }, { rax: 128 }], ['def1', { st0: 2, st1: 1, cwd: '0x37f' }, { st0: '0x40008000000000000000' }],
      ['66f7f9', { rax: '0x8000', rcx: 1 }], ['66f7f9', { rax: 7, rcx: 2 }, { rax: 3, rdx: 1 }], ['9c58', { rsp: '0x1100', sf: 1 }, { rax: '0x82' }, 2], ['8c1e488b06', { rsi: '0x1000', ds: '0x2b' }, { rax: '0x68b48002b' }, 2],
    ]);
    // an address of an index and a constant has no base.
    rz.raw('/base', Buffer.from('674b830c2d0000020000', 'hex'), 'x86', 64, '0x1000');
    assert.equal(rz.text('pi 1').trim(), 'or qword [r13d*1+0x20000], 0x00');
    calculates(rz, ['x86', 32], [['d8c1', { st1: 1, cwd: '0x37f' }, { st0: 1 }], ['66e900e0', {}, { pc: '0xf004' }],
      // a bit behind an address of 16 bits is looked for in the same 64 kb.
      ['670fa307', { ebx: '0x8000', eax: '0x48000' }, { cf: 1 }]]);
    calculates(rz, ['x86', 16], [['d8c1', {}]]);
    // both numbers are not a number.
    rz.raw('/step', Buffer.from('d90502000000d8c00000c07f'.padEnd(512, '0'), 'hex'), 'x86', 64, '0x1000');
    rz.text('aezi @ 0x1000; aezsej 1');
    assert.notEqual(rz.run('aezsej 1').status, 0);
    // the parts of a model that can stop are the last ones.
    assert.equal(rz.text('aoi 1 @ 0x1006').trim().split('\n').length, 1);
  },
  'results-ppc'(rz) {
    calculates(rz, ['ppc', 32, 1], [
      ['7c0006ac38600005', {}, { r3: 5 }, 2],
      ['7c832830', { r4: 1, r5: 64 }, { r3: 1 }], ['7c832830', { r4: 1, r5: 32 }, { r3: 0 }], ['7c832c30', { r4: 8, r5: 65 }, { r3: 4 }],
      ['7c832e30', { r4: '0x80000000', r5: 63 }, { r3: '0xffffffff', ca: 1 }], ['7c642810', { r4: 0, r5: 7 }, { r3: 7, ca: 1 }],
      ['7c642bd6', { r4: 7, r5: 0 }], ['7c642bd6', { r4: 7, r5: 2 }, { r3: 3 }], ['7fe00008', {}], ['7c842808', { r4: 1, r5: 1 }], ['7c842808', { r4: 1, r5: 2 }, { pc: '0x1004' }], ['44000002', {}],
      ['4e800021', { lr: '0x2000' }, { pc: '0x2000', lr: '0x1004' }], ['7c302026', { cr6: 5 }, { r1: '0x50' }], ['7dd02120', { r14: '0x50' }, { cr6: 5 }],
      ['7c37f026', {}], ['8c800000', {}], ['4e000420', { ctr: '0x2000' }], ['e8830000', { r3: '0x2000' }],
      ['42c4a00e', {}, { pc: '0xffffa00c' }], ['7c830035', { r4: 1 }, { r3: 31, cr0: 4 }], ['54a2d97e', { r5: '0x2e' }, { r2: 1 }], ['54af027f', { r5: '0x77bb83ad' }, { r15: '0x3b83ad' }],
      // the block of a cache, the number of the processor and a register that only some have.
      ['7c027fec', { r2: '0x1080' }], ['7f3f42a6', {}], ['7f50e2a6', {}],
      // a sync of a kind that came later.
      ['7c2004ac', {}, { pc: '0x1004' }], ['7c6004ac', {}], ['7c0104ac', {}],
    ]);
    calculates(rz, ['ppc', 64, 1], [['7eb24aa6', {}], ['7c6d03a6', { r3: 1 }], ['7c7d03a6', { r3: 1 }], ['7df253a6', { r15: 1 }], ['7cd352a6', {}], ['7c702aa6', {}], ['7c7a2aa6', {}], ['7c62e2a6', {}], ['7c027fec', { r2: '0x1080' }], ['7a4f7c08', { r18: '0xfffffffffffffff9' }, { r15: '0xfffffffc8000' }], ['7c832836', { r4: 1, r5: 64 }, { r3: 0 }], ['7c832e34', { r4: '0x8000000000000000', r5: 64 }, { r3: '0xffffffffffffffff', ca: 1 }]]);
  },
  'results-msp430'(rz) {
    calculates(rz, ['msp430', 16], [
      ['1f83', { r15: 10 }, { r15: 9, sr: 1 }], ['3645', { r5: '0x1040' }, { r5: '0x1042' }], ['0f63', { r15: '0x7fff', sr: 1 }, { r15: '0x8000', sr: '0x104' }],
      ['0f63', { r15: 0, sr: 1 << 2 }, { r15: 0, sr: 2 }], ['8512', { r5: '0x3000', sp: '0x1080' }, { pc: '0x3000', sp: '0x107e' }], ['0640', {}, { r6: '0x1002' }],
      ['2445', { r5: '0x1041' }], ['4912', { sp: '0x1080' }],
    ]);
  },
  'results-6502'(rz) {
    calculates(rz, ['6502', 8], [
      ['6946', { a: '0x58', C: 1, D: 1 }, { a: 5, C: 1, Z: 0 }], ['6946', { a: '0x58', C: 1 }, { a: '0x9f', C: 0, V: 1 }],
      ['e902', { a: '0x32', D: 1 }, { a: '0x29', C: 1 }], ['e934', { a: '0x21', C: 1, D: 1 }, { a: '0x87', C: 0 }],
      ['6cff10', {}, { pc: '0x6c00' }], ['cb10', { a: '0x3f', x: '0x1f' }, { x: '0xf', C: 1 }],
      ['fb0010', { a: '0xff', C: 1 }, { a: 3 }], ['ffff0f', { a: '0x80', x: 1, C: 1 }, { a: '0x80' }],
      // the first processors keep the decimal mode.
      ['00', { sp: '0xff', D: 1 }, { D: 1, I: 1 }],
      ['02', {}], ['6b10', {}], ['bb0020', {}], ['9f0020', {}],
    ]);
  },
  'results-riscv'(rz) {
    calculates(rz, ['riscv', 64, 0, 'sifive-u74'], [
      ['2f35b600', { a1: 2, a2: '0x1081' }], ['2f35b600', { a1: 2, a2: '0x1080' }, { a0: 0 }], ['2f350610', { a2: '0x1084' }],
      ['2f35b618', { a2: '0x1080' }, { a0: 1 }], ['2f3506102f35b618', { a2: '0x1080' }, { a0: 0 }, 2], ['2f3506102f35b61803350600', { a1: 9, a2: '0x1080' }, { a0: 9 }, 3], ['2f35b61803350600', { a1: 9, a2: '0x1080' }, { a0: 0 }, 2],
      ['73000000', {}], ['73001000', {}], ['53f5c500', { fcsr: '0xa0', fa1: '0xffffffff3f800000', fa2: '0xffffffff3f800000' }],
      ['53f5c500', { fa1: '0xffffffff3f800000', fa2: '0xffffffff3f800000' }, { fa0: '0xffffffff40000000' }],
    ]);
    // a load into zero still reserves its address.
    calculates(rz, ['riscv', 64, 0, 'sifive-u74'], [['2f2006102f35b618', { a0: 5, a2: '0x1080' }, { a0: 0 }, 2]]);
    calculates(rz, ['riscv', 32, 0, 'sifive-e76'], [['2fa001102fa2b118', { gp: '0x1080', tp: 5 }, { tp: 0 }, 2]]);
    // c.lui of zero is no instruction, c.slli by 32 is none with 32 bits.
    calculates(rz, ['riscv', 64, 0, 'sifive-u74'], [['0164', {}], ['0564', {}, { s0: '0x1000' }]]);
    calculates(rz, ['riscv', 32, 0, 'sifive-e76'], [['0164', {}], ['0210', {}], ['0a05', { a0: 1 }, { a0: 4 }]]);
    rz.raw('/step', Buffer.from('13051500', 'hex'), 'riscv', 64, '0x1000');
    assert.doesNotMatch(rz.log('aezi @ 0x1000'), /compared/);
  },
  'register-width'(rz) {
    // adds r0, r0, r1 ; bx lr
    rz.raw('/code', [0x40, 0x18, 0x70, 0x47], 'arm', 16, '0x1000');
    rz.text('af @ 0x1000');
    assert.equal(rz.text('afvl @ 0x1000'), 'arg int32_t arg1 @ r0\narg int32_t arg2 @ r1\n');
  },
  'results-arm'(rz) {
    calculates(rz, ['arm', 32], [
      ['010000ef', {}], ['110920f2', { d0: 2, d1: 3 }, { d0: 6 }], ['25af07e2', { r7: 255 }, { r10: '0x94' }], ['e4032ee2', {}, { r0: '0x90000003' }],
      ['4110b0e1', { r1: '0x80000000' }, { r1: '0xffffffff', cf: 1 }], ['800011e0', { r0: '0x80000000', r1: '0xffffffff' }, { r0: 0, cf: 1, zf: 1 }],
      ['020011e7', { r1: '0x1004', r2: 4 }, { r0: '0xe7110002' }], ['0f0011e7', { r1: '0x1004' }],
      ['010030e1', { r0: 1, r1: 1 }, { zf: 1 }], ['120081e6', { r1: '0x11112222', r2: '0x33334444' }, { r0: '0x33332222' }],
      ['109817f3', {}, { d9: '0xffffffffffffffff' }], ['1f7d86f3', {}, { d7: '0xefffff00efffff' }], ['7c4a84f3', {}, { d4: '0x33ff33ff33ff33ff', d5: '0x33ff33ff33ff33ff' }],
      ['8101b2f3', { d0: '0x0706050403020100', d1: '0x0f0e0d0c0b0a0908' }, { d0: '0x0b030a0209010800', d1: '0x0f070e060d050c04' }], ['0100b2f3', { d0: 1, d1: 2 }, { d0: 2, d1: 1 }],
      // vectors count denormals as zero, single numbers keep them and pass a signaling nan on first.
      ['020d01f2', { d1: '0x3f8000003f800000', d2: '0x140000000' }, { d0: '0x3f80000040400000' }], ['020b31ee', { d1: '0x7ff8000000000001', d2: '0x7ff0000000000002' }, { d0: '0x7ff8000000000002' }],
      ['600ab4ee', { d0: '0x3f8000007fc00000' }, { fpscr: '0x30000000' }], ['c00abdee', { d0: '0x4f800000' }, { d0: '0x7fffffff' }], ['8f0ca1f4', { r1: '0x1000' }, { d0: '0xf4a10c8ff4a10c8f' }],
      // another rounding, and an address that is not aligned.
      ['020b31ee', { fpscr: '0x400000' }], ['000b91ed', { r1: '0x1002' }],
      // the load replaces the index of the base. the base as target and pc as target of a constant are unpredictable.
      ['a5555ce6', { r12: '0x1080', r5: '0x800' }, { r12: '0x107f', r5: 0 }], ['2c4294e4', { r4: '0x1000' }], ['1afd0ce3', {}],
      // the same for bits that have to be zero and for the registers of another mode.
      ['15d21ee3', {}], ['8200f7e8', { r7: '0x1000' }],
      ['1f0f6fe1', {}],
      // rrx takes the carry of before, usat16 can leave no bits.
      ['610010e1', { r0: '0x80000000', cf: 1 }, { nf: 1, zf: 0, cf: 0 }], ['610030e1', { r0: '0x80000000', cf: 1 }, { nf: 0, zf: 1, cf: 0 }], ['310fe0e6', { r1: '0x50005' }, { r0: 0, qf: 1 }],
      // an exclusive store only stores behind a load of the same address.
      ['030c49e1', {}],
      ['932f81e1', { r1: '0x1080' }, { r2: 1 }], ['9f0f91e1932f81e1', { r1: '0x1080' }, { r2: 0 }, 2], ['9f0f91e1', { r1: '0x1082' }],
      // pc has no place in them, two registers start at an even one.
      ['968f8fe1', { r6: 1 }], ['9f0f81e1', { r1: '0x1080' }], ['9ffce1e1', { r1: '0x1080' }], ['930ea8e1', { r8: '0x1080' }],
    ]);
    calculates(rz, ['arm', 16], [['53f06230', { cf: 1 }, { r0: '0x62626262', cf: 1 }], ['d2e9d526', { r2: '0xcb0' }, { r2: 0, r6: 0 }], ['54eb4093', {}], ['fdbf', {}], ['97faa4f2', {}], ['0ff10400', {}], ['0ff20400', {}, { r0: '0x1008' }],
      // the long form sets flags in the block of an it as well. a branch with a condition and one before the end have no place there.
      ['08bf10eb0000', { r0: '0x80000000', zf: 1 }, { r0: 0, cf: 1, vf: 1 }, 2], ['08bf10bd', { sp: '0x1080', zf: 1 }, { sp: '0x1088' }, 2], ['04bf10bd0130', { sp: '0x1080', zf: 1 }, undefined, 2], ['08bf40d0', { zf: 1 }, undefined, 2]]);
    // the block of an it changes with its bytes.
    rz.raw('/it', Buffer.from('08bf00200020', 'hex'), 'arm', 16, '0x1000');
    assert.match(rz.text('e io.cache=true; pi 3; wx 9cbf @ 0x1000; pi 3'), /^it eq\nmoveq .*\nmovs .*\nitt ls\nmovls .*\nmovls /);
    // no address counts as the one of an exclusive load.
    rz.raw('/exclusive', Buffer.from('930fcbe1', 'hex'), 'arm', 32, '0x1000');
    rz.text('o malloc://16 0xfffffff0; ar r11=0xffffffff; aezi @ 0x1000; aezsej 1');
    assert.equal(BigInt(JSON.parse(rz.text('aezvj')).r0), 1n);
    calculates(rz, ['arm', 64], [
      ['bf3b03d5400080d2', {}, { x0: 2 }, 2], ['df3f03d5400080d2', {}, { x0: 2 }, 2],
      ['3f0002fa', { x1: 5, x2: 5, cf: 1 }, { zf: 1, cf: 1, nf: 0 }], ['e00300fa', {}, { x0: '0xffffffffffffffff', cf: 0 }],
      ['010000d4', {}], ['020000d4', {}], ['1a0943d3', { x8: 5 }, { x26: '0xa000000000000000' }], ['32d3cf8a', { x15: 16, x25: '0x7fffffffffffffff' }, { x18: '0x10000' }],
      ['e2395ab3', { x2: 1, x15: 3 }, { x2: '0xc000000001' }], ['e01f7cb3', { x0: '0xffff' }, { x0: '0xf00f' }], ['20101f53', { x1: 31 }, { x0: 62 }], ['6f3c7a29', { x3: '0x1080' }],
      ['237c0288', { x1: '0x1080' }, { x2: 1 }], ['207c5f88237c0288', { x1: '0x1080' }, { x2: 0 }, 2], ['207c5f88', { x1: '0x1081' }],
      ['c0033fd6', { x30: '0x2000' }, { pc: '0x2000', x30: '0x1004' }],
      // no emulator knows the ones that move their base.
      ['7f0b80d9', { x27: '0x1080' }], ['fc0bc0d9', { sp: '0x1080' }],
    ]);
  },
  'stop-reasons'(rz) {
    rz.raw('/step', Buffer.from('00851020', 'hex'), 'mips', 32, '0x1000', 1);
    rz.text('ar a0=0x7fffffff; ar a1=1; aezi @ 0x1000');
    assert.match(rz.log('aezs'), /ends with 'overflow'/);
    // the target of the jump is odd.
    rz.raw('/step', Buffer.from('0060000800000000', 'hex'), 'mips', 32, '0x1000', 1);
    rz.text('ar v1=0x1001; aezi @ 0x1000; aezs 2');
    assert.match(rz.log('aezs'), /address 0x00001001, it is not aligned/);
    // nobody compared the results of this processor. inc %o0
    rz.raw('/step', Buffer.from('90022001', 'hex'), 'sparc', 32, '0x1000', 1);
    assert.match(rz.log('aezi @ 0x1000'), /32-bit sparc instructions were not compared/);
    rz.raw('/step', Buffer.from('4883c001', 'hex'), 'x86', 64, '0x1000');
    assert.doesNotMatch(rz.log('aezi @ 0x1000'), /compared/);
    // a search is no failure when the last range has no call. pop rax; call rax
    rz.raw('/calls', Buffer.from('58ffd0', 'hex'), 'x86', 64, '0x1000');
    rz.text('o malloc://64 0x2000; e search.in=io.maps');
    assert.match(rz.text('/C/ call'), /0x00001000 +58 +pop rax\n +0x00001001 +ffd0 +call rax/);
    // the seek stays at 32-bit code while thumb code runs. adds r0, 8; adds r0, 7
    rz.raw('/step', Buffer.from('00bf08300730', 'hex'), 'arm', 32, '0x1000');
    rz.text('ahb 16 @ 0x1002; ar r0=0; aezi @ 0x1002');
    for (const [pc, r0] of [[0x1004, 8], [0x1006, 15]]) {
      rz.text('s 0x1000; aezs');
      assert.deepEqual(['pc', 'r0'].map((name) => Number(rz.text('ar ' + name).split('=')[1])), [pc, r0]);
    }
  },
  'decoder-only'(rz) {
    // the bytes are a loop in x86, which every session starts with.
    const said = (arch) => `ERROR: core: ${arch} has only a decoder: there are no functions, references or emulation for it`;
    const own = ['zpu', 'jaguar-gpu'].filter((arch) => manifest.plugins.some(({ name }) => name === arch));
    for (const [arch, bits] of [...own.map((arch) => [arch, 32]), ['lanai', 32], ['lm32', 32], ['lh5801', 8], ['dcpu16', 16]]) {
      rz.raw('/code', Buffer.from('0b805180048110048882' + '0b0c040000000000'.repeat(4), 'hex'), 'x86', 32, '0');
      rz.text(`e asm.arch=${arch}; e asm.bits=${bits}`);
      assert.notEqual(rz.text('pi 4 @ 0; pd 4 @ 0'), '', arch);
      const ops = JSON.parse(rz.text('pdj 4 @ 0')), more = JSON.parse(rz.text('aoj 1 @ 0'));
      for (const op of [...ops, ...more].filter(({ opcode }) => opcode !== 'invalid')) {
        assert.equal(op.type, 'null', arch);
        assert.ok(!op.esil && !op.rzil && op.jump === undefined, `${arch} ${JSON.stringify(op)}`);
        if (op.bytes) assert.equal(op.size, op.bytes.length / 2, arch);
      }
      for (const command of ['af', 'afr', 'aa', 'aaa', 'aezi', 'aei']) {
        assert.equal(rz.log(command).trim(), said(arch), command);
        assert.notEqual(rz.run(command).status, 0, command);
      }
      assert.deepEqual(JSON.parse(rz.text('aflj')), [], arch);
      // the next processor has its analysis again.
      rz.text('e asm.arch=x86; e asm.bits=32; e io.cache=true; wx 31c0c3 @ 0; af @ 0');
      assert.equal(JSON.parse(rz.text('aflj')).length, 1, arch);
      assert.equal(JSON.parse(rz.text('pdj 1 @ 0'))[0].type, 'xor');
      rz = rz.next();
    }
  },
  'delay-slots'(rz) {
    // a branch, one of the likely kind that is not taken, and one without a slot. the instruction behind it sets v0.
    for (const [code, a0, steps, pc, v0, cpu] of [['10000003', 0, 1, 0x1004, 0], ['10000003', 0, 2, 0x1010, 5], ['10000000', 0, 2, 0x1004, 5], ['50800003', 1, 1, 0x1008, 0], ['50800003', 0, 2, 0x1010, 5], ['d8800003', 0, 1, 0x1010, 0, 'mips32r6'], ['c8000003', 0, 1, 0x1010, 0, 'mips32r6']]) {
      rz.raw('/step', Buffer.from(code + '24020005' + '00'.repeat(24), 'hex'), 'mips', 32, '0x1000', 1);
      if (cpu) rz.text('e asm.cpu=' + cpu);
      rz.text(`ar a0=${a0}; aezi @ 0x1000; aezs ${steps}`);
      assert.deepEqual(['pc', 'v0'].map((name) => Number(rz.text(`ar ${name}`).split('=')[1])), [pc, v0], code + ' ' + steps);
    }
  },
  'search-windows'(rz) {
    // a header can claim a terabyte that is not there.
    rz.raw('/small', new Uint8Array(64), 'x86', 64, '0');
    rz.text('om 3 0 0x10000000000 0 rx claimed');
    rz.text('e search.in=io.maps');
    for (const command of ['/x 90', '/z aaaa', '/v4 1']) rz.run(command);
    assert.ok(rz.heap() < 512 << 20, 'the search took ' + rz.heap());
    // hits on both sides of the windows that are made at once, and in the next map.
    const size = 0x4000 * 0x1000 + 0x2000, large = new Uint8Array(size);
    const places = [0, 0xffe, 0x3fffffe, 0x4000001, size - 3];
    for (const place of places) large.set([1, 2, 3], place);
    rz.raw('/large', large, 'x86', 64, '0');
    rz.text('e search.in=io.maps');
    assert.deepEqual(JSON.parse(rz.text('/xj 010203')).map((hit) => hit.address ?? hit.offset), places);
  },
  'basefind-speed'(rz) {
    // strings at 0x800 and a table of pointers to them, linked for 0x08004000.
    const image = Buffer.alloc(0x10000), offsets = [];
    for (let i = 0, at = 0x800; i < 200; ++i) {
      offsets.push(at);
      at += image.write(`message ${i} of the boot loader`, at) + 1;
    }
    offsets.forEach((at, i) => image.writeUInt32LE(0x08004000 + at, 0x100 + 4 * i));
    for (let at = 0x4000; at < image.length; at += 4) image.writeUInt32LE(0xf1000000 + at, at);
    rz.raw('/firmware', image, 'arm', 32, '0');
    const until = Date.now() + 10000;
    let late = false;
    rz.stop(() => late ||= Date.now() > until);
    const found = rz.text('Bj');
    rz.stop(undefined);
    assert.ok(!late, 'the preset range takes more than 10 seconds');
    const [best, ...others] = JSON.parse(found);
    assert.deepEqual(best, { score: 200, candidate: 0x08004000 });
    assert.ok(others.length && others.every(({ score }) => score < 200));
    // the search as it was, for a short range.
    const slow = (start, end, step) => {
      const rows = [];
      for (let base = start; base < end; base += step) {
        const score = offsets.filter((at) => at + 0x08004000 - base >= 0 && offsets.includes(at + 0x08004000 - base)).length;
        if (score) rows.push({ score, candidate: base });
      }
      return rows.sort((a, b) => b.score - a.score || b.candidate - a.candidate);
    };
    rz.text('e basefind.search.start=0x08003ff0; e basefind.search.end=0x08004010; e basefind.alignment=1');
    assert.deepEqual(JSON.parse(rz.text('Bj')), slow(0x08003ff0, 0x08004010, 1));
  },
  'typed-commands'(rz) {
    const refused = (command, reason) => {
      const { status, error } = rz.run(command);
      assert.notEqual(status, 0, command);
      assert.match(error, reason, command);
    };
    rz.open('/program', readFileSync(sample), 1);
    rz.text('s main');
    refused('.', /Nothing to repeat/);
    assert.equal(rz.text('%if 1') + rz.text('%if 0'), 'true\nfalse\n');
    assert.equal(rz.text('%= 5; %vi $?+1') + rz.text('%= 7; % $?~hex'), '6\nhex     0x7\n');
    for (const [term, answer] of [['main', true], ['5-5', false], ['5==5', true], ['5==3', false], ['5!=3', true], ['5!=5', false], ['"5>3,2<=2"', true], ['"5>3,0"', false]]) assert.equal(rz.text('%if ' + term), answer + '\n', term);
    // commands with a default mode are in the lists under their own name too.
    const listedCommands = JSON.parse(rz.text('?*j'));
    for (const name of ['i', 'iS', 'ii', 'iz', 'dbl', 'B', '?+']) assert.equal(listedCommands[name]?.cmd, name);
    assert.match(rz.text('?*~sections'), /^\| iS \[/m);
    refused('ec nosuch red', /Nothing named 'nosuch' has a color/);
    refused('ec comment nosuch', /There is no color 'nosuch'/);
    rz.text('ec comment red');
    assert.match(rz.text('ecc~comment'), /rgb\((?!0, 0, 0)/);
    for (const [color, rgb] of [['rgb:00ff00', '0, 255, 0'], ['"#0000ff"', '0, 0, 255']]) {
      rz.text('ec comment ' + color);
      assert.ok(rz.text('ecc~comment').includes(`rgb(${rgb})`), color);
    }
    rz.text('ecd');
    refused('*0', /Nothing can be read at 0x0/);
    rz.text('& pi 1');
    rz.text('&&');
    assert.match(rz.text('pi 1 @ main |H'), /^push&nbsp;rbp/);
    assert.match(rz.text('pi 1 @ main'), /^push rbp/);
    for (const command of ['&&', '&=', '&b', '&-']) refused(command + ' 77', /There is no task 77/);
    rz.text('echo x > "last file"');
    assert.match(rz.text('ls~last'), /last file/);
    rz.text('e scr.color=3');
    assert.equal(rz.text('pi 1 @ main~?.').trim(), String(rz.text('pi 1 @ main').replace(/\x1b\[[\d;]*m/g, '').length));
    const scaled = rz.text('pi 4 @ main~<4');
    rz.text('e scr.color=0');
    assert.equal(scaled, rz.text('pi 4 @ main~<4'));
    rz.text('ar rax=main; k place=main+1');
    assert.equal(rz.text('%vi $$ @r:rax; %vi $$ @k:place'), rz.text('%vi main; %vi main+1'));
    for (const [place, reason] of [['@r:none', /no register 'none'/], ['@k:none', /no key 'none'/], ['@o:77', /no open file 77/], ['@@b @ 0', /No function contains/], ['@@. /none', /Cannot open '\/none'/]]) refused('pi 1 ' + place, reason);
    refused('(-none', /There is no macro 'none'/);
    refused('?* none', /There is no command 'none'\. \?\*~none/);
    for (const command of ['mv /none /other', 'sort /none', 'uniq /none', 'rm /none', 'ls /none']) refused(command, /\/none/);
    rz.text('mkdir /full/inner');
    refused('rm /full', /folder is not empty/);
    rz.text('echo a > lines; echo >> lines; echo a >> lines; echo b >> lines');
    assert.equal(rz.text('uniq lines'), 'a\n\nb\n');
    rz.fs.writeFile('/blank', '');
    assert.equal(rz.text('sort /blank') + rz.text('uniq /blank') + rz.text('cat /blank'), '');
    refused('dexs', /DEX file/);
    refused('javac', /Java class file/);
    // the last command, its output and its status are those that were asked for.
    const first = rz.text('p8 4');
    assert.equal(rz.text('_'), first);
    assert.equal(rz.text('_s'), 'OK\n');
    rz.text('b 4');
    const here = rz.text('s');
    rz.text('p8 4');
    const next = rz.text('...');
    assert.notEqual(rz.text('s'), here);
    assert.equal(rz.text('p8 4'), next);
    assert.equal(rz.text('.'), first);
    assert.equal(rz.text('s'), here);
    // one digit is a number, not half of a byte.
    rz.text('*main=1');
    assert.equal(rz.text('p8 8 @ main'), '0100000000000000\n');
    // breakpoints are found by the number that the list shows.
    for (const place of ['main', 'main+4', 'main+8']) rz.text('db @ ' + place);
    const listed = () => rz.text('dbil').trim().split('\n').map((line) => line.split(' ').slice(0, 2));
    for (const [index, address] of listed()) assert.equal(rz.text('dbi @ ' + address).trim(), index);
    const [index, address] = listed()[0];
    rz.text('dbi- ' + index);
    assert.ok(!listed().some((row) => row[1] === address));
    for (const command of ['dbi- ' + index, 'dbix 77 1', 'dbic 77 pi']) refused(command, /Unable to find breakpoint/);
    rz.text('dt++ main entry0');
    const traced = JSON.parse(rz.text('dtlj')).map(({ addr }) => addr).sort((a, b) => a - b);
    assert.deepEqual(traced, ['main', 'entry0'].map((name) => Number(rz.text('%vi ' + name))).sort((a, b) => a - b));
    refused('dt++ none', /'none' is not an address/);
    rz.text('dtt 2; dt+ 1 @ main');
    assert.deepEqual(JSON.parse(rz.text('dtlj')).map(({ tag }) => tag).sort(), [0, 0, 2]);
    rz.text('dtt 1');
    assert.equal(JSON.parse(rz.text('dmi.j @ main'))[0].name, 'main');
    rz.text('s main; b 16');
    rz.text('p8 1 @@om');
    assert.equal(rz.text('s; b'), rz.text('s main; b 16; s; b'));
    rz.text('echo b > "a b"; echo a >> "a b"');
    assert.equal(rz.text('cat "a b"'), 'b\na\n');
    assert.equal(rz.text('sort "a b"'), 'a\nb\n');
    refused('cat /none', /Cannot read the file/);
    rz.text('ecHi red @ main');
    assert.match(rz.text('ecH. @ main'), /@ 0x0*401115/);
    const trace = () => JSON.parse(rz.text('dblj')).map((row) => row.trace);
    const [listedFirst] = rz.text('dbil').split(' ');
    const untraced = trace();
    rz.text('dbits ' + listedFirst);
    assert.equal(trace().filter((on, at) => on !== untraced[at]).length, 1);
  },
  'temporary-target'(rz) {
    rz.raw('/code', Uint8Array.from([0x48, 0x89, 0xd8]), 'x86', 64, '0');
    for (const target of ['lh5801', 'arm', '6502:8', 'arm:16']) {
      rz.run('pad b5 @a:' + target);
      assert.equal(rz.text('e asm.arch; e asm.bits; pi 1'), 'x86\n64\nmov rax, rbx\n', target);
    }
  },
  'wasm-simd'(rz) {
    const { bytes, starts } = wasm(
      [0xfd, 0x62], [0xfd, 0x82, 1], [0xfd, 0x80, 2], [0xfd, 0x54, 0, 16, 3], [0xfd, 0, 4, 32]);
    rz.open('/vector.wasm', bytes);
    const names = starts.map((start) => rz.text('pi 1 @ ' + start).trim());
    assert.deepEqual(names.slice(0, 3), ['i8x16.popcnt', 'i16x8.q15mulr_sat_s', 'i8x16.relaxed_swizzle']);
    assert.match(names[3], /^v128\.load8_lane .*16.* 3$/);
    assert.match(names[4], /^v128\.load .*32/);
    assert.equal(rz.text('pi 2 @ ' + starts[3]).trim().split('\n')[1], 'end');
    // code behind a vector instruction still belongs to the function.
    const late = wasm([0x02, 0x40, 0xfd, 0x80, 2, 0x0c, 0, 0x0b, 0x01]);
    rz.open('/late.wasm', late.bytes);
    rz.text('aa');
    assert.equal(JSON.parse(rz.text('aoj @ ' + (late.starts[0] + 5)))[0].jump, late.starts[0] + 7);
    assert.equal(JSON.parse(rz.text('aflj'))[0].realsz, 10);
  },
  'manual-names'(rz) {
    const open = () => rz.open('/dwarf4', readFileSync(join(dirname(sample), 'dwarf4')));
    const report = () => rz.text('afl~start,mine; afT @ mine; afvl @ mine');
    open();
    rz.text('aa; afn mine @ sym.area; afvn point var_10h @ mine; aaa');
    assert.match(report(), /mine\n[^]*Point \*point @ stack/);
    rz.text('afs int mine(char *p) @ mine; afvn text p @ mine; afvt text void* @ mine; afn start @ entry0; aaa');
    const edited = report();
    assert.match(edited, /start\n.*mine\nint mine\(char \*p\);\narg void \*text @ rdi\n$/);
    rz.restore('/dwarf4');
    assert.equal(report(), edited);
    rz.text('aaa');
    assert.equal(report(), edited);
    open();
    assert.equal(rz.text('aaa; afn size @ dbg.area; afT @ size'), 'int size(Point *a);\n');
    // a signature that is only a guess follows the variables.
    rz.open('/tiny', readFileSync(sample));
    assert.match(rz.text('aaa; afn renamed @ entry0; afvn count arg3 @ renamed; afT @ renamed'), /\(int64_t count\);/);
    // the second entry point of a file is not a name from a person.
    rz.open('/windows16.exe', readFileSync(join(dirname(sample), 'windows16.exe')));
    rz.text('aa');
    rz.restore('/windows16.exe');
    assert.match(rz.text('afl'), / entry1$/m);
    rz.text('Ps /again.rzdb');
    assert.doesNotMatch(rz.fs.readFile('/again.rzdb', { encoding: 'utf8' }), /manual_name/);
    // the header of this one says where the program counter starts, and the function there is called pc.
    rz.open('/station.psx', readFileSync(join(dirname(sample), 'station.psx')));
    rz.text('aaa');
    rz.restore('/station.psx');
    assert.match(rz.text('afl'), / pc$/m);
    rz.text('Ps /again.rzdb');
    assert.doesNotMatch(rz.fs.readFile('/again.rzdb', { encoding: 'utf8' }), /manual_name/);
    open();
    rz.text('aaa');
    const variables = rz.text('afvl @ dbg.area');
    rz.text('afvn corner a @ dbg.area; aaa');
    assert.equal(rz.text('afvl @ dbg.area'), variables.replace('*a ', '*corner '));
    // what is set on a parameter in its register follows it to the stack.
    open();
    rz.text('aa; afvt a "short *" @ sym.area; afvn corner a @ sym.area; aaa');
    for (const again of [() => {}, () => rz.restore('/dwarf4'), () => rz.text('aaa')]) {
      again();
      assert.equal(rz.text('afvl @ dbg.area'), 'arg short *corner @ stack - 0x10\n');
    }
    // struct two { long a, b; };
    // int mix(double x, int a, char *b) { return a + *b + (int)x; }
    // long pass(struct two t, int k) { return t.a + t.b + k; }
    // int plain(char c, unsigned long n, char *s) { return c + n + *s; }
    rz.open('/places', inflateRawSync(Buffer.from('rVVPaBNZGP/ezCSZ7qxNYna1RcQpKP7BCXYR27VWIxJ3Cq5/kICXEiczk2QwfZOdP21VxIMgDvFgb4J7WJa97K0nLwui9eRB6MlTFwQRchFq9dCDoO/NvOlmh8buYR+Z9/15v9/3ve97LzO3y+fOcghBPDg4Cf9YACUmu6le3zjBlWAAxBDbs9TDiOQJFiyWkIvEpbeekYb/PhgNKmrwdi2bL68Htz6qgd9VO+Vu9jFknyx3yh/R0lo2V15fyx5+ipann1PsZTVYV4Nnf1GuGnxQg59fq8F0N6isqJ3Ka8pW0VKnvKI+VNGy2plefxHSKMlfVYNK9175U/ZJ+RNBr6KljWxh/AlEa0cixD3YTacB8iyy6u/3VJD25mzIISSeJwavQYFK4GuwgyoicGLqJVGEv+mUekTmAoqiHGQR0K/Ui3QQcr/To1poIQzCyJ+hfhW5IBxaDPUrkBFSFvaAQ+ku9YgZ2gBRpDThDU2bpklX2DbHNhKs0tkDfkcxDHQRXQN+96NQPwcDM9Y8IC7cW1zh4Q3qGOkGmgcuRxVuoYk04HZGVAPVgJPjvXGi8CqkpIAXj4+gCelHaarADZHVvSBJJyV+kGxwG1scQXR1XCIbL6JTw/wgY+wfnirk0fZMaejGMCqQA8ijfYMFid+zaw9153aSjhcQL0rScYniKSbD4pMTE7NEnSK+gTCqGIGSQQG+I89nMhCpLfdtRnzA7vFeVneyD6cHc3e5M9vSDYLtxSVbHeNO3+F/odAYlzzzGGeweD+dr8hnRsfk0aPFH4pHZGXG87E52TCx6Vg6MTVHb07Ojx9Tjh2VlQb5YVvRXKVl67OWOae4frttO17kn9UcS6u1TLqqeZaNFYpxZeUCCVwPidex3nRsbPuu4uM5CxuKRxkEU9frStuxPVOnzElsYzMiuZ6mX4uXbCdyti0TWjZuyD52rQY2DZlez9BDFcP2SVRotzQLQ1tzXdCbmvO19wE9BgHef076vyHPdrKa7HeW+ZP9/T58tyA4kS/9K85IH/8B5i8l/AqLn7wPtCbddIt6VFZUYbVac90qaZTjQdU0NE8jAhtA/19QdK/PkCYT6TmRbMaaZ857UDTMmt+oWrhux7pWqznmbGzVHW3GjA1Chf9j7GI9Tyfu/SKz729yPsl+ok3ixt+FU+jrfKUP/yYXyT+2yD/Rhy/zkXyQ8IsJW2X8Iwn/IuO/65O/V3Kb5P9NiORTZmcYLs4/xCT9qvCb8K+yj+/oFvXn+/AXGP/yFvwv', 'base64')));
    rz.text('aa; afvn letter c @ sym.plain; afvt n "int *" @ sym.plain; afvn number arg1 @ sym.mix; afvn key arg3 @ sym.pass; aaa');
    assert.equal(rz.text('afvl @ dbg.plain'), 'arg char *s @ stack - 0x20\narg int *n @ stack - 0x18\narg char letter @ stack - 0xc\n');
    // a number with a fraction takes no such register, and a record can take two.
    assert.match(rz.text('afvl @ dbg.mix'), /int a @ stack[^]*double x @ stack[^]*number @ rdi/);
    assert.match(rz.text('afvl @ dbg.pass'), /int k @ stack[^]*key @ rdx/);
    // class text { char *data; ~text(); }; text one(int count, char fill) gets a place for its result first. there are four classes of that name.
    // struct ring : virtual shared { ring(int first, int count); }; struct disk : ring { disk(int radius); }; float half(int whole)
    rz.open('/classes', inflateRawSync(Buffer.from('7VpbbBTXGf7msuuxx3uBtY0dwN4FcyvaDSYLNVCoqbthabgl2BGlcZe9zHqnsWfdmVnAJKFVaSM2FiooKiIVlZAqHtqnSJVaVWmrBqSmt4fkqa3UVEgtlR+I6graIpTW5Z85szs7rGkq9a17JO855z/f91/O5d+dOf5S6sDTPMfBKTz2oN4DRlh9fsAtG4aIEXRCtrA+oAnDrv/Eo6FG2K6I5wcwH7L78wMjDXUvg0fRyHv2tlnw46MXRsNzt82C+BHsObUzB+Pp6u109ZX76bnU/Xcs6cWJm25huqm0SFKXrFq5V333fGphLnXv3C0hfSV9IfCVfiD0/fGF812SpedC90w/kK6GqTdx82JNXbWyUB2/Uz04n55LLaTnrPF0NTyXurM5NV+9Qd3qEcljbHwhfaF7EUANfW9zauER9Lk7vS4bFnaOqLo0N37nhxRYuvrO/BcXFxcbjV/8hcMPM4t2DNuurgbmxu/VqNuJeqE7VfeEUauvfFgM/eWnd0MfS314NxQOHAVwN/T5tyduWvPeucR6/rdy14ZslVZplVZplVZplVZplVZplVb5vyhv8vZj0M9ZfYvVv/fR8zsnWc++hzkgRi2Znrw5G2G4Xgd0ZsF9DYD0O/rgelQA7dfpcXktieH7LbU3fZUHJqh1iT4uW9S+sqaAk9o/ALCdXjSQmH/NGhOp6uD8uzhApMEnRJ+qmfATpjMHfsGxKfI975PNHxA5drlmk9/wBR54j8wt1G2uNE+Vwfn8LxFiwTb1XVKZh7CXc8IQerZwTKWwZi/nqBQ2ijwwyAFcmqupXPYvDvA/zQN82pqYDsm3l/T+k/QWIL7h6OXFnvOOXnHtGzW94qYRDniZVF5z6b0IoE0h3jVbL++L8IA4Tvr+QRPTLv2EA1apBXDt3TZr+dtkNc0DozywmhqQSfYHAH/kgPtkoVtgZrgBAeCfFBzUN2gqeaCffxSVJJSPUAHuGIB4E4zthJ/cWr6XBzrIgbAA9F+nWVruT6/yr+HkszxA024+jIe2BrejQQ1k4vaRPwR8FMCP1lDtAN7igXeboNKEGtjFA8cEZ490DNK45COuzMU54G9NmJdRD4ZCECkiPwUrbhIAP4HEhABEIzTSRZMtEtBPiiLU6qKwrQ1JxtdAnBCAtdJqDjgoAIOzZDbYRiauCkCFHb9+53XTVZIGdgEIhi13Lk2hQxQ3PpyVblqeNwXgNwLQ9iM6HtRY/XDFv0WbJsABgwIQzPNAwGKj59sCkADwQAB2MmO7asZkERBIJX+pJPzKqgs2h15mJUTgATv9IzXOPjfnhlWfYNwX0P1nHhgTgVdF5uOe5j5uo4WwfAw+oEVdabm7gpRv4IHviMCvmelEzfQNMk3ayXTZqgvCGas+YXM/A+C2CHyTcbfWuH6fi1u0OUzHC0zHMYQokWUYd2eNO+YDAuSm1GWvSSHQS8cx+prVO7FuglZVShKuXUCUTdZ6Gi74gA30IaBDavsZgBClg2eYka6akdd9QNhEWxede/5SCSFKR9sYrqeGe8vG+bvTDLfxfVeW7q7hwiZ8kQXYGHA+7I8k+wCeGoDgw1CE7wXEEOSYRCJfgvtknxDcGeN2yTtkLfiJvkIE8K+38G0+CEFbgxThhKAsMxwXAdoDqPH2R4ZlOm+Q5T2yEARkW60WTPaRRsJ37uAEycbHLAUBn1sBuRVskAChBLcvsoxb3jbSe6aPKGEfHB2Mssztf8xPAQDLLWdjYSaVVlsORD7lBN0VdlrdZKEQicZAiJ4ENxTRggVm82XL5opGoe1I7zJuXTAiCwMrB0gcXgH0WZ5IO2V7IvdHyJMn2JRIwMrGcRpdFYAjsGdw9SrYjX6r0XtABgYC1iIMy7QM0fUAYt3cfiuiNfTCem0IskwIYJBNRs0Ft8vrknCG7KlbzzE1G2LYH3lSBja655vt08XFxUUO3OlwZ5t0kf0aGHTez3v2395g+FV+NOA/0tkmuXHe/ezgnvXgvOfDwR324LyH1cFVPDhvQnBw0x6cN+k4ONWD8+ZFB/eSB+fNuQ7upAfn/SJwcJ9luMzxZCk7VVSROX4oqava5Ggy9dwzRzPu/uGjGRSnylnTEhZU48XRoZSKU6XylIKpsjYZpR9TNcLWlKrWkcmU1RkqJIvlip46cuhoJmkqp82UJc09ZZ4qu4UEcpMtXwpZM1vT/+lk6iQM9YwCs6QaIJztREUz1ElNKVjenCV1bkWH7ZiGsk+VNSWl5pEvVzQXYiv5mTlpmpmZrD6Nojo1ZfVzU5kZU8+YszOKe05UFflSVmehkTHLr32HxqOjmzcPfTw6lExsTWyJxqfNiqbsnlQ0RVfz0fh0Vs+Xdp8e3h7fnozGJ6Pxw1ui8aJWjiun88qMqZY1w+7rpqnarawxq+VLelkrV4x4RTulaoW4mc1NKQxpmNn8i/EZvWwqebOsR+PFfNHpqmVtt1bWlGi8WNQVxTCzWkHVJmGUsrpSgFnSFSusoXw9BqNU1k17STOqlsmX9Ml65EMUeVHVDROZkzOmniCprWGbpc29mLlZUzGgZwtqxbCXu26Fdh3O1tjZ+shjC6UHEX9dbHY/w0GE8yUpMnnM+uNrzyXO/dtm+nUL7pFzNMzk3rxzkMm95/hzTO49tyWyy/O15yLH7izz54pHfs66S6z775SvM/3evHWdyb3553uWfgH32b2jxOQ/ZnhvXvvlEnbfY3hvXp1neMmD/4Dhvfnm78wf5x7UuS/FzFQ2rxiJ/MwMMsdd5zK1zd41meNjzyed7VFPOk2TRuPubDzSx8dGrd6WjKNt7HlLgEwmZxgZw8zq5tIZqiGljY0l6xvWySMZxUlPzY5ARtEK7iQ7NmYbR8KYnTazOSQMU7frktOyUldCL1t6E/SZ0JWphF5GImcYSBSUXGUyo2rFstPO5nK6ctLpFfXstOJ0DFP/Xzzfr3Tdqbu/l6Ps+9r9FG/f8zeWGOM7cmf/X2GCAx685OlvYnwBnvv1UOO9+lL87Uzm8Gv7Pdwc7wnHyg/cY/4B4Jbv8fx9S/BvsQQzwj+eP74EP8oC/zL3+PhzjL/FI7/WZ9evL2HfXfNN7A+vYnEwYAebY8e+sy7t7rl3ld7+5gF7Y122FJ/938j0f1i/fwM=', 'base64')));
    rz.text('aa; afvn hidden arg1 @ method.a.one_int__char; afvn number arg1 @ sym.half_int; afvn width arg2 @ method.disk.disk_int');
    rz.text('afvn table arg2 @ 0x40019a; afvn from arg3 @ 0x40019a; afvn amount arg3 @ 0x4001cc; aaa');
    assert.match(rz.text('afvl @ 0x40015f'), /char fill @ stack[^]*int count @ stack[^]* hidden @ rdi/);
    assert.match(rz.text('afvl @ 0x40019a'), /int count @ stack[^]*int from @ stack[^]* table @ stack[^]* this @ stack/);
    assert.match(rz.text('afvl @ 0x4001cc'), /int amount @ stack[^]*int first @ stack[^]* this @ stack/);
    assert.match(rz.text('afvl @ 0x40023a'), /int width @ stack[^]* this @ stack/);
    assert.equal(rz.text('afvl @ 0x400275'), 'arg int number @ stack - 0xc\n');
    // thumb code has instructions of 16 bits and parameters of 32.
    // pub extern "C" fn pick(a: u32, b: u32) -> u32 { b }
    rz.open('/thumb', inflateRawSync(Buffer.from('lVRLb9NAEJ61nb7SWGla1JaXrKqgBDWOYztJ00qQFogESoXgADcq29m0Jk/ZThUkEBEcQAghyokbV449wJEb/AMO/AF+AFw5lLW9ToMbEIw8O/vtzn6znp3dR1crZYQQBMJAElz0OQ6gEqty3mBEBQE4MsfDtDf/3tW4r+TzlKPqzn9yNe7rHPga8agAbn5zqjBCxqgl6zt/44/TGKep7X9ol58cwD4qwxu0z7xiD/of0Qw6x89GWD4+f4qfQQnCzRQRywOwInJxaYHl16Lr0WuzlxYJbQSYwQDZ6TKw/MVoNErYdRqVtGiFRvVlCY7+j7lAGjZA6E7NbafuuquYh5wwjCaSA+RFAhjnPFbGjwKHRAKmQGzRsjOljC0WJEXCWkGVNRXj2moxbex0RQk0EKGryGS3NhgNrbUjVCq3t4Sk1bUdQ9jDlm22W0JWzEqSmBWSslStVqVsISvIkpxPZ7NpOZdKQcc06gD/swYqZquOrTUS7oogK2JWzAnJjLGLjXq762Rsy8g0GnvNdMdq38OG4wFB0nK5QhHrebVYVfKKqhUNRdKM1YKiSJJhyEVVrWlSQUrBhkL+XcOabgJKke5lWZSKMDY1vjUBkwwP5CS5OXQCzbMLaBGdjSyh88irDzeHHMklesBPxwheoHkM8rrJT7xET5nN2DhA3su6V00I/eRjrkF+bSEv8f7SCOMuZidRZGMq+oMh3Oh4DQ8PcfD98CSNGdyuM/RuuXtIuCcubtzaEnHPrPZAdHDPAbGK9e7OtqbrFt4LkNmqtQczFjlebAfQdiwQjXaziVuOz6Y5jmXqXefIp2ZpTRyAhtkifft+09F0YncJgd/zLfyxxpYdWiD/KDSHncfBXaZ3lxnkx5dp6jsWvBnwe+0H/olQfr8SvT4i90LIb4mA2gi/lZDfM+SvDfut075E8TsC6sf/E8ohv1my8Rcj/G64TwXJSzD+lvHf2nDc7dD+vjBH3MP5a4TrjpCvjeDrDeXSlRLxKxEb8/czeFv7FAfSJ+D1CL7nIb8E57+JYb9f', 'base64')));
    rz.text('aa; s entry0; afvn wanted arg2; aaa');
    const parameters = rz.text('afvl');
    assert.match(parameters, /^arg u32 wanted @ \.\.\.$/m);
    assert.equal(rz.text('aaa; afvl'), parameters);
    // optimized code reuses the register of another parameter.
    // struct box { int area(int k) const; }; int call(int (box::*m)(int) const, box *b, int n) { return (b->*m)(n); }
    rz.open('/call', inflateRawSync(Buffer.from('rVVLbBtVFD1vPLafM45xMpQ0aiFj0UZU1YwSsNqkaYoFpDhqKEk/m25G83Mywn4Tzby0joTEohuiCqlSNiyQumDDsjt2SHwkdhUUUXWNxI5KsKmKhOTqzae4biyz4C7m3nPePffdeXNn5pOVtfMSIchMwjn8i4BG6t/I93MLkNDAGEpxbt9SnyLxD1KUeVQTt/E7dwv475bK0Lz5B23u/bl3r7n3d+Pxj4SXmrfKUvPW2mKv+dlZqfdz8+YP9PsncVeECkXhFQA1EY0BuJv2NdtXu2gHXVBCaEccwA1MhvFJbOGQCGT6CwBCjn4DQBAWgNyuWInzUDJEbTnvM468KKHcEwIpPpbwgD3JF7+Kawdjj9I7Kwts48RjACcAHBeYYU6olwGcFrKyQL8BePR8A+Nif1Exb8TV88jRMzWyVJMWlVVVmvr6nSlAGs9YItgFBcjlsarWpwFZBED+JSg1KqLCBDleUZXczJGZCTJZrE4BRZXkqKKcUZaURYWoADXI29O5SkKwyqp6dtpVgdJsXGvsGBTlnJKjgDKYKEo2Dn88LaqUD5FV1VVFOD6DV1Whje1lAL1er0dAutVykd5Oh/Jouj54pu9VqlaFAua1umO12x+8ZQfdC+d9f2X9sunj/YtXtXdPnpw/rc3XjTeNOU3v8B3mLW96zAt9R9M7VuhsLXcXTumn6pq+qekfzmt6iwW613W8be4HLEpwyLmfRFa0y5ytMGDBTqTvsBs+c3Vu2W0vzYy45Xykb4cB9xwehJrecloZ9AO2zALmaXqrFXpexC3m+mwT5rWLF0TndSv0rBUf4lYgYqzFE02fzayMYuHqPr2yT+XijIjW92m6oJENWZuVvyQbd54ll8kluayRK8nCpTtD3zMSp//VG+SVeFIJHlQbz/FTQ/jXUv7hAP86gEmQF9/DTnDdcw1nexumaUeRGXEr5DA91+IWTI+5Qx4tjGi3wy0bRsTDxG9lEfe6HIbr2Tubps9aQRZbth161zPUCq2Ol4GIh1nYDpy2H/EI/4cdSc+2MDC/d1M8e8Bz6LfaAVz/d/WfEXp9iP5+Sn43Qr80RP+5lPiFAZ4O4Gaqnxvgf0r1D4fsn/nLQ/b/Kpf49RH9k/jf9qI9SfW3+/qW+vo/nPqS+OYeoP9UTvziiP0nhui/TfXOCP1T', 'base64')));
    rz.text('aa; afvn number arg4; afvn half arg2; aaa');
    assert.match(rz.text('afvl'), /int number @ rcx[^]* half @ rsi/);
    rz.open('/find', find);
    rz.text('aa; afvn wanted arg_ch @ sym.find; afvt wanted "short *" @ sym.find; aaa');
    assert.equal(rz.text('afvl @ dbg.find'), 'arg struct rec *list @ stack + 0x4\narg int count @ stack + 0x8\narg short *wanted @ ebx\n');
    // a name that another function has is refused, and leaves no mark.
    open();
    rz.text('aa');
    assert.notEqual(rz.run('afn entry0 @ sym.area').status, 0);
    assert.match(rz.text('fl'), / sym\.area$/m);
    assert.notEqual(rz.run('afs "int entry0(int a)" @ sym.area').status, 0);
    assert.match(rz.text('aaa; afl'), / dbg\.area$/m);
    // a variable set by hand takes the place of an older one that lies inside it.
    rz.open('/tiny', readFileSync(sample));
    rz.text('aa; afvs -0x18 part int @ sym.inc; afvs -0x20 wide "char [16]" @ sym.inc');
    assert.equal(rz.text('afvl @ sym.inc~wide,part'), 'var char [16] wide @ stack - 0x20\n');
    // a second name that is taken leaves the first one and its mark.
    open();
    rz.text('aa; afn mine @ sym.area');
    rz.run('af entry0 @ mine');
    assert.match(rz.text('aaa; afl'), / mine$/m);
    // projects of the release have no marks, there a name that a pass can give is not a chosen one.
    for (const [name, chosen] of [['reloc.target.area', false], ['area', true]]) {
      open();
      rz.text('aa');
      rz.restore('/dwarf4', (text) => text.replace(/"name":"\w+\.area"/, `"name":"${name}"`));
      rz.text('Ps /again.rzdb');
      assert.equal(rz.fs.readFile('/again.rzdb', { encoding: 'utf8' }).includes('"manual_name":true'), chosen, name);
    }
  },
  signatures(rz) {
    rz.open('/tiny', readFileSync(sample));
    rz.text('aa; afs int kept(char *p) @ main');
    for (const wrong of ['kept', 'kept(int a)', 'int kept(struct', 'int kept(int a) {']) {
      const { status, error } = rz.run(`afs "${wrong}" @ main`);
      assert.notEqual(status, 0);
      assert.ok(error, wrong);
      assert.equal(rz.text('afT @ main').trim(), 'int kept(char *p);');
    }
    for (const right of ['char * other(int a);', 'void other();', 'int sym.main(char *q, int n);']) {
      rz.text(`afs "${right.replace('* ', '*').replace('()', '(void)').slice(0, -1)}" @ main`);
      assert.equal(rz.text('afT @ main').trim(), right);
    }
    // the name of a function that returns a callback stands inside.
    const callback = 'int (*pick(int which))(char name)';
    rz.text(`afs "${callback}" @ main`);
    assert.equal(rz.text('afT @ main').trim(), callback + ';');
    assert.notEqual(rz.run('afs "int (*pick)(char name)" @ main').status, 0);
    assert.equal(rz.text('afT @ main').trim(), callback + ';');
    // a signature that keeps the name also keeps it from debug information, and every report shows it.
    const shapes = readFileSync(join(dirname(sample), 'dwarf4'));
    rz.open('/dwarf4', shapes);
    rz.text('aa; afs "int sym.area(char *first, int second)" @ sym.area; aaa');
    assert.equal(rz.text('afT @ sym.area').trim(), 'int sym.area(char *first, int second);');
    rz.open('/dwarf4', shapes);
    rz.text('aaa; afs "int dbg.area(char *first, int second)" @ dbg.area');
    for (const report of ['afT @ dbg.area', 'pdf @ dbg.area', 'aflj', 'afij @ dbg.area']) {
      assert.match(rz.text(report), /int dbg\.area\(char \*first(?: @ rdi)?, int second(?: @ rsi)?\)/, report);
    }
    // the parameters keep their names and types, and stay parameters next to debug information.
    for (const [file, name, storage] of [['arm.o', 'sym.choose', ['r0', 'r1']], ['ppc.o', 'sym.choose', ['r3', 'r4']], ['dwarf4', 'sym.area', ['rdi', 'rsi']]]) {
      rz.open('/' + file, readFileSync(join(dirname(sample), file)));
      rz.text(`aa; afs "int chosen(char first, short second)" @ ${name}; aaa`);
      assert.deepEqual(rz.text('afvl @ chosen').split('\n').filter((line) => line.startsWith('arg')),
        [`arg char first @ ${storage[0]}`, `arg short second @ ${storage[1]}`], file);
    }
    // a callback with six hundred parameters took seven seconds.
    rz.open('/tiny', readFileSync(sample));
    rz.text('aa');
    const start = Date.now();
    const list = Array.from({ length: 600 }, (_, i) => 'int a' + i).join(', ');
    rz.text(`afvt arg1 "int (*)(${list})" @ sym.inc`);
    assert.ok(rz.text('afvl @ sym.inc').includes(`(${list}) arg1 @ rdi`));
    assert.ok(Date.now() - start < 3000, `${Date.now() - start} ms`);
    // the guess that a report leaves behind is no signature.
    rz.open('/tiny', readFileSync(sample));
    rz.text('aa; afsj @ sym.inc; afvn count arg1 @ sym.inc');
    assert.match(rz.text('aflj'), /sym\.inc\(int64_t count\);/);
  },
  'project-types'(rz) {
    // a function with variable arguments forgot that when it was saved.
    rz.open('/tiny', readFileSync(sample));
    rz.text('e io.cache=true; wx 84c0c3 @ main; af @ main');
    rz.restore('/tiny');
    rz.text('Ps /again.rzdb');
    assert.match(rz.text('cat /again.rzdb'), /"name":"main",.*"variadic":true/);
    rz.open('/tiny', readFileSync(sample));
    rz.text('aa');
    for (const type of [
      'typedef struct { int x; int y; } point;',
      'typedef struct pair { char a; int b; } pair;',
      'struct ops { int (*read)(int fd, char *to); void (*done)(void); int (*table[3])(int); int a, b[4], *c; point at; };',
      'typedef int (*pick)(const struct ops *ops, int count);',
      'union either { const struct ops *ops; long (*run)(int, ...); };',
      'int each(int (*)(int), pick pick, ...);',
    ]) rz.text(`td "${type}"`);
    rz.text('afs "int main(struct ops *ops, int (*pick)(int a, int b))" @ main');
    const report = () => rz.text('tsc; tuc; ttc; tf; afT @ main').split('\n').map((line) => line.trim()).sort();
    const types = report();
    for (const line of ['struct pair {', 'int (*read)(int fd, char *to);', 'void (*done)();', 'int (*(table[3]))(int arg0);', 'int a;', 'int b[4];', 'int *c;',
      'typedef struct anonymous struct 0 point;', 'typedef int (*pick)(const struct ops *ops, int count);', 'const struct ops *ops;',
      'long (*run)(int arg0, ...);', 'int each(int (*anonymous_function_0)(int arg0), pick pick, ...);', 'int main(struct ops *ops, int (*pick)(int a, int b));']) assert.ok(types.includes(line), line);
    rz.restore('/tiny');
    assert.deepEqual(report(), types);
    rz.text('td "typedef struct { char name[8]; } label;"');
    assert.match(rz.text('ttc label'), /anonymous struct 1 label/);
    // debug info has type names that c cannot spell.
    rz.text('td "struct Ring { struct Ring *next; struct Text *text; char **names; struct Text (*read)(const struct Ring *from); };"');
    rz.text('td "struct Text { int size; };"; td "typedef double Pair;"');
    rz.text('afs "struct Ring *main(struct Ring *ring, struct Text text, Pair *pair, unsigned long int count)" @ main');
    const spelled = (text) => text.replace(/\bRing\b/g, 'Ring<int *, 8>').replace(/\bText\b/g, '&[(u8, Fn(&str) -> bool); 2]')
      .replace(/\bPair\b/g, 'complex double');
    const named = report().map(spelled).sort();
    assert.ok(named.includes('struct Ring<int *, 8> * main(struct Ring<int *, 8> *ring, struct &[(u8, Fn(&str) -> bool); 2] text, complex double *pair, unsigned long int count);'));
    rz.restore('/tiny', spelled);
    assert.deepEqual(report(), named);
    rz.restore('/tiny');
    assert.deepEqual(report(), named);
    rz.text('td "struct Grid { int (*rows)[3]; int *names[3]; int (*(*deep)[3])[4]; };"');
    const grid = rz.text('tsc Grid; ts Grid');
    assert.match(grid, /int \(\*rows\)\[3];\n\tint \*names\[3];\n\tint \(\*\(\*deep\)\[3]\)\[4];/);
    rz.restore('/tiny'); assert.equal(rz.text('tsc Grid; ts Grid'), grid);
    // an opaque handle keeps its name until its body follows.
    rz.text('td "typedef struct file_s file_s; typedef struct file_s file_s; void drop(file_s *from, struct file_s *other);"');
    rz.restore('/tiny');
    assert.equal(rz.text('ttc file_s; tf drop'), 'typedef file_s file_s;\nvoid drop(file_s *from, file_s *other);\n');
    rz.text('td "struct file_s { int at; file_s *next; };"');
    assert.equal(rz.text('tsc file_s; tf drop'),
      'struct file_s {\n\tint at;\n\tstruct file_s *next;\n};\nvoid drop(struct file_s *from, struct file_s *other);\n');
    rz.text('td "struct maße { int größe; int grüße; int (*(*choose)(int which))(char name); };"');
    rz.text('td "int (*choice(int which))(char name);"');
    const sizes = rz.text('tsc maße; ts maße; tf choice');
    assert.match(sizes, /int größe;\n\tint grüße;\n\tint \(\*\(\*choose\)\(int which\)\)\(char name\);[^]*\nint \(\*choice\(int which\)\)\(char name\);\n/);
    rz.restore('/tiny');
    assert.equal(rz.text('tsc maße; ts maße; tf choice'), sizes);
    // a saved variable stays when a later one covers a part of it.
    rz.text('afvs -0x40 last "struct pair *" @ sym.inc');
    rz.restore('/tiny', (text) => text.replace('"stack":-64', '"stack":-16'));
    assert.match(rz.text('afvl @ sym.inc'), /last @ stack - 0x10\nvar int32_t var_ch/);
    // the functions of a lua file are there before its project is opened.
    rz.open('/answer.luac', readFileSync(join(dirname(sample), 'answer.luac')));
    const protos = () => rz.text('afl; afb @ 0; afb @ 0x1000');
    const listed = protos();
    assert.match(listed, /^0x00001000 +1 8 /m);
    rz.restore('/answer.luac');
    assert.equal(protos(), listed);
    rz.restore('/answer.luac', (text) => {
      assert.doesNotMatch(text, /manual_name/);
      return text;
    });
    // a module for the c166: a list of nodes, a function that takes one, and one without parameters, which ended the types.
    const word = (value) => [value & 255, value >> 8];
    const name = (text) => [text.length, ...Buffer.from(text)];
    const record = (type, ...fields) => {
      const body = [type, ...word(fields.flat(3).length + 1), ...fields.flat(3)];
      return [...body, -body.reduce((sum, byte) => sum + byte, 0) & 255];
    };
    const member = (type, offset, text) => [...word(type), ...word(offset), 0, 0, 0, 0, ...name(text)];
    const module = [
      [0x20, ...word(2), member(0x44, 0, 'x'), member(0x81, 4, 'next')],
      [0x21, 4, 1, 0, 0, ...word(0x82)],
      [0x24, 1, ...word(8), 0, 0, ...word(0x80), ...name('node')],
      [0x20, ...word(1), member(0x81, 2, 'where')],
      [0x23, 2, ...word(0x44), ...word(0x83)],
      [0x23, 2, ...word(0x4a), ...word(0x4a)],
      [0x22, 1, 0, ...word(0x42), 255, 255, 255, 255],
      [0x20, ...word(1), member(0x86, 0, 'rest')],
      [0x24, 1, ...word(4), 0, 0, ...word(0x87), ...name('tail')],
    ];
    rz.open('/list.c166', Buffer.from([record(0x70, 0, 0, ...Buffer.from('C166 V7.50'), 0), module.map((type) => record(0xf0, type)), record(0x8a, 0)].flat(2)));
    const list = 'struct node {\n\tint x;\n\tstruct node * const next;\n};\n';
    assert.equal(rz.text('tsc node'), list);
    assert.match(rz.text('tsc tail'), /char rest\[\];/);
    rz.restore('/list.c166');
    assert.equal(rz.text('tsc node'), list);
    // each piece of a long text was looked up as a type name, three thousand words took half a minute.
    rz.open('/tiny', readFileSync(sample));
    const start = Date.now();
    assert.match(rz.run(`tx "${'b '.repeat(3000)}"`).error, /Cannot parse type/);
    assert.ok(Date.now() - start < 4000, `a long type took ${Date.now() - start} ms`);
    rz.text('o--');
  },
  'whole-texts'(rz) {
    const texts = ['größe — 名前 wk', 'naïve café 12 €', 'emoji 🚲 bike', '“quoted” → done…', 'Привет мир', '日本語テキスト', 'plain ascii text'];
    const wide = (text, method) => Buffer.concat([...text].map((sign) => { const unit = Buffer.alloc(4); unit[method](sign.codePointAt(0)); return unit; }));
    const encodings = {
      utf8: ['', (text) => Buffer.from(text)],
      utf16le: ['u', (text) => Buffer.from(text, 'utf16le')],
      utf16be: ['ub', (text) => Buffer.from(text, 'utf16le').swap16()],
      utf32le: ['U', (text) => wide(text, 'writeUInt32LE')],
      utf32be: ['Ub', (text) => wide(text, 'writeUInt32BE')],
    };
    for (const [name, [prefix, encode]] of Object.entries(encodings)) {
      const parts = [Buffer.alloc(64)], places = [];
      let end = 64;
      texts.forEach((text, i) => {
        // lea rdi, [rip + text]
        parts[0].set([0x48, 0x8d, 0x3d], i * 7);
        parts[0].writeInt32LE(end - (i + 1) * 7, i * 7 + 3);
        const bytes = encode(text + '\0'), size = Math.ceil(bytes.length / 4) * 4;
        parts.push(bytes, Buffer.alloc(size - bytes.length));
        places.push(end);
        end += size;
      });
      rz.open('/texts.' + name, Buffer.concat(parts));
      rz.text('e asm.arch=x86; e asm.bits=64');
      const found = JSON.parse(rz.text('izzj'));
      assert.deepEqual(found.map(({ string }) => string), texts, name);
      texts.forEach((text, i) => {
        // ascii in big endian reads the same in little endian one byte later.
        if (i < texts.length - 1) assert.deepEqual([found[i].paddr, found[i].type], [places[i], name], text);
        assert.equal(rz.text('ps @ ' + places[i]), text + '\n', name);
        assert.equal(JSON.parse(rz.text('psj @ ' + places[i])).string, text, name);
        const [, type, shown] = /; (\w*)"(.*)"/.exec(rz.text('pd 1 @ ' + i * 7)) ?? [];
        assert.deepEqual([type, shown], [i === texts.length - 1 && name === 'utf8' ? '' : prefix, text], name);
      });
      rz.open('/plain.' + name, encode(['first text', 'second', 'the third of them', ''].join('\0').repeat(8)));
      assert.equal(rz.text('ps'), 'first text\n', name);
      rz.open('/whole.' + name, encode(texts[0]));
      assert.deepEqual(JSON.parse(rz.text('izzj')).map(({ string }) => string), [texts[0]], name);
    }
    // the zero of an ascii text that fills its section is not counted, as before.
    rz.open('/ascii', Buffer.from('plain text\0'));
    assert.equal(rz.text('izzq'), '0x0 10 10 plain text\n');
    // the line break that a text near its end is cut at stays the one of the release.
    rz.open('/lines', Buffer.from('a line of text\n'.repeat(20)));
    assert.deepEqual(JSON.parse(rz.text('izzj')).map(({ paddr, size, length }) => [paddr, size, length]), [[0, 270, 269], [270, 30, 30]]);
    // the size of the next text stands behind this one, and numbers of a table are no letters.
    rz.open('/sizes', Buffer.concat([Buffer.alloc(4), Buffer.from('café 東京\0', 'utf16le'), Buffer.from([44, 0, 1, 0])]));
    assert.deepEqual(JSON.parse(rz.text('izzj')).map(({ string, type }) => [string, type]), [['café 東京', 'utf16le']]);
    rz.open('/table', Buffer.from([192, 204, 216, 228, 240].flatMap((number) => [number, 0, 0, 0])));
    assert.doesNotMatch(rz.text('izzq'), /À/);
    // numbers of 32 bits give what they gave before: addresses, bytes, a soft hyphen among bytes, letters that only rise.
    const tables = [
      [[13, 0x60, 0x2068, 0x668, 0]],
      [[0, 0xaf, 0x76, 0x42, 0x67, 2], [9, 'utf32be', '¯vBg']],
      [[18, 0x4a, 0xad, 0x4d, 0xed, 0xbf, 0xee, 0x49, 18], [20, 'utf32le', 'Mí¿îI']],
      [[0, 0xee, 0xf0, 0xf3, 0xf5, 0xf8, 0xfa, 0x101, 0], [9, 'utf32be', 'îðóõøú']],
    ];
    for (const [numbers, ...rows] of tables) {
      rz.open('/table32', wide(String.fromCodePoint(0, 0, ...numbers, 0, 0), 'writeUInt32LE'));
      assert.deepEqual(JSON.parse(rz.text('izzj')).map(({ paddr, type, string }) => [paddr, type, string]), rows, numbers.join(' '));
    }
    rz.open('/word', wide('\0\0Donau\u00addampf — größe\0\0', 'writeUInt32LE'));
    assert.deepEqual(JSON.parse(rz.text('izzj')).map(({ string }) => string), ['Donau\u00addampf — größe']);
    // it was read again from each of its numbers on, which took eight seconds.
    rz.open('/numbers', Buffer.from(Array.from({ length: 65536 }, (_, i) => i % 40 ? 'Õ' : 'āαбאअ†'[i / 40 % 6]).join(''), 'utf16le').swap16());
    const start = Date.now();
    rz.text('izzq');
    assert.ok(Date.now() - start < 3000, `a table of numbers took ${Date.now() - start} ms`);
    // so were a text of letters from several scripts, also one beyond the largest length and in utf-16, and a text that ebcdic fits in some places.
    // and one that has a size in front of each byte.
    const repeated = { scripts: Buffer.from('aбbα'), wide: Buffer.from('\nαé\né', 'utf16le').swap16(), ebcdic: Buffer.from('अก[अก[\x1bअა'), counted: Buffer.from([0x31, 4, 0, 1, 0xb1, 3, 0x61, 0]) };
    for (const [name, unit] of Object.entries(repeated)) {
      const start = Date.now();
      rz.open('/' + name, Buffer.alloc(name === 'counted' ? 1 << 19 : 1 << 17, unit));
      rz.text('izzq');
      assert.ok(Date.now() - start < 3000, `${name} took ${Date.now() - start} ms`);
    }
  },
  'format-texts'(rz) {
    // both formats write a sign beyond the first plane as two surrogates of three bytes each.
    const units = (text) => Buffer.concat(Array.from({ length: text.length }, (_, i) => {
      const unit = text.charCodeAt(i);
      return unit >> 11 === 27 ? Buffer.from([0xed, 0x80 | unit >> 6 & 63, 0x80 | unit & 63]) : Buffer.from(text[i]);
    }));
    const texts = ['größe — 名前 wk', 'emoji 🚲 bike', 'plain', 'Ünal'];
    const listed = () => JSON.parse(rz.text('izj')).map(({ string, length, size }) => [string, length, size]);
    const expected = texts.map((text) => [text, [...text].length, units(text).length]);

    const head = Buffer.alloc(144 + 4 * texts.length), parts = [head], tables = 112 + 4 * texts.length;
    const put = (at, ...values) => values.forEach((value, i) => head.writeUInt32LE(value, at + i * 4));
    head.write('dex\n035');
    let end = head.length;
    texts.forEach((text, i) => {
      const part = Buffer.concat([Buffer.from([text.length]), units(text), Buffer.alloc(1)]);
      put(112 + 4 * i, end);
      parts.push(part);
      end += part.length;
    });
    put(32, end, 112, 0x12345678);
    // one type, prototype, field, method and class, all with the first text as their name.
    put(56, texts.length, 112, 1, tables, 1, tables, 1, tables, 1, tables, 1, tables);
    rz.open('/texts.dex', Buffer.concat(parts));
    assert.deepEqual(listed(), expected);
    assert.match(rz.text('is'), /imp\.größe — 名前 wk\n/);

    const half = (value) => [value >> 8, value & 255];
    rz.open('/texts.class', [0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52, 0, texts.length + 2, 7, 0, 4,
      ...texts.flatMap((text) => [1, ...half(units(text).length), ...units(text)]), 0, 0x21, 0, 1, ...Array(10).fill(0)]);
    assert.deepEqual(listed(), expected);

    // go keeps its texts without an end between them, the length is in the code.
    const text = 'größe — 名前', size = Buffer.byteLength(text), program = segment(0x400000);
    // lea rax, [rip + 9], mov ebx, size, ret
    program.set([0x48, 0x8d, 0x05, 9, 0, 0, 0, 0xbb, size, 0, 0, 0, 0xc3], 0x1000);
    program.write(text + 'wörter', 0x1010);
    rz.open('/texts.go', program);
    rz.text('e asm.bits=64; f+ sym.go.main 13 @ 0x400000; aF @ 0x400000');
    assert.deepEqual(listed().slice(0, 2), [[text + 'wörter', 16, size + 7], [text, [...text].length, size]]);
    assert.match(rz.text('fl~str.'), /^0x00400010 18 str\.gr/);
    assert.match(rz.text('pd 1 @ 0x400000'), /qword str\.gr/);
  },
  'covered-segments'(rz) {
    rz.open('/overlay.elf', readFileSync(join(dirname(sample), 'overlay.elf')));
    const none = 2 ** 64, texts = [['covered greeting', 0x340, none], ['text behind the overlay', 0x3a0, 0x5000a0], ['greeting on top', 0x440, 0x500040]];
    for (const command of ['izj', 'izzj']) {
      const found = JSON.parse(rz.text(command)).filter(({ string }) => /greeting|behind/.test(string));
      assert.deepEqual(found.map(({ string, paddr, vaddr }) => [string, paddr, vaddr]), texts, command);
    }
    const symbols = JSON.parse(rz.text('isj')).filter(({ name }) => /^(first|second|last)/.test(name));
    assert.deepEqual(symbols.map(({ name, paddr, vaddr }) => [name, paddr, vaddr]), [['first', 0x300, 0x500000], ['second', 0x400, 0x500000],
      ['first_text', 0x340, 0x500040], ['second_text', 0x440, 0x500040], ['last_text', 0x3a0, 0x5000a0]]);
    const names = rz.text('fl');
    assert.doesNotMatch(names, /first|covered|LOAD1/);
    assert.match(names, /section\.\.second[^]*LOAD2[^]*second_text[^]*last_text/);
    assert.match(rz.text('CCl'), /\[03\] [^\n]* named \.second"/);
    // the name of a covered section is cleaned like every other.
    const strange = Buffer.from(readFileSync(join(dirname(sample), 'overlay.elf')));
    strange.write('.f\x02 st', strange.indexOf('.first\0'), 'latin1');
    rz.open('/strange.elf', strange);
    assert.deepEqual(JSON.parse(rz.text('iSj')).map(({ name }) => name).filter(name => /^\.(f|second)/.test(name)), ['.f__st', '.second']);
    rz.open('/overlay.elf', readFileSync(join(dirname(sample), 'overlay.elf')));
    rz.text('aaa');
    assert.match(rz.text('pd 1 @ sym.second'), /greeting on top/);
    assert.match(rz.text('afl'), /sym\.second/);
    assert.match(rz.text('avgl'), /^global uint8_t \[16\] second_text @ 0x500040\n[^]*last_text @ 0x5000a0\n$/);
    // a text that is not loaded has no address with another base either.
    rz.raw('/tiny', readFileSync(sample), '', 0, '0x700000');
    const loose = JSON.parse(rz.text('izzj')).filter(({ section }) => section === '.comment');
    assert.ok(loose.length);
    for (const { vaddr } of loose) assert.equal(vaddr, none);
    // 3000 segments with the same texts, all under the last one: each text went through every pair of them, which took half a minute.
    const words = Buffer.from(Array.from({ length: 2000 }, (_, i) => `text number ${i}\0`).join('')), count = 3000, behind = 64 + 56 * (count + 1), many = Buffer.alloc(behind);
    many.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]);
    many.writeUInt16LE(2, 16); many.writeUInt16LE(62, 18); many.writeUInt32LE(1, 20); many.writeBigUInt64LE(64n, 32);
    many.writeUInt16LE(64, 52); many.writeUInt16LE(56, 54); many.writeUInt16LE(count + 1, 56);
    for (let i = 0; i <= count; i++) {
      const at = 64 + 56 * i, last = i === count;
      many.writeUInt32LE(1, at); many.writeUInt32LE(4, at + 4);
      many.writeBigUInt64LE(BigInt(0x400000 + (last ? 0 : 16 * i)), at + 16);
      many.writeBigUInt64LE(BigInt(last ? 0 : behind + words.length), at + 32);
      many.writeBigUInt64LE(BigInt(last ? 1 << 28 : behind + words.length), at + 40);
    }
    rz.open('/many.elf', Buffer.concat([many, words]));
    const start = Date.now(), found = JSON.parse(rz.text('izzj')).filter(({ string }) => string.startsWith('text number'));
    assert.ok(Date.now() - start < 5000, `the texts of ${count} segments took ${Date.now() - start} ms`);
    assert.equal(found.length, 2000);
    assert.ok(found.every(({ vaddr }) => vaddr === none));
  },
  'mips-processors'(rz) {
    rz.open('/code', Buffer.from('7c42f8037c42f8077c0410a40024103a7c0414207085100200851021460410807085102ddc820000', 'hex'));
    const read = (cpu, bits, count, at) => rz.text(`e asm.arch=mips; e cfg.bigendian=true; e asm.bits=${bits}; e "asm.cpu=${cpu}"; pi ${count} @ ${at}`).trim().split('\n');
    const second = ['dext v0, v0, 0, 0x20', 'dins v0, v0, 0, 0x20', 'dsbh v0, a0', 'drotr v0, a0, 0', 'seb v0, a0'], add = 'addu v0, a0, a1';
    assert.deepEqual(read('mips64r2', 64, 5, 0), second);
    assert.deepEqual(read('mips64', 64, 4, 0), Array(4).fill('invalid'));
    // release 1 of 32 bits has no doublewords.
    for (const cpu of ['mips32', 'mips']) assert.deepEqual(read(cpu, 32, 5, 20), ['mul v0, a0, a1', add, 'add.s f2, f2, f4', 'invalid', 'invalid'], cpu);
    // a name of two words keeps the byte order and its own setting.
    assert.deepEqual(read('octeon mips64r2', 64, 5, 0), second);
    assert.equal(read('octeon mips64r2', 64, 1, 24)[0], add);
    assert.deepEqual(read('mips32r2 +nofloat', 32, 2, 24), [add, 'invalid']);
    // the header of a program for octeon gives such a name.
    const object = readFileSync(join(dirname(sample), 'mips64.o'));
    rz.open('/mips64.o', object);
    const code = rz.text('pi 5');
    object.writeUInt32BE(0x808b0000, 48);
    rz.open('/octeon.o', object);
    assert.equal(rz.text('e asm.cpu'), 'octeon mips64r2\n');
    assert.equal(rz.text('pi 5'), code);
    assert.doesNotMatch(code, /invalid/);
  },
  'sparc-64'(rz) {
    rz.open('/code', Buffer.from('c25a2008c2722010832870208530b020', 'hex'));
    const code = ['ldx [o0+8], g1', 'stx g1, [o0+0x10]', 'sllx g1, 0x20, g1', 'srlx g2, 0x20, g2'];
    for (const cpu of ['sparc', 'v9']) {
      assert.deepEqual(rz.text(`e asm.arch=sparc; e cfg.bigendian=true; e asm.bits=64; e asm.cpu=${cpu}; pi 4`).trim().split('\n'), code, cpu);
      assert.deepEqual(JSON.parse(rz.text('aoj 2')).map(({ type }) => type), ['load', 'store'], cpu);
    }
    assert.match(rz.text('e asm.cpu=v8; pi 1'), /invalid/);
    assert.match(rz.text('e asm.bits=32; e asm.cpu=sparc; pi 1'), /invalid/);
  },
  'thumb-arguments'(rz) {
    // adds r0, r0, r1; adds r0, r0, r2; adds r0, r0, r3; bx lr
    rz.raw('/thumb', Buffer.from('40188018c0187047', 'hex'), 'arm', 16, '0x1000');
    rz.text('af');
    const [{ calltype, nargs, regvars }] = JSON.parse(rz.text('afij'));
    assert.deepEqual([calltype, nargs, regvars.map(({ storage }) => storage.reg)], ['arm16', 4, ['r0', 'r1', 'r2', 'r3']]);
    assert.match(rz.text('pd 1 @ 0x1004'), /; arg4/);
    assert.deepEqual(['arm16', 'arm32'].map((name) => rz.text(`tcc ${name}`).trim()), ['r0 arm16 (r0, r1, r2, r3, stack);', 'r0 arm32 (r0, r1, r2, r3, stack);']);
  },
  'written-registers'(rz) {
    // extsw r6, r4; sldi r6, r6, 2; add r3, r3, r6; blr, then neg r6, r4; add r3, r3, r6; blr
    rz.raw('/ppc', Buffer.from('b407867c6417c6781432637c2000804e' + 'd000c47c1432637c2000804e' + 'c1ff21f8300061f8300061e8400021382000804e' + 'fcff6b94', 'hex'), 'ppc', 64, '0x1000');
    for (const at of ['0x1000', '0x1010']) {
      rz.text(`af @ ${at}`);
      assert.deepEqual(JSON.parse(rz.text(`afij @ ${at}`))[0].regvars.map(({ storage }) => storage.reg), ['r3', 'r4']);
    }
    // a positive value is written too, and only its lower half.
    rz.text('aei');
    for (const [from, to] of [['0x7ffffffe', '0x7ffffffe'], ['0x1280000001', '0xffffffff80000001']]) {
      rz.text(`aeip @ 0x1000; ar r4=${from}; ar r6=1; aes`);
      assert.equal(BigInt(rz.text('ar r6').trim().split(' ').at(-1)), BigInt(to));
    }
    // stdu r1, -0x40(r1); std r3, 0x30(r1); ld r3, 0x30(r1); addi r1, r1, 0x40; blr, then stwu r3, -4(r11)
    rz.text('af @ 0x101c');
    assert.deepEqual([...new Set(rz.text('afvl @ 0x101c').match(/(arg|var)_\w+/g))], ['var_10h']);
    assert.deepEqual(JSON.parse(rz.text('aoj 6 @ 0x101c')).map(({ stackptr }) => stackptr ?? 0), [64, 0, 0, -64, 0, 0]);
  },
  'stack-moves'(rz) {
    // movem.l d2-d3, -(sp); subq.l 4, sp; move.l 0x10(sp), d0; add.l 0x14(sp), d0; addq.l 4, sp; movem.l (sp)+, d2-d3; rts
    rz.raw('/m68k', Buffer.from('48e73000598f202f0010d0af0014588f4cdf000c4e75', 'hex'), 'm68k', 32, '0x1000', 1);
    rz.text('af @ 0x1000');
    assert.deepEqual([...new Set(rz.text('afvl @ 0x1000').match(/arg_\w+/g))], ['arg_4h', 'arg_8h']);
    assert.deepEqual(JSON.parse(rz.text('aoj 7 @ 0x1000')).map(({ stackptr }) => stackptr ?? 0), [8, 4, 0, 0, -4, -8, 0]);
  },
  'type-classes'(rz) {
    const shown = (...names) => names.map((name) => rz.text(`tk "${name}"`).trim());
    rz.open('/calls', inflateRawSync(Buffer.from(callbacks, 'base64')));
    rz.text('aa');
    const names = ['int', 'long int', 'char', 'unsigned int', '_Bool', 'double', 'complex double'];
    const classes = ['Signed Integral', 'Signed Integral', 'Signed Integral', 'Unsigned Integral', 'Unsigned Integral', 'Floating', 'None'];
    assert.deepEqual(shown(...names), classes);
    assert.equal(JSON.parse(rz.text('tj "long int"')).size, 64);
    rz.restore('/calls');
    assert.deepEqual(shown(...names), classes);
    // a project from before has none for them.
    rz.restore('/calls', (text) => text.replace(/^(type\.(int|double)\.typeclass=).*$/gm, '$1None'));
    assert.deepEqual(shown(...names), ['None', ...classes.slice(1, 5), 'None', 'None']);
    // a comparison without a sign leaves the type that the source gives an argument.
    rz.open('/optimized', readFileSync(join(dirname(sample), 'optimized')));
    rz.text('aa; aaft');
    assert.match(rz.text('afvl @ main'), /^arg int n @ rdi$/m);
    rz.text('aaaa');
    assert.match(rz.text('afvl @ main'), /^arg int n @ rdi$/m);
    // .stabs "word:t1=r1;-2147483648;2147483647;" "uword:t2=r2;0;4294967295;" "real:t3=r1;8;0;"
    rz.open('/stabs', inflateRawSync(Buffer.from('7ZgxS8NQEMcvbUyjKLTgIi4VCorQ0qSvbZoQcNB2cdDJMaQ2UrC2kryiTjq4ufgR+l38Mn4M7+W9lBC7uDjdD477373LJUemd68Xl0NN0yCjBGVIo0/dZOjeazLPoI5nJ1ABA9bVb7opjKMUpotcFeR5VfYQZqAUtpXlCYIgCIIgCIIgCIL4Vz7OG/rZl7qzgwmJuqtP1A5gR1zzVW0zp0c5fYNWVzpCa6hn5+hWaVeJ6GmInUDCWwmErVt4WsQTl1t+bHlN22J95nR6zPHWsu/BUtbYfmx7bY/ZAzbo9e1B14M4Cmcu74iHHTyC6WJx746Yf9r17yx8Rxhzd2jB3H20fs+dzrvSTbmS0GCvEO8X4oqaKYshCMZJEqRvgSCahDxEN8cRW8nLAw/H6Hks/TRTPHrmIi9PwzHm//KvDtV3G9m3VJXOz4Qc5XT6V7Fuhr6sYrGn2UU7zuUEHOuSDf2EL+Xy31h3BXKfo6l+Yq2zXejn1AAONvSrFequMdHeUPcD', 'base64')));
    rz.text('aa');
    assert.deepEqual(shown('word', 'uword', 'real'), ['Signed Integral', 'Unsigned Integral', 'Floating']);
    // an object of keil for c166 brings the types of its assembler.
    rz.open('/keil', inflateRawSync(Buffer.from('hVJNTBNBGH07u9sffmotqCCgCxRF1FpUfkVb6BZLgEKg8UQCpSzSWLelrcIBky2CAaKJB2PiwaMnLhojyg1MPGE08ag3Dxhve1CjBoPfLpJwc+Yw73vfN9+beTMpB4BAfWOjdKXJ0+DFqGaFGAr29PThC0N+wcMm2H39Az6TEsOBPjlo94Xl3Vhuj7TbfZ2BndjSGegLD0b4jq4Ivj/Nh4Y16i6BY58p8mMd4PzghS2K1ozIXwLREqXIHH8YrNbmN4UYwWuT4KmWPbNizbnNbbMpvQwSg7xTDG46B8FEgqpMZ9/pNlQKHDCLEd0BN2ejjEa55JiyrOehikMHiom7p5fvtLGZClw0B0aIQZyaUNLKjG5FNZMxh3LdCTcTzDYWJZ6l7HvdghoZvPiIJKoYaYlmEyBiyBvFMh7vqm3TeLLpoewahOvRuEpeaPNidioeUxyQeq3j0fRwUlVckMKCoW2B1B163k8b1kFEdAycU5sVsnQ9J6HbwtV0fMxLaIFPZdMagRybSM3RushuqAu03hFTCRK6yzllIZlS1PvELU2+aDHPICaSsWjCSSJ8PJOW4B8URqPqNTe8EbGnq7cr8kHoD/I3lVgtpEGWHq2DFGl7WbT3/A7yAtp864rBEs3FbRiRuRRDSsvdmiEjZ/9t2L2m+US9P1bywGzcpEB1i5fNugUXuhFoHcqkY0MTSiKR9MTw60GpudlwVKApwgI7iRbAhdArN+h5N7/VYQObP4GP9Ln00AY+4e2eoa7WGL+O/a9uebWCXPbzhrlSclyi55ViSTWTjarZDMk7VoOU5zj6vLwgWqw2e15+QaFjn3O/q6j4wMFDJaWHy8orjhyVKquq3TXHjteeqDt56rTnjLf+7LnzDY1NzS2tF9ouXvINf7UbDrDfdIoBA8sGdmFriUzI/gU=', 'base64')));
    rz.text('aa');
    assert.deepEqual(shown('int', 'bit', '<a166 DATA16>', '<a166 NEAR>'), ['Signed Integral', 'Unsigned Integral', 'Unsigned Integral', 'None']);
  },
  'arm-arguments'(rz) {
    // four: add r0, r0, r1; add r0, r0, r2; add r0, r0, r3; bx lr
    // six, behind it: the same with ldr r3, [sp]; add r0, r0, r3; ldr r3, [sp, 4]; add r0, r0, r3
    // caller: six(1, 2, 3, 4, 5, 6) + four(7, 8, 9, 10)
    rz.raw('/arm', Buffer.from('010080e0020080e0030080e01eff2fe1' + '010080e0020080e0030080e000309de5030080e004309de5030080e01eff2fe1'
      + '10402de908d04de20630a0e304308de50530a0e300308de50430a0e30320a0e30210a0e30100a0e3ecffffeb0040a0e1'
      + '0a30a0e30920a0e30810a0e30700a0e3e2ffffeb040080e008d08de21080bde8', 'hex'), 'arm', 32, '0x1000');
    for (const at of ['0x1000', '0x1010', '0x1030']) rz.text(`af @ ${at}`);
    const registers = (at) => JSON.parse(rz.text(`afij @ ${at}`))[0].regvars.map(({ storage }) => storage.reg);
    assert.deepEqual(['0x1000', '0x1010', '0x1030'].map(registers), [['r0', 'r1', 'r2', 'r3'], ['r0', 'r1', 'r2', 'r3'], []]);
    assert.match(rz.text('afvl @ 0x1010'), /arg4 @ r3/);
    assert.match(rz.text('pdf @ 0x1010'), /; arg3\n.*; arg4/);
    assert.equal(rz.text('tcc arm32').trim(), 'r0 arm32 (r0, r1, r2, r3, stack);');
    const swift = JSON.parse(rz.text('tccj')).find(({ name }) => name === 'swift');
    assert.deepEqual([swift.self, swift.error], ['r10', 'r8']);
    if (!manifest.plugins.some(({ name }) => name === 'ghidra')) return;
    const text = rz.text('pdg @ 0x1030');
    assert.match(text, /fcn\.00001010\(1, 2, 3, 4, 5, 6\)/);
    assert.match(text, /fcn\.00001000\(7, 8, 9, 10\)/);
  },
  'heap-dumps'(rz) {
    // the memory of glibc 2.31: the arena at 0x10000, its heap at 0x20000 with two chunks that wait for a thread, and the heap of a thread at 0x30000.
    const bytes = (size, words) => {
      const memory = Buffer.alloc(size);
      for (const [at, ...values] of words) values.forEach((value, i) => memory.writeBigUInt64LE(BigInt(value), at + 8 * i));
      return memory;
    };
    const state = (at, top, next) => [
      [96, top], ...Array.from({ length: 127 }, (_, bin) => [112 + 16 * bin, at + 96 + 16 * bin, at + 96 + 16 * bin]), [2160, next, 0, 1, 0x1000, 0x1000]];
    const files = {
      arena: [0x10000, bytes(2200, state(0x10000, 0x202f0, 0x30020))],
      '[heap]': [0x20000, bytes(0x1000, [[8, 0x291], [16, 2 * 0x10000], [152, 0x202a0], [0x298, 0x31, 0x202d0, 0x20010], [0x2c8, 0x31, 0, 0x20010], [0x2f8, 0xd11]])],
      thread: [0x30000, bytes(0x1000, [[0, 0x30020, 0, 0x1000, 0x1000], ...state(0x30020, 0x30ba0, 0x10000).map(([at, ...values]) => [at + 32, ...values]),
        [0x8c8, 0x295], [0xb58, 0x55], [0xba8, 0x455]])],
    };
    rz.open('/tiny', readFileSync(sample));
    rz.text('e dbg.glibc.tcache=true');
    for (const [name, [address, memory]] of Object.entries(files)) {
      const file = `/${name.replace(/\W/g, '')}.bin`;
      rz.fs.writeFile(file, Uint8Array.from(memory));
      rz.text(`on ${file} ${address}; omn ${name} @ ${address}`);
    }
    // a runtime without a debugger printed nothing.
    const waiting = rz.text('dmhgt');
    assert.match(waiting, /Items: ?2/);
    for (const chunk of ['0x20290', '0x202c0']) assert.ok(waiting.includes(chunk), waiting);
    // it looked for the first chunk where a 32-bit heap has it.
    const chunks = rz.text('dmhg 0x30020');
    assert.ok(chunks.includes('0x30b50') && !/corrupted/i.test(chunks), chunks);
  },
  unavailable(rz) {
    // two plugins of the catalog have no place here, and their commands say so.
    for (const command of ['Frs', 'Fr?', 'o frida://attach/local//1']) {
      assert.match(rz.log(command), /rz-frida attaches to running programs/, command);
      assert.notEqual(rz.run(command).status, 0, command);
    }
    for (const command of ['sil', 'sil?']) {
      assert.match(rz.log(command), /rz-silhouette asks a server/, command);
      assert.notEqual(rz.run(command).status, 0, command);
    }
    rz.open('/tiny', readFileSync(sample));
    for (const command of ['V', 'VV', 'Vp', 'Vpp', 'Vv', 'Ve', 'v', 'e scr.interactive=true; VV']) {
      assert.equal(rz.run(command).status, 2, command);
    }
    for (const command of ['dc', 'dm', 'dmm', 'dsu main', 'dsui x', 'dsuir x', 'dsuf main', 'ood', 'ood a', 'oodf gdb://x', 'oodr a=b',
      'dx 90', 'dxr 90', 'dxa nop', 'dxe x', 'dxs close 0', 'dw', 'dk 9', 'dts+', 'dpa 1', 'dp= 5', 'dp- 5', 'dpk 5', 'dpt= 3', 'dpf',
      'dec', 'des 1', 'desu main', 'dp', 'dpj', 'dpl', 'dplj', 'dpT', 'dpe', 'dpc', 'dpc*', 'dd 0', 'dd- 3', 'ddl', 'ddlj', 'dds 3 0', 'ddd 1 2', 'ddr 3 0 4', 'ddw 3 0 4',
      'dor a=b', 'doe', 'dg', 'dtc', 'dbt', 'dbtj', 'dbt=', 'dbtv', 'dbta', 'dbW 1']) {
      const { status, error } = rz.run(command);
      assert.deepEqual([status, error.trim()], [2, 'Live debugging is not available in this build.'], command);
    }
    for (const command of ['R= 1', 'R!= 3', 'Rg 1234 /tiny', 'Rg! 1234 /tiny', '#!pipe echo hi', '#!c /x.c', '#!cpipe /x.c', '#!lib /x.so']) {
      const { status, error } = rz.run(command);
      assert.equal(status, 2, command);
      assert.match(error, /requires scr\.interactive|not available in this build/, command);
    }
    // without a debugger there are no registers to show and no reason why a process stopped.
    for (const command of ['dr', 'drj', 'drq', 'drt', 'dr=', 'drr']) {
      const { status, error } = rz.run(command);
      assert.equal(status, 2, command);
      assert.match(error, /Failed to read registers\./, command);
    }
    assert.deepEqual([rz.text('di'), rz.text('dij'), rz.text('diq')], ['', '{"stopreason":18446744073709551615}\n', 'dead at 0x00000000\n']);
    assert.match(rz.run('e cfg.debug=true').error, /not available in this build/);
    assert.equal(rz.text('e cfg.debug; e io.va'), 'false\ntrue\n');
    assert.match(rz.text('ol'), /\/tiny/);
    for (const command of ['b~..', 'pd 1~...']) {
      assert.match(rz.log(command), /requires scr\.interactive/, command);
      assert.equal(rz.run(command).status, 2, command);
    }
    // a reset of the settings, or of everything, leaves no way to wait for a key.
    for (const command of ['e-; VV', 'oc /tiny; V']) assert.equal(rz.run(command).status, 2, command);
    assert.doesNotMatch(rz.log('oc /tiny'), /read only/);
    let asked = 0;
    rz.stop(() => ++asked);
    rz.run('aaa');
    rz.stop(undefined);
    assert.ok(asked, 'a stop request is not seen after oc');
    assert.equal(rz.run('q!!').status, 5);
    // `B` asked a terminal for the place of its cursor and waited for the answer.
    const { readSync } = fs;
    fs.readSync = () => assert.fail('read from the terminal');
    rz.text('e basefind.search.start=0; e basefind.search.end=0x10000; B 32');
    fs.readSync = readSync;
    // without a process, a step is emulated.
    rz.text('s main; aei; aeim; aeip');
    const before = rz.text('ar rip');
    rz.text('ds');
    assert.notEqual(rz.text('ar rip'), before);
  },
  'inflate-limit'(rz) {
    // a zstd frame header that promises 1.5 gib, and zlib data that really expands to 1 gib.
    const lie = Buffer.from([0x28, 0xb5, 0x2f, 0xfd, 0xa0, 0, 0, 0, 0x60, 1, 0, 0]);
    const zeros = deflateRawSync(Buffer.alloc(1 << 25), { finishFlush: constants.Z_FULL_FLUSH });
    const bomb = Buffer.concat([Buffer.from([0x78, 0x9c]), ...Array(32).fill(zeros), Buffer.from([3, 0])]);
    for (const [type, payload, limit] of [[2, lie, 1 << 27], [1, bomb, 0x38000000]]) {
      rz.open('/packed', packed(type, 0x60000000, payload));
      rz.text('aa');
      assert.match(rz.text('afl'), /main/);
      assert.ok(rz.heap() < limit, 'heap grew to ' + rz.heap());
      rz = rz.next();
    }
    // 78 bytes of lua code that promise two billion line numbers, or names.
    for (const at of [66, 74]) {
      const code = lua(0);
      code.set(word(0x7fffffff), at);
      const before = rz.heap();
      rz.open('/table.lua', code);
      assert.equal(rz.heap(), before);
    }
    // the second inner function has -21 instructions, so it ends where the first one began, and two billion follow.
    const code = (size, count, inner, end) => [...Array(9).fill(0), 0, 2, 2, ...word(size), ...times(count, () => word(0x800026)), ...end, ...inner];
    const flat = [...code(1, 1, [], []), ...Array(24).fill(0)];
    rz.open('/back.lua', Uint8Array.from([...lua(0).slice(0, 34),
      ...code(1, 1, [...word(0), ...word(0), ...word(0x7fffffff), ...flat, ...flat, ...code(-21, 0, [], [])], [])]));
  },
  'search-cancel'(rz) {
    const bytes = Buffer.alloc(1 << 26);
    for (let at = 0; at < bytes.length; at += 1 << 20) bytes[at] = 1;
    rz.raw('/marks', bytes, 'x86', 64, '0');
    rz.text('e search.in=range; e search.from=0; e search.to=0x1000');
    const start = Date.now();
    for (let i = 0; i < 20; i++) assert.match(rz.text('/xq 01'), /^0x00000000\n$/);
    assert.ok(Date.now() - start < 2000, 'each search waits');
    rz.text('e search.to=0x4000000');
    let asked = 0;
    rz.stop(() => ++asked > 0);
    const hits = rz.text('/xq 01').trim().split('\n').length;
    rz.stop();
    assert.ok(asked > 0 && hits < 64, hits + ' hits after a stop');
    assert.equal(rz.text('/xq 01').trim().split('\n').length, 64);
    // these compare every address of one piece, for seconds or minutes.
    rz.raw('/text', Uint8Array.from({ length: 0x40000 }, (_, i) => (i * i) >> 3), 'x86', 64, '0');
    rz.text('e search.in=range; e search.from=0; e search.to=0x40000');
    for (const command of ['/m', '/ch md5 d41d8cd98f00b204e9800998ecf8427e 16384', '/ce 7.99 8 16384']) {
      const begin = Date.now();
      asked = 0;
      rz.stop(() => ++asked > 2);
      rz.run(command);
      rz.stop();
      assert.ok(asked > 2 && Date.now() - begin < 5000, `${command}: ${asked} questions, ${Date.now() - begin} ms`);
    }
    // eight strings and their addresses, for a file loaded at 0x8000000.
    const image = Buffer.alloc(0x400);
    for (let i = 0; i < 8; i++) {
      image.write('string number ' + i, 0x100 + i * 0x20);
      image.writeUInt32LE(0x8000100 + i * 0x20, i * 4);
    }
    rz.raw('/image', image, 'arm', 32, '0');
    assert.match(rz.text('B 32'), /0x0*8000000/);
    rz.stop(() => true);
    assert.doesNotMatch(rz.run('B 32').text, /0x0*8000000/);
    rz.stop();
    // a single candidate compares every pointer with every string.
    const long = Buffer.alloc(0x14000);
    for (let i = 0; i < 4096; i++) {
      long.write('string number ' + i, 0x4000 + i * 16 );
      long.writeUInt32LE(0x8004000 + i * 16, i * 4);
    }
    rz.raw('/long', long, 'arm', 32, '0');
    rz.text('e basefind.search.start=0x8000000; e basefind.search.end=0x8001000');
    asked = 0;
    rz.stop(() => { asked += 1; return false; });
    rz.text('B 32');
    rz.stop();
    assert.ok(asked > 12, asked + ' questions');
    // a stop freed the hits of an instruction search twice.
    rz.raw('/code', Uint8Array.from({ length: 0x8000 }, (_, i) => [0x89, 0xd8, 0x90][i % 3]), 'x86', 64, '0');
    rz.text('e search.in=range; e search.from=0; e search.to=0x8000');
    for (const command of ['/ad mov', '/ai mov']) {
      const found = () => rz.run(command).text.trim().split('\n').length;
      const all = found();
      asked = 0;
      rz.stop(() => ++asked > 1000);
      const some = found();
      rz.stop();
      assert.ok(some > 1 && some < all, some + ' of ' + all);
      assert.equal(found(), all);
    }
  },
  // a listing with emulation left its hook behind, which took the data of the next analysis for its own. what it did hangs on addresses.
  'emulation-hooks'(rz) {
    const code = Buffer.from('00040011c0035fd6fe0f1ff84000805200000094fe0741f8c0035fd6', 'hex');
    for (let round = 0; round < 12; round++) {
      rz.malloc(8 << round);
      rz.raw('/code', code, 'arm', 64, '0');
      rz.text(round % 2 ? 'e asm.emu=true; pd 7; e asm.emu=false' : 'pds 7');
      rz.text('af');
      rz.text('aae @@F');
      assert.equal(rz.text('axlj'), '[{"from":0,"to":1,"type":"DATA"}]\n');
    }
  },
  // the engine asks in its own loops whether somebody pressed ctrl-c.
  'stop-check'(rz) {
    const stopped = (command) => {
      let asked = 0;
      rz.stop(() => ++asked > 2);
      const { text } = rz.run(command);
      rz.stop();
      assert.ok(asked > 2, command + ' does not ask');
      return text;
    };
    rz.raw('/blank', new Uint8Array(1 << 20), 'x86', 64, '0');
    for (const command of ['px', 'pxw', 'pxr']) {
      assert.ok(stopped(command + ' 0x100000').split('\n').length < 100, command);
    }
    rz.open('/tiny', readFileSync(sample));
    stopped('aaa');
    assert.equal(rz.text('%v 1'), '0x1\n');
  },
  // the interpreter of `aIa` waited for an answer that only its own thread could give.
  'inquiry-threads'(rz) {
    rz.open('/tiny', readFileSync(sample));
    rz.text('aIf @ main');
    assert.match(rz.text('afl'), /^0x\S+ .* main\n$/);
    rz.text('aIa');
    const names = JSON.parse(rz.text('aflj')).map((fn) => fn.name);
    for (const name of ['main', 'entry0', 'sym.inc']) assert.ok(names.includes(name), name);
    let asked = 0;
    rz.open('/tiny', readFileSync(sample));
    rz.stop(() => ++asked > 2);
    rz.run('aIa');
    rz.stop();
    assert.ok(JSON.parse(rz.text('aflj')).length < names.length);
  },
  // classes are flags at the last address, and the name of a stored address went to the offset in front of it.
  'operand-names'(rz) {
    rz.raw('/names', Buffer.from('4180bea10100000848c7c0ffffffff48c7877002000080100000', 'hex'), 'x86', 64, '0');
    rz.text('f class.unknown 1 @ 0xffffffffffffffff');
    rz.text('f obj.table 1 @ 0x1080');
    const expected = ['cmp byte [r14+0x1a1], 0x08', 'mov rax, 0xffffffffffffffff', 'mov qword [rdi+0x270], obj.table'];
    assert.deepEqual(rz.text('pi 3').trim().split('\n'), expected);
    assert.deepEqual(JSON.parse(rz.text('pdj 3')).map((row) => row.disasm), expected);
  },
  // the list of all functions printed its labels nowhere.
  'label-list'(rz) {
    rz.open('/tiny', readFileSync(sample));
    rz.text('aa');
    rz.text('f. here @ main');
    assert.match(rz.text('f.l @ main'), / here   \[main \+ 0\]\n$/);
    assert.equal(rz.text('f.l*'), rz.text('f.l @ main'));
  },
  // the search asked for ctrl-c without saying in which session.
  'pattern-search'(rz) {
    rz.raw('/twice', Buffer.from('0102030405060708'.repeat(512), 'hex'), 'x86', 64, '0');
    let asked = 0;
    rz.stop(() => ++asked > 2);
    rz.run('/p 4');
    rz.stop();
    assert.ok(asked > 2, 'the search does not ask');
  },
  // commands that refused a call their help allows, printed three digits for a byte, took half a minute for a
  // value that is not there, or failed without saying what to change.
  'print-answers'(rz) {
    const bytes = Buffer.alloc(1024, 0x90);
    bytes.set([0x04, 0x82, 0x01, 0x40]);
    rz.raw('/object', bytes, 'x86', 64, '0');
    for (const command of ['pi @ 8', 'pI @ 8', 'pds @ 8', 'pdsj @ 8']) assert.equal(rz.run(command).status, 0, command);
    assert.equal(rz.text('pI 3 @ 8').trim(), 'nop\nnop\nnop');
    assert.equal(rz.text('pI @! 5 @ 8').trim(), Array(5).fill('nop').join('\n'));
    assert.equal(rz.text('pp1 300 @ 0').trim(), Array.from({ length: 300 }, (_, i) => (i & 255).toString(16).padStart(2, '0')).join(''));
    assert.equal(rz.text('pp1 @ 0').trim().length, 512);
    assert.equal(rz.text('pp2 2 @ 0xffff').trim(), 'ffff0000');
    assert.equal(rz.text('ppd/ 0x42414141').trim(), '0');
    const start = Date.now();
    assert.notEqual(rz.run('ppd/ 1').status, 0);
    assert.ok(Date.now() - start < 10000, 'a value that is not in the pattern takes too long');
    rz.text('pfn pair xx');
    assert.equal(rz.text('pf.'), rz.text('pfn'));
    assert.deepEqual(JSON.parse(rz.text('pf.j')), JSON.parse(rz.text('pfnj')));
    rz.text('pf-*');
    assert.match(rz.log('pf.'), /pfo/);
    for (const [command, reason] of [
      ['pFa', /324 bytes.*@!324/], ['pFx', /@!324/], ['pFa @ 8', /Malformed object/], ['CsW @ 8', /at least \d+ characters at 0x0*8\b/],
      ['pxF 1 x 4', /Use b/], ['pxF 1 y b', /Use x/], ['p6d', /not base64/],
    ]) {
      const { status, error } = rz.run(command);
      assert.notEqual(status, 0, command);
      assert.match(error, reason);
    }
    assert.match(rz.text('pFa @! 324'), /OCTET/i);
    rz.raw('/table', [4, 0, 0, 0, 8, 0, 0, 0, ...Array(56).fill(127)], 'x86', 64, '0');
    assert.deepEqual(JSON.parse(rz.text('pxtj')), [{ offset: 0, addr: 4 }, { offset: 4, addr: 8 }]);
    assert.match(rz.log('pxt @ 16'), /no table of offsets/);
    rz.text('gp n4');
    rz.text('gr');
    assert.match(rz.text('gc'), /^egg\.padding : *$/m);
  },
  // x86 object modules were refused for a name of one letter, a full data record or line numbers, and lost
  // 32-bit names, segments with long name numbers, the entry and near calls.
  'object-modules'(rz) {
    const record = (type, ...fields) => {
      const body = fields.flat(), size = body.length + 1;
      const bytes = [type, size & 255, size >> 8, ...body];
      return [...bytes, -bytes.reduce((sum, byte) => sum + byte, 0) & 255];
    };
    const name = (text) => [text.length, ...Buffer.from(text)];
    for (const [wide, code] of ['5589e5e81a005dc3', '5589e5e8180000005dc3'].entries()) {
      const word = (value) => [value & 255, value >> 8, ...(wide ? [0, 0] : [])];
      const names = ['', '_TEXT', 'CODE', ...Array.from({ length: wide * 130 }, (_, i) => 'N' + i), '_LAST', 'DATA'];
      const at = (text) => names.indexOf(text) < 127 ? names.indexOf(text) + 1 : [0x80, names.indexOf(text) + 1];
      const text = Buffer.alloc(1024, 0x90);
      text.write(code, 'hex');
      text.write('5589e55dc3', 0x20, 'hex');
      const bytes = Buffer.from([
        record(0x80, name('a.c')),
        names.map((text) => record(0x96, name(text))),
        record(0x98 + wide, 0x68 + wide, word(1024), at('_TEXT'), at('CODE'), 1),
        record(0x98 + wide, 0x68 + wide, word(16), at('_LAST'), at('DATA'), 1),
        record(0x90 + wide, 0, 1, name('_start'), word(0), 0, name('_add'), word(0x20), 0),
        record(0xa0 + wide, 1, word(0), [...text]),
        wide ? [] : record(0x94, 0, 1, 3, 0, word(0), 9, 0, word(0x20)),
        record(0x8a + wide, 0),
      ].flat(2));
      rz.open('/module.obj', bytes);
      const start = bytes.indexOf(code, 0, 'hex');
      const symbols = JSON.parse(rz.text('isj')).map((symbol) => [symbol.name, symbol.vaddr, symbol.paddr]);
      assert.deepEqual(symbols, [['_start', 0x1000, start], ['_add', 0x1020, start + 0x20]]);
      assert.deepEqual(JSON.parse(rz.text('iSj')).map((section) => [section.name, section.vaddr]), [['TEXT_CODE', 0x1000], ['LAST_DATA', 0x1400]]);
      assert.equal(JSON.parse(rz.text('iej'))[0].vaddr, 0x1000);
      rz.text('aa');
      assert.deepEqual(JSON.parse(rz.text('aflj')).map((fn) => fn.offset), [0x1000, 0x1020]);
      assert.match(rz.text('pi 3 @ 0x1000'), /call sym\._add$/m);
      rz = rz.next();
    }
  },
  // a flag answers to its real name too, so a flag or function with that name moved it to another address.
  'flag-names'(rz) {
    rz.raw('/names', Buffer.alloc(64, 0xc3), 'x86', 64, '0');
    const flags = () => JSON.parse(rz.text('flj')).map((flag) => [flag.name, flag.offset]);
    for (const [name, address] of [['text', 16], ['table', 24]]) {
      rz.text(`f obj.${name} 4 @ ${address}`);
      rz.text(`fN obj.${name} ${name}`);
    }
    assert.equal(Number(rz.text('%v text')), 16);
    rz.text('f text 1 @ 32');
    rz.text('af first @ 48');
    rz.text('afn table @ 48');
    const expected = [['obj.text', 16], ['obj.table', 24], ['text', 32], ['table', 48]];
    assert.deepEqual(flags(), expected);
    assert.equal(Number(rz.text('%v text')), 32);
    rz.text('Ps /names.rzdb');
    rz.text('Po /names.rzdb');
    assert.deepEqual(flags(), expected);
  },
  'flag-order'(rz) {
    // jmp 0x10
    rz.raw('/code', [0xeb, 0x0e, ...Buffer.alloc(62, 0x90)], 'x86', 64, '0');
    for (const address of [0x10, 0x20, 0x30]) {
      for (const name of ['obj.completed.0', 'obj.__TMC_END', 'loc.end', 'zero', 'sym.first']) rz.text(`f+ ${name}_${address} 4 @ ${address}`);
    }
    const shown = () => ['flj', 'fl', 'fdj @ 0x10', 'pd 1 @ 0', 'pd 1 @ 0x10', 'pd 1 @ 0x20', 'pd 1 @ 0x30'].map((command) => rz.text(command));
    const before = shown();
    for (const times of ['once', 'twice']) {
      rz.restore('/code');
      assert.deepEqual(shown(), before, times);
    }
    // a project of the release does not say the order.
    rz.restore('/code', (project) => project.replace(/,"order":\d+/g, ''));
    assert.equal(JSON.parse(rz.text('flj')).length, 15);
  },
  // the sections of a slice count from the start of the whole file, but its strings are read from the slice alone.
  'fat-files'(rz) {
    rz.open('/fat', fat());
    assert.deepEqual(JSON.parse(rz.text('izj')).map((row) => [row.string, row.vaddr, row.paddr, row.section]), [
      ['first words', 0x100000200, 0x1200, '0.__TEXT.__cstring'],
      ['second words', 0x10000020c, 0x120c, '0.__TEXT.__cstring'],
    ]);
  },
  // the slice that somebody chose stays when the file is opened again.
  'reopened-slice'(rz) {
    rz.open('/fat', fat());
    const arch = () => JSON.parse(rz.text('ij')).bin.arch;
    assert.equal(arch(), 'x86');
    rz.text('oa arm 64');
    assert.equal(arch(), 'arm');
    rz.text('o /fat');
    assert.equal(arch(), 'arm');
    assert.deepEqual(JSON.parse(rz.text('izj')).map((row) => [row.string, row.paddr]), [['other words', 0x2200]]);
  },
  // an elf gives offsets of the file already, also when its first segment starts behind the beginning.
  'string-offsets'(rz) {
    for (const address of [0, 0x8000]) {
      rz.open('/segment', segment(address));
      const strings = [['first words', address + 0x10, 0x1010], ['second words', address + 0x1c, 0x101c]];
      const rows = (command) => JSON.parse(rz.text(command)).map((row) => [row.string, row.vaddr, row.paddr]);
      assert.deepEqual(rows('izj'), strings);
      assert.deepEqual(rows('izzj').filter(([text]) => text.endsWith('words')), strings);
      assert.equal(Number(rz.text('%v str.first_words')), address + 0x10);
      assert.equal(rz.text('ps @ str.second_words'), 'second words\n');
      rz.text(`af @ ${address}`);
      assert.deepEqual(JSON.parse(rz.text('axtj @ str.first_words')).map((row) => row.from), [address]);
    }
  },
  // an instruction can be there for its flags alone.
  'zero-register'(rz) {
    // each behind a comparison that sets the carry
    rz.raw('/flags', Buffer.from('1f0000eb3f0103fa1f0000eb3f01033a', 'hex'), 'arm', 64, '0');
    assert.equal(rz.text('pi 4'), 'cmp x0, x0\nsbcs xzr, x9, x3\ncmp x0, x0\nadcs wzr, w9, w3\n');
    assert.doesNotMatch(rz.text('aoip 4'), /unk_|null/);
    const flags = (address, x9, x3) => {
      rz.text(`s ${address}`);
      rz.text('aezi');
      rz.text(`aezv x9 ${x9}`);
      rz.text(`aezv x3 ${x3}`);
      rz.text('aezs 2');
      return ['zf', 'nf', 'cf'].filter((name) => rz.text(`aezv ${name}`).includes('true')).join(' ');
    };
    assert.deepEqual([[5, 5], [3, 5], [7, 5]].map((values) => flags(0, ...values)), ['zf cf', 'nf', 'cf']);
    assert.deepEqual([['0xfffffffe', 1], [1, 2]].map((values) => flags(8, ...values)), ['zf cf', '']);
  },
  // mdt claims an elf by its flags and refuses it by its name.
  'refused-files'(rz) {
    const format = () => JSON.parse(rz.text('ij')).core.format;
    rz.open('/amss.bin', segment(0x8000, 0x7000005));
    assert.equal(format(), 'elf');
    assert.equal(rz.text('pi 1 @ entry0').trim(), 'push str.first_words');
    rz.open('/notes.mdt', Buffer.from('nothing but words'));
    assert.equal(format(), 'any');
    // a loader that nobody can stand in for still fails.
    const broken = segment(0x8000).subarray(0, 40);
    rz.open('/broken', broken);
    assert.equal(format(), undefined);
  },
  // new settings and official projects bring back what the session had changed.
  settings(rz) {
    const state = () => ['scr.color', 'scr.prompt', 'scr.utf8', 'io.cache', 'search.str.max_region_size'].map((name) => rz.text('e ' + name).trim()).join(' ');
    rz.open('/tiny', readFileSync(sample), 1);
    const start = state();
    assert.match(start, /^0 false false true /);
    rz.text('wx 9090 @ main');
    rz.text('e-');
    assert.equal(state(), start);
    rz.text('wx cccc @ main');
    assert.equal(rz.text('wc').trim().split('\n').length, 2);
    rz.text('Ps /limit.rzdb');
    rz.fs.writeFile('/limit.rzdb', rz.fs.readFile('/limit.rzdb', { encoding: 'utf8' }).replace(/(max_region_size)=\S+/, '$1=0x00a00000'));
    rz.text('Po /limit.rzdb');
    assert.equal(state().split(' ')[4], start.split(' ')[4]);
    rz.text('e search.str.max_region_size=0x1400000');
    assert.equal(Number(state().split(' ')[4]), 0x1400000);
    // the only processor of 4 bits.
    rz.raw('/four', Uint8Array.from([0xd0, 0xf0]), 'i4004', 4, '0');
    assert.match(rz.text('pi 2'), /^ldm +0\nclb\n$/);
  },
  // without a stop the list is cut, with status 0.
  'out-of-memory'(rz) {
    rz.raw('/words', Buffer.from('words\0'.repeat(100000)), 'x86', 64, '0');
    assert.equal(JSON.parse(rz.text('izzj')).length, 100000);
    for (let size = 1 << 30; size >= 1 << 20;) if (!rz.malloc(size)) size /= 2;
    assert.throws(() => rz.text('izzj'), /out of memory/);
  },
  // so does a browser that gives less than the engine may have.
  'refused-memory'(rz) {
    rz.raw('/words', Buffer.from('words\0'.repeat(1000000)), 'x86', 64, '0');
    WebAssembly.Memory.prototype.grow = () => { throw new RangeError('refused'); };
    assert.throws(() => rz.text('izzj'), /out of memory/);
  },
  // a pointer above 2 gib is a negative number in javascript.
  'large-memory'(rz) {
    const report = () => {
      rz.open('/tiny', readFileSync(sample));
      return ['aa', 'aflj', 'pdfj @ main', 'agf @ main', 'izj', 'tsl', 'px 4096 @ main'].map((command) => rz.text(command));
    };
    const low = report();
    rz = rz.next();
    for (let left = 5; left; left--) assert.ok(rz.malloc(2 ** 29));
    assert.ok(rz.heap() > 5 * 2 ** 29);
    // what is free below is taken, so the rest gets addresses above.
    for (const size of [2 ** 20, 2 ** 14, 2 ** 10, 2 ** 6, 16]) while (rz.malloc(size) < 2 ** 31);
    assert.deepEqual(report(), low);
    rz.restore('/tiny');
    assert.equal(rz.text('aflj'), low[1]);
  },
  'signature-memory'(rz) {
    // 146,000 lines of names, of which nothing can fit this function. 165 mb without the patch.
    rz.raw('/code', [0x31, 0xc0, 0xc3], 'x86', 64, '0');
    rz.text('af @ 0');
    const before = rz.heap();
    rz.text(`Fs ${signatures}/elf/x86/64/ubuntu-openssl.sig`);
    assert.ok(rz.heap() - before < 40 * 2 ** 20, 'heap grew by ' + (rz.heap() - before));
    // functions that begin alike cost no more than others: names are asked for faster than the functions are found.
    rz.raw('/alike', Buffer.from('e801000000c3'.repeat(20000) + 'c3', 'hex'), 'x86', 64, '0');
    const took = (command) => {
      const start = performance.now();
      rz.text(command);
      return performance.now() - start;
    };
    const found = took('aac');
    assert.equal(rz.text('aflc').trim(), '20000');
    const named = took(`Fs ${signatures}/elf/x86/64/ubuntu-libgcc-10.sig`);
    assert.ok(named < found, `${named} ms for the names, ${found} for the functions`);
  },
  // the console kept all of an answer of which the caller takes the first part.
  'output-limit'(rz) {
    const size = 1 << 25;
    rz.raw('/full', new Uint8Array(size).fill(0xff), 'x86', 64, '0');
    const before = rz.heap();
    for (const [command, start] of [['p8', 'ffffff'], ['px', '- offset -'], ['pxj', '[255,255,']]) {
      const { status, text, size: said } = rz.run(`${command} ${size}`, 1000);
      assert.equal(status, 0, command);
      assert.ok(text.length === 1000 && text.startsWith(start) && said > 1000, command + ': ' + said + ' ' + text.slice(0, 40));
      assert.ok(rz.heap() - before < 1.8 * size, command + ': heap grew by ' + (rz.heap() - before));
    }
    const listing = rz.text('pd 2000');
    assert.deepEqual([rz.run('pd 2000', 1000).size, rz.run('pd 2000', 1000).text], [listing.length, listing.slice(0, 1000)]);
    assert.equal(rz.run('pr 1000', 1000).size, 1000);
    // a filter, a file and a substitution take all of it.
    assert.equal(rz.run('p8 5000~?', 100).text, '1\n');
    assert.equal(rz.run('p8 5000~{:2..4}', 100).size, rz.text('p8 5000~{:2..4}').length);
    rz.run('p8 5000 > /all', 100);
    assert.equal(rz.fs.readFile('/all').length, 10001);
    assert.equal(rz.run('echo `p8 5000`', 100).size, 10001);
    // the question whether to stop tells how much there is.
    const told = (command) => {
      let most = 0;
      rz.stop((written) => { most = Math.max(most, written); return written > 1000; });
      const { size: said } = rz.run(command, 1000);
      rz.stop();
      return [most, said];
    };
    const [most, said] = told('pd 2000');
    assert.ok(most > 1000 && said > 1000 && said < 5000, most + ' of ' + said);
    assert.equal(told('pd 2000~?')[0], 0);
  },
  'later-files'(rz) {
    rz.raw('/code', [0x31, 0xc0, 0xc3], 'x86', 64, '0');
    rz.text('af @ 0');
    const { later } = manifest;
    const asked = [];
    rz.later((digest, name, bytes) => {
      asked.push(name);
      assert.deepEqual({ sha256: digest, bytes }, later[name]);
      return readFileSync(join(directory, 'data', digest));
    });
    assert.equal(rz.text('Fl').match(/\.sig/g).length, Object.keys(later).filter(name => name.startsWith('sigdb/')).length);
    assert.deepEqual(asked, []);
    rz.text('Fa elf/x86/64/');
    assert.deepEqual(asked.sort(), Object.keys(later).filter(name => name.startsWith('sigdb/elf/x86/64/')).sort());
    rz.later((digest, name) => {
      if (name.endsWith('/ubuntu-musl.sig')) throw new Error('no connection');
      return readFileSync(join(directory, 'data', digest));
    });
    rz.run('Fa elf/x86/64/ubuntu-mu 2> /said');
    assert.match(rz.fs.readFile('/said', { encoding: 'utf8' }), /ERROR: sigdb\/elf\/x86\/64\/ubuntu-musl\.sig could not be read: no connection/);
  },
  'linked-plugins'(rz) {
    const names = Object.keys(JSON.parse(rz.text('?*j'))).map((name) => name.split(' ')[0]);
    for (const { name, commands } of manifest.plugins) {
      for (const command of commands) assert.ok(names.includes(command), `${name}: ${command}`);
    }
  },
  'mc7/header'(rz) {
    rz.open('/block', step7);
    assert.match(rz.text('iHj'), /"2022\/09\/06 15:19:45\.960"/);
    const parts = JSON.parse(rz.text('iSj')).map(({ name, paddr, size }) => [name, paddr, size]);
    assert.deepEqual(parts, [['code', 36, 36], ['interface', 72, 28], ['segment', 100, 6]]);
    assert.equal(rz.text('pi 1 @ 70').trim(), 'BE');
  },
  'mc7/jumps'(rz) {
    // a display number, a jump over an end, a jump with a condition, an end with a condition, two ends.
    rz.raw('/code', Buffer.from('1001700b00036500fff80004050065001002' + '6501', 'hex'), 'mc7', 32, '0', 1);
    assert.equal(rz.text('pi 1 @ 2'), 'JU 0x8\n');
    rz.text('af @ 0');
    const blocks = JSON.parse(rz.text('afbj @ 0')).map(({ addr }) => addr);
    for (const start of [0, 8, 12, 16]) assert.ok(blocks.includes(start), `${start} of ${blocks}`);
    assert.ok(!blocks.includes(6), `${blocks}`);
  },
  'kvx/bundles'(rz) {
    rz.raw('/code', Buffer.from(kvx, 'hex'), 'kvx', 64, '0');
    assert.equal(rz.text('pi 6'), 'make $r0 = 0x12345678\nld $r1 = 0x8[$r12] ;;\ncb.dnez $r1? 0x20\naddd $r2 = $r0, $r1 ;;\ncall 0x34\nnop ;;\n');
    rz.text('af @ 0');
    assert.deepEqual(JSON.parse(rz.text('afbj @ 0')).map(({ addr }) => addr).sort((a, b) => a - b), [0, 0x14, 0x1c, 0x20]);
    // two loads want the same unit.
    assert.equal(rz.text('pi 1 @ 0x2c'), 'invalid\n');
    assert.equal(JSON.parse(rz.text('aoj 1 @ 0x2c'))[0].type, 'ill');
    rz.text('pi 2 @ 0xc; e io.cache=true; wx 4000cd71 @ 0x10');
    assert.equal(rz.text('pi 1 @ 0x10'), 'addd $r51 = $r0, $r1 ;;\n');
  },
  'kvx/names'(rz) {
    rz.raw('/code', Buffer.from(kvx, 'hex'), 'kvx', 64, '0');
    assert.equal(rz.text('pi 2 @ 0x34'), 'alignv $a1 = $a2, $a3, 0x4\ncopyo $r0r1r2r3 = $r4r5r6r7 ;;\n');
    assert.deepEqual(JSON.parse(rz.text('aoj 2 @ 0x20')).map(({ type }) => type), ['sub', 'store']);
  },
  'yara/search'(rz) {
    // a match across the first megabyte, one at the end, and a header that names a place behind it.
    const file = Buffer.alloc(3 << 20), places = [(1 << 20) - 6, file.length - 12];
    for (const at of places) file.write('found here', at);
    rz.open('/large', file);
    const digest = createHash('sha256').update(file).digest('hex');
    rz.fs.mkdir('/rules');
    rz.fs.writeFile('/rules/first.yar', `import "hash"\nimport "console"\ninclude "second.yar"\nrule text { strings: $here = "found here" condition: #here == 2 }
rule whole { condition: hash.sha256(0, filesize) == "${digest}" and console.log("asked") }`);
    rz.fs.writeFile('/rules/second.yar', 'rule nothing { strings: $a = "not there" condition: $a }');
    const found = () => JSON.parse(rz.text('yaraMj')).map(({ name, offset, size }) => [name, offset, size]);
    assert.equal(rz.text('yaral /rules/first.yar'), 'asked\n3 matches (check yaraM)\n');
    const expected = [['yara.match.pa.whole_0', 0, 1], ...places.map((at) => [`yara.match.pa.text_here_${at.toString(16)}`, at, 10])];
    assert.deepEqual(found(), expected);
    assert.equal(rz.text('yaraMq'), expected.map(([name]) => `${name}\n`).join(''));
    assert.equal(rz.text('yaraM'), expected.map(([name, at, size]) => `0x${at.toString(16)} 0x${size.toString(16)} ${name}\n`).join(''));
    rz.text('fs *; f- yara*');
    rz.fs.writeFile('/slow.yar', 'rule slow { condition: for all i in (0..4000000000) : (uint8(i % filesize) < 256) }');
    const refused = (command, reason) => {
      assert.match(rz.log(command), reason);
      assert.notEqual(rz.run(command).status, 0, command);
      assert.deepEqual(found(), []);
    };
    let asked = 0;
    rz.stop(() => ++asked > 50);
    refused('yaral /slow.yar', /the search was stopped/);
    rz.stop();
    rz.text('e yara.timeout=1');
    refused('yaral /slow.yar', /took longer than yara\.timeout allows/);
    rz.text('e yara.timeout=300');
    rz.fs.writeFile('/wrong.yar', 'rule wrong {\n condition: nowhere }');
    assert.equal(rz.log('yaral /wrong.yar').trim(), 'ERROR: YARA: /wrong.yar:2: undefined identifier "nowhere"');
    refused('yaral /none.yar', /'\/none\.yar' cannot be opened/);
    refused('yarad /rules', /duplicated identifier "nothing"/);
    // the only quotient of two numbers that is too large.
    rz.fs.writeFile('/quotient.yar', ['\\', '%'].map((sign, at) => `rule large${at} { condition: defined ((-9223372036854775807 - 1) ${sign} -1) }`).join('\n'));
    assert.equal(rz.text('yaral /quotient.yar'), '0 matches (check yaraM)\n');
    rz.sparse('/huge', 2 ** 32 - 1);
    refused('yaral /rules/first.yar', /bytes of the file do not fit into the memory/);
  },
  'yara/compile'(rz) {
    rz.raw('/code', [0x31, 0xc0, 0xc3], 'x86', 64, '0');
    rz.fs.mkdir('/includes');
    for (let i = 0; i < 15; i++) rz.fs.writeFile(`/includes/${i}.yar`, i < 14 ? `include "${i + 1}.yar"\n`.repeat(10) : '// end\n');
    const names = Array.from({ length: 9999 }, (_, i) => `$a${i} = "text${i}"`).join('\n');
    rz.fs.writeFile('/sets.yar', `rule sets { strings: ${names} condition: any of (${Array(20000).fill('$a*')}) }`);
    let asked = 0;
    for (const [file, times] of [['/includes/0.yar', 1000], ['/sets.yar', 100]]) {
      asked = 0;
      rz.stop(() => ++asked > times);
      assert.equal(rz.log(`yaral ${file}`).trim(), 'ERROR: YARA: the search was stopped');
      assert.notEqual(rz.run(`yaral ${file}`).status, 0, file);
    }
    rz.stop();
    assert.match(rz.log('yaral /sets.yar'), /^ERROR: YARA: \/sets\.yar:\d+: not enough memory/);
    // parts that repeat each other double the code each time.
    const repeated = (times, many) => rz.fs.writeFile('/repeated.yar', `rule repeated { strings: $a = /${'('.repeat(times)}ab${`){${many}}`.repeat(times)}/ condition: $a }`);
    repeated(60, 2);
    assert.equal(rz.log('yaral /repeated.yar').trim(), 'ERROR: YARA: /repeated.yar:1: regular expression is too large');
    repeated(3, 2);
    rz.open('/text', Buffer.from('ab'.repeat(8)));
    assert.equal(rz.text('yaral /repeated.yar'), '1 matches (check yaraM)\n');
    // 20,000 rules that each match at every place, and as many that read on for a long time at each.
    const everywhere = (expression) => rz.fs.writeFile('/everywhere.yar', Array.from({ length: 20000 }, (_, i) => `rule r${i} { strings: $a = /${expression}/s condition: $a }`).join('\n'));
    rz.open('/long', Buffer.from('ab'.repeat(5000)));
    everywhere('.*a.*');
    assert.match(rz.log('yaral /everywhere.yar'), /ERROR: YARA: there is not enough memory for the search\s*$/);
    everywhere('abab.{0,200}[^x]{0,200}Q');
    asked = 0;
    rz.stop(() => ++asked > 2000);
    assert.match(rz.log('yaral /everywhere.yar'), /ERROR: YARA: the search was stopped\s*$/);
    rz.stop();
  },
  'yara/later'(rz) {
    // a session that uses no rules does not read yara. what could not be read is asked for again, also in the next session.
    const read = [];
    const reading = answer => rz.later((digest, name) => {
      if (name === 'plugins/yara.so') read.push(name);
      return answer(join(directory, 'data', digest));
    }, () => {});
    reading(readFileSync);
    rz.raw('/code', [0x31, 0xc0, 0xc3], 'x86', 64, '0');
    rz.fs.writeFile('/first.yar', 'rule first { strings: $a = { 31 c0 c3 } condition: $a }');
    rz.text('yaraM; yaras; yaram');
    assert.deepEqual(read, []);
    reading(() => { throw new Error('no connection'); });
    for (const command of ['yaral /first.yar', 'yarad /', 'yaral /first.yar']) {
      assert.equal(rz.log(command).trim(), 'ERROR: plugins/yara.so could not be read: no connection\nERROR: yara cannot be used: the file cannot be read');
      assert.notEqual(rz.run(command).status, 0, command);
      assert.equal(rz.text('yaraMq'), '');
    }
    reading(readFileSync);
    read.length = 0;
    for (let session = 0; session < 3; session++) {
      assert.equal(rz.text('yaral /first.yar'), '1 matches (check yaraM)\n');
      rz = rz.next();
      rz.raw('/code', [0x31, 0xc0, 0xc3], 'x86', 64, '0');
    }
    assert.deepEqual(read, ['plugins/yara.so']);
  },
  'yara/rules'(rz) {
    const wide = Buffer.from('wide text', 'utf16le');
    const file = Buffer.concat([Buffer.from('a "quoted"\\\t\x07\x1f\xe9 text\0', 'latin1'), wide, Buffer.alloc(4), Buffer.from('zero\0inside', 'latin1')]);
    const at = [0, file.indexOf(wide), file.indexOf('zero')];
    const matches = (count) => {
      rz.text('yarac made > /made.yar');
      assert.equal(rz.text('yaral /made.yar'), `${count} matches (check yaraM)\n`);
      return rz.fs.readFile('/made.yar', { encoding: 'utf8' });
    };
    rz.open('/text', file);
    assert.match(rz.log('yarac empty'), /the rule has no strings/);
    rz.text(`yarasas plain ${at[1]} @ ${at[0]}; yarasas wide ${wide.length + 4} @ ${at[1]}; yarasas zero 11 @ ${at[2]}`);
    rz.text('e yara.tags=one,two; yarama author "\\"me\\""; yarama level -5; yarama known trueish; yarama entropy; yarama md5; yarama version 1.5');
    const rule = matches(3);
    for (const line of ['rule made: one two', '\t\tauthor = "\\"me\\""', '\t\tlevel = -5', '\t\tknown = "trueish"', '\t\tversion = "1.5"',
      '\t\t$plain = "a \\"quoted\\"\\\\\\t\\x07\\x1f\\xe9 text"', '\t\t$wide = "wide text" wide', '\t\t$zero = "zero\\x00inside"']) {
      assert.ok(rule.split('\n').includes(line), `${line} in ${rule}`);
    }
    assert.match(rule, /\t\tmd5 = "[0-9a-f]{32}"\n/);
    assert.match(rule, /\t\tentropy = "\d\.\d+"\n/);
    for (const [command, reason] of [['yarac 1st', /rule name contains an invalid char/], ['yarac private', /yara does not take the rule/],
      ['yarasab plain 4 @ 1', /already exists/], ['yarasab a-b 4 @ 1', /string name contains an invalid char/], ['yarama a-b c', /metadata name contains an invalid char/],
      ['yarasr yara.rule.str.none', /there is no yara rule flag/], ['yaramr none', /there is no metadata none/]]) {
      assert.match(rz.log(command), reason);
      assert.notEqual(rz.run(command).status, 0, command);
    }
    // half of a byte is masked. comments name the address of the instruction.
    rz.raw('/thumb', Buffer.from('00bf124800f002f87047', 'hex'), 'arm', 16, '0x1000');
    rz.text('yarasam masked 10 @ 0x1000; yarasau whole 4 @ 0x1004');
    const code = matches(2);
    assert.match(code, /\n\t\t\t1\? \?\? \/\/ ldr r0, \[/);
    assert.match(code, /\n\t\t\t00 F0 02 F8 \/\/ bl 0x100c\n/);
  },
  'zpu/names'(rz) {
    rz.raw('/code', Buffer.from('1521505270717385', 'hex'), 'zpu', 32, '0', 1);
    assert.equal(rz.text('pi 8'), 'ADDTOP 5\nEMULATE 1\nPOP\nSTORESP 2\nDUP\nDUPSTACKB\nLOADSP 3\nIM 5\n');
  },
  'jaguar-gpu/words'(rz) {
    rz.raw('/code', Buffer.from('9802567812347fe3fc24d7e0', 'hex'), 'jaguar-gpu', 32, '0', 1);
    assert.equal(rz.text('pi 4'), 'movei   0x12345678, r2\ncmpq    -0x1, r3\nunpack  r4\njmp     0x0000000A\n');
  },
  'svd/reader'(rz) {
    const registers = () => JSON.parse(rz.text('flj')).map(({ name, offset, size }) => [name, offset, size]);
    const file = (inside) => `<device><size>32</size><peripherals>${inside}</peripherals></device>`;
    const timer = `<peripheral><name>TIM1</name><baseAddress>0x80000000</baseAddress><registers>
      <register><name>MODE</name><description>Output\n        mode</description><addressOffset>4</addressOffset></register>
      <register><name>MODE_IN</name><description>Input mode</description><addressOffset>4</addressOffset><size>0x10</size></register>
      <cluster><name>CH[%s]</name><dim>2</dim><dimIncrement>8</dimIncrement><addressOffset>0x10</addressOffset>
        <register><name>COUNT</name><addressOffset>0</addressOffset></register></cluster>
    </registers></peripheral>`;
    const refused = (text, reason) => {
      if (text) rz.fs.writeFile('/device.svd', text);
      const before = registers();
      assert.throws(() => rz.text(text ? 'svd /device.svd' : 'svd /nothing.svd'), reason);
      assert.deepEqual(registers(), before);
    };
    rz.raw('/code', Buffer.alloc(16), 'arm', 32, '0', 1);
    rz.fs.writeFile('/device.svd', file(`${timer}<peripheral derivedFrom="TIM1"><name>TIM2</name><baseAddress>0x80000400</baseAddress></peripheral>`));
    rz.text('svd /device.svd');
    const [first, second] = [0x80000000, 0x80000400].map((base, at) => [['MODE', 4, 4], ['MODE_IN', 4, 2], ['CH0.COUNT', 0x10, 4], ['CH1.COUNT', 0x18, 4]]
      .map(([name, offset, size]) => [`TIM${at + 1}.${name}`, base + offset, size]));
    assert.deepEqual(registers().sort(), [...first, ...second].sort());
    assert.equal(rz.text('CC. @ TIM1.MODE').trim(), 'Output mode; Input mode');
    refused('', /cannot read \/nothing\.svd/);
    refused('<html></html>', /describes no registers/);
    refused(file(timer).slice(0, 300), /ends before its last element is closed/);
    refused('<device><a></b>', /line 1: .*not valid XML/);
    refused(file(timer.replace('0x80000000', 'here')), /"here" is not a number for baseAddress/);
    refused(file(timer.replace('<dim>2<', '<dim>400000<')), /more than 100000 registers/);
    let asked = 0;
    rz.stop(() => ++asked > 2);
    refused(file(timer.replace('<dim>2<', '<dim>90000<')), /stopped/);
    rz.stop();
    const before = [rz.text('flj'), rz.text('CClj')];
    rz.text('Ps /device.rzdb; f-*; CC-*; Po /device.rzdb');
    assert.deepEqual([rz.text('flj'), rz.text('CClj')], before);
    refused(file(timer.replace('<dim>2<', '<dim>40000<').replace('COUNT', 'C'.repeat(10000))), /take more than 256 MiB/);
    const at = '<addressOffset>0</addressOffset>';
    const twice = (level) => `<cluster><name>L${level}</name>${at}${`<cluster${level ? ` derivedFrom="L${level - 1}"` : ''}><name>X</name>${at}</cluster>`.repeat(2)}</cluster>`;
    const levels = Array.from({ length: 31 }, (_, level) => twice(level)).join('');
    refused(file(timer.replace('</registers>', `${levels}<register derivedFrom="L30${'.X'.repeat(31)}.Y"><name>LAST</name>${at}</register></registers>`)), /fits too many places/);
  },
  'jsdec/x86'(rz) { decompile(rz, 'x86', 0, x86); },
  'jsdec/ppc'(rz) { decompile(rz, 'ppc', 1, powerpc); },
  // functions of a c compiler for every processor: what the text does has to be what the function does.
  'jsdec/results'(rz) {
    const { code, wrong } = require('./decompiler/results.cjs');
    const found = [];
    for (const [key, { file, arch, bits, big, cpu, functions }] of Object.entries(code)) for (const [name, address, hex] of functions) {
      if (file) rz.open('/module', Buffer.from(file, 'hex'));
      else rz.raw('/function', Buffer.from(hex, 'hex'), arch, bits, String(address), big);
      if (cpu) rz.text(`e asm.cpu=${cpu}`);
      rz.text(`e jsdec.casts=true; af @ ${address}`);
      const text = rz.text(`pdd @ ${address}`);
      let why;
      try { why = wrong(key, name, text); } catch (error) { why = error.message; }
      if (why) found.push(`${key} ${name}: ${why}\n${text}`);
      rz = rz.next();
    }
    assert.deepEqual(found, []);
    const shown = (arch, bits, big, hex, address = 0) => {
      rz.raw('/function', Buffer.from(hex, 'hex'), arch, bits, String(address), big);
      rz.text(`e jsdec.casts=true; af @ ${address}`);
      const text = rz.text(`pdd @ ${address}`);
      // the colours of the page change nothing.
      const coloured = rz.text(`e scr.color=3; pdd @ ${address}; e scr.color=0`);
      assert.match(coloured, /\x1b\[/);
      assert.equal(coloured.replace(/\x1b\[[\d;]*m/g, ''), text);
      rz = rz.next();
      return text.slice(text.indexOf('{')).replace(/\s+/g, ' ').trim();
    };
    for (const { arch, bits, big, functions } of Object.values(code).filter(({ file }) => !file)) shown(arch, bits, big, functions[0][2], functions[0][1]);
    // position independent powerpc calls the next instruction, which leaves the flags alone. cmpwi r3, 0; bcl 20, 31, .+4; mflr r30; ble .+8; li r3, 1; blr
    const next = shown('ppc', 32, 1, '2c030000429f00057fc802a640810008386000014e800020', 0x1000);
    assert.match(next, /lr = 0x1008; r30 = lr;/);
    assert.ok(!next.includes('__asm'), next);
    // a jump through a register or memory comes back to the caller of the function. test edi, edi; je; jmp; mov eax, 3; ret
    assert.match(shown('x86', 64, 0, '85ff7402ffe0b803000000c3'), /\{ return void \(\*rax\)\(\) \(\); \} eax = (0x0)?3; return eax; \}$/);
    assert.match(shown('x86', 64, 0, '85ff7406ff2500010000b803000000c3'), /\{ return uint64_t \(\*0x0+10a\)\(\) \(\); \} eax = (0x0)?3; return eax; \}$/);
    // and edi, 7; jmp qword [rdi*8 + 0x402030]
    assert.match(shown('x86', 64, 0, '83e707ff24fd30204000'), /return uint64_t \(\*\(rdi ?\* ?8 ?\+ ?0x402030\)\)\(\) \(\);/);
    // what breaks a part of the script stays assembly, and the rest of the function is there. swap a; inc a; ret and add-int/2addr v1, v2; ^breakpoint
    assert.match(shown('8051', 8, 0, 'c40422'), /__asm \("swap a"\); a\+\+;/);
    assert.match(shown('dalvik', 32, 0, 'b021ec1b43af0f01'), /v1 \+= v2; __asm \("\^breakpoint [^"]*"\);/);
  },
  // int calls(int v) { state = v; outside(v, one(v, 2) + state); return hook(v, 7) - state; }
  // void bytes(int n) { memset(&state, 5, n); state = __builtin_wasm_memory_grow(0, n); }
  'jsdec/wasm'(rz) {
    rz.open('/calls.wasm', Buffer.from('0061736d0100000001160460027f7f017f60017f017f60027f7e017f60017f00020f0103656e76076f75747369646500000303020103040501700101010503010002071a03066d656d6f727902000563616c6c73000105627974657300020a44022b00418008200036020020002000200041026a6a10001a200042074184082802001102004180082802006b0b160041800841052000fc0b00418008200040003602000b', 'hex'));
    rz.text('e jsdec.casts=true; aa');
    const body = (at) => rz.text(`pdd @ ${at}`).replace(/^[^]*?\n(?=\w+ \w+ \()/, '').replace(/^ +int32_t stack_\d;$/gm, '').replace(/\s+/g, ' ').trim();
    assert.equal(body('0x63'), 'int32_t entry0 (int32_t arg_0) { *((int32_t*) (_memory + 0x400)) = arg_0; stack_0 = outside (arg_0, arg_0 + (arg_0 + 2)); '
      + 'stack_1 = *((int32_t*) (_memory + 0x404)); stack_2 = table_0[stack_1] (arg_0, 7); stack_3 = *((int32_t*) (_memory + 0x400)); return stack_2 - stack_3; }');
    assert.equal(body('0x8f'), 'void fcn_2 (int32_t arg_0) { memset (_memory + 0x400, 5, arg_0); stack_0 = __builtin_wasm_memory_grow (0, arg_0); *((int32_t*) (_memory + 0x400)) = stack_0; return; }');
    // int last(int v) { for (;;) switch (v) { case 0: v = 265; continue; default: return v; } }
    // 265 is the address of the exports, and the analysis stops at the jump back.
    rz = rz.next();
    rz.open('/last.wasm', Buffer.from(`0061736d0100000000f0010178${'00'.repeat(238)}01060160017f017f03020100070801046c61737400000a1c011a00`
      + '02400340024020000e0100020b41890221000c000b0b20000b', 'hex'));
    rz.text('e jsdec.casts=true; aa');
    assert.equal(body('0x116'), 'int32_t entry0 (int32_t arg_0) { do { switch ((uint32_t) arg_0) { case 0: goto label_0; default: goto label_1; } '
      + 'label_0: arg_0 = 265; } while (1); label_1: return arg_0; }');
    // double mix(unsigned short *p, double a, double b) { return copysign(fminimum(a, b), fmaximum(a, b)) + *p; }
    rz = rz.next();
    rz.open('/mix.wasm', Buffer.from('0061736d0100000001080160037f7c7c017c030201000503010001070701036d697800000a1601140020012002a420012002a5a620002f0100b8a00b', 'hex'));
    rz.text('e jsdec.casts=true; aa');
    assert.equal(body('0x29'), 'double entry0 (int32_t arg_0, double arg_1, double arg_2) { stack_0 = *((uint16_t*) (_memory + arg_0)); '
      + 'return (copysign (fminimum (arg_1, arg_2), fmaximum (arg_1, arg_2))) + ((double) (uint32_t) stack_0); }');
  },
  'jsdec/reads'(rz) {
    rz.open('/library', library);
    rz.text('aa');
    const before = rz.text('tf');
    assert.match(rz.text('pdd @ sym.go'), /one \(/);
    assert.equal(rz.text('tf'), before);
  },
  'jsdec/names'(rz) {
    rz.open('/library', library);
    rz.text('aa');
    rz.text('afn step @ 0x200');
    assert.match(rz.text('pdd @ sym.go'), /eax = step \(/);
    rz.text('afn loc.imp.one @ 0x200');
    assert.match(rz.text('pdd @ sym.go'), /eax = one \(/);
  },
  // lea rax, [rip + 0x100]; mov ecx, [rip + 0x100]; ret.
  'jsdec/data-names'(rz) {
    rz.raw('/data', [0x48, 0x8d, 0x05, 0, 1, 0, 0, 0x8b, 0x0d, 0, 1, 0, 0, 0xc3, ...Array(0x200).fill(0)], 'x86', 64, '0x1000');
    rz.text('af; f table 4 @ 0x1107; f count 4 @ 0x110d');
    const named = rz.text('pdd');
    assert.match(named, /rax = table;/);
    assert.match(named, /ecx = .*\bcount\b/);
  },
  // the script takes seconds for a large function.
  'jsdec/stop'(rz) {
    const block = [0x83, 0xf8, 0x05, 0x74, 0x02, 0x01, 0xd8];
    rz.raw('/branches', [...Array(200).fill(block).flat(), 0xc3], 'x86', 64, '0');
    rz.text('af');
    const whole = rz.text('pdd');
    assert.equal(whole.match(/if \(/g)?.length, 200);
    let asked = 0;
    rz.stop(() => ++asked > 2);
    const stopped = rz.text('pdd');
    rz.stop(undefined);
    assert.ok(!stopped.includes('if ('), 'jsdec went on after the stop');
    assert.equal(rz.text('pdd'), whole);
  },
  // the ldefs name these two, a build by file name without its dots makes one of them.
  'ghidra/descriptions'(rz) {
    rz.raw('/code', [0x13, 0, 0, 0], 'riscv', 64, '0');
    for (const id of ['RISCV:LE:64:default', 'RISCV:LE:32:default']) {
      rz.text(`e ghidra.lang=${id}:gcc`);
      assert.match(rz.text('pdgsd 1'), /^0x0+: nop/, id);
    }
  },
  'ghidra/share-folder'(rz) {
    rz.open('/tiny', readFileSync(sample));
    assert.equal(rz.text('e ghidra.sleighhome').trim(), '/usr/local/share/rizin/ghidra');
    assert.equal(rz.text('pdgss').trim(), 'x86:LE:64:default:gcc');
  },
  'ghidra/stop'(rz) {
    rz.open('/tiny', readFileSync(sample));
    rz.text('aa');
    let asked = 0;
    rz.stop(() => { asked++; return 0; });
    const whole = rz.text('pdg @ main');
    assert.ok(asked > 1, `asked ${asked} times`);
    let left = asked >> 1;
    rz.stop(() => (left-- > 0 ? 0 : 1));
    assert.match(rz.log('pdg @ main'), /Ghidra Decompiler Error: stopped/);
    rz.stop(() => 0);
    assert.equal(rz.text('pdg @ main'), whole);
    rz = rz.next();
    const steps = 4000;
    rz.raw('/code', [...Array(steps).fill([0x85, 0xc0]).flat(), 0xc3], 'x86', 64, '0');
    rz.text('af @ 0');
    asked = 0;
    rz.stop(() => { asked++; return 0; });
    rz.text('pdg @ 0');
    assert.ok(asked > steps / 8, `asked ${asked} times`);
  },
  'ghidra/errors'(rz) {
    rz.raw('/code', [0x2b, 0x2b], 'bf', 32, '0');
    // each of these ended the program.
    for (const command of ['pdga', 'pdgsd 1']) {
      assert.match(rz.log(command), /Could not match asm\.arch bf/, command);
      assert.equal(rz.run(command).status, 2, command);
    }
    assert.equal(rz.run('pdg @ 0').status, 2);
    rz = rz.next();
    rz.open('/tiny', readFileSync(sample));
    rz.text('aa');
    const whole = rz.text('pdg @ main');
    for (const left of [1, 64]) {
      const spare = rz.malloc(left * 1024), taken = [];
      for (let size = 1 << 30; size >= 1 << 16;) {
        const at = rz.malloc(size);
        if (at) taken.push(at); else size /= 2;
      }
      rz.free(spare);
      assert.match(rz.log('pdg @ main'), /Ghidra Decompiler Error: not enough memory/, `${left} kB`);
      taken.forEach(rz.free);
      assert.equal(rz.text('pdg @ main'), whole);
    }
  },
  'ghidra/raw-pcode'(rz) {
    rz.raw('/code', Array(4096).fill(0x90), 'x86', 32, '0');
    rz.text('e io.cache=true');
    rz.text('pdgsd 1');
    // a constant that is the address of the space of the registers was printed as that space. the space keeps its name at 52, a kind at 4 and its owner at 8 and 12.
    const memory = Buffer.from(rz.memory()), at = (place) => memory.readUInt32LE(place), found = [];
    for (let name = memory.indexOf('register\0'); name >= 0; name = memory.indexOf('register\0', name + 1)) {
      const space = name - 52;
      if (space % 4 === 0 && at(space + 4) === 1 && at(space + 8) && at(space + 8) === at(space + 12)) found.push(space);
    }
    assert.equal(found.length, 1);
    rz.text(`wx 8b8421${Buffer.from(word(found[0])).toString('hex')} @ 0x10`); // mov eax, [ecx + space]
    assert.match(rz.text('pdgsd 1 @ 0x10'), new RegExp(`INT_ADD 0x${found[0].toString(16)}, ECX`));
  },
  'ghidra/float-registers'(rz) {
    rz.raw('/code', [0x90], 'x86', 32, '0');
    rz.text('pdga');
    rz.text('aei');
    // 64 bits of fraction in 21 digits, whatever a long double is.
    assert.match(rz.text('ae 3,I2F,1,I2F,F/').trim(), /^3\.33333333333333333342\d*e-01F$/);
    rz.text('ae 3,I2F,1,I2F,F/,st0,=');
    assert.match(rz.text('ae st0,NUM').trim(), /^3\.33333333333333333342\d*e-01F$/);
  },
  // the file for browsers without exceptions in webassembly.
  'ghidra/old-browsers'(rz) {
    rz.open('/tiny', readFileSync(sample));
    rz.text('aa');
    const { validate } = WebAssembly, asked = [];
    let file;
    WebAssembly.validate = () => false;
    rz.later((digest, name) => {
      asked.push(name);
      const data = readFileSync(join(directory, 'data', digest));
      if (name === 'plugins/ghidra-js.so') file = data;
      return data;
    });
    try {
      assert.match(rz.text('pdg @ main'), /return/);
      assert.match(rz.log('pdg @ 0x10'), /Ghidra Decompiler Error/);
    } finally {
      WebAssembly.validate = validate;
    }
    assert.ok(asked.includes('plugins/ghidra-js.so') && !asked.includes('plugins/ghidra.so'), asked.join());
    // safari 14 refuses a module with the number of its data segments (12), which only bulk memory needs.
    for (let at = 8; at < file.length;) {
      assert.notEqual(file[at++], 12, 'a section of bulk memory');
      let size = 0, scale = 1, byte;
      do {
        byte = file[at++];
        size += (byte & 127) * scale;
        scale *= 128;
      } while (byte > 127);
      at += size;
    }
  },
  'ghidra/parts'(rz) {
    rz.open('/tiny', readFileSync(sample));
    rz.text('aa');
    const home = rz.text('e ghidra.sleighhome').trim();
    // the descriptions are looked for by the first command, and again when the folder changed.
    rz.text('e ghidra.sleighhome=/nothing');
    assert.equal(rz.run('pdg @ main').status, 2);
    rz.text(`e ghidra.sleighhome=${home}`);
    assert.match(rz.text('pdg @ main'), /return/);
    assert.match(rz.text('pdgs'), /x86:LE:64:default/);
  },
  'ghidra/switch'(rz) {
    rz.raw('/code', [0x68, 0xa9, 1, 0x60, 0xee], 'x86', 64, '0');
    rz.text('e asm.arch=ghidra');
    const seen = (cpu) => {
      rz.text(`e asm.cpu=${cpu}`);
      return ['pi 1', 'pi 1 @ 1', 'arp~=PC'].map((command) => rz.text(command).trim());
    };
    const first = seen('x86:LE:64:default');
    assert.match(first[0], /^PUSH /);
    assert.deepEqual(seen('6502:LE:16:default'), ['PLA', 'LDA #0x1', '=PC\tpc']);
    assert.deepEqual(seen('x86:LE:64:default'), first);
    // out dx, al. a register has no value here.
    assert.ok(!('val' in JSON.parse(rz.text('aoj 1 @ 4'))[0]));
  },
  'ghidra/pointer-size'(rz) {
    rz.raw('/code', [0x8b, 0x04, 0x24, 0x8b, 0, 0xc3], 'x86', 32, '0');
    rz.text('af');
    // the space of a load is a pointer of the host.
    assert.match(rz.text('pdgx'), /<addr space="const" offset="\w+" size="8"/);
  },
  'ghidra/processors'(rz) {
    for (const [arch, bits, cpu, code, id] of [
      ['riscv', 64, '', '1305500067800000', 'RISCV:LE:64:default'],
      ['riscv', 32, '', '1305500067800000', 'RISCV:LE:32:default'],
      ['xtensa', 32, '', '0c520df0', 'Xtensa:LE:32:default'],
      ['loongarch', 64, '', '041480022000004c', 'Loongarch:LE:64:lp64d'],
      ['loongarch', 32, '', '041480022000004c', 'Loongarch:LE:32:ilp32d'],
      ['bpf', 64, '', 'b7000000050000009500000000000000', 'eBPF:LE:64:default'],
      ['cbpf', 32, '', '0600000005000000', 'BPF:LE:32:default'],
      ['z80', 8, '', '3e05c9', 'z80:LE:16:default'],
      ['i8080', 8, '', '3e05c9', '8085:LE:16:default'],
      ['mcs96', 16, '', 'f0', 'MCS96:LE:16:default'],
      ['cr16', 16, '', 'ee0a', 'CR16C:LE:16:default'],
      ['m680x', 8, '6805', 'a60581', '6805:BE:16:default'],
      ['m680x', 8, '6809', '860539', '6809:BE:16:default'],
      ['m680x', 8, '6309', '860539', 'H6309:BE:16:default'],
      ['m680x', 8, '68HC08', 'a60581', 'HC08:BE:16:default'],
      ['m680x', 8, 'hcs08', 'a60581', 'HCS08:BE:16:default'],
      ['m680x', 8, 'cpu12', '86053d', 'HC-12:BE:16:default'],
      ['m680x', 8, 'hcs12x', '86053d', 'HCS-12X:BE:24:default'],
    ]) {
      rz.raw('/code', Buffer.from(code + '00'.repeat(16), 'hex'), arch, bits, '0');
      if (cpu) rz.text(`e asm.cpu=${cpu}`);
      rz.text('af');
      assert.ok(rz.text('pdgss').startsWith(id), `${id}: ${rz.text('pdgss')}`);
      assert.match(rz.text('pdg'), /return/, id);
      rz = rz.next();
    }
    rz.raw('/code', [0x39], 'm680x', 8, '0');
    rz.text('e asm.cpu=6800');
    assert.match(rz.log('pdgss'), /Could not match asm\.cpu 6800 of m680x/);
  },
  'ghidra/vectors'(rz) {
    // the description of the z80 has the name RST0 here.
    rz.raw('/code', [0x3e, 5, 0xc9], 'z80', 8, '0');
    rz.text('e ghidra.lang=z80:LE:16:default');
    rz.text('af');
    assert.match(rz.text('pdg'), /return 5;/);
  },
  'ghidra/largest-number'(rz) {
    // the largest double plus an argument. the package printed it right without the patch, native did not.
    rz.raw('/code', Buffer.from('48b8ffffffffffffef7f66480f6ec0f20f58c1c3', 'hex'), 'x86', 64, '0');
    rz.text('af');
    assert.match(rz.text('pdg'), /1\.7976931348623157e\+308/);
  },
  'ghidra/stable-order'(rz) {
    // 24 times: mov ecx, [rdi+4*i]; add eax, ecx; add eax, ecx; movsx ecx, byte [rsi+i]; add eax, ecx; add eax, ecx
    // the terms of a sum are sorted before equal ones are joined. the two of [rsi+0x12] did not come to stand side by side.
    const twice = [0x01, 0xc8, 0x01, 0xc8];
    const terms = Array.from({ length: 24 }, (_, i) => [0x8b, 0x4f, 4 * i, ...twice, 0x0f, 0xbe, 0x4e, i, ...twice]);
    rz.raw('/code', [0x31, 0xc0, ...terms.flat(), 0xc3], 'x86', 64, '0');
    rz.text('af');
    assert.equal(rz.text('pdg').match(/\*\(\w+ \*\)(arg[12]|\(arg[12] \+ \w+\)) \* 2/g).length, 48);
  },
  'ghidra/temporaries'(rz) {
    // a value that no operation of the instruction wrote was read at address 0, native ended there.
    for (const [cpu, bytes, disasm] of [
      ['8048:LE:16:default', [0x30, 0x3e], 'XCHD a,@r0'],
      ['8051:BE:16:default', [0xc6, 0xe9], 'XCH A,@r0'],
      ['ARM:BE:32:v7', [0xb6, 0xb8, 0x35, 0x7e], 'sxtahlt r3,r8,lr, ror #8'],
    ]) {
      rz.raw('/code', bytes, 'x86', 32, '0');
      rz.text('e asm.arch=ghidra');
      rz.text(`e asm.cpu=${cpu}`);
      const [op] = JSON.parse(rz.text('aoj 1'));
      assert.notEqual(op.type, 'ill', cpu);
      assert.equal(op.disasm, disasm, cpu);
      if (cpu.startsWith('ARM')) {
        // the lower half of the rotated register is a part of a temporary of four bytes.
        for (const command of ['aei', 'ar r8=1', 'ar lr=0x11802233', 'ar ng=1', 'aes']) rz.text(command);
        assert.match(rz.text('ar r3'), /0xffff8023/);
      }
      rz = rz.next();
    }
  },
  'ghidra/conditional'(rz) {
    // addne r0, r0, 1
    rz.raw('/code', [0x01, 0x00, 0x80, 0x12], 'x86', 32, '0');
    rz.text('e asm.arch=ghidra');
    rz.text('e asm.cpu=ARM:LE:32:v7');
    rz.text('aei');
    for (const [zero, result] of [[0, 6], [1, 5]]) {
      for (const command of ['s 0', 'aeip', `ar zr=${zero}`, 'ar r0=5', 'aes']) rz.text(command);
      assert.equal(rz.text('ar r0').trim(), `r0 = 0x0000000${result}`, `zr ${zero}`);
      assert.equal(rz.text('ar pc').trim(), 'pc = 0x00000004');
    }
  },
  'ghidra/indirect-target'(rz) {
    // jmp @a+dptr. its target is a sum, read with the operands of another part of the instruction it was anything.
    rz.raw('/code', [0x73, 0x61, 0x10, 0xe5, ...Array(0x20).fill(0)], 'x86', 32, '0');
    rz.text('e io.cache=true');
    rz.text('e asm.arch=ghidra');
    rz.text('e asm.cpu=80251:BE:24:default');
    const [op] = JSON.parse(rz.text('aoj 1'));
    assert.equal(op.type, 'ijmp');
    assert.ok(!('reg' in op) && !('ireg' in op));
    // jmp r12, whose register stands in the part behind the prefix.
    rz.text('e asm.cpu=x86:LE:64:default');
    rz.text('wx 41ffe4 @ 0x10');
    const [jump] = JSON.parse(rz.text('aoj 1 @ 0x10'));
    assert.deepEqual([jump.type, jump.reg], ['irjmp', 'r12']);
  },
  'ghidra/long-operands'(rz) {
    // vadduhm with 27 operands, vldmia of 21 registers and of all 16 double ones, lookupswitch with 3.7 billion cases.
    for (const [cpu, bytes, disasm] of [
      ['PowerPC:LE:64:64-32addr', [0x40, 0, 0x7f, 0x10], /^vadduhm v3,v31,v0$/],
      ['ARM:LE:32:v7', [0xb5, 0x4a, 0x95, 0xac], /^vldmiage r5,\{s8,.*,s28\}$/],
      ['ARM:LE:32:v7', [0x20, 0x0b, 0x90, 0xec], /^vldmia r0,\{d0,.*,d15\}$/],
      ['JVM:BE:32:default', [0xab, 0, 0, 0, 0x80, 0xd2, 0x7f, 0x58, 0xdf, 0x11, 0x1a, 0x3b, 0x3d, 0xf2, 0x45, 0xad], /^Instruction has too many nested operands$/],
    ]) {
      rz.raw('/code', bytes, 'x86', 32, '0');
      rz.text('e asm.arch=ghidra');
      rz.text(`e asm.cpu=${cpu}`);
      assert.match(rz.text('pi 1').trim(), disasm);
      assert.equal(JSON.parse(rz.text('aoj 1'))[0].type === 'ill', cpu.startsWith('JVM'));
      rz = rz.next();
    }
  },
  'ghidra/flow-targets'(rz) {
    const op = (cpu, bytes, count = 1) => {
      rz = rz.next();
      rz.raw('/code', bytes, 'x86', 32, '0');
      rz.text('e asm.arch=ghidra');
      rz.text(`e asm.cpu=${cpu}`);
      return Array.from({ length: count }, () => JSON.parse(rz.text('aoj 1'))[0]);
    };
    const [skip] = op('Toy:BE:32:default', [0x80, 0x01, 0x80, 0x01, 0x80, 0x01]);
    assert.deepEqual([skip.type, skip.jump, skip.fail], ['cjmp', 4, 2]);
    assert.ok(!('fail' in op('x86:LE:64:default', [0xcc, 0x90])[0]));
    // the same instruction twice: its target depends on the context, which was not read again.
    assert.deepEqual(op('Hexagon:LE:32:default', [0xd1, 0xc4, 0x27, 0x10], 2).map(({ jump }) => jump), [0xfffffda0, 0xfffffda0]);
  },
  'ghidra/external-jumps'(rz) {
    // jne away, jmp gone and a function whose last instruction calls __stack_chk_fail.
    rz.open('/leaves.o', inflateRawSync(Buffer.from('q3f1cWNiZGSAAUYGOwYEDwEuIAk6QEkOBnaG1v/8rSBe8z/WEtaXINYOZgYGhsOt/0uZDQ8cfgEWYQeJMOAFIOOFkGyWgNIcUHEYnwdKC0DFVaB8NigtBpVDB9I4xBVwiDPkpCaWpRYzpJcmFqWkpjAkppWkFjEklidWMqTn56UyxMcXlyQmZ8cnZ2THpyVm5iCbBwIsUDf9+Q8BLEjiLEjifEjirEjiDHrFlbkliUkMesUlRRA6A8YqSs1J1CtJrShh0EtJLElk0EsqLmagElCAxgUbmrgDlNbCEm/o4cyCpB4GAqAKPaB8VqheDrT4VoOKM6Ppz8KTbpCBDtRMcvWD+ExY1BVA6RVI6Q2b+zmx2A2Wh1pkSMB+QRz6ZxCpHwA=', 'base64')));
    rz.text('aa');
    const leaves = rz.text('pdg @ sym.leaves');
    assert.match(leaves, /\baway\(\);/);
    assert.match(leaves, /\bgone\(\);/);
    assert.doesNotMatch(leaves, /in_RAX|halt_baddata|WARNING/);
    const guarded = rz.text('pdg @ sym.guarded');
    assert.match(guarded, /does not return\n\s*__stack_chk_fail\(\);\n/);
    assert.doesNotMatch(guarded, /return 7/);
  },
  'ghidra/ptrsub-loop'(rz) {
    // mov dword [rsp + 0x10], 5 ; lea rax, [rdi - 2] ; mov ecx, [rax] ; lea rdx, [rsp + 0x10] ; add rdx, rax ; mov [rdx + 1], sil
    rz.raw('/code', [0x48, 0x81, 0xec, 0x98, 0, 0, 0, 0xc7, 0x44, 0x24, 0x10, 5, 0, 0, 0, 0x48, 0x8d, 0x47, 0xfe, 0x8b, 0x08,
      0x48, 0x8d, 0x54, 0x24, 0x10, 0x48, 0x01, 0xc2, 0x40, 0x88, 0x72, 1, 0x8b, 0x44, 0x24, 0x10, 0x01, 0xc8,
      0x48, 0x81, 0xc4, 0x98, 0, 0, 0, 0xc3], 'x86', 64, '0x10');
    rz.text('af @ 0x10');
    const end = Date.now() + 20000;
    rz.stop(() => (Date.now() < end ? 0 : 1));
    assert.match(rz.text('pdg @ 0x10'), /\+ 1U?\) \+ arg1 \+ -2\) = placeholder_1;/);
  },
  'ghidra/unread-description'(rz) {
    let change;
    rz.later((digest, name) => {
      const bytes = readFileSync(join(directory, 'data', digest));
      return name.endsWith('.sla') ? change(bytes) : bytes;
    });
    for (const [arch, code, broken] of [
      ['x86', [0xb8, 5, 0, 0, 0, 0xc3], () => { throw new Error('no connection'); }],
      ['arm', [0xa0, 0, 0x80, 0x52, 0xc0, 3, 0x5f, 0xd6], (bytes) => bytes.fill(0, bytes.length / 2)],
    ]) {
      rz.raw('/code', code, arch, 64, '0x10');
      rz.text('af @ 0x10');
      change = broken;
      assert.equal(rz.run('pdg @ 0x10').status, 2);
      change = (bytes) => bytes;
      assert.match(rz.text('pdg @ 0x10'), /return 5;/, arch);
      rz = rz.next();
    }
  },
  'ghidra/own-descriptions'(rz) {
    const own = (folder, id, sla, pspec, cspec) => {
      for (const name of [sla, pspec, cspec]) rz.text(`cp /usr/local/share/rizin/ghidra/${name} ${folder}/${name}`);
      const [processor, , size, variant] = id.split(':');
      rz.fs.writeFile(`${folder}/own.ldefs`, `<language_definitions><language processor="${processor}" endian="little" size="${size}" variant="${variant}" version="1" slafile="${sla}" processorspec="${pspec}" id="${id}">
        <description>own</description><compiler name="own" spec="${cspec}" id="default"/></language></language_definitions>`);
    };
    const arm = ['ARM:LE:32:own', 'ARM8_le.sla', 'ARMCortex.pspec', 'ARM.cspec'];
    const x86 = ['x86:LE:64:own', 'x86-64.sla', 'x86-64.pspec', 'x86-64-gcc.cspec'];
    const start = () => {
      rz.raw('/code', [0xb8, 5, 0, 0, 0, 0xc3], 'x86', 64, '0x10');
      rz.text('af @ 0x10');
    };
    const ask = (folder, [id]) => rz.run(`e ghidra.sleighhome=${folder}; e ghidra.lang=${id}:default; pdg @ 0x10`).text;
    start();
    for (const folder of ['/one', '/two']) rz.fs.mkdir(folder);
    own('/one', ...arm);
    own('/two', ...x86);
    assert.doesNotMatch(ask('/one', arm), /return 5;/);
    assert.match(ask('/two', x86), /return 5;/);
    assert.doesNotMatch(ask('/one', arm), /return 5;/);
    own('/one', ...x86);
    assert.match(ask('/one', x86), /return 5;/);
    own('/one', ...arm);
    const read = (folder, [id]) => rz.text(`e ghidra.sleighhome=${folder}; e asm.arch=ghidra; e asm.cpu=${id}:default; pi 1 @ 0x10`);
    assert.doesNotMatch(read('/one', arm), /MOV EAX/i);
    assert.match(read('/two', x86), /MOV EAX, ?0x5/i);
  },
  'ghidra/pcode-stop'(rz) {
    rz.raw('/code', Array(4096).fill(0x90), 'x86', 64, '0');
    let left = 20;
    rz.stop(() => (left-- > 0 ? 0 : 1));
    assert.match(rz.log('pdgsd 4000'), /stopped/);
    left = 20;
    const { status, text } = rz.run('pdgsd 4000');
    assert.equal(status, 2);
    assert.ok(text.split('NOP').length < 4000, 'every instruction was printed');
    rz.stop(() => 0);
    assert.equal(rz.text('pdgsd 4000').split('NOP').length, 4001);
  },
  'ghidra/alias-offsets'(rz) {
    // rax and rbx point below the stack pointer and are added to each other in turn.
    const sums = (rounds) => [0x48, 0x8d, 0x44, 0x24, 0xf0, 0x48, 0x8d, 0x5c, 0x24, 0xe0,
      ...Array(rounds).fill([0x48, 0x01, 0xd8, 0x48, 0x01, 0xc3]).flat(), 0x48, 0x89, 0x38, 0x48, 0x89, 0x33, 0xc3];
    const ask = (rounds) => {
      rz.raw('/code', sums(rounds), 'x86', 64, '0');
      rz.text('af @ 0');
      const text = rz.text('pdg @ 0');
      rz = rz.next();
      return text;
    };
    const two = ask(2);
    assert.match(two, /aiStack_80 /);
    assert.match(two, /aiStack_d0 /);
    assert.match(ask(60), /return;/);
  },
  'ghidra/last-call'(rz) {
    const code = Buffer.alloc(0x60, 0xcc), put = (at, ...bytes) => code.set(bytes, at);
    put(0x10, 0xe8, 0x0b, 0, 0, 0); // call 0x20
    put(0x15, 0xb8, 7, 0, 0, 0, 0xc3);
    put(0x20, 0xc3);
    put(0x30, 0xe8, 0xeb, 0xff, 0xff, 0xff, 0x66, 0x90); // call 0x20 ; two bytes that fill
    put(0x37, 0xb8, 9, 0, 0, 0, 0xc3);
    put(0x40, 0xe8, 0, 0, 0, 0); // call 0x45, where the address is taken from the stack
    put(0x45, 0x58, 0xc3);
    put(0x50, 0xe8, 0xcb, 0xff, 0xff, 0xff, 0xb8, 7, 0, 0, 0, 0xc3); // call 0x20 ; mov eax, 7 ; ret
    rz.raw('/code', [...code], 'x86', 64, '0');
    for (const at of [0x20, 0x15, 0x10, 0x37, 0x30, 0x45, 0x40, 0x50]) rz.text(`af @ ${at}`);
    for (const at of [0x10, 0x30]) {
      const text = rz.text(`pdg @ ${at}`);
      assert.match(text, /does not return\n\s*fcn\.00000020\(\);\n/);
      assert.doesNotMatch(text, /return [79]/);
    }
    assert.match(rz.text('pdg @ 0x40'), /return 0x45;/);
    assert.match(rz.text('pdg @ 0x50'), /return 7;/);
  },
  'ghidra/passed-argument'(rz) {
    const words = (...values) => values.flatMap((value) => [value & 255, value >>> 8 & 255, value >>> 16 & 255, value >>> 24]);
    const filled = (...parts) => parts.flatMap((part) => [...part, ...Array(0x20 - part.length).fill(0)]);
    // f(0x51, 0x24), which calls g(first, second + 1), which writes second to first.
    const programs = {
      arm: [32, filled(
        words(0xe52de004, 0xe3a00051, 0xe3a01024, 0xeb000003, 0xe49df004),
        words(0xe52de004, 0xe2811001, 0xeb000004, 0xe49df004),
        words(0xe5801000, 0xe12fff1e))],
      x86: [64, filled(
        [0xb9, ...words(0x51), 0xba, ...words(0x24), 0xe8, ...words(0x11), 0xc3],
        [0x48, 0x83, 0xc2, 1, 0xe8, ...words(0x17), 0xc3],
        [0x48, 0x89, 0x11, 0xc3])],
    };
    for (const [arch, [bits, code]] of Object.entries(programs)) {
      rz.raw(`/${arch}`, code, arch, bits, '0');
      // the decompiler takes a file without a system for one of windows.
      if (arch === 'x86') rz.text('e analysis.cc=ms');
      for (const at of [0x40, 0x20, 0]) rz.text(`af @ ${at}`);
      // rizin does not always see that it is passed on.
      rz.text('afv- arg1 @ 0x20');
      assert.match(rz.text('afvl @ 0x20'), /^arg \S+ arg2 @ \w+\n$/);
      assert.match(rz.text('pdg @ 0'), /fcn\.00000020\(0x51, 0x24\)/);
      const middle = rz.text('pdg @ 0x20');
      assert.match(middle, /fcn\.00000040\(.*placeholder_0, arg2 \+ 1\)/);
      assert.doesNotMatch(middle, /in_/);
    }
  },
  'ghidra/function-bits'(rz) {
    const code = Buffer.alloc(0x30);
    code.writeUInt32LE(0xe5902000, 0); // ldr r2, [r0] ; add r0, r2, r1 ; bx lr
    code.writeUInt32LE(0xe0820001, 4);
    code.writeUInt32LE(0xe12fff1e, 8);
    code.writeUInt32LE(0xebfffffa, 0x10); // bl 0, the last instruction of its function
    code.writeUInt16LE(0x1840, 0x14); // adds r0, r0, r1 ; bx lr
    code.writeUInt16LE(0x4770, 0x16);
    rz.raw('/code', [...code], 'arm', 32, '0');
    for (const [at, bits] of [[0, 32], [0x10, 32], [0x14, 16]]) {
      rz.text(`e asm.bits=${bits}`);
      rz.text(`af @ ${at}`);
    }
    rz.text('e asm.bits=32');
    const alone = rz.text('pdg @ 0');
    assert.match(alone, /\(int32_t \*?arg1, int32_t arg2\)/);
    for (const bits of [16, 32]) {
      rz.text(`e asm.bits=${bits}`);
      for (const at of [0x10, 0x14, 0]) {
        const text = rz.text(`pdg @ ${at}`);
        assert.equal(rz.text('e asm.bits').trim(), `${bits}`);
        if (at === 0) assert.equal(text, alone);
      }
    }
  },
  'ghidra/deep-functions'(rz) {
    const number = (value) => [...Buffer.from(Int32Array.of(value).buffer)];
    const ask = (code) => {
      rz.raw('/code', code, 'x86', 64, '0x1000');
      rz.text('af @ 0x1000');
      const text = rz.text('pdg @ 0x1000');
      rz = rz.next();
      return text;
    };
    // one condition behind the other: add eax, 1 ; add eax, 2 ; test eax, eax ; je +3
    const row = ask([...times(2500, () => [0x83, 0xc0, 1, 0x83, 0xc0, 2, 0x85, 0xc0, 0x74, 3]), 0x83, 0xc0, 1, 0xc3]);
    assert.equal(row.split('if (').length, 2501);
    // one in the other, each with a store behind it: cmp edi, i + 5 ; je to that store ; mov [rsi + 4i], edi
    const levels = 1000;
    const nested = ask([
      ...times(levels, (i) => [0x81, 0xff, ...number(i + 5), 0x0f, 0x84, ...number((levels - i) * 18 - 12 + (levels - 1 - i) * 6 + 6), 0x89, 0xbe, ...number(i * 4)]),
      ...times(levels, (i) => [0x89, 0xbe, ...number(0x100000 + i * 4)]), 0x31, 0xc0, 0xc3]);
    assert.match(nested, /WARNING: Blocks deeper than \d+ levels are printed on their own and reached with goto/);
    for (const i of ['5', '500', '0x3ec']) assert.match(nested, new RegExp(`\\w+ [!=]= ${i}\\)`));
    assert.match(nested, /return/);
  },
  'ghidra/return-halves'(rz) {
    // (uint64_t)a * b + 0x100000001 in two registers, the first has the upper half: v0 and v1, r3 and r4
    assert.match(decompiled(rz, ['mips', 32, 1], '24010001 00200013 00200011 70a40001 00001010 03e00008 00001812'),
      /return \(uint64_t\)\w+ \* \(uint64_t\)\w+ \+ 0x100000001; /);
    assert.match(decompiled(rz.next(), ['ppc', 32, 1], '7cc419d6 38a00001 7c641816 30860001 7c632914 4e800020'),
      /return CONCAT44\(\(int32_t\)\(.* >> 0x20\) \+ 1 \+ .*, \w+ \* \w+ \+ 1\); /);
  },
  'ghidra/return-carry'(rz) {
    // add a0, a0, a2 ; sltu a2, a0, a2 ; add a1, a1, a3 ; add a1, a1, a2 ; ret
    assert.match(decompiled(rz, ['riscv', 32], '3305c500 3336c500 b385d500 b385c500 67800000'),
      /^undefined8 fcn\.00001000\(.*return CONCAT44\(arg2 \+ arg4 \+ .* < .*, arg1 \+ arg3\); }$/);
    // add a1, a1, a0 ; sltu a0, a1, a0 ; ret: only the carry is returned
    assert.match(decompiled(rz = rz.next(), ['riscv', 32], 'aa95 33b5a500 8280'),
      /^bool fcn\.00001000\(int32_t arg1, int32_t arg2\) { return \(uint32_t\)\(arg2 \+ arg1\) < \(uint32_t\)arg1; }$/);
    // addu at, a2, a0 ; addu v1, a3, a1 ; sltu v0, v1, a3 ; jr ra ; addu v0, at, v0
    assert.match(decompiled(rz.next(), ['mips', 32, 1], '00c40821 00e51821 0067102b 03e00008 00221021'),
      /^undefined8 fcn\.00001000\(.*return CONCAT44\(arg3 \+ arg1 \+ .* < .*, arg4 \+ arg2\); }$/);
  },
  'ghidra/compiler-model'(rz) {
    const known = (processor, hex) => {
      const text = decompiled(rz, processor, hex);
      assert.match(text, /^int32_t fcn\.00001000\(int32_t arg1, int32_t arg2, int32_t arg3\) { return \(arg3 - arg2\) - arg1; }$/, processor[0]);
      rz = rz.next();
    };
    known(['riscv', 32], '3306b640 3305a640 67800000'); // sub a2, a2, a1 ; sub a0, a2, a0 ; ret
    known(['ppc', 32, 1], '7ca42850 7c632850 4e800020'); // subf r5, r4, r5 ; subf r3, r3, r5 ; blr
    known(['mips', 32, 1], '00c53023 03e00008 00c41023'); // subu a2, a2, a1 ; jr ra ; subu v0, a2, a0
    // mov [rsi], edi ; ret, without the format of a file
    assert.match(decompiled(rz, ['x86', 64], '893e c3'), /^void fcn\.00001000\(int64_t arg1, int64_t arg2\) { \*\(int32_t \*\)arg2 = \(int32_t\)arg1; return; }$/);
    // void (*hook)(char *); void call(char *text) { hook(text + 1); }, dwarf gives the function type no result.
    rz.open('/hook', inflateRawSync(Buffer.from('pVXNTxNBFH+z28JCsbYgoRUTa1Q4mN0FJFA1QINfmCjGxCYmHprt7JZt2u6S3a2AFxI46cHgyYsJHjz4H+jRRI3Gi3+FCQcvxsQLB3y7nSHLQlONL9l5H/N+M+9jZnb9+u0bAiHASYBZ8LUdKAR6gdm/xPZd0JYHEccE9Aa+cQhT4QDfZRrnkGoxH9fFBZ/ShYOckRTB3fvu6V3w98RgsLD5Q1rY/Ez2BntTvvZR+vAKza2sJDKLY987lgvPfSC0jpDHQfQHiEm+d5x0ffVz+OTnQKSHyHpEHn1MknHsDvITuqLrkZfS+2AmnedV8NG/mVsvKcZ/keJZvzIkTc4nBxJicjiZJv3dqSGMZJCMZgmuJcbhFrLYcUgkfCF+DoVZ9MU1J0FMXk5cSVzCmbmskMFgFDKX5cbRrL9aIfNiPovZx0POwtDbedyk58kGwb0xmKcbBITM8/lMK8oT+O0hESCrqb5uaYv17xTLIprrtWRqMYlNpFq9DqppNwy1aula3a6pCtWoaajOYxkZrakrtlNTqWbpVV3zDNVrLKvU0VxTpXBzsZi7Oj6dG59UJpSxnNzwmpYxs2RYhlOlqGoONWdW81Py1GROXtJXNKcio3R3PCdXLFvW3DWLmo5t2U1XblorGIHsaeW64eI8rcjLju0Z1Kva1oxlW0YLVNUNywPTtmsXFQqesdpSgJqaEzlk/JASKHLxGOMiNNe3ucKLEgPs7zb8C5EA9nMvau/Brx9no3VPBmdfOHSfTvpXLGTn8Z5m/rupg/4jzC5F1tkvTNDYUqnsuiXX0xxWpJKBPdSQWTqA4q41sNzIPafFTS4FZVUQDIpulJtLpapVsbmslcuO8YhrFUdrGFxBPBfrNoX/p+HwmxQ6xzuR1oX7EaYzrJYiRN4zEnnH4Gh95Ig1w+/m6w77T7TBbzPjsw74Qhv8mNDi+Q7x32H4sYjdZPhvbfbn/EGb/adZQe93iJ8E/67DtMXwb0L3RQjFnwnZxSPwefbfu9Bh/3QbPGV42gH/Bw==', 'base64')));
    rz.text('aa');
    assert.match(rz.text('pdg @ entry0'), /^ +\(\*hook\)\(\(char \*\)\(arg1 \+ 1\)\);$/m);
    // a number is an argument like a pointer, also when nothing says what kind of number it is.
    rz.open('/calls', inflateRawSync(Buffer.from(callbacks, 'base64')));
    rz.text('aa');
    const calls = rz.text('pdg @ sym.run');
    assert.match(calls, /^ +uVar1 = \(unsigned int\)arg1;$/m);
    for (const call of ['(*hook)(uVar1 + 1);', '(*seek)(arg2 + 2);', '(*file.read)(uVar1 + 3);', '(*file.scale)((double)arg7 + (double)arg7);']) assert.ok(calls.includes(`    ${call}\n`), calls);
    assert.doesNotMatch(calls, /in_stack/);
  },
  'ghidra/power8'(rz) {
    // cmpw r3, r4 ; iselgt r3, r3, r4 ; blr
    const text = decompiled(rz, ['ppc', 64], '0020037c 5e20637c 2000804e');
    assert.doesNotMatch(text, /halt_baddata/);
    assert.match(text, /if \(\(int32_t\)arg2 < \(int32_t\)arg1\)/);
  },
  'ghidra/read-arguments'(rz) {
    // add r0, r0, r1 ; bx lr, and rizin does not name r1
    assert.match(decompiled(rz, ['arm', 32], '010080e0 1eff2fe1', { before: ['afv- arg2 @ 0x1000'] }),
      /^int32_t fcn\.00001000\(int32_t arg1, int32_t placeholder_1\) { return arg1 \+ placeholder_1; }$/);
    // sub a2, a2, a1 ; sub a0, a2, a0 ; ret, and the one in the middle has no name
    assert.match(decompiled(rz.next(), ['riscv', 32], '3306b640 3305a640 67800000', { before: ['afv- arg2 @ 0x1000'] }),
      /^int32_t fcn\.00001000\(int32_t arg1, int32_t placeholder_1, int32_t arg3\) { return \(arg3 - placeholder_1\) - arg1; }$/);
  },
  'ghidra/local-entry'(rz) {
    // f(n) of elf v2: the call of itself goes to the third instruction
    const text = decompiled(rz, ['ppc', 64], `00004c3c 00004238 0000032c 2000824d a602087c 100001f8 e1ff21f8 ffff6338
      e9ffff4b 20002138 100001e8 a603087c 01006338 2000804e`);
    assert.match(text, /= fcn\.00001000\(arg1 \+ -1\); return \w+ \+ 1; /);
    assert.doesNotMatch(text, /PIC construction/);
  },
  'ghidra/return-second'(rz) {
    // asr r1, r0, 31 ; bx lr: the number as one of 64 bits
    assert.match(decompiled(rz, ['arm', 32], 'c01fa0e1 1eff2fe1'), /^int64_t fcn\.00001000\(int32_t arg1\) { return \(int64_t\)arg1; }$/);
  },
  'ghidra/mips-release'(rz) {
    // div v0, a0, a1 ; jr ra ; nop
    const code = '0085109a 03e00009 00000000';
    assert.match(decompiled(rz, ['mips', 32, 1, 'mips32r6'], code), /return arg1 \/ arg2; /);
    // addiu v0, a0, 1 ; jrc ra
    assert.match(decompiled(rz = rz.next(), ['mips', 32, 1, 'micro32r3'], '30440001 45bf'), /return .*arg1 \+ 1.*; /);
    rz = rz.next();
    rz.raw('/code', Buffer.from(code.replaceAll(' ', ''), 'hex'), 'mips', 32, '0x1000', 1);
    rz.text('e asm.cpu=nanomips');
    rz.text('af @ 0x1000');
    assert.match(rz.log('pdg @ 0x1000'), /Ghidra has no description of the processor nanomips\./);
    assert.equal(rz.run('pdg @ 0x1000').status, 2);
  },
  'ghidra/rotate-loongarch'(rz) {
    const shifts = [
      '849c4c00', // rotri.w a0, a0, 7
      '84141b00', // rotr.w a0, a0, a1
      '841c4d00', // rotri.d a0, a0, 7
      '84941b00', // rotr.d a0, a0, a1
    ];
    for (const shift of shifts) {
      const text = decompiled(rz, ['loongarch', 64], shift + '2000004c');
      assert.match(text, /\(u?int\d+_t param_1/, shift);
      assert.match(text, /\(uint(32|64)_t param_1[,)]/, shift);
      assert.match(text, />>/, shift);
      rz = rz.next();
    }
  },
  'ghidra/register-windows'(rz) {
    // save %sp, -96, %sp ; call 0x1020 ; mov %i0, %o0 ; ret ; restore %o0, 1, %o0, and at 0x1020 retl ; add %o0, %o0, %o0
    assert.match(decompiled(rz, ['sparc', 32, 1], '9de3bfa0 40000007 90100018 81c7e008 91ea2001 01000000 01000000 01000000 81c3e008 90020008', { others: [0x1020] }),
      /(\w+) = fcn\.00001020\(param_1\); return \1 \+ 1; /);
  },
  'ghidra/arguments-of-calls'(rz) {
    // ld b, 5 ; ld hl, 0x1020 ; xor a ; add a, [hl] ; inc hl ; djnz ; call 0x1018 ; ld [0x8000], a ; halt
    // and at 0x1018 srl a ; bit 0, a ; ret nz ; set 7, a ; ret
    const text = decompiled(rz, ['z80', 8], '0605 212010 af 86 23 10fc cd1810 320080 76 00000000000000 cb3f cb47 c0 cbff c9');
    assert.match(text, /(\w+) = \1 \+ \*\w+;.* = fcn\.00001018\(\1\);/);
    // addiu a1, zero, 42 ; jal 0x1020 ; nop, and at 0x1020 lw v0, (a0) ; jr ra ; addu v0, v0, a1: rizin does not see that a1 is read
    rz = rz.next();
    assert.match(decompiled(rz, ['mips', 32, 1], '27bdffe8 afbf0014 2405002a 0c000408 00000000 8fbf0014 03e00008 27bd0018 8c820000 03e00008 00451021', { others: [0x1020] }),
      /fcn\.00001020\(arg1, 0x2a\);/);
    // printk, make and take are in other files, here they have only a place without code.
    rz = rz.next();
    openSmall(rz, 'calls');
    rz.text('aa');
    assert.match(rz.text('pdg @ sym.start'), /printk\("Hello, Rizin!\\n"\);/);
    assert.match(rz.text('pdg @ sym.both').replace(/\s+/g, ' '), /make\(0x10\);.* take\(3, \w+ \+ 1\);/);
  },
  'ghidra/address-zero'(rz) {
    // sub r0, r1, r0 ; bx lr at address 0
    assert.match(decompiled(rz, ['arm', 32], '000041e0 1eff2fe1', { at: 0 }), /^int32_t fcn\.00000000\(int32_t arg1, int32_t arg2\) { return arg2 - arg1; }$/);
  },
  'ghidra/equal-fields'() {
    // the same file came out in two versions, by the c library of the computer that compiled it.
    const packed = readFileSync(join(directory, 'data', manifest.later['ghidra/TI_MSP430.sla'].sha256));
    assert.equal(createHash('sha256').update(inflateSync(packed.subarray(4))).digest('hex'), '297ce7ec0f9fb5dba5f621e6aaad34287c80be158a430e61e560cc926c0f0510');
  },
  'plugin-file'(rz) {
    rz.open('/words.so', Buffer.from('no plugin'));
    const failed = (command, reason) => {
      const { status, error } = rz.run(command);
      assert.notEqual(status, 0, command);
      assert.match(error, reason);
    };
    failed('L /missing.so', /missing\.so/);
    failed('L /words.so', /words\.so/);
    failed('L- /words.so', /words\.so/);
    if (!manifest.plugins.length) return;
    failed('L /missing.so', /no such file/);
    failed('L /words.so', /no webassembly module/);
  },
  'chosen-assembler'(rz) {
    if (!manifest.plugins.some(({ name }) => name === 'keystone')) return;
    rz.later((digest) => readFileSync(join(directory, 'data', digest)));
    const mistake = (command, reason) => {
      const { status, error } = rz.run(command);
      assert.notEqual(status, 0, command);
      assert.match(error, reason);
    };
    // the decoder of arm assembles too. the chosen one goes first.
    rz.raw('/code', Buffer.alloc(16), 'arm', 32, '0');
    rz.text('e asm.assembler=arm.ks');
    mistake(`pa 'mov r99, r0'`, /KS_ERR/);
    rz.text('e asm.assembler=x86.ks');
    mistake(`pa 'mov r99, r0'`, /^(?!.*KS_ERR)/);
    // without a choice x86 keeps the assembler of rizin.
    rz.text('e asm.assembler=');
    rz.text('e asm.arch=x86');
    mistake(`pa 'no such instruction'`, /^(?!.*ks_asm)/);
    rz.text('e asm.syntax=att');
    assert.equal(rz.text(`pa 'movl $1, %eax'`), 'b801000000\n');
  },
  'hexagon-assembler'(rz) {
    if (!manifest.plugins.some(({ name }) => name === 'keystone')) return;
    rz.later((digest) => readFileSync(join(directory, 'data', digest)));
    rz.raw('/code', Buffer.alloc(16), 'hexagon', 32, '0');
    const same = (source, bytes) => assert.equal(rz.text(`pa '${source}'`), bytes + '\n', source);
    same('r0 = add(r1, r2)', '00c201f3');
    same('r0 = #1', '20c00078');
    same('memw(r0) = r1', '00c180a1');
    same('{ r0 = add(r1, r2); r3 = #1 }', '004201f323c00078');
    same('nop; r0 = #1', '00c0007f20c00078');
    rz.fs.writeFile('/packet.s', 'start:\n{\n  r0 = add(r1, r2) // a comment\n\n  r3 = #1\n}\njump start\n');
    rz.text('e io.cache=true');
    rz.text('waf /packet.s @ 0');
    assert.match(rz.text('p8 12 @ 0'), /^004201f323c00078fcffff59/);
  },
  'keystone/hexagon'(rz) {
    rz.later((digest) => readFileSync(join(directory, 'data', digest)));
    // rizin shows targets as addresses, so they are read as addresses too.
    rz.raw('/code', Buffer.alloc(0x100), 'hexagon', 32, '0x1000');
    const bytes = (text) => rz.text(`pa '${text}'`).trim();
    assert.equal(bytes('jump 0x1008'), '04c00058');
    assert.equal(bytes('jump 0xff8'), 'fcffff59');
    assert.equal(bytes('jump #8'), '04c00058');
    assert.equal(bytes('call 0x1100'), '80c0005a');
    assert.equal(bytes('if (P0) jump:nt 0x1010'), '08c0005c');
    assert.equal(bytes('if (R0==#0) jump:nt 0x4ffc'), 'feef8061');
    const shown = (text, ...expected) => {
      const hex = bytes(text);
      rz = rz.next();
      rz.raw('/code', Buffer.from(hex, 'hex'), 'hexagon', 32, '0x1000');
      assert.deepEqual(rz.text(`pi ${hex.length / 8}`).trim().split('\n').map((line) => line.replace(/^[[\\/|<] +/, '')), expected, text);
    };
    for (const [text, reason] of [['jump 0x1002', /not a multiple of 4 bytes away/], ['if (R0==#0) jump:nt 0x5000', /too far away/], ['jump nowhere', /ks_asm: /]]) {
      const { status, error } = rz.run(`pa '${text}'`);
      assert.notEqual(status, 0, text);
      assert.match(error, reason);
    }
    // a second word where the first one is too short, its lower bits are not scaled.
    shown('jump 0x1001048', 'immext(##0x1000040)', 'jump 0x1001048');
    shown('if (!P0) call 0x21004', 'immext(##0x20000)', 'if (!P0) call 0x21004');
    shown('loop0(0x1144,R1)', 'immext(##0x140)', 'loop0(0x1144,R1)');
    shown('{ P0 = cmp.eq(R0,R1); if (P0.new) jump:nt 0x2004 }', 'immext(##0x1000)', 'P0 = cmp.eq(R0,R1); if (P0.new) jump:nt 0x2004');
    shown('{ R0 = #1; jump 0x2004 }', 'immext(##0x1000)', 'R0 = #0x1 ; jump 0x2004');
    shown('R0 = memw(R1+##0x12344)', 'immext(##0x12340)', 'R0 = memw(R1+##0x12344)');
    shown('R0 = ##0x12345', 'immext(##0x12340)', 'R0 = ##0x12345');
  },
  'keystone/endless-line'(rz) {
    rz.later((digest) => readFileSync(join(directory, 'data', digest)));
    for (const [arch, bits, nop] of [['x86', 64, 'nop'], ['arm', 32, 'nop'], ['mips', 32, 'nop'], ['ppc', 32, 'nop'], ['sparc', 32, 'nop'], ['hexagon', 32, 'nop']]) {
      rz = rz.next();
      rz.raw('/code', Buffer.alloc(16), arch, bits, '0');
      rz.text(`e asm.assembler=${arch}.ks`);
      const bytes = rz.text(`pa '${nop}'`);
      for (const line of ['%s', ', r1', ') nop']) {
        const { status, error } = rz.run(`pa '${line}'`);
        assert.notEqual(status, 0, `${arch}: ${line}`);
        assert.match(error, /ks_asm: /, `${arch}: ${line}`);
      }
      assert.equal(rz.text(`pa '${nop}'`), bytes, `${arch} goes on`);
    }
  },
  'keystone/keystone'(rz) {
    const file = 'plugins/keystone.wasm';
    let read = 0;
    const reading = (answer) => rz.later((digest, name) => {
      if (name === file) read++;
      return answer(join(directory, 'data', digest));
    }, () => {});
    reading(readFileSync);
    rz.raw('/code', Buffer.alloc(20000), 'x86', 64, '0x1000');
    const assemblers = ['arm', 'hexagon', 'mips', 'ppc', 'sparc', 'sysz', 'x86'];
    for (const name of assemblers) assert.match(rz.text('La'), new RegExp(`^a.* ${name}\\.ks `, 'm'));
    assert.equal(read, 0);
    const use = (arch, bits) => {
      rz.text(`e asm.arch=${arch}`);
      rz.text(`e asm.bits=${bits}`);
      rz.text(`e asm.assembler=${arch}.ks`);
    };
    use('x86', 64);
    reading(() => { throw new Error('no connection'); });
    const { status, error } = rz.run(`pa 'mov eax, 1'`);
    assert.notEqual(status, 0);
    assert.match(error, /keystone cannot be used: the file cannot be read/);
    reading(readFileSync);
    read = 0;
    for (const [arch, bits, text, bytes] of [
      ['x86', 64, 'mov eax, 1', 'b801000000'],
      ['x86', 64, 'vaddps ymm0, ymm1, ymm2', 'c5f458c2'],
      ['x86', 64, 'jmp 0x1100', 'e9fb000000'],
      ['x86', 32, 'push ebp; mov ebp, esp', '5589e5'],
      ['x86', 16, 'mov ax, 1', 'b80100'],
      ['arm', 64, 'fmla v0.4s, v1.4s, v2.4s', '20cc224e'],
      ['arm', 32, 'vadd.f32 d0, d1, d2', '020d01f2'],
      ['arm', 16, 'movs r0, #1', '0120'],
      ['mips', 32, 'addiu $a0, $zero, 1', '01000424'],
      ['mips', 64, 'daddu $a0, $a1, $a2', '2d20a600'],
      ['ppc', 64, 'mr. 1, 2', '7913417c'],
      ['ppc', 32, 'addi 3, 3, 1', '01006338'],
      ['sparc', 64, 'ldx [%g1], %g2', 'c4584000'],
      ['sysz', 64, 'lgr %r1, %r2', 'b9040012'],
      ['hexagon', 32, 'jump 0x1100', '80c00058'],
    ]) {
      use(arch, bits);
      assert.equal(rz.text(`pa '${text}' @ 0x1000`), bytes + '\n', `${arch} ${bits}: ${text}`);
      const wrong = rz.run(`pa 'no such instruction'`);
      assert.notEqual(wrong.status, 0);
      assert.match(wrong.error, /ks_asm: \(no such instruction\) ./, arch);
    }
    assert.equal(read, 1);
    use('mips', 64);
    assert.match(rz.log(`pa 'lbu $s7, 0x584a($t5)'`), /register names \$t4-\$t7 are only available in O32/);
    use('x86', 64);
    rz.fs.writeFile('/long.s', 'mov rax, 0x1122334455667788\n'.repeat(2000));
    rz.text('e io.cache=true');
    rz.text('waf /long.s @ 0x1000');
    assert.equal(rz.text('p8 20000 @ 0x1000').trim(), '48b88877665544332211'.repeat(2000));
  },
  'goresym/goresym'(rz) {
    const reading = (answer) => rz.later((digest) => answer(join(directory, 'data', digest)), () => {});
    const failed = (reason) => {
      for (const command of ['goresym', 'goresymj', 'goresym*']) {
        const { status, text, error } = rz.run(command);
        assert.notEqual(status, 0, command);
        assert.equal(text, '', command);
        assert.match(error, reason);
        assert.equal(error.trim().split('\n').length, 1, error);
      }
      assert.equal(rz.text('afl'), '');
    };
    const { bytes, lines, links, fields, array } = goProgram(
      ['main.main', 'main.(*point).area', 'main.twin', 'main.twin', 'main.a\nf pwned 1 @ 0'],
      [['point', 32, [['x', 'int8', 0], ['name', 'string', 4], ['next', '*point', 12], ['ints', 'ints', 16], ['int', 'int8', 28]]],
        ['evil";f pwned 1 @ 0\nf pwned 1 @ 0', 8, [['a\nf pwned 1 @ 0', 'int32', 0], ['b;c', 'int32', 4]]]]);
    const changed = (place, value) => { const other = Buffer.from(bytes); other.writeUInt32LE(value, place); return other; };
    reading(() => { throw new Error('no connection'); });
    rz.open('/go', bytes);
    failed(/goresym: the file cannot be read/);
    reading(readFileSync);
    rz.open('/library', library);
    failed(/goresym: failed to read|goresym: no valid pclntab/);
    rz.open('/go', bytes);
    rz.stop(() => 1);
    failed(/goresym: stopped/);
    rz.stop(() => 0);
    assert.equal(rz.text('goresym'), 'go 1.12.17 for 386, 5 functions, 2 structs\n');
    const applied = () => {
      assert.deepEqual(JSON.parse(rz.text('aflj')).map(({ offset, name }) => [offset, name]), [
        [0x10080, 'sym.go.main.main'], [0x10090, 'sym.go.main.__point_.area'], [0x100a0, 'sym.go.main.twin'],
        [0x100b0, 'sym.go.main.twin_1'], [0x100c0, 'sym.go.main.a_f_pwned_1___0']]);
      assert.equal(rz.text('tsc main_point').replace(/\s+/g, ' '), 'struct main_point { int8_t x; uint8_t gap_1[3]; struct go_string name; struct main_point *next; int32_t ints[3]; int8_t _4_int; uint8_t gap_1d[3]; }; ');
      assert.ok(!JSON.parse(rz.text('flj')).some(({ name }) => name === 'pwned'));
    };
    applied();
    const { status, error } = rz.run('goresym');
    assert.equal(status, 0);
    assert.equal(error, '');
    applied();
    const commands = rz.text('goresym*');
    assert.ok(!commands.split('\n').some((line) => /^f pwned/.test(line)));
    assert.equal(JSON.parse(rz.text('goresymj')).UserFunctions.length, 5);
    rz.fs.writeFile('/commands.rz', commands);
    rz.open('/go', bytes);
    rz.text('. /commands.rz');
    applied();
    for (const [place, found] of [[lines + 8, /, 0 functions, 2 structs$/m], [links + 4, /, 5 functions, /], [fields + 4, /, 5 functions, /]]) {
      rz.open('/go', changed(place, 0x7fffffff));
      assert.match(rz.text('goresym'), found);
    }
    // an array of itself, a struct with many fields of one name, many functions with one name, and with one that is long.
    rz.open('/go', changed(array, 0x10000 + array - 32));
    assert.equal(rz.text('goresym'), 'go 1.12.17 for 386, 5 functions, 1 structs\nmain_point is left out: "[3]int32" contains itself\n');
    const begun = performance.now();
    rz.open('/go', goProgram(Array(40000).fill('main.twin'), [['point', 20000, Array.from({ length: 20000 }, (_, i) => ['x', 'int8', i])]]).bytes);
    const many = rz.text('goresym*');
    assert.match(many, /^f\+ sym\.go\.main\.twin_39999 1 @ 0x[0-9a-f]+$/m);
    assert.match(many, /^td "struct main_point \{ int8_t x; int8_t x_1; .* int8_t x_19999; \};"$/m);
    rz.open('/go', goProgram(Array(20000).fill('main.' + 'a'.repeat(400000)), [['point', 4, [['x', 'int32', 0]]]]).bytes);
    failed(/goresym: the tables of this program are damaged, the names of its functions/);
    rz.open('/go', goProgram(['main.' + 'a'.repeat(60000)], [['point', 4, [['x', 'int32', 0]]]], 60000).bytes);
    failed(/goresym: the tables of this program are damaged, the names of its source files/);
    // a type with a long name in each field, and functions that each take the one before them twice.
    rz.open('/go', goProgram(['main.main'], [['point', 20000, Array.from({ length: 20000 }, () => ['x', 'b'.repeat(60000), 0])], ['b'.repeat(60000), 1, [['x', 'int8', 0]]]]).bytes);
    failed(/goresym: the tables of this program are damaged, the texts of its types/);
    const folded = goProgram(['main.main'], Array.from({ length: 40 }, (_, i) => ['f' + i, 4, [['x', 'int32', 0]]]));
    for (let i = 1; i < 40; i++) {
      const place = folded.at['f' + i], before = 0x10000 + folded.at['f' + (i - 1)];
      folded.bytes.writeUInt8(19, place + 15);
      [2, before, before].forEach((value, at) => folded.bytes.writeUInt32LE(value, place + 32 + at * 4));
    }
    rz.open('/go', folded.bytes);
    failed(/goresym: the tables of this program are damaged, the texts of its types/);
    assert.ok(performance.now() - begun < 60000);
  },
  // a program with more than 2 gb of memory: its addresses come as negative numbers.
  'goresym/memory'(rz) {
    const program = Buffer.from('AGFzbQEAAAABDAJgBH9/f38Bf2AAAAIjARZ3YXNpX3NuYXBzaG90X3ByZXZpZXcxCGZkX3dyaXRlAAADAgEBBQUBAIGAAgcTAgZtZW1vcnkCAAZfc3RhcnQAAQo+ATwAQYCAgIB4QZCAgIB4NgIAQYSAgIB4QQI2AgBBkICAgHhB+/oBOwEAQQFBgICAgHhBAUGIgICAeBAAGgs=', 'base64');
    rz.later((digest, name, size) => padded(program, size), () => {});
    rz.open('/library', library);
    assert.equal(rz.text('goresymj').trim(), '{}');
  },
  'shared-address'(rz) {
    // `struct pair { int x, y; } one, two, three;`, compiled with -g -c: an object file has all of them at 0.
    rz.open('/object.o', require('node:zlib').gunzipSync(Buffer.from(
      'H4sIAAAAAAAC/62UQY/SUBDH51FYyxbIkkbdDdGwiRsvtl0MwVXD6saoMRovRj2atjxoA7SkLQt4MfHiQU9e/Cp+BBO/gEc/gp496LR9tY/aSmKcADPz65v3'
      + 'f2864dXdR/dKhEBiBI4hzVJrl9P4NvutgQRvMIofiVFZ7VQ1fy8sxZyIJ+iFJRAihxEIKwzPnUSl5XLFdgKouA5F2LqAsCokG1SChYu0vU63ooOSg3UKpEkO'
      + 'GrIkiK3GznkUl4nQkKQb0k3pukRkVK2DIMbpA/lIQvFLIEnHWIBCXe7Zrb3SLqogaqwj2I+O3IrkyY9GPXQk6hp+kptrljulmu0M9Ik71lRTNy2qeS8VdOZY'
      + 'W7jeWPPoTLc9JVjNqK8F05m2gPuPn7bvdK61O131qnrYVqbB3KH9EXWoZ5uY6p5p9ZdHPaXXbSujwUL3hgpGQ8dVdH/lmJbnOu7cV+bOAqWVQDcm1IfA8iiF'
      + 'UAz+biS62fefec8EKEM+3yrgZwq4+Aer4LcJ6UtMVlQZFzO8zvhOhkfdD2conJj41umsoG1H+qnVOB6eocfysxme2B7H+W5czKx/z/JnXF/5Lk04zndpntnn'
      + 'Hctfc+vXuqf6qym+ZPSBF3sriQK6DEAd6IEOquH7oHp0oqsDasxHL2xn6AKLdcPw6GmSTWzsHotxJ/g/1srpQfofkj+HvO0zJvxj/WXWt6L63QzPTmgnZ0++'
      + '/u0G/StsXrLn/VqK/Rdu3sucfnKufoH+Z+bNDfoPC+pVBg821D9n7DDDn7CFHwrqeV/K0f9G1u+/zWYke/9qzrsL7RPbVN5w/mZB/UcGjQ31vwCVBbxkIAcA'
      + 'AA==', 'base64')));
    const names = () => JSON.parse(rz.text('avglj')).map(({ name, addr }) => name + addr);
    assert.deepEqual(names(), ['one0x0', 'two0x0', 'three0x0']);
    rz.text('avgm one');
    assert.deepEqual(names(), ['two0x0', 'three0x0']);
    rz.text('avgm two; avgm three');
    assert.deepEqual(names(), []);
  },
  'object-relocations'(rz) {
    const open = (file) => { rz.open('/object.o', elf(file)); return JSON.parse(rz.text('irj')); };
    // assembled by llvm, and what its linker makes of it at the same addresses. m68k and bpf by hand. lanai is only listed.
    const rows = [
      [20, 32, 1, 0, '480000013c600000386300003c80000000000000000000104182000000000000000000001122334400000000', 28, 36,
        [[0, 10, 'target', 0], [6, 6, 'data', 0], [10, 4, 'data', 0], [14, 5, 'data', 0], [16, 1, 'data', 0], [24, 11, 'target', 0]],
        '4800001d3c600800386300643c80080008000064000000104182000400000000000000001122334400000000',
        'R_PPC_REL24 R_PPC_ADDR16_HA R_PPC_ADDR16_LO R_PPC_ADDR16_HI R_PPC_ADDR32 R_PPC_REL14'],
      [258, 64, 0, 65, '000000540400001a8400c002000000000000000000000000000000004433221100000000', 20, 28,
        [[0, 66, 'target', 0], [4, 71, 'data', 0], [8, 72, 'data', 0], [12, 2, 'data', 0]],
        '001400540400001a8470c1025c0000080000000000000000000000004433221100000000', 'R_LARCH_B26 R_LARCH_PCALA_HI20 R_LARCH_PCALA_LO12 R_LARCH_64'],
      [22, 64, 1, 0, 'c0e500000000c0100000000000000000000000000000000000000000000000001122334400000000', 24, 32,
        [[2, 19, 'target', 2], [8, 19, 'data', 2], [12, 22, 'data', 0], [20, 4, 'data', 0]],
        'c0e50000000cc0100000000d00000000080000600800006000000000000000001122334400000000', 'R_390_PC32DBL R_390_PC32DBL R_390_64 R_390_32'],
      [4, 32, 1, 0, '61ff0000000041fa0000000000004e7100000000000000001122334400000000', 16, 24,
        [[2, 4, 'target', 0], [8, 5, 'data', 0], [10, 1, 'data', 0]],
        '61ff0000000e41fa0010080000584e7100000000000000001122334400000000', 'R_68K_PC32 R_68K_PC16 R_68K_32'],
      [247, 64, 0, 0, '85100000ffffffff18030000000000000000000000000000950000000000000095000000000000009500000000000000', 32, 40,
        [[0, 10, 'target', null], [8, 1, 'data', null]],
        '851000000300000018030000680000080000000000000000950000000000000095000000000000009500000000000000', 'R_BPF_64_32 R_BPF_64_64'],
      [247, 64, 1, 0, '85010000ffffffff18300000000000000000000000000000950000000000000095000000000000009500000000000000', 32, 40,
        [[0, 10, 'target', null], [8, 1, 'data', null]],
        '850100000000000318300000080000680000000000000000950000000000000095000000000000009500000000000000', 'R_BPF_64_32 R_BPF_64_64'],
      [183, 64, 0, 0, '0000009400000090000000910100c03d020040f9000000000000000000000000000000004433221100000000', 28, 36,
        [[0, 283, 'target', 0], [4, 275, 'data', 0], [8, 277, 'data', 0], [12, 299, 'data', 0], [16, 286, 'data', 0], [20, 257, 'data', 0]],
        '0700009400000090009001910118c03d023040f9640000080000000000000000000000004433221100000000'],
      [183, 64, 1, 0, '0000009400000000000000000000000000000000000000001122334400000000', 16, 24, [[0, 283, 'target', 0], [4, 257, 'data', 0], [12, 258, 'data', 0]],
        '0400009400000000080000580800005800000000000000001122334400000000'],
      [8, 64, 1, 0x60000005, '0c00000000000000000000000000000000000000000000001122334400000000', 16, 24, [[0, 4, 'target', 0], [8, 18, 'data', 0]],
        '0e00001400000000000000000800005800000000000000001122334400000000'],
      [243, 64, 0, 0, '97000000e78000001705000013050500000000000000000000000000000000004433221100000000', 24, 32,
        [[0, 19, 'target', 0], [8, 23, 'data', 0], [12, 24, 'high', 0], [16, 2, 'data', 0]],
        '97000000e78080011705000013058501600000080000000000000000000000004433221100000000'],
      [21, 64, 1, 0, '4800000160000000000000000000000000000000000000001122334400000000', 16, 24, [[0, 10, 'target', 0], [8, 38, 'data', 0]],
        '4800001160000000000000000800005800000000000000001122334400000000'],
      [244, 32, 1, 0, 'e00000000181000000000000000000001122334400000000', 8, 16, [[0, 3, 'target', 0], [4, 5, 'data', 0]],
        'e00000000181000000000000000000001122334400000000', 'R_LANAI_25 R_LANAI_HI16'],
    ];
    for (const [machine, bits, big, flags, text, target, data, relocs, want, types] of rows) {
      const found = open({ machine, bits, big, flags, sections: [{ name: '.text', bytes: Buffer.from(text, 'hex'), relocs }], symbols: [['target', target], ['data', data], ['high', 8]] });
      assert.equal(rz.text(`p8 ${text.length / 2} @ 0x8000040`).trim(), want, `machine ${machine}`);
      assert.deepEqual(found.map(({ vaddr, name }) => [vaddr - 0x8000040, name]), relocs.map(([at, , name]) => [at, name]), `machine ${machine}`);
      if (types) assert.equal(found.map(({ type }) => type).join(' '), types);
    }
    // a call of bpf goes to a function of the program or to a helper of the kernel.
    const calls = '851000000100000085000000010000009500000000000000b7000000000000009500000000000000';
    rz.open('/calls.o', elf({ machine: 247, bits: 64, big: 0, sections: [{ name: '.text', bytes: Buffer.from(calls, 'hex') }], symbols: [['start', 0, 2], ['next', 16, 2]] }));
    assert.deepEqual(JSON.parse(rz.text('aoj 2 @ 0x8000040')).map(({ type, jump }) => [type, jump]), [['call', 0x8000050], ['call', undefined]]);
    // a type that nobody has a name for, places that need a table of the linker, and damaged numbers. what cannot be written stays, and the count is told.
    const arm = (relocs) => ({ machine: 183, bits: 64, big: 0, sections: [{ name: '.text', bytes: Buffer.from('0000009000000091c0035fd600000000', 'hex'), relocs }], symbols: [['data', 12]] });
    const loong = (relocs) => ({ ...arm(relocs), machine: 258 });
    assert.equal(open(loong([[0, 250, 'data', 0]]))[0].type, '250');
    for (const [file, count] of [[arm([[0, 311, 'data', 0]]), 1], [loong([[0, 250, 'data', 0], [4, 75, 'data', 0]]), 2]]) {
      const told = rz.logged(() => { open(file); });
      assert.ok(told.includes(`${count} relocations are listed but not written into the code.`), told);
      assert.equal(rz.text('p8 16 @ 0x8000040').trim(), '0000009000000091c0035fd600000000');
    }
    for (const machine of [258, 22, 4, 247, 20, 94]) {
      open({ ...arm([[0xfffffff0, 1, 'data', 0], [14, 2, 'data', 0], [0, 1, 0x7fffff, 0]]), machine });
      assert.match(rz.text('p8 4 @ 0x8000048'), /^c0035fd6$/m);
    }
  },
  'function-descriptors'(rz) {
    const code = Buffer.from('4800000160000000' + '4e80002000000000' + '4e80002000000000', 'hex'), put = bytesOf(true), base = 0x10000000, opd = 0x58;
    const names = (file) => {
      rz.open('/descriptors', elf({ machine: 21, bits: 64, big: 1, flags: 1, ...file }));
      return Object.fromEntries(JSON.parse(rz.text('isj')).map(({ name, vaddr }) => [name, vaddr]));
    };
    const symbols = [['start', 0, 2, 2], ['next', 24, 2, 2], ['table', 0, 1, 2]];
    // an object: the descriptors are filled by relocations, and a call goes to the code behind the descriptor.
    const found = names({ symbols: [...symbols, ['code', 0]], sections: [{ name: '.text', bytes: code, relocs: [[0, 10, 'next', 0]] },
      { name: '.opd', flag: 3, bytes: Buffer.alloc(48), relocs: [[0, 38, 'code', 0], [24, 38, 'code', 8]] }] });
    assert.deepEqual([found.start, found.next, found.table], [0x8000040, 0x8000048, 0x8000000 + opd]);
    assert.equal(rz.text('p8 4 @ 0x8000040').trim(), '48000009');
    // a program: the descriptors hold addresses. one that names no code stays where it is.
    const program = (second) => names({ base, entry: base + opd, symbols: symbols.map(([name, value, ...rest]) => [name, base + opd + value, ...rest]),
      sections: [{ name: '.text', bytes: code }, { name: '.opd', flag: 3, bytes: put(8, base + 0x40, 0, 0, second, 0, 0) }] });
    assert.equal(program(base + 0x48).next, base + 0x48);
    assert.equal(JSON.parse(rz.text('iej'))[0].vaddr, base + 0x40);
    rz.text('aa');
    assert.deepEqual(JSON.parse(rz.text('aflj')).map(({ offset }) => offset), [base + 0x40, base + 0x48]);
    for (const wrong of [0, base + 0x1000, 2n ** 64n - 1n]) assert.equal(program(wrong).next, base + opd + 24);
  },
  'macho-relocations'(rz) {
    const open = (file) => {
      rz.open('/object.o', machObject(file));
      return [JSON.parse(rz.text('irj')).map(({ vaddr, type, name }) => `${vaddr} ${type} ${name}`), rz.text(`p8 ${file.text.length} @ 0`).trim()];
    };
    const symbols = [['_first', 0], ['_start', 16], ['_data', 32]];
    const intel = { cpu: 0x01000007, symbols, text: Buffer.from('c3' + '90'.repeat(15) + 'e800000000488d3d00000000c3909090' + '0000000000000000' + '0200000000000000', 'hex'),
      relocs: [[40, 5, '_first', 2, 0], [40, 0, '_start', 2, 0], [32, 0, '_start', 3, 0], [24, 1, '_data', 2, 1], [17, 2, '_first', 2, 1]] };
    let [listed, bytes] = open(intel);
    assert.equal(bytes, 'c3' + '90'.repeat(15) + 'e8ebffffff488d3d04000000c3909090' + '1000000000000000' + '1200000000000000');
    assert.deepEqual(listed, ['17 X86_64_RELOC_BRANCH first', '24 X86_64_RELOC_SIGNED data', '32 X86_64_RELOC_UNSIGNED start', '40 X86_64_RELOC_SUBTRACTOR first', '40 X86_64_RELOC_UNSIGNED start']);
    rz.text('aa');
    assert.deepEqual(JSON.parse(rz.text('axlj')).filter(({ type }) => type === 'CALL').map(({ from, to }) => [from, to]), [[16, 0]]);
    assert.match(rz.text('afl'), /first/);
    const apple = { cpu: 0x0100000c, symbols, text: Buffer.from('c0035fd61f2003d51f2003d51f2003d5' + '00000094000000900000009100000014' + '0000000000000000', 'hex'),
      relocs: [[32, 0, '_first', 3, 0], [24, 10, 0x1004, 2, 0, 0], [24, 4, '_data', 2, 0], [20, 10, 0x1004, 2, 0, 0], [20, 3, '_data', 2, 1], [16, 2, '_first', 2, 1]] };
    [listed, bytes] = open(apple);
    assert.equal(bytes, 'c0035fd61f2003d51f2003d51f2003d5' + 'fcffff97000000b00090009100000014' + '0000000000000000');
    assert.match(listed.join('\n'), /^16 ARM64_RELOC_BRANCH26 first\n[^]*20 ARM64_RELOC_PAGE21 data\n[^]*24 ARM64_RELOC_PAGEOFF12 data\n32 ARM64_RELOC_UNSIGNED first$/);
    // a text has its address when the object is alone and when it is part of a file for several processors. the names before the code have none.
    const alone = Buffer.from(machObject({ ...intel, text: Buffer.concat([intel.text, Buffer.from('stock list ready\0')]) })), fat = Buffer.alloc(0x1000 + alone.length);
    fat.set(bytesOf(true)(4, 0xcafebabe, 1, intel.cpu, 3, 0x1000, alone.length, 12));
    fat.set(alone, 0x1000);
    for (const [file, from] of [[alone, 0], [fat, 0x1000]]) {
      rz.open('/object.o', file);
      const texts = JSON.parse(rz.text('izzj')).filter(({ string }) => /stock|__TEXT/.test(string)).map(({ paddr, vaddr }) => [paddr - from, vaddr]);
      assert.deepEqual([texts[0][1], texts.at(-1)], [2 ** 64, [0x140 + 48, 48]]);
    }
    // machines with 32 bits. what the file has at a call leads to address 0, where another function is.
    const calls = (file) => {
      const [listed, bytes] = open32(file);
      rz.text('aa');
      return [bytes, listed.map((line) => Number(line.split(' ')[0])), JSON.parse(rz.text('axlj')).filter(({ type }) => type === 'CALL').map(({ from, to }) => [from, to])];
    };
    const open32 = (file) => {
      rz.open('/object.o', machObject32(file));
      return [JSON.parse(rz.text('irj')).map(({ vaddr, type }) => `${vaddr} ${type}`), rz.text(`p8 ${file.text.length} @ 0`).trim()];
    };
    const names = [['_first', 0], ['_start', 16], ['_second', 32]];
    // bl second, bl thumb, movw and movt of second + 0xfff0, a pointer to second + 4, in thumb bl second and movw of second.
    const arm = { cpu: 12, symbols: [...names, ['_thumb', 0x2a, 8]], text: Buffer.from('1eff2fe100f020e300f020e300f020e3' + 'faffffebf9ffffeb000000e3000040e3' + '1eff2fe104000000' + '00bffff7e9ff7047' + '40f20000', 'hex'),
      relocs: [[48, 8, '_second', 2], [0, 1, '', 2, 0, 0], [42, 6, '_second', 2, 1], [36, 0, '_second', 2], [28, 8, '_second', 1], [0xfff0, 1, '', 1, 0, 0], [24, 8, '_second', 0], [0, 1, '', 0, 0, 0], [20, 5, '_thumb', 2, 1], [16, 5, '_second', 2, 1]] };
    let [written, places, to] = calls(arm);
    assert.equal(written, '1eff2fe100f020e300f020e300f020e3' + '020000eb030000fb200000e3010040e3' + '1eff2fe124000000' + '00bffff7faef7047' + '40f22000');
    // the pair of a movw is no place of its own.
    assert.deepEqual(places, [16, 20, 24, 28, 36, 42, 48]);
    assert.deepEqual(to.slice(0, 2), [[16, 32], [20, 42]]);
    [written, places, to] = calls({ cpu: 7, symbols: names, text: Buffer.from('c3' + '90'.repeat(15) + 'e8ebffffffc3' + '90'.repeat(10) + 'c3909090', 'hex'), relocs: [[17, 0, '_second', 2, 1]] });
    assert.equal(written.slice(32, 44), 'e80b000000c3');
    assert.deepEqual(to, [[16, 32]]);
    [written] = open32({ cpu: 18, big: true, symbols: names, text: Buffer.from('4e800020'.repeat(4) + '4bfffff1' + '4e800020'.repeat(4), 'hex'), relocs: [[16, 3, '_second', 2, 1]] }).slice(1);
    assert.equal(written.slice(32, 40), '48000011');
    for (const file of [{ ...intel, relocs: [[0x7fffffff, 0, '_first', 3, 0], [41, 0, '_first', 3, 0], [17, 2, 0xfffff, 2, 1]] }, { ...intel, table: 0xfffffff0 }]) {
      [listed, bytes] = open(file);
      assert.equal(bytes.slice(0, 32), 'c3' + '90'.repeat(15));
      assert.ok(listed.length < 2);
    }
  },
  'java-imports'(rz) {
    const put = bytesOf(true), text = (value) => [1, ...put(2, value.length), ...Buffer.from(value)], pair = (kind, ...values) => [kind, ...put(2, ...values)];
    // run() calls Other.call() and Other.main().
    const constants = [text('Main'), pair(7, 1), text('java/lang/Object'), pair(7, 3), text('run'), text('()V'), text('Code'), text('Other'), pair(7, 8),
      text('call'), pair(12, 10, 6), pair(10, 9, 11), text('main'), pair(12, 13, 6), pair(10, 9, 14)];
    const code = [0xb8, 0, 12, 0xb8, 0, 15, 0xb1];
    const start = [0xca, 0xfe, 0xba, 0xbe, ...put(2, 0, 52, constants.length + 1), ...constants.flat(), ...put(2, 0x21, 2, 4, 0, 0, 1), ...put(2, 9, 5, 6, 1, 7), ...put(4, 12 + code.length), ...put(2, 1, 1), ...put(4, code.length)];
    rz.open('/Main.class', [...start, ...code, ...put(2, 0, 0, 0)]);
    const imports = JSON.parse(rz.text('isj')).filter((symbol) => symbol.is_imported && /call|main/.test(symbol.name));
    assert.deepEqual(imports.map(({ type }) => type), ['METH', 'METH']);
    rz.text('aa');
    assert.deepEqual(JSON.parse(rz.text('aflj')).map(({ offset, size }) => [offset, size]), [[start.length, code.length]]);
  },
  'forwarded-exports'(rz) {
    // a dll of 64 bits: one function of its own, one that is in another library, and one of the symbol table.
    const put = bytesOf(false), file = Buffer.alloc(0x400), at = 0x1000, texts = 'own.dll\0fwd\0own\0KERNEL32.Beep\0', named = (name) => at + 0x60 + texts.indexOf(name);
    file.write('MZ');
    file.writeUInt32LE(0x40, 60);
    file.set([...Buffer.from('PE\0\0'), ...put(2, 0x8664, 1), ...put(4, 0, 0x3c0, 1), ...put(2, 240, 0x2022), ...put(2, 0x20b, 0), ...put(4, 0x200, 0, 0, 0, at), ...put(8, 0x180000000),
      ...put(4, 0x1000, 0x200), ...put(2, 6, 0, 0, 0, 6, 0), ...put(4, 0, 0x2000, 0x200, 0), ...put(2, 3, 0), ...put(8, 0x100000, 0x1000, 0x100000, 0x1000), ...put(4, 0, 16, at + 0x10, 0x90)], 0x40);
    file.write('.text', 0x148);
    file.set(put(4, 0x200, at, 0x200, 0x200, 0, 0, 0, 0x60000020), 0x150);
    file[0x200] = 0xc3;
    file.set([...put(4, 0, 0, 0, named('own.dll'), 1, 2, 2, at + 0x38, at + 0x40, at + 0x48), ...put(4, named('KERNEL32'), at, named('fwd'), named('own\0')), ...put(2, 0, 1)], 0x210);
    file.write(texts, 0x260);
    file.set([...Buffer.from('local\0\0\0'), ...put(4, 0), ...put(2, 1, 32), 2, 0], 0x3c0);
    rz.open('/own.dll', file);
    const [fwd, own, local] = JSON.parse(rz.text('iEj'));
    assert.deepEqual([fwd.name, fwd.type, fwd.forwarder, own.name, own.type, own.forwarder], ['fwd', 'NOTYPE', 'KERNEL32.Beep', 'own', 'FUNC', undefined]);
    assert.deepEqual([local.name, local.type, local.forwarder], ['local', 'FUNC', undefined]);
    assert.match(rz.text('iE'), / fwd -> KERNEL32\.Beep\s*\n[^>]* own\s*\n/);
    rz.text('aa');
    assert.deepEqual(JSON.parse(rz.text('aflj')).map(({ offset }) => offset), [0x180001000]);
  },
  'pe-machines'(rz) {
    // functions of the shipped signatures for sh, compiled for sh4.
    const file = require('node:zlib').gunzipSync(Buffer.from(
      'H4sIAAAAAAAC//ONYiAbOABxgCsDwzJGRhTxBwxMjNyMHAwMLEiCAlAM0wliMyGUwJUaQMRBgBmmUQCZRjJmAIFeSWpFCZD+wAR1EAvC3TCgwMCQwDDIgZK/6gZOBmsgDg'
      + 'TidCCuBeLJQLwSiPcD8VUgfg3EjBs5GcSBWBeInYFYzZ+bgROLeS/q2S5zO3MyMCepyn8NFAw2kf8SpJwgUY9d/TN9JX+TeT52L+p5nrwx0QLr5GQAqf6Wh0v9k3c+dm/q'
      + 'n4fUlMhB1YvgVb8ErN4AaD4fUerfvAO552kIO0HXQNQHAd3/pP5xShhUvQwB9VveQdRzEKn+Ctj9r0N4SoTAOkQIqJcGu0cA6F+Ienzm80xmeMTwTFHERITtsakIw1NlET'
      + 'URdRGmy9rOGiIMOMx/AHbP4xRhgq6BqH8BVv8sRJkI9cDQry9OSk4PTmO5/OEpt7OKvAiOlAMBf+qT5YPkHeUZHxvpf0pSTmCpx612FGACADZG2nQABgAA', 'base64'));
    const at = file.readUInt32LE(60) + 4;
    const read = (machine) => {
      file.writeUInt16LE(machine, at);
      rz.open('/program.exe', file);
      const { arch, bits } = JSON.parse(rz.text('ij')).bin;
      assert.equal(rz.text('e asm.arch').trim(), arch);
      return `${arch} ${bits}`;
    };
    for (const machine of [0x1a2, 0x1a3, 0x1a4, 0x1a6, 0x1a8]) assert.equal(read(machine), 'sh 32');
    assert.match(rz.text('aaa; fl@F:flirt'), /flirt\./);
    assert.deepEqual([0x14c, 0x520, 0x6232, 0x6264].map(read), ['x86 32', 'tricore 32', 'loongarch 32', 'loongarch 32']);
    // .net images for linux and macos: x86-64, arm64.
    assert.deepEqual([0x8664 ^ 0x7b79, 0xaa64 ^ 0x4644].map(read), ['x86 32', 'arm 64']);
    // itanium, m32r, am33 and a number that nobody has.
    for (const machine of [0x200, 0x9041, 0x1d3, 0x1234]) assert.equal(read(machine), 'null 32');
    // the short header of firmware has the same numbers.
    const terse = Buffer.alloc(0x100);
    terse.write('VZ');
    terse[4] = 1;
    terse.writeUInt16LE(40, 6);
    terse.writeUInt32LE(0x80, 8);
    terse.writeUInt32LE(0x80, 12);
    terse.write('.text', 40);
    [0x40, 0x80, 0x40, 0x80].forEach((value, index) => terse.writeUInt32LE(value, 48 + 4 * index));
    const firmware = (machine) => {
      terse.writeUInt16LE(machine, 2);
      rz.open('/terse.te', terse);
      const { arch, bits } = JSON.parse(rz.text('ij')).bin;
      return `${arch} ${bits}`;
    };
    assert.deepEqual([0x14c, 0x8664, 0xaa64, 0x1a6, 0x200].map(firmware), ['x86 32', 'x86 64', 'arm 64', 'sh 32', 'null 32']);
  },
  'signature-choice'(rz) {
    // functions of the shipped signatures for windows, compiled for thumb-2 and for a mips r4000.
    for (const [arch, count, text] of [
      ['arm', 16, 'H4sIAAAAAAAC//ONYiAbOABxgCsDwxFGRhTxBwxMjNyMHAwMLAgxRgEgIYCkE8RmQiiBKzWAiIMAM5gUgOoTgOsXYBh4oFeSWlECpC8wQR3EgnA3DCgwMCQwDHIgsJXhg+'
      + 'oPhg/WQBwIxOlAXAvEk4F4JRDvB+KrQPwaiBl/MnwQB2JdILb+KbAXm3m6Lxk8XrsxunFnBP9g0QnOOCE1OUN442kp6YwDUntfMHRgV8/QofaB6af/t//FM5wk9jMqcOxn'
      + 'UMCmGqbe4dN/Y2kJaVYGJec3QtpK7xi4sasGqZfz4P0owC3ixqDEMEnJjeFD3U8Ft70v5DqwhwfE/KYNjEoMihlA1f7/mTbgMhtTPfuH6X9JUc/2IfsXIfUSQPdzcLO4/f'
      + '/+8h+Tt4KbdMYM93/3cKln3gKxgWkG3wfLH7E/WHbH/uD5jTv+Eeq/f3/5h7B6hHuYPiz9wZKw94VEB/705fCJ25nL62dWRcbr7+/+YU816OHD5MH54dFvbOEisNU6l/kj'
      + 'D6NFhvWHZwRNGwWEAABC8fNqAAYAAA=='],
      ['mips', 13, 'H4sIAAAAAAAC/+WUMUvDQBTH/9eecmCHfIAORVqSSRTq5hBFIQWFDg7FyUGdHTo4OBRRqJLSxQ9QRKHChS6OBr9KP4Zbfc+82lrTCC4KPjj+d5f/u/vdyyV7B/hx+NTqO8'
      + 'CJUp/mh8ipJWUAPTXpSBtncj83sXxYV5N5jvw40ZnWqWV+MVaax2dNZskLkJ5wj6MEHOKPx3AUu0W8DDztFHhcFfVFd0Ubokeip6Lnom3RW9GeqBV9En0WpT27BsN8CbGb'
      + 'xfdKfIWGKQOmA/QHwB3lxS7npvk1rkOiCbeVF2nchIbGgapF7Ndo2Vn/aGQ24GgY+Jb66xqBLVI/YfNtGs8mmOd7loTngXz31B67Gv3uPrwoyw9/ka4Tre0vEBMrXyzea1'
      + '4QP0yFzmwrTgvJOa/sXHtd0/pBxw16KAeeYr+DWpRVf2ZgFmp0Bn4PWT8FjUvybNXMO4vC8lqm3+Hz+VZLzU1KzWfXpw+tIzX8wl3V7VAhV+HnVX1h0/ZT9P6SOgUW/zze'
      + 'AMg2VZYABgAA'],
    ]) {
      rz.open(`/${arch}.exe`, require('node:zlib').gunzipSync(Buffer.from(text, 'base64')));
      rz.text('aaa');
      const names = rz.text('fl@F:flirt');
      assert.equal(names.trim().split('\n').length, count, arch + ': ' + names);
      rz.text(`Fa pe/${arch}/32`);
      assert.equal(rz.text('fl@F:flirt'), names);
    }
  },
  'retdec/plugin'(rz) {
    const reading = (answer) => rz.later((digest) => answer(join(directory, 'data', digest)), () => {});
    const failed = (reason, commands = ['pdz', 'pdzj', 'pdz*', 'pdzo', 'pdza']) => {
      for (const command of commands) {
        const { status, text, error } = rz.run(command);
        assert.notEqual(status, 0, command);
        assert.equal(text, '', command);
        assert.match(error, reason);
        assert.equal(error.trim().split('\n').length, 1, error);
      }
    };
    rz.open('/tiny', readFileSync(sample));
    failed(/retdec: no function at 0x/);
    rz.text('aa');
    rz.text('s main');
    reading(() => { throw new Error('no connection'); });
    failed(/retdec: the file cannot be read/);
    reading(readFileSync);
    rz.stop(() => 1);
    failed(/retdec: stopped/, ['pdz']);
    rz.stop(() => 0);
    const code = rz.text('pdz');
    assert.match(code, /^int(32_t|64_t)? main\(/m);
    assert.equal((code.match(/{/g) || []).length, (code.match(/}/g) || []).length);
    const { code: again, annotations } = JSON.parse(rz.text('pdzj'));
    assert.equal(again.trim(), code.trim());
    const [{ offset, realsz }] = JSON.parse(rz.text('afij'));
    const places = annotations.filter(({ type }) => type === 'offset').map((note) => note.offset);
    assert.ok(places.some((place) => place >= offset && place < offset + realsz));
    assert.match(rz.text('pdzo'), /0x[0-9a-f]+ +\| /);
    assert.match(rz.text('pdz*'), /^CCu base64:/m);
    rz.text('afn renamed');
    assert.match(rz.text('pdz'), /renamed\(/);
    // the file for browsers without exceptions in webassembly writes the same.
    rz.open('/tiny', readFileSync(sample));
    rz.text('aa');
    const { validate } = WebAssembly, asked = [];
    WebAssembly.validate = () => false;
    rz.later((digest, name) => {
      asked.push(name);
      return readFileSync(join(directory, 'data', digest));
    });
    try {
      assert.equal(rz.text('pdz @ main'), code);
    } finally {
      WebAssembly.validate = validate;
    }
    assert.ok(asked.includes('plugins/retdec-js.wasm') && !asked.includes('plugins/retdec.wasm'), asked.join());
    reading(readFileSync);
    rz.open('/large', Buffer.concat([readFileSync(sample), Buffer.alloc(2 ** 24)]));
    rz.text('aa');
    const held = [], start = 2 ** 26;
    rz.held((bytes) => {
      held.push(bytes);
      if (bytes > start) throw new RangeError('no more memory');
    });
    failed(/retdec: it broke off: no more memory/, ['pdz @ main', 'pdzj @ main']);
    assert.ok(held[0] === start && Math.max(...held) > start && held.at(-1) < start, held.join());
    rz.held((bytes) => held.push(bytes));
    assert.match(rz.text('pdz @ main'), /^int(32_t|64_t)? main\(/m);
    assert.ok(held.at(-1) < start, held.join());
    rz.held(undefined);
    const from = rz.text('%v entry0').trim();
    rz.open('/tiny', readFileSync(sample));
    assert.match(rz.text(`pdza ${from} ${from}+0x40`), /^[1-9]\d* new functions$/m);
    assert.ok(JSON.parse(rz.text('aflj')).length);
    failed(/retdec: the end lies before the start/, [`pdza ${from} ${from}`]);
    assert.match(rz.text('pdze'), /kept in memory/);
    // an object file has no addresses, both programs give it some. big endian mips, with a call and a loop.
    rz.open('/object.o', require('node:zlib').gunzipSync(Buffer.from(
      'H4sIAAAAAAAC/5VVTUwTQRR+u2zrIn+rlliihBaXtEFcUeFgxAikCiZoiMbEg4lu221p7A+22wSNCUSPkmCiF0/yZ8LBpJ48SfTIgYMHDxw5cODgQW8eSOqb3TcwrFXiJMM3771v33xv'
      + '3nSYvjp2TZIl2B0SqM7f3eFbGwfNB32OEQVNjAHoz0Cq23S+gchqdbvyGQK6AnIjxefQjqxCcB/nHaiVZWjUWaaQ1lVZBK2yAAEktDrfLII6twDa3BIEKksAGFOgU+3WQtDC4sjrIJ6C'
      + 'PEBeI8ihGUgGw7MJDJxSw/owSDXygkfLL9ShaDNwgvL2OzzcT5dB0jqhjfyXBL+M/uPkHxL8dehvJf+I4FfQf4z8pnNmMhxGHSrXgXabx+7w2Gc9dv9+u1oVbaxrA/ug4/n6sP7ggAww'
      + 'i0r1MEjvESPL2CMfKLxHMBjq4usB7MnLMC6GtDD2Tse8UZ73H6MdqCczOKvV6o4QC4rxGuOguHpA/iiPT1jZbOHP7w+JxjzAldrbhCRJ2ne3+VpzjCe3QHraITU0tXNfkOL86AI4e8jW'
      + 'IdYcjL2VODeGsxfnLPOT7y7OTzg30KfS91nc6bUTizVH6XvvyPCFAtWfYqAOQKa8bPglt/ZprvOoG7/MNZI9zLWRHee6yL7INZHN+6QccXuD9SgK4hiGGdqEy4TrhFuEOy5KAcIeQuTX'
      + '+xBXEP2IHwhRi5/F17Achl+xUsb7hugnKUxXCN8qhoPIZ/gA+bJ7ZVSGJ3Ef2a3VwVHCe4STDhpFK2vY1pQNRrxUAuPG9fHbhhnPpLJmugSJQjlvW0WXNZl0FulMPlWAYjkPOTOTB7tg'
      + 'm1kw8gXbMkZu3jlTss3EQ9DTRcuyM/k0JCYKhZIFqcyUXS5abiZr4n6qaOYsyOQTYJTsom3GER/nHEyatom8AkMWPGf0gZFLWvFymim7cB7+azx3r8ru+87u4sca995Haz9/JdD8LvA0'
      + 'gV/vxp1eDNLPlL3VsnNN3Xuysv//itzj0cVjp2vw5gWeQhjx7PuF3oIW0s73fUP56JjkdaEmno/FXxHS2cibwl5ivaMefVt/qaOB9uf5fnh4PF/vpKtHFnhBjz7nzUBe9x6vTvXwuF0m'
      + 'DZwXon54z++R5/y2hfNrEs7vxV4uJ9889UMiDpvab2HNPnpICAAA', 'base64')));
    rz.text('aa');
    assert.match(rz.text('pdz @ sym.total'), /total\([^]*(while|for|do) [^]*return /);
    assert.match(rz.text('pdzo @ sym.total'), /0x080000[7-9a-f][0-9a-f] +\| /);
    // the name comes from the numbers of the library.
    rz.open('/numbered.exe', numbered());
    rz.text('aa');
    assert.match(rz.text('pdz @ entry0'), /DeleteGroupW\(1, 2\) \+ 7;/);
  },
  'retdec/unwritten-value'(rz) {
    rz.open('/walk', walker());
    rz.text('aa');
    assert.match(rz.text('pdz @ entry0'), /if \(\*\(int32_t \*\)a1 == /);
  },
  'retdec/compound-operators'(rz) {
    rz.open('/walk', walker());
    rz.text('aa');
    const code = rz.text('pdz @ entry0');
    assert.match(code, /(v\d+) = \*\(int64_t \*\)\((\1|a1) \+ 8\);/);
    assert.doesNotMatch(code, /\+= 8/);
  },
  // a program beside the engine that breaks off says why, or that it did.
  'broken-program'(rz) {
    if (!manifest.plugins.length) return;
    const program = Buffer.from('AGFzbQEAAAABDAJgBH9/f38Bf2AAAAIjARZ3YXNpX3NuYXBzaG90X3ByZXZpZXcxCGZkX3dyaXRlAAADAgEBBQMBAAEHEwIGbWVtb3J5AgAGX3N0YXJ0AAEKEAEOAEECQRBBAUEAEAAaAAsLGQEAQRALExgAAAALAAAAb3V0IG9mIHJvb20=', 'base64');
    const silent = Buffer.from(program);
    silent[silent.lastIndexOf(Buffer.from([0x41, 2, 0x41, 16])) + 1] = 9;
    rz.later((digest, name, size) => padded(name.includes('goresym') ? program : silent, size), () => {});
    rz.open('/tiny', readFileSync(sample));
    rz.text('aa');
    assert.match(rz.run('goresymj').error, /goresym: out of room$/m);
    assert.match(rz.run('pdz @ main').error, /retdec: it broke off: unreachable/);
  },
  'endless-program'(rz) {
    if (!manifest.plugins.length) return;
    // _start calls itself without an end
    const endless = Buffer.from('AGFzbQEAAAABBAFgAAADAgEABQMBAAEHEwIGbWVtb3J5AgAGX3N0YXJ0AAAKBgEEABAACw==', 'base64');
    rz.later((digest, name, size) => padded(endless, size), () => {});
    rz.open('/tiny', readFileSync(sample));
    rz.text('aa');
    assert.match(rz.run('pdz @ main').error, /retdec: this is too long or nested too deeply for it, pdg reads longer functions/);
  },
  'own-plugin'(rz) {
    if (!manifest.kit) return;
    const plugin = unzip(readFileSync(join(directory, 'plugin-kit.zip')), 'hello.so');
    rz.fs.writeFile('/hello.so', plugin);
    rz.raw('/code', [0x31, 0xc0, 0xc3], 'x86', 64, '0x10');
    assert.notEqual(rz.run('hello you').status, 0);
    rz.text('L /hello.so');
    rz.text('af @ 0x10');
    assert.equal(rz.text('hello you @ 0x10'), 'hello you, 0x00000010, 1 functions\n');
    assert.match(rz.text('Lc~hello'), /^hello: An example/);
    assert.match(rz.text('hello?'), /Say hello/);
    assert.notEqual(rz.run('hello').status, 0);
    const failed = (name, bytes, reason) => {
      rz.fs.writeFile(name, Uint8Array.from(bytes));
      const { status, error } = rz.run('L ' + name);
      assert.notEqual(status, 0, name);
      assert.match(error, reason);
    };
    failed('/hello.so', plugin, /already been loaded/);
    failed('/half.so', plugin.subarray(0, plugin.length / 2), /half\.so/);
    failed('/native.so', [0x7f, 0x45, 0x4c, 0x46, 2, 1, 1], /operating system/);
    assert.deepEqual(rz.linked(), ['/hello.so']);
    const version = plugin.indexOf(Buffer.from(manifest.version + '\0'));
    const older = Buffer.from(plugin);
    older[version] = 0x39;
    failed('/older.so', older, /different Rizin version/);
    rz.text('L- /hello.so');
    assert.notEqual(rz.run('hello you').status, 0);
    assert.doesNotMatch(rz.text('Lc'), /^hello:/m);
    const gone = rz.run('L- /hello.so');
    assert.notEqual(gone.status, 0);
    assert.match(gone.error, /\/hello\.so/);
    rz.text('L /hello.so');
    assert.equal(rz.text('hello you @ 0x10'), 'hello you, 0x00000010, 1 functions\n');
    rz.fs.writeFile('/letters.so', unzip(readFileSync(join(directory, 'plugin-kit.zip')), 'letters.so'));
    rz.text('L /letters.so');
    assert.equal(rz.text('letters hello'), 'e 1\nh 1\nl 2\no 1\n');
    assert.match(rz.text('hello again'), /hello again/);
    let own = rz.next();
    own.raw('/code', [0xc3], 'x86', 64, '0');
    assert.notEqual(own.run('hello you').status, 0);
    own.text('L /hello.so');
    assert.match(own.text('hello you'), /hello you, 0x00000000, 0 functions/);
    const folder = '/home/web_user/.local/lib/rizin/plugins';
    rz.fs.mkdirTree(folder);
    for (const [name, bytes] of [['hello.so', plugin], ['half.so', plugin.subarray(0, 100)], ['older.so', older], ['readme.txt', plugin]]) rz.fs.writeFile(`${folder}/${name}`, bytes);
    for (let start = 0; start < 3; start++) {
      own = own.next();
      own.raw('/code', [0xc3], 'x86', 64, '0');
      assert.match(own.text('hello you'), /hello you, 0x00000000, 0 functions/);
      own.run('oc /code');
      assert.match(own.text('hello again'), /hello again/);
    }
    const { 'hello.so': good, 'half.so': half, 'older.so': old, ...rest } = rz.own();
    assert.equal(good, '');
    assert.match(half, /half\.so/);
    assert.match(old, /different Rizin version/);
    assert.deepEqual(rest, {});
  },
  // a file in the place of yara calls a function that ends with longjmp. the call comes back and the stack is where it was.
  'plugin-jumps'(rz) {
    if (!manifest.plugins.length) return;
    const { from, text, section, code, wide } = sideModule;
    sideModule.yara(rz, [...sideModule.start(1),
      ...section(1, [[0x60, 1, 0x7f, 1, 0x7f], [0x60, 0, 0], wide, [0x60, 2, 0x7f, 0x7f, 0], [0x60, 0, 1, 0x7f], [0x60, 2, 0x7f, 0x7f, 1, 0x7f]]),
      ...section(2, [from('invoke_i', 0, 0), from('_emscripten_throw_longjmp', 0, 1), from('memory', 2, 0, 1), from('__indirect_function_table', 1, 0x70, 0, 1),
        from('__stack_pointer', 3, 0x7f, 1), from('__table_base', 3, 0x7f, 0)]),
      ...section(3, [[2], [3], [4], [5]]),
      ...section(6, [[0x7f, 1, 0x41, 0, 0x0b]]),
      ...section(7, [[...text('setThrew'), 0, 3], [...text('yr_initialize'), 0, 4], [...text('yr_get_configuration_uint32'), 0, 5]]),
      ...section(9, [[0, 0x23, 1, 0x0b, 1, 2]]),
      ...section(10, [
        code(0x23, 0, 0x41, 16, 0x6b, 0x24, 0, 0x10, 1, 0x42, 0),
        code(0x20, 0, 0x24, 2),
        // the stack before and after, a difference is a trap. then whether the jump came back.
        code(0x23, 0, 0x23, 1, 0x10, 0, 0x1a, 0x23, 0, 0x47, 0x04, 0x40, 0x00, 0x0b, 0x23, 2),
        code(0x20, 1, 0x41, 0, 0x36, 2, 0, 0x41, 0),
      ])]);
  },
  // the program itself never asks where abs lies. a plugin calls it by its name and by its address, any other answer than 7 is a trap.
  'plugin-addresses'(rz) {
    if (!manifest.kit) return;
    const { from, text, section, code, wide } = sideModule;
    sideModule.yara(rz, [...sideModule.start(0),
      ...section(1, [[0x60, 1, 0x7f, 1, 0x7f], wide, [0x60, 0, 1, 0x7f], [0x60, 2, 0x7f, 0x7f, 1, 0x7f]]),
      ...section(2, [from('abs', 0, 0), from('memory', 2, 0, 1), from('__indirect_function_table', 1, 0x70, 0, 1), [...text('GOT.func'), ...text('abs'), 3, 0x7f, 1]]),
      ...section(3, [[2], [3]]),
      ...section(7, [[...text('yr_initialize'), 0, 1], [...text('yr_get_configuration_uint32'), 0, 2]]),
      ...section(10, [
        code(0x41, 0x79, 0x10, 0, 0x41, 7, 0x47, 0x04, 0x40, 0x00, 0x0b,
          0x42, 0x79, ...Array(15).fill([0x42, 0]).flat(), 0x23, 0, 0x11, 1, 0, 0x42, 7, 0x52, 0x04, 0x40, 0x00, 0x0b, 0x41, 1),
        code(0x20, 1, 0x41, 0, 0x36, 2, 0, 0x41, 0),
      ])]);
  },
  // a folder of installed data gets its files when somebody looks into it, whatever they do first.
  'data-folders'(rz) {
    const data = '/usr/local/share/rizin/', { fs } = rz;
    const folders = new Map();
    for (const name of manifest.databases.filter((name) => manifest.toolData.rizin.includes(name.split('/')[0]))) {
      const folder = dirname(data + name);
      folders.set(folder, [...folders.get(folder) || [], name]);
    }
    const refused = (work) => {
      try {
        work();
      } catch ({ errno }) {
        return errno;
      }
      return 0;
    };
    const files = (folder) => folders.get(data + folder);
    assert.equal(fs.stat(data + files('fortunes')[0]).size, fs.readFile(data + files('fortunes')[0]).length);
    fs.writeFile(data + 'hud/own', 'x');
    assert.deepEqual(fs.readdir(data + 'hud').sort(), ['.', '..', 'own', ...files('hud').map((name) => name.slice(4))].sort());
    assert.equal(refused(() => fs.stat(data + 'cons/none')), 44);
    assert.notEqual(refused(() => fs.rmdir(data + 'opcodes')), 0);
    for (const [folder, names] of folders) {
      const listed = fs.readdir(folder);
      for (const name of names) {
        assert.ok(listed.includes(name.slice(name.lastIndexOf('/') + 1)), name);
        const { [name]: later } = manifest.later;
        if (later) assert.equal(fs.stat(data + name).size, later.bytes, name);
        else assert.equal(createHash('sha256').update(fs.readFile(data + name)).digest('hex'), manifest.databaseHashes[name], name);
      }
    }
  },
  'later-plugins'(rz) {
    if (!manifest.plugins.length) return;
    const files = Object.keys(manifest.later).filter(name => name.startsWith('plugins/'));
    const read = [];
    const reading = answer => rz.later((digest, name) => {
      if (name.startsWith('plugins/')) read.push(name);
      return answer(join(directory, 'data', digest));
    }, () => {});
    reading(readFileSync);
    rz.raw('/code', [0x31, 0xc0, 0xc3], 'x86', 64, '0');
    rz.text('af @ 0');
    for (const { name, commands, settings } of manifest.plugins) {
      assert.match(rz.text('Lc') + rz.text('La'), new RegExp(name));
      if (commands.length) rz.text(`${commands[0]}?`);
      for (const setting of Object.keys(settings)) rz.text(`e ${setting}`);
    }
    assert.deepEqual(read, []);
    rz.fs.writeFile('/first.yar', 'rule first { strings: $a = { 31 c0 c3 } condition: $a }');
    const uses = { ghidra: ['pdg @ 0', /return/], jsdec: ['pdd @ 0', /return/], yara: ['yaral /first.yar', /1 matches/] };
    // the second file of a plugin is for browsers without exceptions in webassembly. a program beside the engine has a check of its own.
    const first = files.filter(name => !/-js\.\w+$/.test(name));
    const taken = first.filter(name => name.endsWith('.so'));
    const programs = first.filter(name => name.endsWith('.wasm')).map(name => name.slice(8, -5));
    assert.deepEqual(programs.filter(name => !Object.keys(checks).some(check => check.startsWith(`${name}/`))), []);
    assert.deepEqual(taken.map(name => name.slice(8, -3)).filter(name => !uses[name]), []);
    const refuse = () => { throw new Error('no connection'); };
    // the disassembler of a plugin is asked for each instruction. one attempt and one message are enough for a command.
    reading(refuse);
    rz.run('e asm.arch=ghidra');
    read.length = 0;
    const { error } = rz.run('pi 4 @ 0');
    assert.equal(error.split('ghidra cannot be used').length, 2, error);
    assert.deepEqual(read, ['plugins/ghidra.so']);
    rz.text('e asm.arch=x86');
    for (const file of taken) {
      const name = file.slice(8, -3), [command, answer] = uses[name];
      read.length = 0;
      reading(refuse);
      const { status, error } = rz.run(command);
      assert.notEqual(status, 0);
      assert.equal(error.split(`${name} cannot be used`).length, 2, error);
      reading(readFileSync);
      assert.match(rz.text(command), answer);
      rz.text(command);
      assert.deepEqual(read, [file, file]);
    }
  },
  'arm64-byte-order'(rz) {
    const texts = (command) => rz.text(command).trim().split('\n');
    // ldrb w9, [x0]; mov x8, x0; cbz w9, 0x1010; bl 0x1000; ret. the instructions are little endian on every arm64.
    rz.raw('/code', Buffer.from('09004039e80300aa49000034fdffff97c0035fd6', 'hex'), 'arm', 64, '0x1000', 1);
    assert.deepEqual(texts('pi 5'), ['ldrb w9, [x0]', 'mov x8, x0', 'cbz w9, 0x1010', 'bl 0x1000', 'ret']);
    assert.deepEqual(JSON.parse(rz.text('aoj 5')).map(({ type, jump }) => [type, jump]), [['load', undefined], ['or', undefined], ['cjmp', 0x1010], ['call', 0x1000], ['ret', undefined]]);
    assert.equal(rz.text('pa ret'), 'c0035fd6\n');
    assert.equal(rz.text('pad c0035fd6'), 'ret\n');
    // the data is big endian: ldr w1, [x0].
    rz.raw('/data', Buffer.from('010040b912345678', 'hex'), 'arm', 64, '0x1000', 1);
    rz.text('ar x0=0x1004; aezi @ 0x1000; aezs 1');
    assert.equal(Number(rz.text('ar x1').split('=')[1]), 0x12345678);
    openSmall(rz, 'be');
    rz.text('aaa');
    assert.deepEqual(JSON.parse(rz.text('aflj')).map(({ name }) => name).sort(), ['entry0', 'sym.next', 'sym.put']);
    assert.match(rz.text('axt @ obj.text'), /^entry0 /);
    // be8 turns the instructions of a big endian arm around and leaves its data.
    openSmall(rz, 'be8');
    assert.match(rz.text('pi 1 @ sym.put'), /^ldrb /);
    rz.text('aaa');
    assert.deepEqual(JSON.parse(rz.text('aflj')).map(({ name }) => name).sort(), ['entry0', 'sym.next', 'sym.put']);
  },
  'table-counts'(rz) {
    const cases = (at) => JSON.parse(rz.text('afbj @ ' + at)).flatMap(({ switch_op: found }) => found ? [found.cases.map(({ value }) => value).sort()] : []);
    const eight = [0, 1, 2, 3, 4, 5, 6, 7];
    for (const name of ['tbb', 'tbh', 'ldrls']) {
      openSmall(rz, name);
      rz.text('aa');
      assert.deepEqual(cases('entry0'), [eight], name);
      assert.equal(rz.text('afl~fcn.'), '', name);
    }
  },
  'built-addresses'(rz) {
    for (const name of ['riscv64', 'riscv32', 'mips64', 'sparc64', 'loongarch', 'ppc64le', 'ppc64', 'gp']) {
      openSmall(rz, name);
      rz.text('aaa');
      const from = (flag) => rz.text('axt @ ' + flag).split('\n').map((line) => line.split(' ')[0]);
      assert.ok(from('obj.text').some((user) => /entry0|_start|^fcn\./.test(user)), name + ' ' + rz.text('axt @ obj.text'));
      // the functions of ppc64 lie behind their descriptors.
      if (name !== 'ppc64') assert.ok(from('obj.word').some((user) => /next/.test(user)), name + ' ' + rz.text('axt @ obj.word'));
      // a name stands for the whole address, without the sign of the number.
      assert.doesNotMatch(rz.text('pdr @@F'), /-obj\./, name);
    }
  },
  'riscv-calls'(rz) {
    openSmall(rz, 'riscv64o');
    rz.text('aaa');
    assert.match(rz.text('axt @ sym.put'), /CALL/);
    // auipc ra, 1; jalr -8(ra); auipc t1, 0; jr 16(t1); auipc ra, 1; jalr 8(t0)
    rz.raw('/calls', Buffer.from('97100000e78080ff170300006700030197100000e7808200', 'hex'), 'riscv', 64, '0x1000');
    const op = (at) => { const [{ type, jump }] = JSON.parse(rz.text('aoj 1 @ ' + at)); return [type, jump]; };
    assert.deepEqual([op(0x1004), op(0x100c), op(0x1014)], [['call', 0x1ff8], ['jmp', 0x1018], ['rcall', undefined]]);
  },
  'label-names'(rz) {
    openSmall(rz, 'riscv64');
    rz.text('aaa');
    assert.match(rz.text('pdf @ entry0'), /sym\.put/);
    assert.doesNotMatch(rz.text('pdf @ entry0'), /_x/);
    // these name an address after its last flag.
    assert.match(rz.text('pdt 1 @ sym.put'), /^sym\.put +0x/m);
    assert.equal(rz.text('fN @ sym.put').trim(), 'put');
    assert.match(rz.text('pdq 1 @ sym.put'), /  sym\.put:\n/);
    assert.match(rz.text('agc @ entry0; aflm'), /^    sym\.put$/m);
    rz.text('f+ loc.mine @ sym.put');
    assert.match(rz.text('pdq 1 @ sym.put'), /  loc\.mine:\n/);
    // the symbol of a section is no function.
    rz.text('fs symbols; f+ sym..text @ 0x100; f+ loc._ftext @ 0x100; fs *');
    assert.equal(rz.text('fN @ 0x100').trim(), 'loc._ftext');
    openSmall(rz, 'avr');
    rz.text('aaa');
    assert.match(rz.text('afl'), /^0x000110e8 .*sym\.put$/m);
  },
  'local-entry'(rz) {
    openSmall(rz, 'ppc64le');
    rz.text('aaa');
    assert.deepEqual(JSON.parse(rz.text('aflj')).map(({ name }) => name).sort(), ['entry0', 'sym.next', 'sym.put']);
    assert.match(rz.text('axt @ sym.put'), /^entry0 .*CALL/);
    assert.match(rz.text('axt @ sym.next'), /^entry0 /);
    // a loop to the local entry is no call of the same function.
    rz.raw('/loop', Buffer.from('02004c3c18864238ffff6338000003 2cf8ff8240f4ffff4b'.replace(' ', ''), 'hex'), 'ppc', 64, '0x1000');
    rz.text('af');
    assert.equal(JSON.parse(rz.text('aoj 1 @ 0x1014'))[0].jump, 0x1008);
  },
  'values-in-code'(rz) {
    openSmall(rz, 'python');
    const before = rz.text('aa; pi 7 @ 0x2a');
    rz.text('aaa');
    assert.equal(rz.text('pi 7 @ 0x2a'), before);
    assert.doesNotMatch(rz.text('pdr @@F'), /\.dword/);
  },
  'python-functions'(rz) {
    openSmall(rz, 'python');
    rz.text('aaa');
    const functions = JSON.parse(rz.text('aflj'));
    assert.equal(functions.length, 3, rz.text('afl'));
    assert.ok(functions.every(({ size }) => size > 2), rz.text('afl'));
  },
  's390x-flow'(rz) {
    openSmall(rz, 's390x');
    rz.text('aaa');
    assert.match(rz.text('axt @ sym.put'), /CALL/);
    assert.match(rz.text('axt @ obj.text'), /^entry0 /);
    const [{ nbbs }] = JSON.parse(rz.text('afij @ sym.put'));
    assert.ok(nbbs > 1, 'the loop of put has ' + nbbs + ' block');
    assert.match(rz.text('pdr @ sym.put'), /br +%r14/);
    // brasl %r14, 0x1000; bras %r14, 0x1010; br %r14; br %r1; jne 0x1000; j 0x1000; larl %r1, 0x1000; bctr %r2, %r0
    const rows = [['c0e500000000', 'call', 0x1000], ['a7e50008', 'call', 0x1010], ['07fe', 'ret'], ['07f1', 'rjmp'], ['a7740000', 'cjmp', 0x1000], ['a7f40000', 'jmp', 0x1000], ['c01000000000', 'lea']];
    for (const [code, type, jump] of rows) {
      rz.raw('/one', Buffer.from(code, 'hex'), 'sysz', 64, '0x1000', 1);
      const [op] = JSON.parse(rz.text('aoj 1 @ 0x1000'));
      assert.deepEqual([op.type, op.jump], [type, jump], code);
    }
  },
  'z80-targets'(rz) {
    // ld b, 5; djnz 0x1000; jr nz, 0x1008; jr 0x1000
    rz.raw('/loop', Buffer.from('060510fc200218f8', 'hex'), 'z80', 8, '0x1000');
    assert.deepEqual(rz.text('pi 4').trim().split('\n').slice(1), ['djnz 0x1000', 'jr nz, 0x1008', 'jr 0x1000']);
    assert.equal(rz.text('pa djnz 0x1000 @ 0x1002'), '10fc\n');
    assert.equal(rz.text('pa jr 0x1010 @ 0x1000'), '180e\n');
    assert.notEqual(rz.run('pa jr 0x1100 @ 0x1000').status, 0);
  },
};

// rizin does this by itself now.
const fixed = ['hint-bits', 'emulation-hooks'];
const session = ['later-files', 'later-plugins', 'broken-program', 'endless-program', 'plugin-jumps', 'own-plugin', 'settings', 'out-of-memory', 'refused-memory', 'large-memory'];

async function check(name) {
  const mod = require(resolve(directory, 'rizin.js'));
  if (!mod.calledRun) await new Promise((done) => { mod.onRuntimeInitialized = done; });
  checks[name](engine(mod));
}

async function main() {
  const own = manifest.plugins.flatMap(({ name }) => (JSON.parse(readFileSync(join(__dirname, 'plugins', `${name}.json`), 'utf8')).patches ?? [])
    .map((patch) => `${name}/${patch}`));
  const patches = [...readFileSync(join(__dirname, 'patches/series'), 'utf8').split(/\s+/).filter(Boolean), ...own]
    .map((name) => name.replace('.patch', ''));
  const missing = patches.filter((name) => !checks[name] && !name.startsWith('speed-'));
  const queue = [...patches.filter((name) => checks[name]), ...fixed, ...session];
  const failed = [];
  const worker = async () => {
    for (let name; (name = queue.shift());) {
      const problem = await new Promise((done) => execFile(process.execPath, [__filename, directory, sample, name],
        { timeout: 180000 }, (error, stdout) => done(error && (error.killed ? 'no result after three minutes' : stdout))));
      if (problem) failed.push(name);
      console.log(problem ? `failed ${name}: ${problem.trim()}` : `passed ${name}`);
    }
  };
  await Promise.all([worker(), worker()]);
  assert.deepEqual(missing, [], 'patches without a check');
  assert.deepEqual(failed, []);
}

(only ? check(only) : main()).then(() => process.exit(0), (error) => {
  console.log(error.stack.split('\n').slice(0, 12).join('\n'));
  process.exit(1);
});
