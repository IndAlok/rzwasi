// programs beside the engine: webassembly modules of their own with memory of their own, started like a command of a shell
// with arguments, input and output. they use wasi and see the files of the engine, read only.
mergeInto(LibraryManager.library, {
  $Programs__deps: ['$FS', '$Plugins', '$UTF8ToString', '$UTF8ArrayToString', '$stringToUTF8Array', '$lengthBytesUTF8', '$stringToNewUTF8', 'malloc'],
  $Programs: {
    known: {},

    // says how much memory the programs hold. what the host throws ends the one that runs.
    tell(it) {
      if (!Module['programMemory']) return;
      const held = new Set([it, ...Object.values(Programs.known).map(({ kept }) => kept)].filter(Boolean));
      Module['programMemory']([...held].reduce((sum, { memory }) => sum + memory.buffer.byteLength, 0));
    },

    // the calls of wasi that a program can make. `it` holds memory, words, input, output and open files of this run.
    calls(it) {
      const view = () => new DataView(it.memory.buffer), bytes = () => new Uint8Array(it.memory.buffer);
      const NONE = 0, BAD = 8, INVALID = 28, IO = 29, MISSING = 44, NOWHERE = 52, DIRECTORY = 3, FILE = 4, STREAM = 2, READ_ONLY = 69;
      const list = (words, table, text) => {
        for (const word of words) {
          view().setUint32(table, text, true);
          table += 4;
          text += stringToUTF8Array(word, bytes(), text, 1e9) + 1;
        }
        return NONE;
      };
      const sizes = (words, count, size) => {
        view().setUint32(count, words.length, true);
        view().setUint32(size, words.reduce((sum, word) => sum + lengthBytesUTF8(word) + 1, 0), true);
        return NONE;
      };
      const parts = (at, count) => Array.from({ length: count }, (_, i) => bytes().subarray(view().getUint32(at + i * 8, true), view().getUint32(at + i * 8, true) + view().getUint32(at + i * 8 + 4, true)));
      const attempt = (action) => {
        try {
          return action() || NONE;
        } catch (e) {
          if (e instanceof FS.ErrnoError) return e.errno;
          throw e;
        }
      };
      const about = (place, { ino = 0, mode, size, mtime = 0 }) => {
        const at = view();
        for (let i = 0; i < 64; i += 8) at.setBigUint64(place + i, 0n, true);
        at.setBigUint64(place + 8, BigInt(ino), true);
        at.setUint8(place + 16, FS.isDir(mode) ? DIRECTORY : FILE);
        at.setBigUint64(place + 24, 1n, true);
        at.setBigUint64(place + 32, BigInt(size), true);
        for (const i of [40, 48, 56]) at.setBigUint64(place + i, BigInt(Math.trunc(+mtime)) * 1000000n, true);
      };
      const read = (fd, at, count, done, offset) => attempt(() => {
        let sum = 0;
        for (const part of parts(at, count)) {
          let size;
          if (fd == 0) {
            size = Math.min(part.length, it.input.length - it.taken);
            part.set(it.input.subarray(it.taken, it.taken += size));
          } else {
            const { stream } = it.files[fd] || {};
            if (!stream) return BAD;
            size = FS.read(stream, part, 0, part.length, offset === undefined ? undefined : offset + sum);
          }
          sum += size;
          if (size < part.length) break;
        }
        view().setUint32(done, sum, true);
      });
      const path = (at, size) => {
        if (!size) throw new FS.ErrnoError(MISSING); // no name is no file, and not the top folder
        return UTF8ArrayToString(bytes(), at, size).replace(/^\/*/, '/');
      };
      return {
        args_get: (table, text) => list(it.words, table, text),
        args_sizes_get: (count, size) => sizes(it.words, count, size),
        environ_get: () => NONE,
        environ_sizes_get: (count, size) => sizes([], count, size),
        clock_res_get: (id, place) => { view().setBigUint64(place, 1000n, true); return NONE; },
        clock_time_get: (id, precision, place) => {
          view().setBigUint64(place, BigInt(Math.round((id ? performance.now() : Date.now()) * 1000)) * 1000n, true);
          return NONE;
        },
        random_get: (at, size) => {
          for (let i = 0; i < size; i += 65536) crypto.getRandomValues(bytes().subarray(at + i, at + Math.min(size, i + 65536)));
          return NONE;
        },
        sched_yield: () => NONE,
        // the only thing to wait for is the clock: every timer is over at once.
        poll_oneoff: (asked, answers, count, done) => {
          for (let i = 0; i < count; i++) {
            view().setBigUint64(answers + i * 32, view().getBigUint64(asked + i * 48, true), true);
            view().setBigUint64(answers + i * 32 + 8, BigInt(view().getUint8(asked + i * 48 + 8)) << 16n, true);
          }
          view().setUint32(done, count, true);
          return NONE;
        },
        proc_exit: (code) => { throw { exit: code }; },
        proc_raise: () => NOWHERE,
        fd_read: (fd, at, count, done) => read(fd, at, count, done),
        fd_pread: (fd, at, count, offset, done) => read(fd, at, count, done, Number(offset)),
        fd_write: (fd, at, count, done) => {
          if (fd != 1 && fd != 2) return BAD;
          let sum = 0;
          for (const part of parts(at, count)) {
            it.written[fd].push(part.slice());
            sum += part.length;
          }
          view().setUint32(done, sum, true);
          return NONE;
        },
        fd_seek: (fd, offset, from, place) => attempt(() => {
          const { stream } = it.files[fd] || {};
          if (!stream) return fd < 3 ? 70 : BAD;
          view().setBigUint64(place, BigInt(FS.llseek(stream, Number(offset), from)), true);
        }),
        fd_tell: (fd, place) => {
          const { stream } = it.files[fd] || {};
          if (!stream) return BAD;
          view().setBigUint64(place, BigInt(stream.position), true);
          return NONE;
        },
        fd_close: (fd) => attempt(() => {
          const { stream } = it.files[fd] || {};
          if (!stream) return fd > 3 ? BAD : NONE;
          FS.close(stream);
          delete it.files[fd];
        }),
        fd_fdstat_get: (fd, place) => {
          if (fd > 3 && !it.files[fd]) return BAD;
          view().setBigUint64(place, 0n, true);
          view().setUint8(place, fd == 3 ? DIRECTORY : fd > 3 ? it.files[fd].type : STREAM);
          view().setBigUint64(place + 8, ~0n & 0x1fffffffn, true);
          view().setBigUint64(place + 16, ~0n & 0x1fffffffn, true);
          return NONE;
        },
        fd_fdstat_set_flags: () => NONE,
        fd_filestat_get: (fd, place) => attempt(() => {
          if (fd < 3) return void about(place, { mode: 0o100000, size: 0 });
          if (!it.files[fd]) return BAD;
          about(place, FS.stat(it.files[fd].path));
        }),
        fd_prestat_get: (fd, place) => {
          if (fd != 3) return BAD;
          view().setUint32(place, 0, true);
          view().setUint32(place + 4, 1, true);
          return NONE;
        },
        fd_prestat_dir_name: (fd, at) => { bytes()[at] = 47; return NONE; },
        fd_readdir: (fd, at, size, cookie, done) => attempt(() => {
          if (!it.files[fd]) return BAD;
          const folder = it.files[fd].path, start = at;
          for (const [i, name] of FS.readdir(folder).entries()) {
            if (i < Number(cookie)) continue;
            const head = new DataView(new ArrayBuffer(24)), text = new Uint8Array(lengthBytesUTF8(name) + 1);
            stringToUTF8Array(name, text, 0, text.length);
            head.setBigUint64(0, BigInt(i + 1), true);
            head.setUint32(16, text.length - 1, true);
            head.setUint8(20, FS.isDir(FS.stat(`${folder}/${name}`).mode) ? DIRECTORY : FILE);
            for (const piece of [new Uint8Array(head.buffer), text.subarray(0, -1)]) {
              const fits = piece.subarray(0, start + size - at);
              bytes().set(fits, at);
              at += fits.length;
            }
            if (at == start + size) break;
          }
          view().setUint32(done, at - start, true);
        }),
        path_open: (fd, follow, at, size, how, rights, more, flags, place) => attempt(() => {
          const name = path(at, size);
          if (how & 13) return READ_ONLY; // create, exclusive, truncate
          const { mode } = FS.stat(name);
          const next = it.next++;
          it.files[next] = FS.isDir(mode) ? { path: name, type: DIRECTORY } : { path: name, type: FILE, stream: FS.open(name, 'r') };
          view().setUint32(place, next, true);
        }),
        path_filestat_get: (fd, follow, at, size, place) => attempt(() => about(place, FS.stat(path(at, size)))),
        path_readlink: () => INVALID,
      };
    },

    start(path) {
      let program = Programs.known[path];
      if (!program) {
        let bytes;
        try {
          bytes = FS.readFile(path);
        } catch {
          throw new Error(FS.analyzePath(path).exists ? 'the file cannot be read' : 'it is not part of this engine');
        }
        program = Programs.known[path] = { module: new WebAssembly.Module(bytes) };
      }
      if (program.kept) return program.kept;
      const it = {}, calls = Programs.calls(it), wants = WebAssembly.Module.imports(program.module);
      const refuse = () => 52;
      let words, bytes;
      const memory = () => {
        if (!words || words.buffer != it.memory.buffer) words = new Uint32Array(it.memory.buffer), bytes = new Uint8Array(it.memory.buffer);
      };
      const given = { env: Plugins.exceptions(wants, {
        own: () => it.exports, bytes: () => (memory(), bytes), words: () => (memory(), words),
        stack: { get value() { return it.exports.stackSave(); }, set value(at) { it.exports.stackRestore(at); } },
        dials: (names) => names.map(() => (at, ...values) => it.exports.__indirect_function_table.get(at)(...values)),
      }) };
      for (const { module: from, name, kind } of wants) {
        if (kind != 'function') throw new Error(`the program asks for ${from}.${name}`);
        if (given[from] && given[from][name]) continue;
        const call = from == 'wasi_snapshot_preview1' && calls[name] || (name == 'emscripten_notify_memory_growth' ? () => {} : name.startsWith('__syscall_') ? () => -52 : refuse);
        if (!given[from]) given[from] = {};
        // addresses above 2 gb come as negative numbers.
        given[from][name] = (...args) => {
          if (Module['breakRequested'] && +Module['breakRequested'](0)) throw new Error('stopped');
          if (it.memory && it.memory.buffer.byteLength != it.size) {
            it.size = it.memory.buffer.byteLength;
            Programs.tell(it);
          }
          return call(...args.map((value) => typeof value == 'number' ? value >>> 0 : value));
        };
      }
      it.exports = new WebAssembly.Instance(program.module, given).exports;
      it.memory = it.exports.memory;
      if (it.exports._initialize) {
        Object.assign(it, { words: [path], input: new Uint8Array(0), taken: 0, written: [, [], []], files: {}, next: 4 });
        it.exports._initialize();
      }
      return it.exports.run ? program.kept = it : it;
    },

    run(path, words, input) {
      const it = Programs.start(path);
      Object.assign(it, { words: [path, ...words], input, taken: 0, written: [, [], []], files: {}, next: 4 });
      let code = 0;
      try {
        code = it.exports.run ? it.exports.run() : it.exports._start() || 0;
      } catch (e) {
        delete Programs.known[path].kept;
        if (e === null || typeof e != 'object') throw e;
        if ('exit' in e) {
          code = e.exit;
        } else if (e instanceof WebAssembly.RuntimeError || e instanceof RangeError || e.name == 'InternalError') {
          // it broke off. what it wrote before says why.
          const deep = /call stack|recursion/.test(e.message);
          if (!it.written[2].length) throw Object.assign(new Error(deep ? 'this is too long or nested too deeply for it' : `it broke off: ${e.message}`), { deep });
          code = -1;
        } else {
          throw e;
        }
      } finally {
        for (const { stream } of Object.values(it.files)) if (stream) FS.close(stream);
      }
      const joined = (list) => {
        const all = new Uint8Array(list.reduce((sum, { length }) => sum + length, 0));
        let at = 0;
        for (const part of list) all.set(part, (at += part.length) - part.length);
        return all;
      };
      return { code, output: joined(it.written[1]), errors: joined(it.written[2]) };
    },
  },

  rzweb_program_run__deps: ['$Programs'],
  rzweb_program_run: (name, count, words, input, size, output, output_size, errors) => {
    const keep = (bytes) => {
      const at = _malloc(bytes.length + 1);
      if (!at) return 0;
      HEAPU8.set(bytes, at);
      HEAPU8[at + bytes.length] = 0;
      return at;
    };
    let code, text;
    try {
      const args = Array.from({ length: count }, (_, i) => UTF8ToString({{{ makeGetValue('words', 'i * 4', '*') }}}));
      let answer;
      try {
        answer = Programs.run(Plugins.runs(`/usr/local/share/rizin/plugins/${UTF8ToString(name)}`, '.wasm'), args, HEAPU8.slice(input, input + size));
      } finally {
        Programs.tell();
      }
      code = answer.code;
      text = keep(answer.output);
      {{{ makeSetValue('output', 0, 'text', '*') }}};
      {{{ makeSetValue('output_size', 0, 'text ? answer.output.length : 0', 'i32') }}};
      {{{ makeSetValue('errors', 0, 'keep(answer.errors)', '*') }}};
      if (!text) code = -1;
    } catch (e) {
      code = e.deep ? -2 : -1;
      {{{ makeSetValue('output', 0, 0, '*') }}};
      {{{ makeSetValue('output_size', 0, 0, 'i32') }}};
      {{{ makeSetValue('errors', 0, 'stringToNewUTF8(e.message || "an exception of c++ was not caught")', '*') }}};
    }
    return code;
  },
});
