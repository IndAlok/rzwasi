// links plugins of rizin into the running engine: webassembly modules made with `emcc -sSIDE_MODULE`. the engine stays an
// ordinary program, no function of it gets slower. it hands over the names it offers and where each lies, the number of a
// function in the table or the address of an object.
mergeInto(LibraryManager.library, {
  $Plugins__deps: ['$FS', '$wasmTable', '$UTF8ToString', '$UTF8ArrayToString', '$stringToNewUTF8', 'calloc', 'free'],
  $Plugins: {
    // the values of a function in the table: sixteen 64-bit integers in, one out (EMULATE_FUNCTION_POINTER_CASTS).
    WIDTH: 16,
    widen: { 0x7f: [0xad], 0x7e: [], 0x7d: [0xbc, 0xad], 0x7c: [0xbd] },
    narrow: { 0x7f: [0xa7], 0x7e: [], 0x7d: [0xa7, 0xbe], 0x7c: [0xbf] },
    opened: [],
    later: {},
    offers: null,
    error: 0,

    fail(reason) {
      _free(Plugins.error);
      Plugins.error = stringToNewUTF8(reason);
      return 0;
    },

    // the types of functions, which WebAssembly.Module does not tell.
    read(bytes) {
      let at = 8;
      const number = () => {
        let value = 0, scale = 1, byte;
        do {
          byte = bytes[at++];
          value += (byte & 127) * scale;
          scale *= 128;
        } while (byte > 127);
        return value;
      };
      const list = (item) => Array.from({ length: number() }, item);
      const text = () => {
        const size = number();
        return UTF8ArrayToString(bytes, (at += size) - size, size);
      };
      const limits = () => { if (number() & 1) number(); number(); };
      const types = [], functions = [], imports = {}, exports = {}, about = {};
      while (at < bytes.length) {
        const section = bytes[at++], end = number() + at;
        if (section == 0 && text() == 'dylink.0') {
          while (at < end) {
            const part = number(), stop = number() + at;
            if (part == 1) [about.memory, about.align, about.table] = [number(), 1 << number(), number()];
            if (part == 2) about.needed = list(text);
            if (part == 4) about.weak = new Set(list(() => (text(), { name: text(), flags: number() })).filter(({ flags }) => flags & 1).map(({ name }) => name));
            at = stop;
          }
        } else if (section == 1) {
          types.push(...list(() => (at++, { takes: list(number), gives: list(number) })));
        } else if (section == 2) {
          list(() => {
            const from = text(), name = text(), kind = bytes[at++];
            if (kind == 0) functions.push(imports[`${from}.${name}`] = types[number()]);
            else if (kind == 1) at++, limits();
            else if (kind == 2) limits();
            else at += 1, number();
          });
        } else if (section == 3) {
          functions.push(...list(() => types[number()]));
        } else if (section == 7) {
          list(() => {
            const name = text(), kind = bytes[at++], place = number();
            if (kind == 0) exports[name] = functions[place];
          });
          break;
        }
        at = end;
      }
      return { types, imports, exports, about };
    },

    // functions between the two ways to call. with a slot: takes the plain values and calls that place of the table, with a dial
    // in front of them. with a target: goes into the table and calls the target with plain values. with neither: the first value
    // is the place.
    bridge(wanted) {
      const { WIDTH, widen, narrow } = Plugins;
      const size = (n) => n < 128 ? [n] : [n & 127 | 128, ...size(n >>> 7)];
      const signed = (n) => n >= -64 && n < 64 ? [n & 127] : [n & 127 | 128, ...signed(n >> 7)];
      const block = (bytes) => [...size(bytes.length), ...bytes];
      const section = (id, items) => [id, ...block([...size(items.length), ...items.flat()])];
      const name = (text) => block([...text].map((c) => c.charCodeAt(0)));
      const wide = [0x60, ...block(Array(WIDTH).fill(0x7e)), 1, 0x7e];
      const types = [wide, ...wanted.map(({ type }) => [0x60, ...block(type.takes), ...block(type.gives)])];
      const targets = wanted.map((one, at) => ({ at, target: one.target })).filter(({ target }) => target);
      const code = wanted.map(({ type, slot, dial, target }, at) => {
        const [turn, back] = target ? [narrow, widen] : [widen, narrow], first = !target && slot === undefined ? 1 : 0;
        const plain = type.takes.slice(first).map((kind, i) => [0x20, ...size(i + first), ...turn[kind]]);
        const values = target ? plain : [...(dial === undefined ? [] : [[0x42, ...signed(dial)]]), ...plain, ...Array(WIDTH).fill([0x42, 0])].slice(0, WIDTH);
        const result = type.gives.flatMap((kind) => back[kind]);
        const body = target
          ? [...values.flat(), 0x10, ...size(targets.findIndex((one) => one.at == at)), ...result, ...(type.gives.length ? [] : [0x42, 0])]
          : [...values.flat(), ...(first ? [0x20, 0] : [0x41, ...signed(slot)]), 0x11, 0, 0,
            ...result, ...(type.gives.length ? [] : [0x1a])];
        return block([0, ...body, 0x0b]);
      });
      const module = new WebAssembly.Module(new Uint8Array([
        0, 0x61, 0x73, 0x6d, 1, 0, 0, 0,
        ...section(1, types),
        ...section(2, [[...name('e'), ...name('t'), 1, 0x70, 0, 0], ...targets.map(({ at }) => [...name('e'), ...name(`${at}`), 0, ...size(at + 1)])]),
        ...section(3, wanted.map(({ target }, at) => size(target ? 0 : at + 1))),
        ...section(7, wanted.map((_, at) => [...name(`${at}`), 0, ...size(targets.length + at)])),
        ...section(10, code),
      ]));
      const { exports } = new WebAssembly.Instance(module, { e: { t: wasmTable, ...Object.fromEntries(targets.map(({ at, target }) => [at, target])) } });
      return wanted.map((_, at) => exports[at]);
    },

    // the file that this browser can run. one that refuses a module with a tag takes the one whose exceptions are those of javascript.
    runs(file, ending) {
      const throws = WebAssembly.validate(new Uint8Array([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0, 1, 4, 1, 0x60, 0, 0, 13, 3, 1, 0, 0]));
      return !throws && FS.analyzePath(`${file}-js${ending}`).exists ? `${file}-js${ending}` : file + ending;
    },

    // exceptions of a module made with `-fexceptions`, for browsers whose webassembly has none. each call that can throw comes
    // through invoke_<types>. the rest does what library_exceptions.js of emscripten does, with the classes of the module.
    // `place` is where it runs: its exports, its memory, its stack, and the functions behind the calls.
    exceptions(wants, { own, bytes, words, stack, dials: dialed }) {
      const calls = wants.filter(({ module: from, name }) => from == 'env' && name.startsWith('invoke_')).map(({ name }) => name);
      if (!calls.length) return {};
      const thrown = new Error('an exception of c++ was not caught'), caught = [];
      let last = 0, uncaught = 0;
      // the header in front of each exception, struct __cxa_exception.
      const word = (exception, at) => (exception - 24 + at) >>> 2, byte = (exception, at) => (exception - 24 + at) >>> 0;
      const TYPE = 4, DESTRUCTOR = 8, CAUGHT = 12, AGAIN = 13, ADJUSTED = 16;
      const raise = (exception) => {
        last = exception;
        throw thrown;
      };
      const pointer = (exception) => own().__cxa_is_pointer_type(words()[word(exception, TYPE)]) ? words()[exception >>> 2]
        : words()[word(exception, ADJUSTED)] || exception;
      const again = () => {
        const exception = caught.pop();
        if (!bytes()[byte(exception, AGAIN)]) {
          caught.push(exception);
          bytes()[byte(exception, AGAIN)] = 1;
          bytes()[byte(exception, CAUGHT)] = 0;
          uncaught++;
        }
        raise(exception);
      };
      const match = (...kinds) => {
        own().setTempRet0(0);
        if (!last) return 0;
        words()[word(last, ADJUSTED)] = last;
        const type = words()[word(last, TYPE)];
        own().setTempRet0(type && kinds.find((kind) => !kind || kind >>> 0 == type || own().__cxa_can_catch(kind, type, last - 24 + ADJUSTED)) || type);
        return last;
      };
      const found = {
        llvm_eh_typeid_for: (type) => type,
        __cxa_throw(exception, type, destructor) {
          words()[word(exception, ADJUSTED)] = 0;
          words()[word(exception, TYPE)] = type;
          words()[word(exception, DESTRUCTOR)] = destructor;
          uncaught++;
          raise(exception);
        },
        __cxa_rethrow: again,
        __cxa_rethrow_primary_exception(exception) {
          if (!exception) return;
          caught.push(exception);
          bytes()[byte(exception, AGAIN)] = 1;
          again();
        },
        __cxa_begin_catch(exception) {
          if (!bytes()[byte(exception, CAUGHT)]) uncaught--;
          bytes()[byte(exception, CAUGHT)] = 1;
          bytes()[byte(exception, AGAIN)] = 0;
          caught.push(exception);
          own().__cxa_increment_exception_refcount(exception);
          return pointer(exception);
        },
        __cxa_end_catch() {
          own().setThrew(0, 0);
          own().__cxa_decrement_exception_refcount(caught.pop());
          last = 0;
        },
        __cxa_get_exception_ptr: pointer,
        __cxa_uncaught_exceptions: () => uncaught,
        __cxa_current_primary_exception() {
          const exception = caught[caught.length - 1] || 0;
          if (exception) own().__cxa_increment_exception_refcount(exception);
          return exception;
        },
        __resumeException: (exception) => raise(last || exception),
        _emscripten_throw_longjmp: () => { throw thrown; },
      };
      for (const { name } of wants) if (name.startsWith('__cxa_find_matching_catch_')) found[name] = match;
      const dials = dialed(calls);
      calls.forEach((name, at) => {
        const nothing = name[7] == 'j' ? BigInt(0) : 0;
        found[name] = (...values) => {
          const before = stack.value;
          try {
            return dials[at](...values);
          } catch (error) {
            // what the engine itself throws, an exit or no memory, ends the call.
            if (error !== thrown) throw error;
            stack.value = before;
            own().setThrew(1, 0);
            return nothing;
          }
        };
      });
      return found;
    },

    open(path, names, addresses, partly) {
      let bytes;
      try {
        bytes = FS.readFile(path);
      } catch (e) {
        throw FS.analyzePath(path).exists ? 'the file cannot be read' : 'no such file';
      }
      const starts = (...magic) => magic.every((byte, at) => bytes[at] == byte);
      if (!starts(0, 0x61, 0x73, 0x6d)) {
        const native = starts(0x7f, 0x45, 0x4c, 0x46) || starts(0x4d, 0x5a) || starts(0xcf, 0xfa, 0xed, 0xfe) || starts(0xca, 0xfe, 0xba, 0xbe);
        throw native ? 'this plugin is built for an operating system, build it from its source with emcc' : 'this is no webassembly module';
      }
      // as with musl a file stays linked, and the next core gets the same one.
      const again = Plugins.opened.findIndex((one) => one.path == path && one.bytes.length == bytes.length && one.bytes.every((byte, at) => byte == bytes[at]));
      if (again >= 0) return again + 1;
      const module = new WebAssembly.Module(bytes);
      const { types, imports, exports, about } = Plugins.read(bytes);
      if (about.memory === undefined) throw 'build it with -sSIDE_MODULE=1';
      if (about.needed && about.needed.length) throw `it needs other modules: ${about.needed.join(', ')}`;
      if (about.table && !types.some(({ takes }) => takes.length == Plugins.WIDTH)) throw 'build it with -sEMULATE_FUNCTION_POINTER_CASTS=1';
      if (Object.keys(exports).some((name) => name.startsWith('orig$'))) throw 'build it with -sWASM_BIGINT=1';

      if (!Plugins.offers) {
        // the plain ones, then those with a number, by the function that knows it.
        const [plain, ...groups] = UTF8ToString(names).split('\n\n').map((group) => group.split('\n'));
        const place = (at) => {{{ makeGetValue('addresses', 'at * 4', 'u32') }}};
        Plugins.offers = new Map(plain.map((name, at) => [name, { slot: place(at) }]));
        groups.forEach((group, at) => group.forEach((name, dial) => Plugins.offers.set(name, { slot: place(plain.length + at), dial })));
      }
      const own = new Set(WebAssembly.Module.exports(module).map(({ name }) => name));
      const wants = WebAssembly.Module.imports(module);
      const weak = about.weak || new Set();
      const given = {
        memory: wasmMemory, __indirect_function_table: wasmTable, __stack_pointer: wasmExports['__stack_pointer'],
        ...(own.has('setThrew') ? Plugins.exceptions(wants, {
          own: () => instance.exports, bytes: () => HEAPU8, words: () => HEAPU32, stack: wasmExports['__stack_pointer'],
          dials: (calls) => Plugins.bridge(calls.map((name) => ({ type: imports[`env.${name}`] }))),
        }) : {}),
      };
      const missing = wants.filter(({ module: from, name, kind }) => {
        if (from == 'GOT.mem' || from == 'GOT.func') return !(name in given) && !own.has(name) && !Plugins.offers.has(name) && !weak.has(name);
        if (from != 'env') return true;
        if (kind == 'function') return !(name in given) && !own.has(name) && !Plugins.offers.has(name) && !weak.has(name);
        return !(name in given) && !['__memory_base', '__table_base'].includes(name) && kind != 'tag';
      });
      if (missing.length && !partly) throw `the engine does not have what it needs: ${missing.map(({ name }) => name).join(', ')}`;

      const place = _calloc(about.memory + about.align, 1);
      if (!place) throw 'not enough memory';
      const base = Math.ceil(place / about.align) * about.align;
      const first = wasmTable.grow(about.table);
      const calls = wants.filter(({ module: from, kind, name }) => from == 'env' && kind == 'function' && !(name in given) && !own.has(name) && Plugins.offers.has(name)).map(({ name }) => name);
      const bridges = Plugins.bridge(calls.map((name) => ({ type: imports[`env.${name}`], ...Plugins.offers.get(name) })));
      calls.forEach((name, at) => { given[name] = bridges[at]; });
      const constant = (value) => new WebAssembly.Global({ value: 'i32' }, value);
      given.__memory_base = constant(base);
      given.__table_base = constant(first);
      const places = { 'GOT.mem': {}, 'GOT.func': {} };
      for (const { module: from, name, kind } of wants) {
        if (from in places) places[from][name] = new WebAssembly.Global({ value: 'i32', mutable: true }, 0);
        else if (kind == 'tag') given[name] = new WebAssembly.Tag({ parameters: ['i32'] });
        else if (name in given) continue;
        // functions of c++ templates stand for all copies of them, so a module asks for its own from outside.
        else if (own.has(name)) given[name] = (...values) => instance.exports[name](...values);
        else given[name] = () => { throw new Error(`${name} is missing`); };
      }
      // from here on its code can change the memory of the engine, for every later session too.
      if (!partly) Module['linkedPlugins'] = (Module['linkedPlugins'] || []).concat(path);
      const instance = new WebAssembly.Instance(module, { env: given, ...places });
      const plugin = { path, bytes: partly ? [] : bytes, exports: instance.exports, types: exports, base, known: {} };
      for (const from in places) {
        for (const name in places[from]) {
          places[from][name].value = own.has(name) ? Plugins.find(plugin, name) : name in given && !calls.includes(name) ? Plugins.seat({ target: given[name], type: imports[`env.${name}`] }) : Plugins.offered(name);
        }
      }
      for (const step of ['__wasm_apply_data_relocs', '__wasm_call_ctors']) {
        if (own.has(step)) instance.exports[step]();
      }
      return Plugins.opened.push(plugin);
    },

    // a place in the table for a function. those of the loader without a known type take pointers and return nothing.
    seat({ target, type = { takes: Array(target.length).fill(0x7f), gives: [] }, ...one }) {
      const place = wasmTable.grow(1);
      wasmTable.set(place, Plugins.bridge([{ ...one, type, target }])[0]);
      return place;
    },

    // where a name of the program lies. a function with a number gets a place of its own when somebody asks for it.
    offered(name) {
      const found = Plugins.offers.get(name);
      if (!found) return 0;
      if (found.dial !== undefined && !found.place) found.place = Plugins.seat({ ...found, type: { takes: Array(Plugins.WIDTH).fill(0x7e), gives: [0x7e] } });
      return found.place || found.slot;
    },

    find(plugin, name) {
      if (!(name in plugin.exports)) return 0;
      const { [name]: found } = plugin.exports;
      if (found instanceof WebAssembly.Global) return found.value + plugin.base;
      if (!plugin.known[name]) plugin.known[name] = Plugins.seat({ target: found, type: plugin.types[name] });
      return plugin.known[name];
    },
  },

  rzweb_plugin_open__deps: ['$Plugins'],
  rzweb_plugin_open: (path, names, addresses) => {
    try {
      return Plugins.open(UTF8ToString(path), names, addresses);
    } catch (e) {
      return Plugins.fail(typeof e == 'string' ? e : e.message);
    }
  },
  // the file of a plugin of this package. it can need functions that only another program has.
  rzweb_plugin_later__deps: ['$Plugins'],
  rzweb_plugin_later: (name, names, addresses) => {
    name = UTF8ToString(name);
    try {
      const file = `/usr/local/share/rizin/plugins/${name}`;
      if (!Plugins.later[name]) Plugins.later[name] = Plugins.open(Plugins.runs(file, '.so'), names, addresses, true);
      return Plugins.later[name];
    } catch (e) {
      return Plugins.fail(typeof e == 'string' ? e : e.message);
    }
  },
  rzweb_plugin_find__deps: ['$Plugins'],
  rzweb_plugin_find: (handle, name) =>
    Plugins.find(Plugins.opened[handle - 1], UTF8ToString(name)) || Plugins.fail(`${UTF8ToString(name)} is not in this plugin`),
  rzweb_plugin_tell__deps: ['$UTF8ToString'],
  rzweb_plugin_tell: (file, reason) => {
    if (!Module['ownPlugins']) Module['ownPlugins'] = {};
    Module['ownPlugins'][UTF8ToString(file)] = UTF8ToString(reason);
  },
  rzweb_plugin_error__deps: ['$Plugins'],
  rzweb_plugin_error: () => {
    const reason = Plugins.error;
    Plugins.error = 0;
    return reason;
  },
});
