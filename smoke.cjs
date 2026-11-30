const { strict: assert } = require('node:assert');
const { readFileSync, writeFileSync, rmSync } = require('node:fs');
const { createHash } = require('node:crypto');
const { resolve } = require('node:path');

function nativeJsdec(driver, version, sample) {
  const { execFileSync } = require('node:child_process');
  const path = resolve(sample);
  const output = execFileSync(driver, [version, path, 'aa', 'pddj @ main'], { timeout: 60000 });
  let cursor = 0;
  function frame() {
    const end = output.indexOf(10, cursor);
    assert.ok(end > cursor, 'Missing native frame length');
    const length = Number(output.toString('ascii', cursor, end));
    assert.ok(Number.isSafeInteger(length) && length >= 0 && end + 1 + length <= output.length);
    cursor = end + 1 + length;
    return output.toString('utf8', end + 1, cursor);
  }
  frame(); // aa
  const report = JSON.parse(frame());
  assert.equal(cursor, output.length);
  const header = report.lines.find(line => line.str.startsWith('/* ' + path + ' @ '));
  assert.ok(header, 'Missing fixture name in jsdec output');
  header.str = header.str.replace(path, '/tiny');
  return report;
}

function commandContract(mod, id, version, sample, driver) {
  const execute = mod.cwrap('rzweb_cmd_checked', 'number', ['number', 'string', 'number']);
  const frames = [];
  for (const [command, limit, expected] of [
    ['echo café', 64, 0], ['echo hé世界', 5, 0], ['echo done', 0, 0],
    ['e asm.bytes=false', 64, 0], ['zznotarealcommand', 64, 4], ['pd fake_nonumm', 64, 2],
    ['pr 9 @ 0x400000', 64, 0], ['s', 64, 0],
  ]) {
    const ptr = execute(id, command, limit);
    const status = mod._rzweb_get_command_status(id);
    const bytes = mod._rzweb_get_output_size(id);
    assert.ok(ptr > 0 && bytes >= 0);
    assert.equal(status, expected, command);
    const count = Math.min(bytes, limit);
    frames.push(Buffer.from(status + ' ' + bytes + ' ' + count + '\n'), Buffer.from(mod.HEAPU8.slice(ptr, ptr + count)));
  }
  if (driver) {
    const reference = require('node:child_process').execFileSync(driver, [version, resolve(sample), '--command-contract'],
      { timeout: 60000, stdio: ['ignore', 'pipe', 'pipe'] });
    assert.deepEqual(Buffer.concat(frames), reference);
    console.log('Matched eight native command statuses, lengths and byte sequences');
  }
}

// ctrl-c after the same number of checks leaves the functions of native rizin, but for those that it cut short (`analysis-stops`).
function interruptedAnalysis(mod, id, version, sample, driver) {
  const command = mod.cwrap('rzweb_cmd', 'string', ['number', 'string']);
  const found = new Set();
  let complete;
  // the first number is more than the whole analysis needs.
  for (const checks of [1000000, 0, 20, 100]) {
    assert.equal(mod.ccall('rzweb_open_file', 'number', ['number', 'string', 'number', 'number'], [id, '/tiny', 0, 0]), 1);
    let left = checks;
    mod.breakRequested = () => left-- <= 0;
    command(id, 'aaa');
    mod.breakRequested = undefined;
    const functions = command(id, 'aflj');
    const reference = require('node:child_process').execFileSync(driver,
      [version, resolve(sample), '--break', String(checks), 'aaa', 'aflj'], { timeout: 60000, stdio: ['ignore', 'pipe', 'ignore'] });
    const native = JSON.parse(reference.toString().trimEnd().split('\n').at(-1));
    complete ??= new Map(native.map((fn) => [fn.offset, fn]));
    const whole = native.filter((fn) => fn.realsz === complete.get(fn.offset).realsz && fn.nbbs === complete.get(fn.offset).nbbs);
    assert.deepEqual(JSON.parse(functions), whole, 'Interrupted analysis differs after ' + checks + ' checks');
    found.add(functions);
  }
  assert.equal(found.size, 4, 'The analysis was not interrupted');
  console.log('Analysis interrupted at three points matched native Rizin');
}

async function smoke(directory, sample, nativeData, driver) {
  const evidence = process.env.RZWEB_SMOKE_EVIDENCE;
  if (evidence) {
    rmSync(evidence, { force: true });
    assert.ok(nativeData && driver, 'Recording smoke evidence requires native data and session driver');
  }
  const rawManifest = readFileSync(resolve(directory, 'manifest.json'));
  const manifest = JSON.parse(rawManifest);

  for (const name of ['rizin.js', 'rizin.wasm']) {
    const data = readFileSync(resolve(directory, name));
    assert.equal(data.length, manifest.assets[name].bytes);
    assert.equal(createHash('sha256').update(data).digest('hex'), manifest.assets[name].sha256);
  }
  const mod = require(resolve(directory, 'rizin.js'));
  if (!mod.calledRun)
    await new Promise((done) => {
      mod.onRuntimeInitialized = done;
    });
  const abi = require('./session-abi.json');
  for (const name of Object.keys(abi.functions)) {
    assert.equal(typeof mod['_' + name], 'function', 'Missing ABI export ' + name);
  }
  assert.equal(mod._rzweb_abi_version(), abi.version);
  // verify_runtime.py compares the files that a patch corrects.
  const corrected = Object.values(require('./expected.json')).flatMap(({ data = {} }) => Object.keys(data));
  for (const name of manifest.databases) {
    const mounted = mod.FS.readFile('/usr/local/share/rizin/' + name);
    // the code of plugins is webassembly, the native one links it.
    if (nativeData && !name.startsWith('plugins/') && !corrected.includes(name)) {
      assert.deepEqual(Buffer.from(mounted), readFileSync(resolve(nativeData, name)), name);
    }
  }
  console.log(`${manifest.databases.length} mounted resources${nativeData ? ' matched native data' : ''}`);
  const session = mod._rzweb_create_session();
  assert.ok(session > 0);
  const command = mod.cwrap('rzweb_cmd', 'string', ['number', 'string']);
  const open = mod.cwrap('rzweb_open_file', 'number', ['number', 'string', 'number', 'number']);
  try {
    assert.equal(mod._rzweb_create_session(), 0, 'a second core cannot share this module');
    assert.equal(mod._rzweb_get_command_status(session), -1);
    const error = mod.cwrap('rzweb_get_last_error', 'string', ['number']);
    assert.equal(open(session, '/missing', 0, 1), 0);
    assert.ok(error(session).length);
    mod.FS.writeFile('/tiny', readFileSync(sample));
    assert.equal(open(session, '/tiny', 0, 1), 1);
    assert.equal(error(session), '');
    const seek = mod.cwrap('rzweb_get_seek', 'string', ['number']);
    const entry = Number(seek(session));
    assert.equal(seek(session), command(session, 's'));
    const catalog = JSON.parse(mod.cwrap('rzweb_get_command_catalog', 'string', ['number'])(session));
    assert.deepEqual(catalog, JSON.parse(command(session, '?*j')));
    assert.equal(catalog.afn.args_str, ' <new name>');
    const complete = mod.cwrap('rzweb_autocomplete', 'string', ['number', 'string', 'number', 'number']);
    const options = (input, cursor) => JSON.parse(complete(session, input, cursor, 2)).options;
    assert.ok(options('af', 2).length > 0 && options('af', 2).length <= 2);
    assert.deepEqual(options('é', 1), []);
    assert.deepEqual(options('af', 3), []);
    assert.deepEqual(options('af' + ' '.repeat(65536), 2), []);
    const wideSize = mod.cwrap('rzweb_get_file_size64', 'string', ['number']);
    assert.equal(wideSize(session), String(readFileSync(sample).length));
    commandContract(mod, session, manifest.version, sample, driver);
    if (driver) interruptedAnalysis(mod, session, manifest.version, sample, driver);
    const types = JSON.parse(command(session, 'tj'));
    const conventions = JSON.parse(command(session, 'tccj'));
    assert.ok(types.length > 100, 'Missing Linux x86-64 types');
    assert.ok(conventions.length > 1, 'Missing calling conventions');
    command(session, 'aa');
    const functions = JSON.parse(command(session, 'aflj'));
    assert.equal(
      functions.find((fn) => fn.name === 'main')?.stackframe,
      8,
      'Unexpected x86-64 main stack frame',
    );
    let decompiled;
    if (manifest.variant === 'full') {
      decompiled = JSON.parse(command(session, 'pddj @ main'));
      assert.ok(decompiled.lines.some(line => line.str.includes('main (')));
      if (driver) assert.deepEqual(decompiled, nativeJsdec(driver, manifest.version, sample));
    }
    const save = mod.cwrap('rzweb_save_project', 'number', ['number', 'string', 'number']);
    const apply = mod.cwrap('rzweb_apply_project', 'number', ['number', 'string']);
    const signature = functions.find((fn) => fn.name === 'main').signature;
    assert.match(signature, /argc.*argv.*envp/);
    assert.equal(save(session, '/checkpoint.rzdb', 0), 1);
    assert.equal(open(session, '/tiny', 0, 1), 1);
    assert.equal(apply(session, '/checkpoint.rzdb'), 1);
    assert.equal(JSON.parse(command(session, 'aflj')).find((fn) => fn.name === 'main').signature, signature);
    if (decompiled) {
      assert.deepEqual(JSON.parse(command(session, 'pddj @ main')), decompiled);
      console.log('jsdec output survived project restore' + (driver ? ' and matched native Rizin' : ''));
    }
    const load = mod.cwrap('rzweb_load_project', 'number', ['number', 'string', 'number']);
    assert.equal(load(session, '/missing.rzdb', 0), 0);
    assert.ok(error(session).length);
    assert.equal(load(session, '/checkpoint.rzdb', 1), 1);
    assert.equal(JSON.parse(command(session, 'aflj')).find((fn) => fn.name === 'main').signature, signature);
    assert.equal(wideSize(session), String(readFileSync(sample).length));
    mod.FS.unlink('/checkpoint.rzdb');
    // a project saved with cached writes must not bring them into a read-only session.
    command(session, 'e io.cache=true');
    command(session, 'e io.va=false');
    assert.equal(save(session, '/settings.rzdb', 0), 1);
    assert.equal(open(session, '/tiny', 0, 1), 1);
    assert.equal(apply(session, '/settings.rzdb'), 1);
    assert.deepEqual(['io.cache', 'io.va'].map(name => command(session, 'e ' + name).trim()), ['false', 'true']);
    // a depth that allows no command leaves the session and its project usable.
    for (const depth of ['0', '-4']) {
      command(session, 'e cmd.depth=' + depth);
      assert.equal(command(session, 'e cmd.depth').trim(), depth);
      assert.equal(save(session, '/settings.rzdb', 0), 1);
      assert.equal(open(session, '/tiny', 0, 1), 1);
      assert.equal(apply(session, '/settings.rzdb'), 1);
      assert.equal(command(session, 'e cmd.depth').trim(), depth);
    }
    command(session, 'e cmd.depth=10');
    const large = Buffer.alloc(11 << 20);
    large.write('last words', large.length - 16);
    mod.FS.writeFile('/large', large);
    assert.equal(open(session, '/large', 0, 1), 1);
    assert.equal(JSON.parse(command(session, 'izzj')).at(-1).string, 'last words');
    mod.FS.unlink('/large');
    const raw = mod.cwrap('rzweb_open_raw', 'number', [
      'number',
      'string',
      'string',
      'number',
      'number',
      'number',
      'number',
    ]);
    const fileSize = mod.cwrap('rzweb_get_file_size', 'number', ['number']);
    for (const size of [256, 300, 128]) {
      mod.FS.writeFile('/raw', new Uint8Array(size).fill(171));
      assert.equal(raw(session, '/raw', 'arm', 32, 0, 16384, 0), 1);
      assert.equal(fileSize(session), size);
      assert.equal(JSON.parse(command(session, 'omlj'))[0].to, 16384 + size);
      assert.deepEqual(JSON.parse(command(session, 'pxj 1 @ ' + (16383 + size))), [171]);
    }
    assert.equal(raw(session, '/raw', 'arm', 32, 0, 16384, 1), 1);
    assert.equal(mod._rzweb_set_write_mode(session, 1), 1);
    command(session, 'wx 61 @ 16385');
    assert.deepEqual(JSON.parse(command(session, 'pxj 1 @ 16385')), [97]);
    assert.equal(mod.FS.readFile('/raw')[1], 171);
    assert.equal(mod._rzweb_commit_changes(session), 1);
    assert.equal(mod.FS.readFile('/raw')[1], 97);
    command(session, 'wx 61 @ 0x9000');
    assert.equal(mod._rzweb_commit_changes(session), 0);
    assert.equal(error(session), 'Cannot write at 0x9000');
    assert.equal(mod._rzweb_set_write_mode(session, 0), 1);
    // a file without a known header unlocks like any other.
    assert.equal(open(session, '/raw', 0, 1), 1);
    for (const writable of [1, 0]) {
      assert.equal(mod._rzweb_set_write_mode(session, writable), 1);
      command(session, writable ? 'wx 62 @ 4' : 'wx 63 @ 4');
      assert.equal(mod._rzweb_commit_changes(session), 1);
      assert.equal(mod.FS.readFile('/raw')[4], 0x62);
    }
    // another file beside it is the current one now, and stays that. the lock belongs to the program.
    mod.FS.writeFile('/beside', new Uint8Array(64));
    command(session, 'o /beside 0x5000');
    for (const writable of [1, 0]) {
      assert.equal(mod._rzweb_set_write_mode(session, writable), 1);
      assert.match(command(session, 'ol'), / \* .*\/beside$/m);
      command(session, writable ? 'wx 64 @ 5' : 'wx 65 @ 5');
      assert.equal(mod._rzweb_commit_changes(session), 1);
      assert.equal(mod.FS.readFile('/raw')[5], 0x64);
    }
    assert.equal(fileSize(session), 128);
    assert.equal(raw(session, '/raw', 'arm', 32, 0, 16384, 1), 1);
    // decoding at a thumb hint switches the session to it. a query switches back.
    const query = mod.cwrap('rzweb_query', 'number', ['number', 'string', 'number']);
    command(session, 'ahb 16 @ 16448');
    query(session, 'pdj 1 @ 16448', 64);
    assert.equal(mod._rzweb_get_command_status(session), 0);
    assert.equal(command(session, 'e asm.bits').trim(), '32');
    command(session, 'pdj 1 @ 16448');
    assert.equal(command(session, 'e asm.bits').trim(), '16');
    assert.equal(mod._rzweb_commit_changes(-1), 0);
    // a branch out of the inner of two webassembly blocks. removing that block moves the target of the branch.
    mod.FS.writeFile('/blocks.wasm', Uint8Array.of(
      0, 0x61, 0x73, 0x6d, 1, 0, 0, 0, 1, 4, 1, 0x60, 0, 0, 3, 2, 1, 0, 10, 12, 1, 10, 0,
      0x02, 0x40, 0x02, 0x40, 0x0c, 0, 0x0b, 0x0b, 0x0b));
    assert.equal(open(session, '/blocks.wasm', 0, 1), 1);
    command(session, 'aa');
    const target = () => JSON.parse(command(session, 'aoj 1 @ 27'))[0].jump;
    assert.equal(target(), 29);
    const file = mod.FS.open('/blocks.wasm', 'r+');
    mod.FS.write(file, Uint8Array.of(1, 1, 0x0c, 0, 1), 0, 5, 25);
    mod.FS.close(file);
    assert.equal(mod._rzweb_file_changed(session, 25, 5), 1);
    assert.equal(target(), 30);
    assert.equal(mod._rzweb_file_changed(session, 0.5, 1), 0);
    const region = mod.cwrap('rzweb_map_raw', 'number', ['number', 'number', 'number', 'number']);
    mod.FS.writeFile(
      '/raw',
      Uint8Array.from({ length: 256 }, (_, i) => i),
    );
    assert.equal(raw(session, '/raw', 'arm', 32, 0, 16384, 0), 1);
    assert.equal(region(session, 0, 16384, 64), 1);
    assert.equal(region(session, 96, 32768, 128), 1);
    assert.equal(region(session, 250, 49152, 12), 0);
    assert.equal(region(session, 0.5, 49152, 12), 0);
    const maps = JSON.parse(command(session, 'omlj'));
    assert.deepEqual(
      maps.map((m) => [m.delta, m.from, m.to, m.perm]),
      [
        [0, 16384, 16448, 'r-x'],
        [96, 32768, 32896, 'r-x'],
      ],
    );
    assert.deepEqual(JSON.parse(command(session, 'pxj 4 @ 32768')), [96, 97, 98, 99]);
    const open64 = mod.cwrap('rzweb_open_raw64', 'number', ['number', 'string', 'string', 'number', 'number', 'string', 'number']);
    const map64 = mod.cwrap('rzweb_map_raw64', 'number', ['number', 'number', 'string', 'number']);
    for (const invalid of ['', '0x', '-1', '1.5', '123x', '18446744073709551616', '0xffffffffffffffff']) {
      assert.equal(open64(session, '/raw', 'x86', 64, 0, invalid, 0), 0);
    }
    assert.equal(open64(session, '/raw', 'x86', 64, 0, '0xffff800000001001', 0), 1);
    assert.equal(command(session, 's').trim(), '0xffff800000001001');
    assert.equal(map64(session, 0, '18446603336221200385', 64), 1);
    assert.equal(map64(session, 96, '0xffff800000002001', 128), 1);
    assert.equal(map64(session, 64, '0xfffffffffffffff0', 32), 0);
    assert.deepEqual(JSON.parse(command(session, 'pxj 3 @ 0xffff800000002002')), [97, 98, 99]);
    // without an architecture the elf is loaded at this base instead of 0x400000.
    assert.equal(open64(session, '/tiny', '', 0, 0, '0x500000', 0), 1);
    assert.equal(Number(command(session, 's')), entry + 0x100000);
    const started = mod.cwrap('rzweb_open_with', 'number', ['number', 'string', 'string', 'number', 'number']);
    const refusal = mod.cwrap('rzweb_get_last_error', 'string', ['number']);
    for (const wrong of ['anosuch', 'b77', 'm0xzz', 'enosuch.name=1', 'ebin.strings', 'Fnosuch', 'snosuch', 'I/missing', 'Q']) {
      assert.equal(started(session, '/tiny', wrong, 0, 0), 0, wrong);
      assert.ok(refusal(session).startsWith(`-${wrong[0]} ${wrong.slice(1)}: `), refusal(session));
    }
    assert.equal(started(session, '/raw', 'n\naarm\nb16\nm0x8000\ns0x8004\neio.va=true', 0, 0), 1);
    assert.equal(command(session, 's').trim(), '0x8004');
    assert.equal(command(session, 'e asm.arch;e asm.bits').trim(), 'arm\n16');
    assert.deepEqual(JSON.parse(command(session, 'pxj 2 @ 0x8010')), [16, 17]);
    for (const writable of [1, 0]) {
      assert.equal(mod._rzweb_set_write_mode(session, writable), 1);
      assert.match(command(session, 'ol'), writable ? /rw.* \/raw/ : /r-.* \/raw/);
    }
    // rizin takes this processor only together with its size.
    assert.equal(started(session, '/raw', 'n\nai4004\nb4\nm0', 0, 0), 1, refusal(session));
    assert.equal(command(session, 'e asm.arch;e asm.bits').trim(), 'i4004\n4');
    assert.equal(started(session, '/tiny', '', 0, 0), 1);
    assert.equal(Number(command(session, 's')), entry);
    console.log(
      `${manifest.version} ${manifest.variant}: ${types.length} types, ${conventions.length} calling conventions, ${functions.length} functions`,
    );
  } finally {
    assert.equal(mod._rzweb_close_session(session), 1);
  }
  const replacement = mod._rzweb_create_session();
  assert.ok(replacement > 0 && replacement !== session);
  assert.equal(mod._rzweb_close_session(session), 0);
  assert.equal(open(session, '/tiny', 0, 0), 0);
  assert.equal(mod._rzweb_get_command_status(session), -1);
  assert.equal(open(replacement, '/tiny', 0, 0), 1);
  assert.equal(mod._rzweb_close_session(replacement), 1);
  const cycle = () => {
    const id = mod._rzweb_create_session();
    assert.equal(open(id, '/tiny', 0, 1), 1);
    assert.equal(mod._rzweb_close_session(id), 1);
  };
  for (let i = 0; i < 3; i++) cycle();
  const heap = mod.HEAPU8.length;
  for (let i = 0; i < 20; i++) cycle();
  assert.equal(mod.HEAPU8.length, heap, 'Repeated sessions grow the heap');
  if (evidence) {
    const assertions = {
      abi_version: 'ABI version equals the published declaration',
      create_session: 'A second live session is rejected and later handles are distinct',
      close_session: 'A closed handle cannot close a new session, and 20 more open cycles leave the heap size unchanged',
      get_last_error: 'A failed open sets a diagnostic and success clears it',
      open_file: 'Open the generated ELF, reject a missing file and a stale handle',
      cmd: 'Type, calling convention, function and signature records',
      get_seek: 'The initial seek agrees with command s',
      get_command_catalog: 'Every record matches the help JSON command',
      autocomplete: 'Bounded completion rejects invalid UTF-8 offsets and oversized lines',
      get_file_size: 'Three raw buffer sizes survive reopening',
      get_file_size64: 'Exact decimal ELF length before and after restore',
      cmd_checked: 'Eight native command outputs agree byte for byte including capped and NUL data',
      get_command_status: 'Status matches the native driver, invalid and stale states are explicit',
      query: 'Decoding at a Thumb hint leaves the decoder width of the session',
      get_output_size: 'Uncapped byte lengths match the native driver',
      save_project: 'A saved project restores the analyzed main signature',
      load_project: 'A missing project fails, a valid project reopens the ELF and its analysis',
      apply_project: 'Restore analysis onto a freshly opened image',
      open_with: 'Map raw code with processor, size, address and seek, open an ELF without options, name each refused option',
      open_raw: 'Map and read the last byte at three file sizes',
      map_raw: 'Two noncontiguous regions, fractional and out-of-file refusal',
      open_raw64: 'Preserve the exact high seek, load an ELF at another base and reject invalid or overflowing addresses',
      map_raw64: 'Decimal and hexadecimal region addresses, disjoint reads and overflow refusal',
      set_write_mode: 'Enable cached editing and return the raw image to read-only mode',
      commit_changes: 'A cached byte reaches the working file only on commit, and a byte without a file is reported',
      file_changed: 'A branch follows its new target after the page has rewritten the block around it',
    };
    const checks = Object.fromEntries(Object.entries(assertions).map(([name, value]) => ['rzweb_' + name, value]));
    assert.deepEqual(Object.keys(checks).sort(), Object.keys(abi.functions).sort());
    writeFileSync(evidence, JSON.stringify({
      suite: 'smoke', build: createHash('sha256').update(rawManifest).digest('hex'),
      tiny: createHash('sha256').update(readFileSync(sample)).digest('hex'), checks,
      variant: manifest.variant,
    }) + '\n');
  }
}

const timeout = setTimeout(() => {
  throw new Error('Runtime smoke test timed out');
}, 90000);
smoke(process.argv[2] || 'dist', process.argv[3] || 'tiny', process.argv[4], process.argv[5])
  .catch((error) => {
    console.error(error);
    process.exitCode = 1;
  })
  .finally(() => clearTimeout(timeout));
