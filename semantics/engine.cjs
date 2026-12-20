// one session of the package, or of a native rizin, that decodes and steps single instructions.
const { execFileSync, spawn } = require('node:child_process');
const { mkdtempSync, openSync, readFileSync, readSync, rmSync, statSync, writeFileSync, writeSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join, resolve } = require('node:path');
const { Worker } = require('node:worker_threads');

const limit = 1 << 26;
const size = 0x40000;

// ends everything when one command takes longer than two minutes, and names it. a waiting process cannot do that by itself.
function watched(run, child) {
  const state = new Int32Array(new SharedArrayBuffer(8)), text = new Uint8Array(new SharedArrayBuffer(200));
  new Worker(`
    const { state, text, child } = require('node:worker_threads').workerData;
    let last = 0, since = Date.now();
    setInterval(() => {
      const [number, busy] = state;
      if (number !== last || !busy) { last = number; since = Date.now(); return; }
      if (Date.now() - since < 120000) return;
      require('node:fs').writeSync(2, 'no answer after two minutes to ' + Buffer.from(text).toString().replace(/\\0.*/s, '') + '\\n');
      if (child) process.kill(-child, 'SIGKILL');
      process.kill(process.pid, 'SIGKILL');
    }, 1000);
  `, { eval: true, workerData: { state, text, child } }).unref();
  return (line) => {
    text.fill(0); text.set(Buffer.from(line).subarray(0, text.length));
    state[0]++; state[1] = 1;
    try { return run(line); } finally { state[1] = 0; }
  };
}

async function fromPackage(folder) {
  const mod = require(resolve(folder, 'rizin.js'));
  if (!mod.calledRun) await new Promise((done) => { mod.onRuntimeInitialized = done; });
  const call = (name, result, ...args) => mod.ccall('rzweb_' + name, result, args.map((arg) => typeof arg), args);
  mod.FS.writeFile('/code', new Uint8Array(size));
  const id = mod._rzweb_create_session();
  if (!call('open_file', 'number', id, '/code', 1, 0)) throw Error(call('get_last_error', 'string', id));
  return watched((line) => {
    const at = call('cmd_checked', 'number', id, line, limit) >>> 0;
    const length = mod._rzweb_get_output_size(id);
    if (!at || length < 0 || length > limit) throw Error('incomplete answer to ' + line);
    return Buffer.from(mod.HEAPU8.subarray(at, at + length)).toString();
  });
}

function fromNative(program) {
  const home = mkdtempSync(join(tmpdir(), 'semantics-'));
  writeFileSync(join(home, 'code'), new Uint8Array(size));
  execFileSync('mkfifo', [join(home, 'in'), join(home, 'out')]);
  const child = spawn('sh', ['-c', '"$0" -N -n -w -q -0 code < in > out 2> err || echo "ended with $?" >> err', resolve(program)], { cwd: home, stdio: 'ignore', detached: true });
  const [to, from] = [openSync(join(home, 'in'), 'w'), openSync(join(home, 'out'), 'r')];
  process.on('exit', () => { try { process.kill(-child.pid); } catch { /* it has ended */ } rmSync(home, { recursive: true }); });
  const piece = Buffer.alloc(1 << 16);
  let rest = Buffer.alloc(0), last;
  const answer = () => {
    for (;;) {
      const end = rest.indexOf(0);
      if (end >= 0) { const text = rest.subarray(0, end).toString(); rest = rest.subarray(end + 1); return text; }
      const count = readSync(from, piece);
      if (!count) throw Error('rizin ended after ' + last + '\n' + readFileSync(join(home, 'err'), 'utf8').slice(-600));
      rest = Buffer.concat([rest, piece.subarray(0, count)]);
    }
  };
  // it reads what is typed one character at a time, a long line is faster in a file.
  const send = (line) => {
    if (line.length > 100) { writeFileSync(join(home, 'line'), line + '\n'); line = '. line'; }
    writeSync(to, line + '\n');
  };
  const ask = watched((line) => { if (line) send(line); last = line; return answer(); }, child.pid);
  // the first answer comes without a question.
  ask('');
  return ask;
}

async function open(folder, { arch, bits, big = false, cpu, windows }) {
  const run = statSync(folder).isDirectory() ? await fromPackage(folder) : fromNative(folder);
  const json = (line) => { const text = run(line); return text.trim() ? JSON.parse(text) : undefined; };

  run(`e log.level=5; e scr.color=0; e asm.arch=${arch}; e asm.bits=${bits}; e cfg.bigendian=${big}`);
  if (cpu) run('e asm.cpu=' + cpu);
  for (const [at, length] of windows) if (at + BigInt(length) > BigInt(size)) run(`o malloc://${length} 0x${at.toString(16)}`);
  // an invalid operation of floating point numbers is a flag, no processor here stops for it.
  run('aezi @ 0x1000 @e:rzil.step.events.halt_on_exc=div0');

  const names = Object.keys(json('aezvj')).filter((name) => name !== 'PC');
  const { reg_info: rows, alias_info: roles } = json('arpj');
  const pc = roles.find(({ role_str: role }) => role === 'PC').reg;
  const layout = new Map(rows.map((row) => [row.name, row]));
  const kinds = new Map();
  for (const name of [...names, pc]) {
    const row = layout.get(name);
    if (!row || row.offset > 1e6) continue;
    if (!kinds.has(row.type_str)) kinds.set(row.type_str, []);
    kinds.get(row.type_str).push({ name, size: row.size, offset: row.offset });
  }
  const widths = new Map([...kinds.values()].flat().map(({ name, size: width }) => [name, width]));
  // flags and segments share the bytes of another kind.
  const bytesOf = (kind) => run('arab ' + kind);
  run('ara0');
  for (const [kind, [{ name }]] of [...kinds]) {
    run(`ar ${name}=1`);
    const holder = [...kinds.keys()].find((other) => bytesOf(other).split('\n').some((line) => /0x0*[1-9a-f]/.test(line.split(/\s\s+/)[1])));
    run('ara0');
    if (holder && holder !== kind) { kinds.get(holder).push(...kinds.get(kind)); kinds.delete(kind); }
  }

  // writes all registers at once, those without a value are zero.
  const used = new Map();
  function setRegisters(values) {
    for (const [kind, list] of kinds) {
      const bytes = Buffer.alloc(Math.max(...list.map(({ offset, size: width }) => offset + width + 7 >> 3)));
      let any = false;
      for (const { name, size: width, offset } of list) {
        let value = values[name] ?? 0n;
        if (!value) continue;
        any = true;
        if (width < 8 || offset & 7) for (let bit = 0; bit < width; bit++) { if (value >> BigInt(bit) & 1n) bytes[offset + bit >> 3] |= 1 << (offset + bit & 7); }
        else for (let part = 0; part < width / 8; part++, value >>= 8n) bytes[(offset >> 3) + (big ? width / 8 - 1 - part : part)] = Number(value & 255n);
      }
      if (any || used.get(kind)) run(`araw ${bytes.toString('hex')} ${kind}`);
      used.set(kind, any);
    }
  }
  const registers = () => {
    const { PC, ...rest } = json('aezvj');
    return Object.fromEntries([[pc, BigInt(PC)], ...Object.entries(rest).map(([name, value]) => [name, BigInt(value)])]);
  };
  return {
    run, json, pc, names, widths, setRegisters, registers,
    decode: (at) => (json('aoj 1 @ 0x' + at.toString(16)) ?? [])[0],
    fault: (at) => run('aoi 1 @ 0x' + at.toString(16)).split('\n').slice(1).join(' ').trim(),
    write: (at, hex) => run(`wx ${hex} @ 0x${at.toString(16)}`),
    read: (at, count) => run(`p8 ${count} @ 0x${at.toString(16)}`).trim(),
    events: [],
    step() { return this.events = json('aezsej 1') ?? []; },
  };
}

module.exports = { open };
