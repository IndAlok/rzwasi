// compares what the package computes for single instructions with a processor or an emulator that is not part of rizin.
//   node semantics/compare.cjs <package> <target> [tries=300000] [keep=8] [cases=60] [part=1/4] [only=<name>] [codes=<bytes>,…|<file>] [out=<folder>] [record=1]
//   node semantics/compare.cjs <package> <target> replay=<folder> [only=<name>] [out=<folder>]
// codes are instructions to begin the search with instead of those in codes.cjs, with tries=0 only these are compared.
// record keeps the answers of the other side in the folder, replay compares with them again without it, or with REFERENCE asks it only where they differ.
// <package> can be a native rizin.
const { spawn } = require('node:child_process');
const { createHash } = require('node:crypto');
const { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } = require('node:fs');
const { join } = require('node:path');
const { createInterface } = require('node:readline');
const { gunzipSync, gzipSync } = require('node:zlib');
const { open } = require('./engine.cjs');
const { random, search } = require('./forms.cjs');
const { targets, byteAt: usual } = require('./targets.cjs');
const rareCodes = require('./codes.cjs');
const { undefinedAfter, mayStop, reachesDevices, reachesCode, noDigits, onlyAmd, wraps, leftOpen } = require('./undefined.cjs');

const [folder, name, ...rest] = process.argv.slice(2);
const target = targets[name];
if (!target) throw Error('targets: ' + Object.keys(targets).join(' '));
const byteAt = target.byteAt ?? usual;
const options = { tries: 300000, keep: 8, cases: 60, part: '1/1', only: '', out: '', seed: 1, record: '', replay: '', codes: '', ...Object.fromEntries(rest.map((word) => word.split('='))) };
for (const key of ['tries', 'keep', 'cases', 'seed']) options[key] = Number(options[key]);
options.codes = !options.codes ? rareCodes(name) : (existsSync(options.codes) ? readFileSync(options.codes, 'utf8') : options.codes).split(/[\s,]+/).filter(Boolean);
const [part, parts] = options.part.split('/').map(Number);
const hex = (value) => '0x' + value.toString(16);

// the other side. it says first which registers it knows.
async function reference() {
  const [program, ...args] = (process.env.REFERENCE ?? `python3 ${join(__dirname, 'reference.py')} ${name}`).split(' ');
  let child, lines, names, given;
  async function start() {
    child = spawn(program, args, { stdio: ['pipe', 'pipe', 'inherit'] });
    child.stdin.on('error', () => {});
    lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
    given = (await lines.next()).value.split(' ');
    names = given.filter((name) => !name.includes('='));
  }
  await start();
  return {
    names: () => given,
    async run(code, steps, cases) {
      child.stdin.write(`${cases.length} ${code} ${steps}\n` + cases.map((values) => names.map((key) => (values[key] ?? 0n).toString(16)).join(' ') + '\n').join(''));
      const answers = [];
      for (const _ of cases) {
        let timer;
        const late = new Promise((resolve) => { timer = setTimeout(resolve, 20000, { done: true }); });
        const { value: line, done } = await Promise.race([lines.next(), late]);
        clearTimeout(timer);
        // an instruction can damage the program that tests it, the last line then ends anywhere.
        if (done || !line.includes('|')) { child.kill('SIGKILL'); await start(); return undefined; }
        const [state, writes] = line.split('|');
        const [status, ...numbers] = state.trim().split(' ');
        answers.push({
          status, values: Object.fromEntries(numbers.map((number, at) => [names[at], BigInt('0x' + number)])),
          writes: new Map(writes.trim().split(' ').filter(Boolean).map((row) => { const [at, byte] = row.split(':'); return [BigInt('0x' + at), parseInt(byte, 16)]; })),
        });
      }
      return answers;
    },
    stop: () => child.kill(),
  };
}

const packed = (values, answer) => answer.status + ' ' + Object.entries(answer.values).filter(([key, value]) => value !== values[key]).map(([key, value]) => `${key}=${value.toString(16)}`).join(' ')
  + '|' + [...answer.writes].map(([at, byte]) => `${at.toString(16)}=${byte.toString(16)}`).join(' ');
function unpacked(values, text) {
  const rows = (part) => part.split(' ').filter(Boolean).map((row) => row.split('=').map((word, at) => at || part === writes ? BigInt('0x' + word) : word));
  const [state, writes] = text.slice(text.indexOf(' ') + 1).split('|');
  return { status: text.slice(0, text.indexOf(' ')), values: { ...values, ...Object.fromEntries(rows(state)) }, writes: new Map(writes ? rows(writes).map(([at, byte]) => [at, Number(byte)]) : []) };
}

const ones = (width) => (1n << BigInt(width)) - 1n;
const numbers = [0n, 0n, 1n, 1n, 2n, 3n, 7n, 8n, 15n, 16n, 31n, 32n, 33n, 63n, 64n, 0x7fn, 0x80n, 0xffn, 0x7fffn, 0x8000n, 0xffffn, 0x7fffffffn, 0x80000000n, 0xffffffffn, 0x100000000n];
const singles = [0n, 0x80000000n, 0x3f800000n, 0xbf800000n, 0x3fc00000n, 0x40490fdbn, 0x7f800000n, 0xff800000n, 0x7fc00000n, 0x7f7fffffn, 0x00800000n, 1n, 0x4f000000n, 0xcf000000n, 0x5f000000n, 0x3effffffn];
const doubles = [0n, 1n << 63n, 0x3ff0000000000000n, 0xbff0000000000000n, 0x3ff8000000000000n, 0x400921fb54442d18n, 0x7ff0000000000000n, 0xfff0000000000000n, 0x7ff8000000000000n, 0x7fefffffffffffffn, 0x0010000000000000n, 1n, 0x41e0000000000000n, 0xc1e0000000000000n, 0x43e0000000000000n, 0x3fdfffffffffffffn];

// numbers of 80 bits, all in the form that the processor writes itself.
const extended = [0n, 1n << 79n, 0x3fff8000000000000000n, 0xbfff8000000000000000n, 0x3fffc000000000000000n, 0x4000c90fdaa22168c235n, 0x7fff8000000000000000n, 0xffff8000000000000000n, 0x7fffc000000000000000n, 0x401e8000000000000000n, 0xc01e8000000000000000n, 0x403e8000000000000000n, 0x3ffdffffffffffffffffn, 0x407effffff0000000000n, 0x43feffffffffffffffffn, 0x3f818000000000000000n];

function valuesOf(chance, names, widths, memory) {
  const bits = (width) => { let value = 0n; for (let done = 0; done < width; done += 32) value = value << 32n | BigInt(chance.next()); return value & ones(width); };
  // each case is mostly about data or mostly about places.
  const places = memory ? 35 + chance.below(45) : chance.below(12) ? 0 : 20;
  const values = {};
  for (const key of names) {
    const width = widths.get(key);
    if (width < 8) { values[key] = bits(width); continue; }
    if (/^st\d$/.test(key)) {
      if (chance.below(3)) { values[key] = chance.pick(extended); continue; }
      const exponent = BigInt(chance.below(3) ? 16383 - 70 + chance.below(140) : 1 + chance.below(32766));
      values[key] = (BigInt(chance.below(2)) << 15n | exponent) << 64n | 1n << 63n | bits(63) >> BigInt(chance.below(64)) << BigInt(chance.below(64)) & ones(63);
      continue;
    }
    if ((target.floats ?? /^(?:[fdsqv]|vs|xmm)\d+$/).test(key)) {
      const kind = chance.below(4);
      const list = kind === 1 ? singles : doubles;
      const step = kind === 1 ? 32 : 64;
      values[key] = 0n;
      if (kind === 0) values[key] = bits(width);
      else for (let done = 0; done < width; done += step) values[key] = values[key] << BigInt(step) | (chance.below(4) ? chance.pick(list) : bits(step));
      values[key] &= ones(width);
      continue;
    }
    if (chance.below(100) < places) {
      const [start, length] = chance.pick(target.windows);
      const near = start + BigInt(length >> 1) + BigInt(chance.below(256));
      values[key] = near - (chance.below(3) ? near & 15n : 0n) & ones(width);
      continue;
    }
    const kind = chance.below(memory ? 8 : 5);
    if (kind === 0) values[key] = bits(width);
    else if (kind === 1) values[key] = bits(1 + chance.below(width));
    else if (kind === 2 || kind > 4) values[key] = BigInt(chance.below(kind > 5 ? 16 : 256));
    else if (kind === 3) values[key] = chance.pick(numbers);
    else values[key] = -chance.pick(numbers) - BigInt(chance.below(2));
    values[key] &= ones(width);
  }
  return values;
}

// moves the base register, or the index without one, so that a far operand is in memory that is there.
function aim(values, { opex }, widths, chance) {
  const place = opex?.operands?.find(({ type, base, index, disp }) => type === 'mem' && (base ? disp : index));
  if (!place || !chance.below(4)) return values;
  // the whole register that the name is a part of on x86. a name of 16 bits reaches only the window below.
  const narrow = target.arch === 'x86' && /^(?:b[xp]|[sd]i)$/.test(place.base || place.index);
  const [base, index] = [place.base, place.index].map((name) => name in values || !name ? name : narrow ? 'e' + name : name.replace(/^e/, 'r').replace(/d$/, ''));
  const moved = base || index;
  if (!(moved in values)) return values;
  const [start, length] = chance.pick(narrow ? target.windows.filter(([from]) => from < 0x10000n) : target.windows);
  const address = start + BigInt(length >> 1) + BigInt(chance.below(256)) - BigInt(place.disp ?? 0);
  if (base) values[base] = address - (index in values && index !== base ? values[index] * BigInt(place.scale || 1) : 0n) & ones(widths.get(base));
  else values[index] = (address & ones(index === place.index ? widths.get(index) : 32)) / BigInt(place.scale || 1);
  return values;
}

// the instruction that is compared, named when the engine ends with it.
let now = '';

async function main() {
  const engine = await open(folder, target);
  const kept = !options.replay ? [] : readdirSync(options.replay).filter((file) => file.startsWith(name + '-') && file.endsWith('.cases.gz')).map((file) => JSON.parse(gunzipSync(readFileSync(join(options.replay, file)))));
  if (options.replay && !kept.length) throw Error(`no cases of ${name} in ${options.replay}`);
  // the cases come from the windows of that time.
  if (kept[0]?.windows) target.windows = kept[0].windows.map(([start, length]) => [BigInt(start), length]);
  const live = options.replay && !process.env.REFERENCE ? { stop() {} } : await reference();
  const other = options.replay ? { ...live, names: () => kept[0].names } : live;
  const { pc } = engine;
  const code = BigInt(target.code), begin = code - BigInt((target.before ?? '').length / 2);
  const known = new Set(engine.names.filter((key) => engine.widths.has(key)));
  const names = other.names().filter((key) => known.has(key));
  const fixed = Object.fromEntries(other.names().filter((key) => key.includes('=')).map((key) => key.split('=')).map(([key, value]) => [key, BigInt('0x' + value)]));
  const lost = other.names().filter((key) => !known.has(key) && key !== pc && !key.includes('='));
  if (lost.length) console.error('not in the machine:', lost.join(' '));
  const windows = [...target.windows, ...target.near ? [target.near] : []];
  const windowAt = (at) => windows.find(([start, length]) => at >= start && at < start + BigInt(length));
  for (const [start, length] of windows) {
    for (let at = 0; at < length; at += 256) engine.write(start + BigInt(at), Buffer.from(Array.from({ length: 256 }, (_, place) => byteAt(start + BigInt(at + place)))).toString('hex'));
  }
  const started = Date.now();
  const { forms: all, bare } = options.replay ? { forms: kept.flatMap(({ forms }) => forms), bare: [] } : search(engine, target, options);
  console.error(`${all.length} forms, ${new Set(all.map((form) => form.name)).size} names in ${Math.round((Date.now() - started) / 1000)} s`);
  all.sort((a, b) => a.key < b.key ? -1 : 1);
  const forms = all.filter((form, at) => at % parts === part - 1 && (!options.only || new RegExp(`^(?:${options.only})$`).test(form.name)));

  const fill = (values, record, bytes) => { values[pc] = begin; Object.assign(values, fixed); target.derive?.(values, record, bytes); return values; };

  // registers that the model of an instruction writes and the other side does not know.
  const unknown = new Set();

  // the same bytes behind the instruction as on the other side.
  const place = (bytes, size) => {
    if (target.before) engine.write(begin, target.before);
    engine.write(code, bytes + (target.arch === 'x86' ? '90'.repeat(128 - bytes.length / 2) : '00'.repeat(size - bytes.length / 2)));
  };

  function differences(bytes, record, values, answer, steps) {
    engine.setRegisters(values);
    const events = engine.step();
    // the empty instruction behind a branch. one of the likely kind that is not taken leaves it out, the emulator counts it all the same.
    const left = () => /^b.*l$/.test(record.mnemonic) && engine.registers()[pc] === code + 8n;
    let ended = !events.length;
    for (let at = 1; at < steps && !ended && !left(); at++) { const more = engine.step(); ended = !more.length; events.push(...more); }
    const after = events.length ? engine.registers() : {};
    const wrote = events.filter(({ type }) => type === 'mem_write').map(({ address }) => BigInt(address));
    const raised = events.find(({ type, exception }) => type === 'exception' && !exception.startsWith('float'));
    const near = new Set([...wrote, ...answer?.writes.keys() ?? []].map((at) => at & ~15n).flatMap((at) => [at, at + 16n]).filter((at) => windowAt(at)));
    const found = [];
    const memory = new Map();
    for (const row of near) {
      const bytes = Buffer.from(engine.read(row, 16), 'hex');
      const before = Buffer.from(Array.from({ length: 16 }, (_, at) => byteAt(row + BigInt(at))));
      bytes.forEach((byte, at) => { if (byte !== before[at]) memory.set(row + BigInt(at), byte); });
      if (!bytes.equals(before)) engine.write(row, before.toString('hex'));
    }
    const outside = new Set(wrote.map((at) => at & ~15n).flatMap((at) => [at, at + 16n]).filter((at) => !windowAt(at)));
    for (const row of outside) engine.write(row, '00'.repeat(16));
    if (outside.size) place(bytes, 64);
    if (ended || raised) return { stops: raised?.exception ?? 'nothing', found, after };
    if (!answer) return { found, after };
    if (answer.status !== 'ok') return { found: [answer.status], after };
    for (const { type, name: key } of events) if (type === 'var_write' && known.has(key) && !names.includes(key) && key !== pc && !target.apart?.includes(key)) unknown.add(key);
    const free = undefinedAfter(target, record, values, bytes, answer);
    for (const key of names) {
      const mask = ones(engine.widths.get(key) ?? 64) & ~(free[key] ?? 0n);
      if ((after[key] & mask) !== (answer.values[key] & mask)) found.push(key);
    }
    const next = after[pc];
    // the emulator goes on over the instruction behind a compact branch that is not taken.
    const compact = target.arch === 'mips' && /^b.*c$/.test(record.mnemonic) && next === code + 4n && answer.values[pc] === code + 8n;
    if (!compact && (next ^ answer.values[pc]) & ~(free[pc] ?? 0n)) found.push(pc);
    const open = typeof free.memory === 'function' ? free.memory : () => free.memory;
    if ([...new Set([...memory.keys(), ...answer.writes.keys()])].some((at) => !open(at) && memory.get(at) !== answer.writes.get(at))) found.push('memory');
    return { found, after, memory };
  }

  const casesOf = (bytes, record, round, count, memory) => {
    const chance = random(createHash('sha1').update(`${options.seed} ${bytes} ${round}`).digest().readUInt32LE());
    return Array.from({ length: count }, () => fill(aim(valuesOf(chance, names, engine.widths, memory), record, engine.widths, chance), record, bytes));
  };
  const recorded = [];
  const results = [];
  const shown = new Set();
  for (const form of forms) {
    const result = { name: form.name, key: form.key, samples: form.samples, ...form.fault && { fault: form.fault }, right: 0, wrong: 0, stops: 0, skipped: {}, parts: {} };
    results.push(result);
    unknown.clear();
    for (const bytes of form.samples) {
      place(bytes, 64);
      if (target.before) engine.decode(begin);
      const record = engine.decode(code);
      now = `${bytes} ${record?.disasm}`;
      const text = JSON.stringify(record.rzil);
      const old = form.cases?.[bytes];
      if (!record?.size || !record.rzil) { result.gone = (result.gone ?? 0) + 1; continue; }
      const memory = old ? old.memory : /"(?:loadw?|storew?)"/.test(text);
      const slot = record.delay && target.arch === 'mips' && /"(?:jmp|goto)"/.test(text) ? 2 : 1;
      // the emulator goes on to the end of the block behind an it.
      const steps = target.before ? 2 : /^it[te]*$/.test(record.mnemonic) ? record.mnemonic.length : slot;
      const rounds = [];
      if (options.record) recorded.push([form, bytes, { memory, count: options.cases, rounds }]);
      let good = 0;
      for (let round = 0; round < (old ? old.rounds.length : memory ? 6 : 2) && good < options.cases; round++) {
        const cases = casesOf(bytes, record, round, old?.count ?? options.cases, memory);
        const answers = old ? old.rounds[round]?.map((row, at) => unpacked(cases[at], row)) : await other.run(bytes, slot, cases);
        rounds.push(answers?.map((answer, at) => packed(cases[at], answer)) ?? null);
        // the other side calls it pc, the machine perhaps r15.
        for (const { values } of answers ?? []) if (values.pc !== undefined) values[pc] = values.pc;
        if (!answers) { result.skipped.crash = (result.skipped.crash ?? 0) + 1; continue; }
        for (let [at, answer] of answers.entries()) {
          if (good >= options.cases) break;
          if (reachesDevices(target, bytes, cases[at])) answer.status = 'memory';
          if (noDigits(target, record, bytes, cases[at]) || onlyAmd(record, cases[at], bytes) || wraps(target, record, cases[at]) || leftOpen(target, record, cases[at], answer)) answer.status = 'open';
          if (['memory', 'open'].includes(answer.status) || answer.status === 'invalid' || answer.status === 'system' || answer.status === 'stack') { result.skipped[answer.status] = (result.skipped[answer.status] ?? 0) + 1; continue; }
          good++;
          let values = cases[at];
          const own = reachesCode(target, bytes, values);
          if (own) place(bytes, 256);
          let { found, stops } = differences(bytes, record, values, answer, steps);
          if (own) place(bytes, 256);
          // about once in a million cases a processor loses a write that it makes the next time.
          const [again] = found.length && other.run ? await other.run(bytes, slot, [values]) ?? [] : [];
          if (again) again.values[pc] ??= again.values.pc;
          if (again?.status === answer.status && !differences(bytes, record, values, again, steps).found.length) {
            result.again = (result.again ?? 0) + 1;
            rounds.at(-1)[at] = packed(values, answer = again);
            found = [];
          }
          if (own) place(bytes, 256);
          if (stops !== undefined) { if (answer.status === 'ok' && !mayStop(target, record, values, text, bytes)) { result.stops++; result.reason = stops; } else result.right++; continue; }
          if (!found.length) { result.right++; continue; }
          result.wrong++;
          const first = !result.example;
          for (const key of found) result.parts[key] = (result.parts[key] ?? 0) + 1;
          if (!first) continue;
          let kept = answer;
          const fault = `${form.name} ${found}`;
          for (const key of shown.has(fault) || old ? [] : names) {
            if (!values[key]) continue;
            for (const value of [0n, 1n, values[key] & 255n]) {
              if (value >= values[key]) continue;
              const less = fill({ ...values, [key]: value }, record, bytes);
              const [again] = await other.run(bytes, slot, [less]) ?? [];
              if (again) again.values[pc] ??= again.values.pc;
              if (!again || again.status !== answer.status) continue;
              const same = differences(bytes, record, less, again, steps);
              if (same.stops !== undefined || !same.found.length) continue;
              values = less; kept = again;
              break;
            }
          }
          shown.add(fault);
          const last = differences(bytes, record, values, kept, steps);
          const read = new Set(engine.events.filter(({ type }) => type === 'var_read').map((event) => event.name));
          result.example = {
            bytes, disasm: record.disasm, before: Object.fromEntries(names.filter((key) => values[key] && (!old || read.has(key) || last.found.includes(key))).map((key) => [key, hex(values[key])])),
            differs: Object.fromEntries(last.found.map((key) => [key, key === 'memory' ? [...new Set([...last.memory.keys(), ...kept.writes.keys()])].map((at) => `${hex(at)}: ${last.memory.get(at)?.toString(16)} not ${kept.writes.get(at)?.toString(16)}`).join(', ')
              : key in kept.values ? `${hex(last.after[key])} not ${hex(kept.values[key])}` : 'the processor stops'])),
          };
        }
      }
    }
    if (unknown.size) result.unknown = [...unknown];
    // no model of it behind another instruction.
    if (target.before && result.gone === form.samples.length) results.pop();
  }
  other.stop();

  const count = (test) => results.filter(test).length;
  const summary = {
    target: name, part: options.part, forms: results.length, names: new Set(results.map((row) => row.name)).size,
    right: count((row) => !row.wrong && !row.stops && row.right && !row.unknown), wrong: count((row) => row.wrong), stops: count((row) => !row.wrong && row.stops),
    faults: count((row) => row.fault), unproven: count((row) => !row.wrong && !row.stops && (!row.right || row.unknown)), ...options.replay && { gone: count((row) => row.gone) }, cases: results.reduce((sum, row) => sum + row.right + row.wrong + row.stops, 0), again: results.reduce((sum, row) => sum + (row.again ?? 0), 0), seconds: Math.round((Date.now() - started) / 1000),
  };
  console.log(JSON.stringify(summary));
  if (options.out) {
    mkdirSync(options.out, { recursive: true });
    writeFileSync(join(options.out, `${name}-${part}.json`), JSON.stringify({ summary, bare: [...bare].sort(), results }, null, 1));
    if (options.record) {
      const rows = new Map(forms.map((form) => [form, { name: form.name, key: form.key, samples: form.samples, cases: {} }]));
      for (const [form, bytes, cases] of recorded) rows.get(form).cases[bytes] = cases;
      writeFileSync(join(options.out, `${name}-${part}.cases.gz`), gzipSync(JSON.stringify({ names: other.names(), windows: target.windows.map(([start, length]) => [String(start), length]), forms: [...rows.values()] })));
    }
  }
  process.exit(0);
}

main().catch((error) => { console.error('at', now, String(error.stack ?? error).slice(0, 600)); process.exit(1); });
