// finds the forms of the instructions that a target has a model for: one for each name, kind of operands and shape of the model.
const { createHash } = require('node:crypto');

function random(seed) {
  let state = seed >>> 0;
  const next = () => {
    state = state + 0x6d2b79f5 >>> 0;
    let mixed = Math.imul(state ^ state >>> 15, state | 1);
    mixed ^= mixed + Math.imul(mixed ^ mixed >>> 7, mixed | 61);
    return (mixed ^ mixed >>> 14) >>> 0;
  };
  return { next, below: (count) => next() % count, pick: (list) => list[next() % list.length] };
}

// the model without the names of registers and without its numbers. parts that repeat count once.
function shape(part, registers) {
  if (Array.isArray(part)) return '[' + part.map((item) => shape(item, registers)).join() + ']';
  if (!part || typeof part !== 'object') return '';
  const { opcode } = part;
  if (opcode === 'var') return registers.has(part.value) ? 'r' : part.value;
  if (opcode === 'bitv') return 'n' + part.len;
  if (opcode === 'seq') {
    const rows = [];
    const walk = (item) => { if (item.opcode === 'seq') { walk(item.x); walk(item.y); } else rows.push(shape(item, registers)); };
    walk(part);
    return '{' + [...new Set(rows)].join(';') + '}';
  }
  const rest = Object.entries(part).filter(([name]) => name !== 'opcode').map(([name, value]) => {
    if (name === 'dst') return registers.has(value) ? 'r' : value;
    return value && typeof value === 'object' ? shape(value, registers) : /^(?:len|length|bits|mem|label|rmode|format)$/.test(name) ? value : '';
  });
  return `${opcode}(${rest})`;
}

const before = /^(?:(?:lock|rep\w*|bnd|notrack|xacquire|xrelease|hint-n?taken) )+/;

function nameOf({ disasm, opex }) {
  // the name in the record is an operand when a prefix is not shown.
  const [prefix] = before.exec(disasm) ?? [''];
  const [name] = disasm.slice(prefix.length).split(' ');
  return prefix + (opex?.cc && !/^(?:al|invalid)$/.test(opex.cc) && name.includes(opex.cc) ? name.replace(new RegExp(opex.cc + '(?=$|\\.)'), '') : name);
}

const hasModel = ({ rzil }) => rzil && rzil.opcode !== 'empty';

function formOf(record, registers) {
  const operands = (record.opex?.operands ?? []).map(({ type, nbits, base, index, scale, disp, value }) => [
    type, nbits ?? '', base ? 'b' : '', index ? 'i' : '', scale > 1 ? 's' : '', disp ? 'd' : '', typeof value === 'string' && !registers.has(value) ? 'p' : ''].join(''));
  const model = createHash('sha1').update(shape(record.rzil, registers)).digest('hex').slice(0, 10);
  return `${nameOf(record)} ${operands.join()} ${model}`;
}

const prefixes = ['', '', '', '', '66', 'f2', 'f3', '67', 'f0', '6666'];

function firstBytes(target, chance) {
  const word = (width) => { const bytes = Buffer.alloc(width); for (let at = 0; at < width; at++) bytes[at] = chance.below(256); return bytes; };
  if (target.arch === 'x86') {
    const rex = target.bits === 64 && chance.below(2) ? (0x40 | chance.below(16)).toString(16) : '';
    const map = chance.pick(['', '', '0f', '0f', '0f38', '0f3a']);
    return Buffer.concat([Buffer.from(chance.pick(prefixes) + rex + map, 'hex'), word(12)]);
  }
  const bytes = word(target.arch === 'msp430' ? 6 : target.arch === '6502' ? 3 : 4);
  // rare instructions want fields that are 0.
  if (bytes.length === 4 && !chance.below(3)) { const mask = word(4); for (let at = 0; at < 4; at++) bytes[at] &= mask[at]; }
  // mostly the condition always, as in real code.
  if (target.arch === 'arm' && target.bits === 32 && chance.below(4)) bytes[3] = bytes[3] & 15 | chance.pick([0xe0, 0xe0, 0xf0]);
  if (target.arch === 'arm' && target.bits === 16 && chance.below(2)) bytes[1] = 0xe8 | bytes[1] & 0x17;
  return bytes;
}

// searches from known instructions to their neighbours, so rare ones are found as well. codes are looked at first.
function faultOf(engine, at, bytes) {
  try { return engine.fault(at); } catch (error) { throw new Error(`${bytes.toString('hex')} ends the engine while it is checked: ${error.message ?? error}`); }
}

function search(engine, target, { tries, keep, seed = 1, codes = [] }) {
  const chance = random(seed);
  const registers = new Set(engine.names);
  const forms = new Map();
  const bare = new Set();
  const rows = [];
  for (let at = -codes.length; at < tries; at++) {
    let bytes;
    if (at < 0) bytes = Buffer.from(codes[codes.length + at], 'hex');
    else if (!rows.length || at % 3 === 0) bytes = firstBytes(target, chance);
    else {
      const row = chance.below(3) ? rows[rows.length - 1 - chance.below(Math.min(rows.length, 400))] : chance.pick(rows);
      bytes = Buffer.from(chance.pick(row.samples), 'hex');
      if (target.arch === 'x86') bytes = Buffer.concat([bytes, Buffer.alloc(12)]);
      for (let flips = 1 + chance.below(4); flips; flips--) { const bit = chance.below(Math.min(bytes.length, 8) * 8); bytes[bit >> 3] ^= 1 << (bit & 7); }
    }
    engine.write(target.code, bytes.toString('hex'));
    let record;
    try { record = engine.decode(target.code); } catch (error) { throw new Error(`${bytes.toString('hex')} ends the engine: ${error.message ?? error}`); }
    if (!record?.size || record.mnemonic === 'invalid' || record.size > bytes.length) continue;
    if (!hasModel(record)) { bare.add(nameOf(record)); continue; }
    const key = formOf(record, registers);
    const code = bytes.subarray(0, record.size).toString('hex');
    let row = forms.get(key);
    if (!row) { row = { key, name: nameOf(record), samples: [], seen: 0, fault: faultOf(engine, target.code, bytes) }; forms.set(key, row); rows.push(row); }
    row.seen++;
    if (row.samples.includes(code)) continue;
    // reservoir sampling.
    if (row.samples.length < keep) row.samples.push(code);
    else { const place = chance.below(row.seen); if (place < keep) row.samples[place] = code; }
  }
  const reach = (row, code, at) => {
    engine.write(target.code, code);
    const place = engine.decode(target.code).opex?.operands?.find(({ type, base, index }) => type === 'mem' && !index && (!base || /^[re]ip$/.test(base)));
    if (!place) return code;
    // 32 bits with an address of 16.
    const narrow = target.bits === 32 && /^(?:66|f[023]|[23][6e]|6[45])*67/.test(code);
    const [start, length] = target.windows[narrow ? 1 : 0];
    // every second one is aligned for the largest operands.
    const to = Number(start) + (length >> 1) + (at % 2 ? at * 16 : at * 16 + parseInt(code.slice(-2), 16) % 16) - (place.base ? target.code + code.length / 2 : 0);
    const bytes = Buffer.from(code, 'hex'), from = Buffer.alloc(narrow ? 2 : 4);
    from.writeUIntLE(Number(BigInt.asUintN(narrow ? 16 : 32, BigInt(place.disp ?? 0))), 0, from.length);
    const found = bytes.lastIndexOf(from);
    if (found > 0) bytes.writeUIntLE(to >>> 0, found, from.length);
    // mov with the whole address in it.
    else if (target.bits === 64 && bytes.length > 8) bytes.writeBigInt64LE(BigInt(to), bytes.length - 8);
    engine.write(target.code, bytes.toString('hex'));
    const record = engine.decode(target.code);
    return record?.size === bytes.length && formOf(record, registers) === row.key ? bytes.toString('hex') : code;
  };
  if (target.arch === 'x86') for (const row of rows) row.samples = [...new Set(row.samples.map((code, at) => reach(row, code, at)))];
  return { forms: rows, bare };
}

module.exports = { search, random, nameOf, hasModel };
