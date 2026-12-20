// what the makers of the processors leave open. such bits are not compared.
const { nameOf } = require('./forms.cjs');
const { byteAt } = require('./targets.cjs');

const pick = (...names) => Object.fromEntries(names.map((name) => [name, 1n]));
const whole = -1n;
const upper = 0xffffffff00000000n;
const arithmetic = ['cf', 'pf', 'af', 'zf', 'sf', 'of'];

function undefinedOnX86(record, values, bytes, answer) {
  const { opex: { operands = [] } = {} } = record;
  const name = nameOf(record).split(' ').pop();
  // a repeated comparison leaves the flags of the round that ends it. the other side stops after each round and shows them only then.
  if (/^rep/.test(nameOf(record)) && /^(?:cmps|scas)/.test(name) && (answer.values.rip ?? answer.values.eip) === (values.rip ?? values.eip)) return pick(...arithmetic);
  // with addresses of 32 bits and nothing left to do some processors write the upper half of the registers and some don't.
  if (/^rep/.test(nameOf(record)) && values.rcx !== undefined && /^(?:..)*?67/.test(bytes) && !(values.rcx & 0xffffffffn)) return { rcx: upper, rsi: upper, rdi: upper };
  const width = operands[0]?.nbits;
  if (/^(?:and|or|xor|test)$/.test(name)) return pick('af');
  if (/^i?mul$/.test(name)) return pick('sf', 'zf', 'af', 'pf');
  if (/^i?div$/.test(name)) return pick(...arithmetic);
  if (/^(?:s[ah][lr]|sh[lr]d|ro[lr]|rc[lr])$/.test(name)) {
    const last = operands[operands.length - 1];
    const by = last.type === 'imm' ? BigInt(String(last.value)) : operands.length === 1 ? 1n : (values.rcx ?? values.ecx);
    const count = Number(by & (width === 64 ? 63n : 31n));
    if (!count) return {};
    const open = /^s/.test(name) ? ['af'] : [];
    if (count > 1) open.push('of');
    if (/^s[ah][lr]$/.test(name) && name !== 'sar' && count >= width) open.push('cf');
    const free = pick(...open);
    // more places than the operand has.
    if (/d$/.test(name) && count > width) return { ...pick(...arithmetic), ...holder(operands[0], values), memory: whole };
    return free;
  }
  // the model keeps no flags for exceptions and none for the direction of rounding. what is above the stack is empty.
  // every place is empty afterwards, what was in it can only be seen with fxsave.
  if (name === 'fninit') return Object.fromEntries(Array.from({ length: 8 }, (_, at) => ['st' + at, whole]));
  if (/^f/.test(name)) return { swd: 0x82ffn, ...!/(?:p|pop)$/.test(name) || name === 'fnop' ? {} : { st7: whole, ...name.endsWith('compp') ? { st6: whole } : {} } };
  if (/^bs[fr]$/.test(name)) return pick('cf', 'of', 'sf', 'af', 'pf');
  if (/^bt[crs]?$/.test(name)) return pick('of', 'sf', 'af', 'pf');
  // newer processors write only the two bytes of the selector.
  if (name === 'push' && /^[c-gs]s$/.test(operands[0]?.value)) return { memory: (at) => at >= (answer.values.rsp ?? answer.values.esp) + 2n };
  if (/^aa[md]$/.test(name)) return pick('cf', 'of', 'af');
  if (/^aa[as]$/.test(name)) return pick('of', 'sf', 'zf', 'pf');
  if (/^da[as]$/.test(name)) return pick('of');
  return {};
}

// with 64 bits an amd processor cuts the target of a near branch behind 66 to 16 bits. it takes f3 loopne as loope, f2 loope as loopne and
// a pause with a prefix for r8 (f3 41 90) as xchg. an intel one ignores these prefixes, like the engine.
function onlyAmd(record, values, bytes) {
  if (values.amd !== 1n) return false;
  const name = nameOf(record).split(' ').pop(), prefixes = /^(?:26|2e|36|3e|4.|6[4-7]|f[023])*/.exec(bytes)[0].match(/../g) ?? [];
  return (name === 'pause' && /4[13579bdf]90$/.test(bytes)) || (values.rip !== undefined && prefixes.includes('66') && /^(?:j\w+|call|ret|loopn?e?)$/.test(name)) || (prefixes.includes('f3') && name === 'loopne') || (prefixes.includes('f2') && name === 'loope');
}

function undefinedOnPpc({ bits, big }, record, bytes) {
  const name = record.mnemonic;
  // the emulator has not every bit of msr, and changes me and le where the manual keeps them.
  const free = { msr: ~0xe932n };
  // the upper half, and what is compared of the whole register.
  if (bits === 64 && /^(?:divwu?|mulhwu?)\.?$/.test(name)) {
    const code = Buffer.from(bytes, 'hex');
    free['r' + ((big ? code.readUInt32BE() : code.readUInt32LE()) >>> 21 & 31)] = 0xffffffff00000000n;
    if (name.endsWith('.')) free.cr0 = 14n;
  }
  return free;
}

function undefinedOnMips({ bits }, { mnemonic, opex: { operands = [] } = {} }) {
  const free = { fcsr: ~0xfe800003n };
  // bovc zero, zero: the emulator writes ra as if it were beqzalc, the manual has no link there.
  if (mnemonic === 'bovc') free.ra = whole;
  // an odd address is code of mips16, the machine stops there.
  if (/^jal?r/.test(mnemonic)) free.pc = 1n;
  const [to] = operands;
  if (/\.[sw]$|^(?:lwc1|mtc1)$/.test(mnemonic)) for (const { type, value } of mnemonic === 'mtc1' ? operands.slice(1) : [to]) if (type === 'reg') free[value] = 0xffffffff00000000n;
  return free;
}

function holder({ type, value }, values) {
  if (type !== 'reg') return {};
  const letters = String(value).replace(/^[er]/, '').replace(/[bwdlh]$/, '').replace(/x$/, '');
  return Object.fromEntries(Object.keys(values).filter((name) => name.replace(/^[er]/, '').replace(/x$/, '') === letters).map((name) => [name, whole]));
}

const holds = ({ disasm }, name) => ({ sb: 'r9', sl: 'r10', fp: 'r11', ip: 'r12' }[/^\S+ (\w+)/.exec(disasm)[1]] ?? /^\S+ (\w+)/.exec(disasm)[1]) === name;

function undefinedAfter(target, record, values, bytes, answer) {
  if (target.arch === 'x86') return undefinedOnX86(record, values, bytes, answer);
  // the flags for exceptions of floating point numbers are not kept, instructions that read them have no model.
  if (target.arch === 'mips') return undefinedOnMips(target, record);
  if (target.arch === 'ppc') return undefinedOnPpc(target, record, bytes);
  // a program of a user reads nothing certain about the mode and the interrupts.
  if (target.arch === 'arm' && target.bits < 64) return { fpscr: 0xfffffffn, .../^mrs/.test(record.mnemonic) ? Object.fromEntries(Object.keys(values).filter((name) => /^(?:r\d+|sp|lr)$/.test(name) && holds(record, name)).map((name) => [name, 0x4003dfn])) : {} };
  // both are even, the simulator keeps the lowest bit. the overflow of a decimal sum is open.
  if (target.arch === 'msp430') return { pc: 1n, sp: 1n, ...(/^dad/.test(record.mnemonic) ? { sr: 0x100n } : {}) };
  return {};
}

function sizeOfAtomic(record) {
  const name = nameOf(record).split(' ').pop();
  const [, small] = /^(?:ldr|lda|str|stl)ex([bhd]?)$/.exec(name) ?? [];
  if (small !== undefined) return { b: 1, h: 2, d: 8 }[small] ?? 4;
  if (!/^(?:lda?x|stl?x|cas|swp|ld(?:add|clr|eor|set|[su](?:max|min)))/.test(name)) return 0;
  const one = name.endsWith('b') ? 1 : name.endsWith('h') ? 2 : /\bw\w+, \[/.test(record.disasm) ? 4 : 8;
  return /xp$|^casp/.test(name) ? 2 * one : one;
}

// the emulator reads floating point numbers from any address, the manual wants four bytes or what the instruction names.
function unaligned(record, values) {
  const { disasm, mnemonic } = record;
  // riscv: amoadd.w.aq a0, a1, (a2).
  const [, unit, holder] = /^(?:amo[a-z]+|lr|sc)\.([wd])\b.*\((\w+)\)/.exec(disasm) ?? [];
  if (holder) return ((values[holder] ?? 0n) & (unit === 'w' ? 3n : 7n)) !== 0n;
  const size = sizeOfAtomic(record);
  if (size) {
    const base = /\[(\w+)/.exec(disasm)[1], name = { sb: 'r9', sl: 'r10', ip: 'r12' }[base] ?? base;
    const value = values[name] ?? values[{ fp: 'x29', lr: 'x30' }[base]] ?? values[{ fp: 'r11' }[base]];
    return (value & BigInt(size - 1)) !== 0n;
  }
  // the address, not the part of a vector register: vld1.16 {d0[2]}, [r3:0x10]. vpop names no register, behind an it neither does vldmia.
  const [, base, bits] = /\[([a-z]\w*)(?::(\w+))?/.exec(disasm) ?? [, /^\S+ (\w+)/.exec(disasm)?.[1] ?? 'sp'];
  const name = { sb: 'r9', sl: 'r10', fp: 'r11', ip: 'r12' }[base] ?? base;
  return /^v/.test(mnemonic) && (values[name] & BigInt(Number(bits ?? 32) / 8 - 1)) !== 0n;
}

function placesOf(bytes, values) {
  const words = [...Buffer.from(bytes, 'hex').reduce((all, byte, at) => all.set(at >> 1, (all.get(at >> 1) ?? 0) | byte << 8 * (at & 1)), new Map()).values()];
  const [word] = words, size = word & 0x40 ? 1 : 2, places = [], numbers = [], moved = {};
  let next = 1;
  const pc = () => 0x1000 + 2 * next;
  const value = (register) => register === 0 ? pc() : Number(values[{ 1: 'sp', 2: 'sr' }[register] ?? `r${register}`]) + (moved[register] ?? 0);
  const indexed = (register) => { const from = register === 2 ? 0 : value(register); return from + words[next++]; };
  const memory = (place) => { places.push(place); numbers.push(byteAt(BigInt(place & 0xffff)) | byteAt(BigInt(place + 1 & 0xffff)) << 8); };
  const source = (mode, register) => {
    if (register === 3 || (register === 2 && mode > 1)) numbers.push(register === 3 ? [0, 1, 2, 0xffff][mode] : 4 << mode - 2);
    else if (!mode) numbers.push(value(register));
    else if (register === 0 && mode === 3) numbers.push(words[next++]);
    else memory(mode === 1 ? indexed(register) : value(register));
    if (mode === 3 && register > 0) moved[register] = register === 1 ? 2 : size;
  };
  source(word >> 4 & 3, word >= 0x4000 ? word >> 8 & 15 : word & 15);
  if (word >= 0x4000) { if (word & 0x80) memory(indexed(word & 15)); else numbers.push(word & 15 ? value(word & 15) : 0); }
  if (word >> 10 === 4 && (word >> 7 & 7) >= 4) places.push(value(1) - 2, value(1), value(1) + 2);
  return { size, places: places.map((place) => place & 0xffff), numbers: numbers.map((number) => number & (size === 1 ? 0xff : 0xffff)) };
}

// a decimal sum of something that has other digits is open.
const noDigits = (target, record, bytes, values) => target.arch === 'msp430' && /^dad/.test(record.mnemonic) && placesOf(bytes, values).numbers.some((number) => /[a-f]/.test(number.toString(16)));

// x86 reads ten bytes in two parts. where the second one lies behind an address of 16 bits is up to the processor.
function wraps(target, { opex, disasm }, values) {
  const place = target.arch === 'x86' && /\btbyte\b/.test(disasm) && opex.operands.find(({ type }) => type === 'mem');
  const names = place ? [place.base, place.index].filter(Boolean) : [];
  if (!names.length || !names.every((name) => /^(?:b[xp]|[sd]i)$/.test(name))) return false;
  return (names.reduce((sum, name) => sum + values['e' + name], BigInt(place.disp ?? 0)) & 0xffffn) > 0x10000n - 10n;
}

// the emulator of riscv begins with a reservation for a zero at address 0. thumb leaves open what a pair stored next to pc does, and bx pc behind an it
// when it does not lie on four bytes.
function leftOpen({ arch, bits, code }, { mnemonic, disasm }, values, { writes }) {
  const [, holder] = (arch === 'riscv' && /^sc\.[wd]\b.*\((\w+)\)/.exec(disasm)) || [];
  if (holder) return !values[holder] && writes.size > 0;
  return arch === 'arm' && bits === 16 && (/^strd\w* .*\[0x/.test(disasm) || (code % 4 !== 0 && /^bx/.test(mnemonic) && /\bpc$/.test(disasm)));
}

// the lowest addresses of the msp430 belong to its devices, the simulator keeps nothing there. the last word begins at its end.
const reachesDevices = (target, bytes, values) => target.arch === 'msp430' && placesOf(bytes, values).places.some((place) => place < 0x200 || place >= 0xfffe);
const reachesCode = (target, bytes, values) => target.arch === 'msp430' && placesOf(bytes, values).places.some((place) => place >= 0xffe && place < 0x1100);

// a division by zero, or one whose result is too large, has no result for the maker of mips and ppc: the machine is right when it stops.
function divides(record, values) {
  const [, wide, unsigned] = /^(?:(d(?:div|mod)|divd)|div|mod)w?(u?)\.?$/.exec(nameOf(record)) ?? [];
  if (unsigned === undefined) return false;
  const [above, below] = record.disasm.replace(/^\S+\s*/, '').split(/,\s*/).slice(-2)
    .map((register) => (unsigned ? BigInt.asUintN : BigInt.asIntN)(wide ? 64 : 32, /^(?:zero|0)$/.test(register) ? 0n : values[register]));
  return !below || (!unsigned && below === -1n && BigInt.asIntN(wide ? 64 : 32, -above) === above && above < 0n);
}

function mayStop(target, record, values, model, bytes) {
  if (/"unaligned"/.test(model)) {
    const { size, places } = target.arch === 'msp430' ? placesOf(bytes, values) : {};
    if (size ? size === 2 && places.some((place) => place & 1) : unaligned(record, values)) return true;
  }
  return /"undefined"/.test(model) && divides(record, values);
}

module.exports = { undefinedAfter, mayStop, reachesDevices, reachesCode, noDigits, onlyAmd, wraps, leftOpen };
