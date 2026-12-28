// the registers of each processor and where a call puts its arguments. start(types, values) gives what run() of run-text.mjs needs.
const BASE = 0x7fff0000n;
const x86 = bits => ({
  bits, big: false, stack: { base: BASE },
  register(name) {
    const m = /^(?:(r)(\d+)([dwb]?)|([re]?)([abcd])x|([abcd])([lh])|([re]?)([sd]i|[sb]p)(l?))$/.exec(name); if (!m) return null;
    const size = m[1] ? { '': 64, d: 32, w: 16, b: 8 }[m[3]] : m[7] || m[10] ? 8 : { r: 64, e: 32, '': 16 }[m[4] ?? m[8]];
    return { base: m[1] ? `r${m[2]}` : m[5] ?? m[6] ?? m[9], shift: m[7] === 'h' ? 8 : 0, bits: size, clears: size === 32 };
  },
});
const byRegisters = (machine, list) => ({ ...machine, start(types, values) {
  const registers = new Map(), names = new Map();
  values.forEach((v, i) => { registers.set(list[i], v); names.set(`arg${i + 1}`, { v: BigInt.asIntN(machine.bits, v), bits: machine.bits, signed: true }); });
  return { registers, names, memory: new Map() };
} });
// registers of one size, named by an expression. zero: the name that is always 0. halves: the names of the lower half, like w0 of x0.
const plain = (bits, big, names, { zero, half, sp = 'sp', signs } = {}) => ({
  bits, big, signs, stack: { base: BASE }, sp,
  register(name) {
    const of = half?.exec(name), whole = of ? `x${of[1]}` : name;
    if (name === zero || name === 'wzr') return { base: 'zero', shift: 0, bits: of || name === 'wzr' ? 32 : bits, fixed: true };
    return names.test(whole) ? { base: whole, shift: 0, bits: of ? 32 : bits, clears: !!of } : null;
  },
});
// arguments in registers of `size` bits: a wide one takes several, `even` starts it at an even one. small ones that find no register lie on the stack from `rest`.
const byWords = (machine, list, { even, rest = 0n, also } = {}) => ({ ...machine, start(types, values) {
  const registers = new Map([['zero', 0n], [machine.sp, BASE - (machine.bias ?? 0n)]]), names = new Map(), memory = new Map(), bytes = machine.bits / 8; let n = 0;
  values.forEach((v, i) => {
    const bits = +/\d+/.exec(types[i])[0], count = Math.max(1, bits / machine.bits), low = BigInt(machine.bits);
    if (machine.signs && bits < machine.bits) v = BigInt.asUintN(machine.bits, BigInt.asIntN(bits, v));
    if (even && count > 1 && n % 2) n++;
    for (let part = 0; part < count; part++, n++) {
      const word = BigInt.asUintN(machine.bits, v >> low * BigInt(machine.big ? count - 1 - part : part));
      if (n < list.length) { for (const r of [list[n], also?.[n]]) if (r) registers.set(r, word); names.set(`arg${n + 1}`, { v: BigInt.asIntN(machine.bits, word), bits: machine.bits, signed: true }); }
      else for (let b = 0; b < bytes; b++) memory.set(BASE + rest + BigInt((n - (even === 'home' ? 0 : list.length)) * bytes + (machine.big ? bytes - 1 - b : b)), word >> BigInt(8 * b) & 255n);
    }
  });
  return { registers, names, memory };
} });
// 8 bit registers: the arguments end at r25 and go down in pairs. the text does not say what it returns, so the registers are looked at.
const avr = { ...plain(16, false, /^$/), unsigned: true, stack: { base: 0x800n },
  register: name => /^r([12]?\d|3[01])$/.test(name) ? { base: name, shift: 0, bits: 8 } : null,
  start(types, values) {
    const registers = new Map([['r1', 0n]]); let at = 26;
    values.forEach((v, i) => { const bytes = +/\d+/.exec(types[i])[0] / 8; at -= bytes + bytes % 2; for (let b = 0; b < bytes; b++) registers.set(`r${at + b}`, v >> BigInt(8 * b) & 255n); });
    return { registers, names: new Map([['SPL', 0xffn], ['SPH', 8n], ['SREG', 0n]].map(([name, v]) => [name, { v, bits: 8, signed: false }])), memory: new Map() };
  },
  result: (whole, bits) => { const bytes = Math.max(2, bits / 8); let v = 0n; for (let b = 0; b < bytes; b++) v |= (whole(`r${26 - bytes + b}`) & 255n) << BigInt(8 * b); return v; },
};
const byStack = machine => ({ ...machine, start(types, values) {
  const registers = new Map(machine.sp === 'a7' ? [['a7', BASE]] : []), memory = new Map(); let at = BASE + 4n;
  values.forEach((v, i) => { const bytes = /64/.test(types[i]) ? 8 : 4; for (let b = 0; b < bytes; b++) memory.set(at + BigInt(machine.big ? bytes - 1 - b : b), v >> BigInt(8 * b) & 255n); at += BigInt(bytes); });
  return { registers, names: new Map(), memory };
} });
const numbered = (letter, from, count) => Array.from({ length: count }, (_, i) => `${letter}${from + i}`);
const arm = byWords(plain(32, false, /^(r\d+|s[bl]|fp|ip|sp|lr)$/), numbered('r', 0, 4), { even: true });
const arm64 = byWords(plain(64, false, /^(x\d+|sp|fp|lr)$/, { zero: 'xzr', half: /^w(\d+)$/ }), numbered('x', 0, 8));
const MIPS = /^([akstv]\d|at|gp|sp|fp|ra|s8|hi|lo|t8|t9)$/, SPARC = /^([goli][0-7]|sp|fp)$/, RISCV = /^([ast]\d+|ra|sp|gp|tp)$/, PPC = /^(r\d+|lr|ctr)$/;
const mips = big => byWords(plain(32, big, MIPS, { zero: 'zero' }), numbered('a', 0, 4), { even: 'home' });
const mips64 = byWords(plain(64, true, MIPS, { zero: 'zero', signs: true }), numbered('a', 0, 8));
const ppc = byWords(plain(32, true, PPC, { sp: 'r1' }), numbered('r', 3, 8), { rest: 8n });
const ppc64 = byWords(plain(64, false, PPC, { sp: 'r1' }), numbered('r', 3, 8));
const riscv = bits => byWords(plain(bits, false, RISCV, { zero: 'zero', signs: bits === 64 }), numbered('a', 0, 8));
// sp of the caller is fp of a function with its own window, 2047 below the stack with 64 bits.
const sparc = bits => { const machine = byWords({ ...plain(bits, true, SPARC, { zero: 'g0', sp: 'fp' }), bias: bits === 64 ? 2047n : 0n }, numbered('o', 0, 6), { also: numbered('i', 0, 6), rest: 92n });
  return { ...machine, start: (...a) => { const s = machine.start(...a); s.registers.set('sp', s.registers.get('fp')); return s; } }; };
// registers of 64 bits in a program of 32 bits (v8plus): what stands above an argument is nothing to build on, its sign here.
const sparc_wide = { ...sparc(64), start(types, values) { const at = sparc(32).start(types, values); for (const [name, v] of at.registers) if (name !== 'zero' && name !== 'fp') at.registers.set(name, BigInt.asUintN(64, BigInt.asIntN(32, v))); return at; } };
// arguments are names, the memory starts at 0 and the stack goes down from global_0.
const wasm = { bits: 64, big: false, register: () => null, stack: { base: BASE }, start(types, values) {
  const names = new Map([['_memory', { v: 0n, bits: 64, signed: false }], ['global_0', { v: 0x10000n, bits: 32, signed: true }]]);
  values.forEach((v, i) => { const bits = /64/.test(types[i]) ? 64 : 32; names.set(`arg_${i}`, { v: BigInt.asIntN(bits, v), bits, signed: true }); });
  return { registers: new Map(), names, memory: new Map() };
} };
const machines = { wasm, 'wasm-O0': wasm,
  x86_64: byRegisters(x86(64), ['di', 'si', 'd']),
  x86_64_pic: byRegisters(x86(64), ['di', 'si', 'd']),
  x86_32: byStack(x86(32)),
  arm, thumb: arm, arm64, mips: mips(true), mipsel: mips(false), mips64, ppc, ppc_isel: ppc, ppc64, riscv64: riscv(64), riscv_cond: riscv(64), riscv32: riscv(32), sparc: sparc(32), sparc_wide, sparc64: sparc(64), avr,
  sh: byWords(plain(32, false, /^(r\d+|mach|macl|pr)$/, { sp: 'r15' }), numbered('r', 4, 4)),
  m68k: byStack(plain(32, true, /^[ad]\d$/, { sp: 'a7' })),
};
module.exports = machines;
