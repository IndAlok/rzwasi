// the kinds of code that are compared. a window is memory that the instructions may use.
// without a base register.
const zero = [0n, 0x8000];
const low = [0x20000n, 0x20000];
const high = [0x120000000n, 0x20000];
const short = [0n, 0x10000];
const words = { width: 4, code: 0x10000, windows: [zero, low] };
const wide = { ...words, windows: [zero, low, high] };
const range = (count, name) => Array.from({ length: count }, (_, at) => name(at));

// ppc keeps one register under several names.
const ppcNames = (values) => {
  for (let at = 0; at < 32; at++) {
    values['vs' + at] = (values['f' + at] ?? 0n) << 64n;
    values['vs' + (at + 32)] = values['v' + at] ?? 0n;
  }
  values.cr = range(8, (at) => values['cr' + at]).reduce((all, part) => all << 4n | part, 0n);
  values.xer = values.so << 31n | values.ov << 30n | values.ca << 29n;
};

// memory behind the instruction, for loads that are relative to it. no register is aimed at it.
const near = [0x10200n, 0x600];

// a state of the processor in which it can go on, with some free bits.
const ppcState = (fixed) => (values) => { ppcNames(values); values.msr = values.msr & 0x9002n | fixed; };

// condition codes and rounding of the floating point unit of mips: no exceptions, they would be raised at once.
const mipsNames = (values) => { values.fcsr &= 0xfe800003n; };
// release 6 has no condition codes here, two bits are fixed.
const mipsNames6 = (values) => { values.fcsr = values.fcsr & 3n | 0xc0000n; };

// the manual gives these no result when a 64-bit register does not hold a word with its sign.
const words64 = /^(?:addi?u?|subu?|negu?|mulu?|multu?|m(?:add|sub)u?|divu?|modu?|muhu?|srav?|srlv?|rotrv?|cl[oz]|ext|ins|se[bh]|wsbh)$/;
const mipsWords = (derive) => (values, record, bytes) => {
  derive(values);
  const alias = record.mnemonic === 'move' && /^(?:.{6}21|21)/.test(bytes);
  if (alias || words64.test(record.mnemonic)) for (const key of Object.keys(values)) if (/^(?:[ahkstv]\d|at|gp|sp|fp|ra|s8|t8|t9|hi|lo)$/.test(key)) values[key] = BigInt.asUintN(64, BigInt.asIntN(32, values[key]));
};

// every exception of the floating point unit is masked and none is there yet, the results have all 64 bits.
// a program of the processor runs with interrupts and stops after each instruction, which is what it stores of its flags.
const x86Names = (values, { disasm } = {}) => {
  if (/\bpushf/.test(disasm)) Object.assign(values, { tf: 1n, if: 1n });
  if (values.swd === undefined) return;
  values.cwd = values.cwd & 0xc00n | 0x37fn; values.swd &= 0x7f00n;
};
// tags and places of the last instruction are not kept.
const apart = ['ftw', 'frip', 'frdp', 'fop'];

// nearest rounding, denormals and nans as they are: the only setting that is calculated.
const armFlags = (values) => { values.fpscr &= 0xf0000000n; };

// rounding modes that exist, the others trap.
const riscvRounding = (values) => { values.fcsr &= (values.fcsr >> 5n & 7n) > 4n ? 0x1fn : 0xffn; };
const riscv = { arch: 'riscv', code: 0x10000, floats: /^f[ast]\d+$/, derive: riscvRounding };

// a processor that is switched on. a decimal sum gets digits, what the others give is open.
const msp430On = (values, record, bytes) => {
  if (/^dad/.test(record.mnemonic)) {
    const word = Buffer.from(bytes, 'hex').readUInt16LE();
    for (const [used, at] of [[!(word & 0x30), word >> 8 & 15], [!(word & 0x80), word & 15]]) {
      const name = at === 1 ? 'sp' : at === 2 ? 'sr' : `r${at}`;
      if (used && name in values) values[name] = BigInt('0x' + values[name].toString(16).replace(/[a-f]/g, (digit) => parseInt(digit, 16) - 6));
    }
  }
  values.sr &= ~0x10n; values.sp &= ~1n;
};

const byteAt = (at) => {
  const mixed = Math.imul(Number(at & 0xffffffffn), 0x9e3779b1) >>> 0;
  return (mixed >>> 13 ^ mixed >>> 24) & 255;
};
const byteAt64 = (at) => (at >> 6n & 3n) === 2n && (at & 7n) > 4n ? 0 : byteAt(at);

const targets = {
  'x86-64': { arch: 'x86', bits: 64, derive: x86Names, apart, code: 0x10000, windows: [low, high], byteAt: byteAt64, reference: 'processor' },
  'x86-32': { arch: 'x86', bits: 32, derive: x86Names, apart, code: 0x10000, windows: [low, short], reference: 'processor' },
  arm: { ...words, near, arch: 'arm', bits: 32, derive: armFlags },
  thumb: { near, arch: 'arm', bits: 16, derive: armFlags, code: 0x10000, windows: [zero, low] },
  'thumb-it': { near, arch: 'arm', bits: 16, derive: armFlags, code: 0x10002, before: '08bf', windows: [zero, low] },
  aarch64: { ...wide, near, arch: 'arm', bits: 64 },
  'mips-32-be': { ...words, arch: 'mips', derive: mipsNames, bits: 32, big: true, cpu: 'mips32r2' },
  'mips-32-le': { ...words, arch: 'mips', derive: mipsNames, bits: 32, cpu: 'mips32r2' },
  'mips-32r6-be': { ...words, arch: 'mips', derive: mipsNames6, bits: 32, big: true, cpu: 'mips32r6' },
  'mips-64-be': { ...wide, arch: 'mips', derive: mipsWords(mipsNames), bits: 64, big: true, cpu: 'mips64r2' },
  'mips-64-le': { ...wide, arch: 'mips', derive: mipsWords(mipsNames), bits: 64, cpu: 'mips64r2' },
  'mips-64r6-be': { ...wide, arch: 'mips', derive: mipsWords(mipsNames6), bits: 64, big: true, cpu: 'mips64r6' },
  'ppc-32-be': { ...words, arch: 'ppc', bits: 32, big: true, derive: ppcState(0x2000n) },
  'ppc-64-be': { ...wide, arch: 'ppc', bits: 64, big: true, derive: ppcState(0x8000000000002000n) },
  'ppc-64-le': { ...wide, arch: 'ppc', bits: 64, derive: ppcState(0x8000000000002001n) },
  'riscv-32': { ...riscv, bits: 32, cpu: 'sifive-e76', windows: [zero, low] },
  'riscv-64': { ...riscv, bits: 64, cpu: 'sifive-u74', windows: [zero, low, high] },
  msp430: { arch: 'msp430', bits: 16, derive: msp430On, code: 0x1000, windows: [[0n, 0x1000], [0x1100n, 0xef00]] },
  6502: { arch: '6502', bits: 8, code: 0x1000, windows: [[0n, 0x1000], [0x2000n, 0xc000]] },
};

module.exports = { targets, byteAt };
