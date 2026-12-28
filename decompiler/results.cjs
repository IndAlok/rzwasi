// wrong(key, text, function) runs what a decompiler wrote for a function of functions.json and says what is wrong with it.
const { compile, run } = require('./run-text.cjs');
const machines = require('./machines.cjs');
const { functions, code } = require('./functions.json');

const fill = (memory, at, x, big) => {
  for (let i = 0; i < 32; i++) {
    x = Math.imul(x, 1103515245) + 12345 >>> 0;
    const word = x >>> 24 & 1 ? x >>> 8 & 255 : x >>> 4;
    for (let b = 0; b < 4; b++) memory.set(BigInt(at + 4 * i + b), BigInt(word >>> 8 * (big ? 3 - b : b) & 255));
  }
};

const passed = (type, value, least) => {
  const [, sign, bits] = /([iu])(\d+)/.exec(type);
  return BigInt.asUintN(Math.max(least, +bits), sign === 'i' ? BigInt.asIntN(+bits, BigInt(value)) : BigInt.asUintN(+bits, BigInt(value)));
};

function start(machine, types, input) {
  const size = `u${machine.bits}`, is = types.map((type) => /^[iu]\d/.test(type));
  const state = machine.start(types.map((type, i) => is[i] ? type : size), input.map((value, i) => is[i] ? passed(types[i], value, machine.bits) : BigInt(0x400 + 0x100 * i)));
  input.forEach((value, i) => is[i] || fill(state.memory, 0x400 + 0x100 * i, Number(BigInt.asUintN(32, BigInt(value))), machine.big && types[i] === 'words'));
  return state;
}

function wrong(key, name, text) {
  const machine = machines[key], { returns, args, cases } = functions[name];
  const program = compile(text), width = +returns.slice(1) === 64 ? 64 : 32;
  // what does not fit into a register comes back in two, the text names the first.
  const bits = machine.result ? width : Math.min(width, machine.bits, Math.max(32, +(/\d+/.exec(program.header.returns) ?? [64])[0]));
  for (const row of cases) {
    const input = row.slice(0, -1), answer = row.at(-1);
    const { result, notices, endless } = run(program, machine, { returns: +returns.slice(1), ...start(machine, args, input) });
    if (endless) return `${input} does not end`;
    if (result === undefined) return `${input} gives nothing: ${notices}`;
    if (BigInt.asUintN(bits, result) !== BigInt.asUintN(bits, BigInt(answer) >> BigInt(machine.big ? width - bits : 0))) return `${input} gives ${result}, not ${answer}`;
  }
}

module.exports = { code, start, wrong };
