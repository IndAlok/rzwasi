// programs.cjs <file> [target…] : runs short programs on the other side and writes the registers and the memory that they change into the file.
// the file has for each target { code, steps, registers }. rzweb compares them with evaluate_instructions, its copy is mcp/test/evaluated-programs.json.
const { spawnSync } = require('node:child_process');
const { readFileSync, writeFileSync } = require('node:fs');
const { join } = require('node:path');
const { targets } = require('./targets.cjs');

const [path, ...wanted] = process.argv.slice(2);
const programs = JSON.parse(readFileSync(path, 'utf8'));
for (const [name, program] of Object.entries(programs)) {
  if (wanted.length && !wanted.includes(name)) continue;
  const [command, ...args] = name.startsWith('x86-') ? [process.env.REFERENCE] : ['python3', join(__dirname, 'reference.py'), name];
  const ask = (rows) => {
    const { status, stdout, stderr } = spawnSync(command, args, { input: rows, encoding: 'utf8' });
    if (status !== 0) throw Error(`${name}: ${stderr}`);
    return stdout.trimEnd().split('\n');
  };
  const names = ask('')[0].split(' ').filter((word) => !word.includes('='));
  const before = Object.fromEntries(names.map((key) => [key, BigInt(program.registers[key] ?? 0)]));
  for (const key of ['rip', 'eip', 'pc']) if (key in before) before[key] = BigInt(targets[name].code);
  targets[name].derive?.(before, { mnemonic: '' }, program.code);
  const [state, writes] = ask(`1 ${program.code} ${program.steps}\n${names.map((key) => before[key].toString(16)).join(' ')}\n`)[1].split('|');
  const [status, ...values] = state.trim().split(' ');
  if (status !== 'ok') throw Error(`${name} ends with ${status}`);
  program.after = Object.fromEntries(names.map((key, at) => [key, '0x' + values[at]]).filter(([key, value]) => BigInt(value) !== before[key] && !targets[name].apart?.includes(key)));
  program.writes = Object.fromEntries(writes.trim().split(' ').filter(Boolean).map((row) => row.split(':')).map(([at, byte]) => ['0x' + at, byte]));
}
writeFileSync(path, JSON.stringify(programs, null, 1) + '\n');
