// report.cjs <folder> : the counts of a comparison as a table, and the smallest case of every form that is wrong. fails when there is one.
const { readdirSync, readFileSync } = require('node:fs');
const { join } = require('node:path');

const folder = process.argv[2];
const parts = readdirSync(folder).filter((name) => /-\d+\.json$/.test(name)).map((name) => JSON.parse(readFileSync(join(folder, name), 'utf8')));
const keys = ['forms', 'right', 'stops', 'unproven', 'wrong', 'faults', 'again', 'cases'];
const rows = new Map();
for (const { summary } of parts) {
  const row = rows.get(summary.target) ?? rows.set(summary.target, Object.fromEntries(keys.map((key) => [key, 0]))).get(summary.target);
  for (const key of keys) row[key] += summary[key];
}
console.log(`| target | ${keys.join(' | ')} |\n| --- |${' --- |'.repeat(keys.length)}`);
for (const [target, row] of rows) console.log(`| ${target} | ${keys.map((key) => row[key]).join(' | ')} |`);
const wrong = parts.flatMap(({ summary, results }) => results.filter((row) => row.wrong || row.fault).map((row) => ({ target: summary.target, ...row })));
if (wrong.length) console.log('\n```');
for (const { target, name, fault, example } of wrong) {
  console.log(`${target} ${name}: ${example ? `${example.bytes} (${example.disasm}) ${JSON.stringify(example.before)} ${JSON.stringify(example.differs)}` : fault}`);
}
if (wrong.length) console.log('```');
process.exit(parts.length && !wrong.length ? 0 : 1);
