// pieces.cjs <file> <out> : cpu milliseconds of the scan by piece of 256 KB, old and new in turn, the worst pieces and a profile of the whole go to <out>
const { execFileSync } = require('node:child_process'), fs = require('node:fs'), path = require('node:path');
const [file, out] = process.argv.slice(2), data = fs.readFileSync(fs.realpathSync(file)), size = 1 << 18, base = path.basename(file);
const run = (name, at, rounds, ...node) => 1000 * execFileSync(process.execPath, [...node, path.join(__dirname, name + '.js'), '-t', String(rounds), at]).toString().trim().split(' ')[0];
const best = (at, rounds, times) => { const found = { old: [], new: [] }; for (let i = 0; i < times; i++) for (const name of i % 2 ? ['new', 'old'] : ['old', 'new']) found[name].push(run(name, at, rounds)); return [Math.min(...found.old), Math.min(...found.new)]; };
fs.mkdirSync(out, { recursive: true });
fs.writeFileSync('piece-all', data);
console.log(base, data.length, 'whole old new', best('piece-all', 6, 6).map((x) => x.toFixed(1)).join(' '));
const rows = [];
for (let at = 0; at < data.length; at += size) { fs.writeFileSync('piece', data.subarray(at, at + size)); const [a, b] = best('piece', 40, 4); rows.push([at, a, b]); }
console.log('sum', rows.reduce((s, r) => s + r[1], 0).toFixed(1), rows.reduce((s, r) => s + r[2], 0).toFixed(1));
for (const [at, a, b] of rows) console.log(at.toString(16), a.toFixed(2), b.toFixed(2), (b - a).toFixed(2));
for (const [at] of rows.sort((x, y) => (y[2] - y[1]) - (x[2] - x[1])).slice(0, 5)) fs.writeFileSync(path.join(out, base + '-' + at.toString(16)), data.subarray(at, at + size));
for (const name of ['old', 'new']) run(name, 'piece-all', 12, '--cpu-prof', '--cpu-prof-interval', '200', '--cpu-prof-name', path.relative('.', path.join(out, name + '-' + base + '.cpuprofile')));
