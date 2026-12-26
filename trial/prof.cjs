// self time by function over several profiles of the start.
const { execFileSync } = require('node:child_process'); const fs = require('node:fs'), path = require('node:path');
const [runs, ...folders] = process.argv.slice(2); const all = [];
for (const folder of folders) {
  const sum = new Map(); 
  for (let k = 0; k < runs; k++) {
    const dir = fs.mkdtempSync(path.join(__dirname, 'prof-'));
    execFileSync(process.execPath, ['--cpu-prof', '--cpu-prof-interval', '200', `--cpu-prof-dir=${dir}`, path.join(__dirname, 'parts.cjs'), 'one', folder], { stdio: 'ignore' });
    const p = JSON.parse(fs.readFileSync(path.join(dir, fs.readdirSync(dir)[0]))); fs.rmSync(dir, { recursive: true });
    const by = new Map(p.nodes.map((n) => [n.id, n]));
    p.samples.forEach((id, i) => { const { functionName: f, url } = by.get(id).callFrame; const name = f || `(anonymous) ${url.slice(-20)}`; sum.set(name, (sum.get(name) || 0) + p.timeDeltas[i] / 1000 / runs); });
  }
  all.push(sum);
}
const names = new Set(all.flatMap((m) => [...m.keys()]));
console.log('total', all.map((m) => [...m.values()].reduce((a, b) => a + b, 0).toFixed(1)).join(' '));
console.log([...names].map((n) => [n, ...all.map((m) => m.get(n) || 0)]).sort((a, b) => Math.abs(b[2] - b[1]) - Math.abs(a[2] - a[1])).slice(0, 45).map(([n, a, b]) => `${(b - a).toFixed(2).padStart(7)} ${a.toFixed(2).padStart(7)} ${b.toFixed(2).padStart(7)} ${n}`).join('\n'));
