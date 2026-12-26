// same.cjs: proves that two engine packages answer alike, byte for byte.
//
//   node same.cjs <old package> <new package> [group|job ...]
//
// groups (see plan.cjs): fixtures raw random real windows catalog targets bash big. without one it runs all of them.
// a word that is no group picks the jobs whose name contains it: `bash.elf-lists`, `libz`, `reopened`.
//
//   JOBS=2      engines at the same time (default 1)
//   AGAIN=1     run the new package once more, even if its answers are stored
//   SHIFT=n     start the heap of the new package n bytes later. an answer that changes depends on addresses
//   DIRTY=n     fill the free memory of the new package with the byte n first. an answer that changes reads memory nobody wrote
//   SHOW=n      differences shown for each job (default 6)
//   FULL=1      print the processor time of each command as well
//
// start it with nice -n 10. every job is one process of about a minute. its answers are stored in C/perf/same/<package digest>/, so the
// old package runs once, and an interrupted run goes on where it stopped. the exit code is 1 if anything differs.
const { spawn } = require('node:child_process');
const { createHash } = require('node:crypto');
const fs = require('node:fs');
const { join, resolve } = require('node:path');
const { deserialize } = require('node:v8');
const { zstdDecompressSync } = require('node:zlib');
const plan = require('./plan.cjs');
const exceptions = require('./exceptions.cjs');

const [oldPackage, newPackage, ...wanted] = process.argv.slice(2);
if (!newPackage) { console.error(fs.readFileSync(__filename, 'utf8').split('\nconst ')[0].replace(/^\/\/ ?/gm, '')); process.exit(2); }
const store = (process.env.SAMPLES + '/perf/same');
const { JOBS = 1, SHOW = 6, SHIFT = '', DIRTY = '', AGAIN, FULL } = process.env;
const digest = (...parts) => parts.reduce((hash, part) => hash.update(part), createHash('sha256')).digest('hex').slice(0, 12);
const contents = new Map();
const fileDigest = (path) => contents.get(path) ?? contents.set(path, digest(fs.readFileSync(path))).get(path);
const packageDigest = (path) => digest(...fs.readdirSync(path).filter((name) => /^rizin\./.test(name)).sort().map((name) => fs.readFileSync(join(path, name))));

const groups = wanted.filter((word) => word in plan), parts = wanted.filter((word) => !(word in plan));
const every = Object.keys(plan).flatMap((group) => plan[group]().map((job) => ({ group, job })));
const jobs = every.filter(({ group, job: [name] }) => !wanted.length || groups.includes(group) || parts.some((part) => name.includes(part))).map(({ job }) => job);
if (!jobs.length) { console.error('no job is called ' + parts.join(' or ')); process.exit(2); }

function start(directory, folder, [name, steps, program = 'job.cjs'], fresh, shift, dirty) {
  const files = steps.filter(([step]) => step === 'open' || step === 'reopen').map(([, [path]]) => path);
  const target = join(folder, `${name}-${digest(JSON.stringify(steps), fileDigest(join(__dirname, program)), ...files.map(fileDigest))}${shift ? '-shift' + shift : ''}${dirty ? '-dirty' + dirty : ''}.zst`);
  if (fs.existsSync(target) && !fresh) return Promise.resolve(target);
  fs.mkdirSync(folder, { recursive: true });
  const list = `${target}.json`;
  fs.writeFileSync(list, JSON.stringify({ steps }));
  return new Promise((done) => {
    const child = spawn(process.execPath, ['--stack-size=2000', join(__dirname, program), directory, list, target], { env: { ...process.env, SHIFT: shift, DIRTY: dirty }, stdio: ['ignore', 'ignore', 'pipe'] });
    let text = '';
    child.stderr.on('data', (chunk) => { text = (text + chunk).slice(-4000); });
    child.on('exit', (code, signal) => { fs.rmSync(list, { force: true }); done(code === 0 ? target : { failed: `${signal ?? code}: ${text.trim().split('\n').slice(0, 6).join('\n  ')}` }); });
  });
}

const load = (path) => deserialize(zstdDecompressSync(fs.readFileSync(path)));
const excerpt = (bytes, at) => JSON.stringify(bytes.subarray(Math.max(0, at - 60), at + 60).toString());

const ended = 'ends the engine';
function difference(before, after) {
  const known = exceptions.filter(({ file, stage = /^/, command }) => file.test(before.file) && stage.test(before.stage) && command.test(before.name));
  if (known.some(({ ends }) => ends) && (before.status === ended) !== (after.status === ended)) { total.left += 1; return undefined; }
  const same = (left, right) => left === right || known.reduce((text, { normal }) => normal(text), left) === known.reduce((text, { normal }) => normal(text), right);
  for (const key of ['status', 'error', 'log']) if (!same(String(before[key]), String(after[key]))) return `${key}: ${JSON.stringify(before[key]).slice(0, 300)} -> ${JSON.stringify(after[key]).slice(0, 300)}`;
  const [left, right] = [before.out, after.out];
  if (left.equals(right) || (known.length && same(left.toString(), right.toString()))) return undefined;
  let at = 0;
  while (at < left.length && left[at] === right[at]) at += 1;
  return `byte ${at} of ${left.length} -> ${right.length}\n      - ${excerpt(left, at)}\n      + ${excerpt(right, at)}`;
}

const spent = new Map(), total = { answers: 0, bytes: 0, different: 0, before: 0, after: 0, left: 0 };
function compare(name, first, second) {
  const failed = first.failed ?? second.failed;
  if (failed) { total.different += 1; console.log(`${name}: ${first.failed ? 'the old' : 'the new'} package stopped, ${failed}`); return; }
  const [before, after] = [first, second].map(load);
  const found = [];
  if (before.rows.length !== after.rows.length) found.push(`${before.rows.length} answers -> ${after.rows.length}`);
  const cpu = [0, 0];
  let bytes = 0;
  before.rows.slice(0, after.rows.length).forEach((row, i) => {
    const other = after.rows[i], label = `${row.file}, ${row.stage}, ${row.name}`;
    const text = row.name !== other.name ? `${row.name} -> ${other.name}` : difference(row, other);
    if (text) found.push(`${label}: ${text}`);
    bytes += row.out.length;
    cpu[0] += row.cpu; cpu[1] += other.cpu;
    const key = row.name.replace(/ @ (\d+|0x[0-9a-f]+)$/, '');
    const sum = spent.get(key) ?? [0, 0];
    spent.set(key, [sum[0] + row.cpu, sum[1] + other.cpu]);
  });
  total.answers += before.rows.length; total.bytes += bytes; total.different += found.length; total.before += cpu[0]; total.after += cpu[1];
  console.log(`${name}: ${found.length ? found.length + ' DIFFERENT of ' : 'equal '}${before.rows.length} answers, ${(bytes / 1e6).toFixed(1)} MB, cpu ${cpu.map((ms) => (ms / 1000).toFixed(1)).join(' -> ')} s, heap ${Math.round(before.heap / 2 ** 20)} -> ${Math.round(after.heap / 2 ** 20)} MiB`);
  for (const text of found.slice(0, SHOW)) console.log('    ' + text);
}

(async () => {
  const [oldFolder, newFolder] = [oldPackage, newPackage].map((path) => join(store, packageDigest(resolve(path))));
  const queue = [...jobs];
  await Promise.all(Array.from({ length: Number(JOBS) }, async () => {
    for (let job; (job = queue.shift());) {
      const first = await start(resolve(oldPackage), oldFolder, job, false, '', '');
      compare(job[0], first, await start(resolve(newPackage), newFolder, job, Boolean(AGAIN), SHIFT, DIRTY));
    }
  }));
  const rows = [...spent].sort((a, b) => b[1][0] - a[1][0]).slice(0, FULL ? Infinity : 25);
  console.log('processor time in seconds, one run each: ' + rows.map(([name, [before, after]]) => `${name} ${(before / 1000).toFixed(2)} -> ${(after / 1000).toFixed(2)}`).join(', '));
  console.log(`${total.different ? total.different + ' DIFFERENT' : 'all equal'}: ${jobs.length} jobs, ${total.answers} answers, ${(total.bytes / 1e6).toFixed(0)} MB, cpu ${(total.before / 1000).toFixed(0)} -> ${(total.after / 1000).toFixed(0)} s${total.left ? `, ${total.left} not compared, one of the engines ended` : ''}`);
  process.exit(total.different ? 1 : 0);
})();
