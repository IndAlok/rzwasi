// time.cjs <package> <file> <times> [function...] : milliseconds, memory and the longest silence between two questions whether to stop, for pdg of each function.
const { resolve } = require('node:path'), { readFileSync } = require('node:fs');
const [dir, file, times, ...names] = process.argv.slice(2);
const mod = require(resolve(dir, 'rizin.js'));
const call = (name, result, ...args) => mod.ccall('rzweb_' + name, result, args.map((arg) => typeof arg), args);
const now = () => performance.now();
(async () => {
  if (!mod.calledRun) await new Promise((done) => { mod.onRuntimeInitialized = done; });
  mod.FS.writeFile('/x', readFileSync(file));
  const id = mod._rzweb_create_session();
  if (!call('open_file', 'number', id, '/x', 0, 0)) throw Error(call('get_last_error', 'string', id));
  const run = (line) => { const at = call('cmd_checked', 'number', id, line, 1 << 26) >>> 0; return Buffer.from(mod.HEAPU8.slice(at, at + mod._rzweb_get_output_size(id))).toString(); };
  if (process.env.SET) run(process.env.SET); let from = now(); run('aa'); const rows = [['aa', '', Math.round(now() - from), Math.round(mod.HEAPU8.length / 1e6)]];
  const all = JSON.parse(run('aflj')).sort((a, b) => a.nbbs - b.nbbs);
  const some = names.length ? all.filter((f) => names.some((n) => f.name.includes(n))) : [10, 30, 100, 300, 1000, 3000].map((n) => all.reduce((a, b) => (Math.abs(b.nbbs - n) < Math.abs(a.nbbs - n) ? b : a)));
  for (const f of new Set(some)) {
    let best = Infinity, first, silence = 0, text = '', last;
    for (let i = 0; i < times; i++) {
      last = from = now();
      mod.breakRequested = () => { const at = now(); silence = Math.max(silence, at - last); last = at; return 0; };
      text = run('pdg @ ' + f.offset); const end = now();
      silence = Math.max(silence, end - last); first ??= end - from; best = Math.min(best, end - from);
      if (end - from > 60000) break;
    }
    rows.push([f.name.slice(0, 30), f.nbbs, Math.round(best * 10) / 10, Math.round(first), Math.round(silence), text.split('\n').length, Math.round(mod.HEAPU8.length / 1e6)]);
  }
  console.log(rows.map((r) => r.join('\t')).join('\n'));
  process.exit(0);
})().catch((error) => { console.error(error); process.exit(1); });
