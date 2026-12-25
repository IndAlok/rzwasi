// run.cjs <package> <sequences.json> <result.json>: each sequence {file, open, commands} in an engine of its own. result: per sequence [[status, error, output], ...]
const fs = require('node:fs'), { basename, join, resolve } = require('node:path');
const [, , directory, plan, target] = process.argv;
const glue = resolve(directory, 'rizin.js'), script = fs.readFileSync(glue, 'utf8'), wasm = new WebAssembly.Module(fs.readFileSync(join(directory, 'rizin.wasm')));
const quiet = () => {}; let deadline = 0, stopped = false; const limit = Number(process.env.LIMIT || 6000);
async function engine() {
  const mod = { print: quiet, printErr: quiet, locateFile: (name) => join(directory, name) };
  mod.breakRequested = () => (deadline && Date.now() > deadline ? (stopped = true, 1) : 0);
  mod.instantiateWasm = (imports, done) => { WebAssembly.instantiate(wasm, imports).then((instance) => done(instance, wasm)); return {}; };
  const ready = new Promise((done) => { mod.onRuntimeInitialized = done; });
  new Function('Module', 'require', '__dirname', '__filename', script)(mod, require, resolve(directory), glue);
  await ready;
  return mod;
}
async function one({ file, raw, commands }, index) {
    const rows = []; deadline = 0;
    try {
      const mod = await engine(), id = mod._rzweb_create_session(), c = (n, r, a) => mod.cwrap('rzweb_' + n, r, a), at = '/' + basename(file);
      if (process.env.HIGH) { for (let left = 5; left; left--) if (!mod._malloc(2 ** 29)) throw new Error('no memory'); for (const size of [2 ** 20, 2 ** 14, 2 ** 10, 2 ** 6, 16]) while ((mod._malloc(size) >>> 0) < 2 ** 31); } mod.FS.writeFile(at, fs.readFileSync(file));
      if (raw) c('open_raw64', 'number', ['number', 'string', 'string', 'number', 'number', 'string', 'number'])(id, at, raw[0], raw[1], raw[2] ? 1 : 0, raw[3], 1);
      else c('open_file', 'number', ['number', 'string', 'number', 'number'])(id, at, 0, 1);
      const cmd = c('cmd_checked', 'number', ['number', 'string', 'number']);
      for (const x of commands) {
        const t = process.cpuUsage().user;
        deadline = Date.now() + limit; stopped = false; const p = cmd(id, x, 1 << 28) >>> 0, n = mod._rzweb_get_output_size(id) >>> 0;
        rows.push([mod._rzweb_get_command_status(id), c('get_last_error', 'string', ['number'])(id), Buffer.from(mod.HEAPU8.slice(p, p + n)).toString('latin1'), Math.round((process.cpuUsage().user - t) / 1000)]);
        if (stopped) { rows.pop(); console.error('stopped', index, x); break; }
      }
    } catch (error) { rows.push(['ends', String(error).slice(0, 200), '', 0]); }
    return rows;
}
(async () => {
  const all = [];
  for (const sequence of JSON.parse(fs.readFileSync(plan, 'utf8'))) { all.push(await one(sequence, all.length)); await new Promise((r) => setTimeout(r, 5)); if (globalThis.gc) gc(); }
  if (process.env.MEM) console.error('rss', Math.round(process.memoryUsage().rss / 1e6));
  fs.writeFileSync(target, JSON.stringify(all)); process.exit(0);
})().catch((error) => { console.error(error); process.exit(1); });
