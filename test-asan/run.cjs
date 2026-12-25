// run.cjs <package> <sequences.json> <result.json>: each sequence {file, open, commands} in an engine of its own. result: per sequence [[status, error, output], ...]
const fs = require('node:fs'), { basename, join, resolve } = require('node:path');
const [, , directory, plan, target] = process.argv;
const glue = resolve(directory, 'rizin.js'), script = fs.readFileSync(glue, 'utf8'), wasm = new WebAssembly.Module(fs.readFileSync(join(directory, 'rizin.wasm')));
// a long answer is kept as its beginning and a checksum, without what diff.cjs leaves out
const short = (t) => t.length < 2 ** 20 ? t : t.slice(0, 2 ** 16) + '…' + t.length + require('node:crypto').createHash('sha256').update(t.replaceAll('0x06400000', '0x20000000').replace(/"bytes":"[0-9a-f]*",("size":\d+,)?"opcode":"invalid"/g, 'INVALID').replace(/("disasm":"invalid","mnemonic":"invalid"[^}]*?"bytes":")[0-9a-f]*/g, '$1')).digest('hex');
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
        if (x[0] === '@') { const [n, ...w] = x.slice(1).split(' '), S = 'string', N = 'number', rest = w.join(' '); deadline = Date.now() + limit; stopped = false; let out = '', v;
          if (n === 'mode') v = c('set_write_mode', N, [N, N])(id, +w[0]); else if (n === 'commit') v = c('commit_changes', N, [N])(id); else if (n === 'changed') v = c('file_changed', N, [N, N, N])(id, +w[0], +w[1]);
          else if (n === 'save') v = c('save_project', N, [N, S, N])(id, w[0], +w[1]); else if (n === 'load') v = c('load_project', N, [N, S, N])(id, w[0], +w[1]); else if (n === 'apply') v = c('apply_project', N, [N, S])(id, w[0]);
          else if (n === 'query') { const p = c('query', N, [N, S, N])(id, rest, 1 << 28) >>> 0, l = mod._rzweb_get_output_size(id) >>> 0; v = p ? 1 : 0; out = short(Buffer.from(mod.HEAPU8.slice(p, p + l)).toString('latin1')); }
          else if (n === 'complete') { out = c('autocomplete', S, [N, S, N, N])(id, rest, rest.length, 200); v = 1; } else if (n === 'catalog') { v = c('get_command_catalog', S, [N])(id).length > 1000 ? 1 : 0; }
          else if (n === 'open') v = c('open_file', N, [N, S, N, N])(id, w[0], +w[1], +w[2]); else if (n === 'raw') v = c('open_raw64', N, [N, S, S, N, N, S, N])(id, w[0], w[1], +w[2], +w[3], w[4], 1); else throw new Error('unknown ' + x);
          rows.push([v, n === 'catalog' ? '' : c('get_last_error', 'string', ['number'])(id), out, 0]); if (stopped) { rows.pop(); console.error('stopped', index, x); break; } continue; }
        deadline = Date.now() + limit; stopped = false; const p = cmd(id, x, 1 << 28) >>> 0, n = mod._rzweb_get_output_size(id) >>> 0;
        rows.push([mod._rzweb_get_command_status(id), c('get_last_error', 'string', ['number'])(id), short(Buffer.from(mod.HEAPU8.slice(p, p + n)).toString('latin1')), Math.round((process.cpuUsage().user - t) / 1000)]);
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
