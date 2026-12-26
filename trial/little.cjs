// little.cjs <package> <file> <kilobytes left>... : pdg with little memory left. says how each call ends
const { resolve } = require('node:path'), { readFileSync } = require('node:fs'), { spawnSync } = require('node:child_process');
const [dir, file, ...left] = process.argv.slice(2);
if (left.length > 1) { for (const one of left) process.stdout.write(spawnSync(process.execPath, [__filename, dir, file, one], { encoding: 'utf8' }).stdout || 'no answer ' + one + '\n'); process.exit(0); }
const errors = [];
globalThis.Module = { printErr: (line) => errors.push(line) };
if (process.env.JS) WebAssembly.validate = () => false;
const mod = require(resolve(dir, 'rizin.js'));
const call = (name, result, ...args) => mod.ccall('rzweb_' + name, result, args.map((arg) => typeof arg), args);
const say = (line) => { const at = call('cmd_checked', 'number', id, line, 1 << 26) >>> 0; return Buffer.from(mod.HEAPU8.slice(at, at + mod._rzweb_get_output_size(id))).toString(); };
let id;
(async () => {
  if (!mod.calledRun) await new Promise((done) => { mod.onRuntimeInitialized = done; });
  mod.FS.writeFile('/x', readFileSync(file));
  id = mod._rzweb_create_session();
  call('open_file', 'number', id, '/x', 0, 0);
  say('aa'); const whole = say('pdg @ main');
  const taken = [];
  for (let size = 1 << 30; size >= 64;) { const at = mod._malloc(size); if (at) taken.push([at, size]); else size /= 2; }
  let free = 0; while (free < left[0] * 1024 && taken.length) { const [at, size] = taken.pop(); mod._free(at); free += size; }
  errors.length = 0;
  let end; try { const text = say('pdg @ main'); end = text === whole ? 'whole' : 'text ' + JSON.stringify(text.slice(0, 80)); } catch (error) { end = 'threw ' + String(error).slice(0, 80) + (error.stack || '').split('\n').slice(1, 12).filter((l) => /cxx|terminate|abort/.test(l)).join(); }
  console.log(left[0], 'kB left:', end, '|', errors.slice(-2).join(' / ').slice(0, 160));
  process.exit(0);
})().catch((error) => { console.log(left[0], 'failed', String(error).slice(0, 200)); process.exit(1); });
