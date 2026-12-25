// random.cjs <package> <job.json> <result>: like job.cjs for the group `random`. a command that ends the engine is an answer too,
// the next one starts in a new engine with the same bytes.
const fs = require('node:fs');
const { basename, join, resolve } = require('node:path');
const { serialize } = require('node:v8');
const { zstdCompressSync, constants } = require('node:zlib');

const [, , directory, plan, target] = process.argv;
const job = JSON.parse(fs.readFileSync(plan, 'utf8'));
const cpu = () => { const { user, system } = process.threadCpuUsage(); return (user + system) / 1000; };
const rows = [], glue = resolve(directory, 'rizin.js'), script = fs.readFileSync(glue, 'utf8'), wasm = new WebAssembly.Module(fs.readFileSync(join(directory, 'rizin.wasm')));
let log = '';

async function engine() {
  const mod = { print: (line) => { log += `${line}\n`; }, printErr: (line) => { log += `${line}\n`; }, locateFile: (name) => join(directory, name) };
  mod.instantiateWasm = (imports, done) => { WebAssembly.instantiate(wasm, imports).then((instance) => done(instance, wasm)); return {}; };
  const ready = new Promise((done) => { mod.onRuntimeInitialized = done; });
  new Function('Module', 'require', '__dirname', '__filename', script)(mod, require, resolve(directory), glue);
  await ready;
  return { mod, id: mod._rzweb_create_session(), c: (name, result, ...types) => mod.cwrap('rzweb_' + name, result, types) };
}

(async () => {
  let live = await engine(), heap = 0;
  if (process.env.SHIFT) live.mod._malloc(Number(process.env.SHIFT));
  const { steps } = job, stages = steps.flatMap(([step, name], i) => (step === 'stage' ? [{ stage: name, open: steps[i + 1][1], commands: steps[i + 2][1] }] : []));
  for (const { stage, open: [path, { arch, bits, big, base }], commands } of stages) {
    const file = basename(path), options = [];
    const open = () => {
      live.mod.FS.writeFile('/' + file, fs.readFileSync(path));
      const done = live.c('open_raw64', 'number', 'number', 'string', 'string', 'number', 'number', 'string', 'number')(live.id, '/' + file, arch, bits, big ? 1 : 0, base, 1);
      for (const command of ['e scr.color=0', ...options]) answer(command);
      return done;
    };
    const answer = (command) => {
      const at = live.c('cmd_checked', 'number', 'number', 'string', 'number')(live.id, command, 2 ** 31 - 1) >>> 0;
      return live.mod.HEAPU8.slice(at, at + (live.mod._rzweb_get_output_size(live.id) >>> 0));
    };
    for (const name of ['open', ...commands]) {
      const start = cpu();
      let row;
      try {
        if (name === 'open') row = { status: open(), out: '' };
        else { const out = answer(name); row = { status: live.mod._rzweb_get_command_status(live.id), out }; }
        row.error = live.c('get_last_error', 'string', 'number')(live.id);
        if (/^(e|b) /.test(name)) options.push(name);
      } catch (error) {
        console.error(stage, name, String(error));
        row = { status: 'ends the engine', error: '', out: '' };
        heap = Math.max(heap, live.mod.HEAPU8.length);
        live = await engine();
        if (name !== 'open') open();
      }
      rows.push({ file, stage, name, ...row, log: row.status === 'ends the engine' ? '' : log, out: Buffer.from(row.out), cpu: cpu() - start });
      log = '';
    }
  }
  const packed = zstdCompressSync(serialize({ rows, heap: Math.max(heap, live.mod.HEAPU8.length) }), { params: { [constants.ZSTD_c_compressionLevel]: 3 } });
  fs.writeFileSync(target + '.part', packed);
  fs.renameSync(target + '.part', target);
  process.exit(0);
})().catch((error) => { console.error(error); process.exit(1); });
