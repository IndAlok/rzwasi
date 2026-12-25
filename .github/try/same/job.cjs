// job.cjs <package> <job.json> <result>: runs the steps of one job in one engine and stores every answer. called by same.cjs.
const fs = require('node:fs');
const { createHash } = require('node:crypto');
const { basename, join, resolve } = require('node:path');
const { serialize } = require('node:v8');
const { zstdCompressSync, constants } = require('node:zlib');

const [, , directory, plan, target] = process.argv;
const job = JSON.parse(fs.readFileSync(plan, 'utf8'));
const cpu = () => { const { user, system } = process.threadCpuUsage(); return (user + system) / 1000; };
const rows = [];
// `afM` of a program with wide gaps prints 242 mb each time: of such an answer the length and the digest are enough.
const kept = (out) => Buffer.from(out.length > 64e6 ? `${out.length} bytes, sha256 ${createHash('sha256').update(out).digest('hex')}` : out);
let log = '';

async function engine() {
  const glue = resolve(directory, 'rizin.js');
  const mod = { print: (line) => { log += `${line}\n`; }, printErr: (line) => { log += `${line}\n`; }, locateFile: (name) => join(directory, name) };
  const ready = new Promise((done) => { mod.onRuntimeInitialized = done; });
  new Function('Module', 'require', '__dirname', '__filename', fs.readFileSync(glue, 'utf8'))(mod, require, resolve(directory), glue);
  await ready;
  return mod;
}

(async () => {
  const mod = await engine();
  // another start of the heap: an answer that depends on addresses changes with it.
  if (process.env.SHIFT) mod._malloc(Number(process.env.SHIFT));
  // memory that was used before: an answer that reads bytes nobody wrote changes with it.
  if (process.env.DIRTY) { const size = 80 << 20, at = mod._malloc(size); mod.HEAPU8.fill(Number(process.env.DIRTY), at, at + size); mod._free(at); }
  const c = (name, result, ...types) => mod.cwrap('rzweb_' + name, result, types);
  const checked = c('cmd_checked', 'number', 'number', 'string', 'number');
  const id = mod._rzweb_create_session();
  let file, stage;
  const note = (name, status, out, spent) => {
    rows.push({ file, stage, name, status, error: c('get_last_error', 'string', 'number')(id), log, out: kept(out), cpu: spent });
    log = '';
  };
  const answer = (command) => {
    const at = checked(id, command, 2 ** 31 - 1) >>> 0;
    return mod.HEAPU8.subarray(at, at + (mod._rzweb_get_output_size(id) >>> 0));
  };
  const run = (command) => {
    const start = cpu(), out = answer(command), spent = cpu() - start;
    note(command, mod._rzweb_get_command_status(id), out, spent);
  };
  const functions = () => Buffer.from(answer('aflq')).toString().split('\n').filter(Boolean).map((line) => line.split(' ')[0]);
  const steps = {
    open([path, how = {}]) {
      file = basename(path);
      mod.FS.writeFile('/' + file, fs.readFileSync(path));
      const start = cpu();
      const done = how.arch
        ? c('open_raw64', 'number', 'number', 'string', 'string', 'number', 'number', 'string', 'number')(id, '/' + file, how.arch, how.bits, how.big ? 1 : 0, how.base ?? '0', 1)
        : c('open_file', 'number', 'number', 'string', 'number', 'number')(id, '/' + file, how.write ? 1 : 0, 1);
      note('open', done, '', cpu() - start);
      answer('e scr.color=0');
    },
    stage(name) { stage = name; },
    run(commands) { commands.forEach(run); },
    // the largest functions by size, every command at each of them.
    largest([count, ...commands]) {
      const list = JSON.parse(Buffer.from(answer('aflj')).toString() || '[]');
      list.sort((a, b) => b.realsz - a.realsz || a.offset - b.offset);
      for (const { offset } of list.slice(0, count)) for (const command of commands) run(`${command} @ ${offset}`);
    },
    // every command at every function, each function with its own answer.
    each([from, to, ...commands]) {
      const list = functions();
      for (const at of list.slice(Math.floor(list.length * from), Math.floor(list.length * to))) for (const command of commands) run(`${command} @ ${at}`);
    },
    save() {
      const start = cpu();
      const done = c('save_project', 'number', 'number', 'string', 'number')(id, '/saved.rzdb', 0);
      note('save', done, done ? mod.FS.readFile('/saved.rzdb') : '', cpu() - start);
    },
    reopen([path]) {
      steps.open([path]);
      const start = cpu();
      note('apply', c('apply_project', 'number', 'number', 'string')(id, '/saved.rzdb'), '', cpu() - start);
      answer('e scr.color=0');
    },
    write([name, text]) { mod.FS.writeFile(name, text); },
    // the bytes of a file of the engine.
    read(name) { note('file ' + name, 0, mod.FS.readFile(name), 0); },
    commit() { note('commit', c('commit_changes', 'number', 'number')(id), '', 0); },
    query(commands) {
      const ask = c('query', 'number', 'number', 'string', 'number');
      for (const command of commands) {
        const start = cpu(), at = ask(id, command, 2 ** 31 - 1) >>> 0, spent = cpu() - start;
        note('query ' + command, mod._rzweb_get_command_status(id), mod.HEAPU8.subarray(at, at + mod._rzweb_get_output_size(id)), spent);
      }
    },
    complete(texts) { for (const text of texts) note('complete ' + text, 0, c('autocomplete', 'string', 'number', 'string', 'number', 'number')(id, text, text.length, 50), 0); },
    catalog() { note('catalog', 0, c('get_command_catalog', 'string', 'number')(id), 0); },
  };
  for (const [step, argument] of job.steps) steps[step](argument);
  const packed = zstdCompressSync(serialize({ rows, heap: mod.HEAPU8.length }), { params: { [constants.ZSTD_c_compressionLevel]: 3 } });
  fs.writeFileSync(target + '.part', packed);
  fs.renameSync(target + '.part', target);
  process.exit(0);
})().catch((error) => { console.error(error); process.exit(1); });
