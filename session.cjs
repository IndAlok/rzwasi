// run prepared steps in browser sessions, a fresh one for each input line {file, files, write, cache, base, steps}. the last is @close.
// files: what the session reads besides the sample, the path of each by its name in the session.
// each step answers with a line "<command status> <bytes>" and its raw output, like native-session.c.
const { readFileSync, writeSync } = require('node:fs');
const { createInterface } = require('node:readline');
const { dirname, resolve } = require('node:path');

const mod = require(resolve(process.argv[2], 'rizin.js'));
const limit = 1 << 26;
const call = (name, result, ...args) => mod.ccall('rzweb_' + name, result, args.map((arg) => typeof arg), args);
let id;
let file;

function command(line) {
  const at = call('cmd_checked', 'number', id, line, limit) >>> 0;
  const size = mod._rzweb_get_output_size(id);
  if (!at || size < 0 || size > limit) throw Error('Incomplete answer to ' + line);
  return Buffer.from(mod.HEAPU8.slice(at, at + size));
}

function must(done) {
  if (!done) throw Error(call('get_last_error', 'string', id));
}

const special = {
  '@project': (path) => {
    mod.FS.mkdirTree(dirname(path));
    must(call('save_project', 'number', id, path, 0));
    return mod.FS.readFile(path);
  },
  '@restore': (path) => {
    mod.FS.mkdirTree(dirname(path));
    mod.FS.writeFile(path, readFileSync(path));
    must(call('apply_project', 'number', id, path));
    return '';
  },
  '@commit': () => {
    must(call('commit_changes', 'number', id));
    return '';
  },
  '@file': () => mod.FS.readFile(file),
  '@error': () => call('get_last_error', 'string', id),
  '@complete': (input) => call('autocomplete', 'string', id, input, Buffer.byteLength(input), 1 << 20),
  '@close': () => {
    must(mod._rzweb_close_session(id));
    return '';
  },
};

function answer(step) {
  const [name] = step.split(' ', 1);
  const output = Object.hasOwn(special, name) ? Buffer.from(special[name](step.slice(name.length + 1))) : command(step);
  const status = step.startsWith('@') ? 0 : mod._rzweb_get_command_status(id);
  const frame = Buffer.concat([Buffer.from(`${status} ${output.length}\n`), output]);
  for (let at = 0; at < frame.length;) at += writeSync(1, frame, at);
}

async function main() {
  if (!mod.calledRun) await new Promise((done) => { mod.onRuntimeInitialized = done; });
  for await (const line of createInterface({ input: process.stdin })) {
    const { write = 0, cache = 0, base, steps, files = {}, ...job } = JSON.parse(line);
    file = job.file;
    for (const [name, path] of Object.entries({ [file]: file, ...files })) {
      mod.FS.mkdirTree(dirname(resolve('/', name)));
      mod.FS.writeFile(name, readFileSync(path));
    }
    id = mod._rzweb_create_session();
    must(base ? call('open_raw64', 'number', id, file, '', 0, 0, base, cache) : call('open_file', 'number', id, file, write, cache));
    steps.forEach(answer);
  }
}

main().then(() => process.exit(0), (error) => {
  console.error(error);
  process.exit(1);
});
