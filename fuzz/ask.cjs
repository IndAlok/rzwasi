// ask.cjs <package> [seconds] : the steps of ask.c in the package, and "m" that answers with the size of its memory.
const fs = require('node:fs');
const { createInterface } = require('node:readline');
const { resolve } = require('node:path');

const mod = require(resolve(process.argv[2], 'rizin.js'));
const seconds = Number(process.argv[3] || 5);
const limit = 1 << 26;
let id = 0;
let deadline = 0;
mod.breakRequested = () => performance.now() > deadline;

function withText(bytes, use) {
  const at = mod._malloc(bytes.length + 1) >>> 0;
  mod.HEAPU8.set(bytes, at);
  mod.HEAPU8[at + bytes.length] = 0;
  const result = use(at);
  mod._free(at);
  return result;
}

function step(line) {
  const kind = String.fromCharCode(line[0]);
  const rest = line.subarray(1);
  if (kind === 'm') return [0, Buffer.from(String(mod.HEAPU8.length))];
  if (kind === 'c') {
    const closed = mod._rzweb_close_session(id);
    id = 0;
    return [Number(!closed), Buffer.alloc(0)];
  }
  id ||= mod._rzweb_create_session();
  if (kind === ':') {
    const at = withText(rest, (text) => mod._rzweb_cmd_checked(id, text, limit)) >>> 0;
    const size = mod._rzweb_get_output_size(id);
    if (!at || size < 0 || size > limit) return [9, Buffer.alloc(0)];
    return [mod._rzweb_get_command_status(id), Buffer.from(mod.HEAPU8.slice(at, at + size))];
  }
  if (kind === 'f') {
    const name = rest.toString();
    return mod.FS.analyzePath(name).exists && mod.FS.stat(name).size <= limit ? [0, Buffer.from(mod.FS.readFile(name))] : [9, Buffer.alloc(0)];
  }
  // what earlier sessions left would be there natively too, so only the files of this folder count.
  for (const name of fs.readdirSync('.')) if (fs.statSync(name).isFile()) mod.FS.writeFile(name, fs.readFileSync(name));
  const opened = withText(rest, (path) => (kind === 'p' ? mod._rzweb_load_project(id, path, 0) : mod._rzweb_open_file(id, path, Number(kind === 'w'), Number(kind === 'o'))));
  return [Number(!opened), Buffer.alloc(0)];
}

async function main() {
  if (!mod.calledRun) await new Promise((done) => { mod.onRuntimeInitialized = done; });
  for await (const line of createInterface({ input: process.stdin.setEncoding('latin1') })) {
    const start = performance.now();
    deadline = start + seconds * 1000;
    const [status, output] = step(Buffer.from(line, 'latin1'));
    const frame = Buffer.concat([Buffer.from(`${status} ${output.length} ${Math.trunc(performance.now() - start)}\n`), output]);
    for (let at = 0; at < frame.length;) at += fs.writeSync(1, frame, at);
  }
}

main().then(() => process.exit(0), (error) => {
  console.error(error);
  process.exit(1);
});
