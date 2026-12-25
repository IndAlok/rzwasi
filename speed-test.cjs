// speed.cjs <package> <file>: time of the four slow commands in a fresh engine, wall and processor milliseconds, memory after the analysis
const fs = require('fs'), path = require('path');
const dir = path.resolve(process.argv[2]), file = process.argv[3];
const commands = ['aaa', 'aflj', 'izzj', 'pdfj @@F'];
const js = fs.readFileSync(dir + '/rizin.js', 'utf8'), wasm = fs.readFileSync(dir + '/rizin.wasm');
const mark = () => ({ wall: performance.now(), cpu: process.cpuUsage() });
const since = (from) => { const cpu = process.cpuUsage(from.cpu); return [Math.round(performance.now() - from.wall), Math.round((cpu.user + cpu.system) / 1000)]; };
(async () => {
  const out = { package: path.basename(dir) };
  let at = mark();
  const compiled = await WebAssembly.compile(wasm);
  const Module = { noInitialRun: true, print() {}, printErr() {}, instantiateWasm(imports, ok) { WebAssembly.instantiate(compiled, imports).then((x) => ok(x, compiled)); return {}; } };
  const ready = new Promise((done) => { Module.onRuntimeInitialized = done; });
  new Function('Module', 'require', '__dirname', '__filename', js)(Module, require, dir, dir + '/rizin.js');
  await ready;
  const id = Module._rzweb_create_session();
  out.start = since(at);
  Module.FS.writeFile('/file', fs.readFileSync(file));
  at = mark();
  if (Module.cwrap('rzweb_open_file', 'number', ['number', 'string', 'number', 'number'])(id, '/file', 0, 1) !== 1) throw new Error('not opened');
  out.open = since(at);
  const run = Module.cwrap('rzweb_cmd_checked', 'number', ['number', 'string', 'number']);
  for (const command of commands) {
    at = mark();
    run(id, command, 0x3fffffff);
    out[command] = [...since(at), Module._rzweb_get_output_size(id), Module._rzweb_get_command_status(id)];
    if (command === 'aaa') out.memory = Module.HEAPU8.length;
  }
  console.log(JSON.stringify(out));
  process.exit(0);
})();
