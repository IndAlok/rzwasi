// time.cjs <file> <runs> <name=package>… : start, session, open with `aaa`, memory. one process for each run, the packages in turn.
const fs = require('fs'), path = require('path'), { execFileSync } = require('child_process'), zlib = require('zlib');
if (process.argv[2] == 'one') {
  const [, , , dir, file] = process.argv, times = {}, now = () => performance.now();
  const wasmBinary = fs.readFileSync(dir + '/rizin.wasm'), text = fs.readFileSync(dir + '/rizin.js', 'utf8');
  let at = now();
  const lap = (name) => { times[name] = now() - at; at = now(); };
  const Module = { noInitialRun: true, print() {}, printErr() {}, wasmBinary, locateFile: (f) => dir + '/' + f };
  Module.onRuntimeInitialized = () => {
    lap('start');
    const M = Module, id = M._rzweb_create_session();
    lap('session');
    M.FS.writeFile('/sample', fs.readFileSync(file));
    at = now();
    if (M.ccall('rzweb_open_file', 'number', ['number', 'string'], [id, '/sample']) < 0) throw new Error('not opened');
    lap('open');
    const run = (c) => M.ccall('rzweb_cmd', 'string', ['number', 'string'], [id, c]);
    run('aaa');
    lap('aaa');
    const list = run('aflj'); run('izzj'); run('pdj 5000 @ entry0');
    lap('lists');
    times.heap = M.HEAP8.length / 1048576;
    times.rss = process.memoryUsage().rss / 1048576;
    times.functions = JSON.parse(list).length;
    console.log(JSON.stringify(times));
    process.exit(0);
  };
  new Function('Module', 'require', '__dirname', '__filename', text)(Module, require, dir, dir + '/rizin.js');
} else {
  const [, , file, runs, ...rest] = process.argv, packages = rest.map((one) => one.split('='));
  const found = Object.fromEntries(packages.map(([name]) => [name, []]));
  for (let run = 0; run < +runs; run++) {
    for (const [name, dir] of run % 2 ? [...packages].reverse() : packages) {
      found[name].push(JSON.parse(execFileSync(process.execPath, [__filename, 'one', path.resolve(dir), path.resolve(file)], { maxBuffer: 1e9 }).toString().trim().split('\n').pop()));
    }
  }
  const middle = (list) => list.sort((a, b) => a - b)[list.length >> 1];
  const base = packages[0][0];
  for (const key of Object.keys(found[base][0])) {
    const of = (name) => middle(found[name].map((one) => one[key]));
    console.log(key.padEnd(10), packages.map(([name]) => `${name} ${of(name).toFixed(1)} (${((of(name) / of(base) - 1) * 100).toFixed(1)} %)`).join('   '));
  }
  for (const [name, dir] of packages) {
    const sizes = fs.readdirSync(dir).filter((f) => /^rizin\.(js|wasm)$|deferred|\.so$/.test(f)).map((f) => { const b = fs.readFileSync(path.join(dir, f)); return `${f} ${b.length} gzip ${zlib.gzipSync(b).length}`; });
    console.log(name, sizes.join('  '));
  }
}
