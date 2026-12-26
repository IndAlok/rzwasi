// start, first analysis and memory of two packages in turn, each time in a new process.
const { execFileSync } = require('node:child_process');
const { readFileSync } = require('node:fs');
const { resolve } = require('node:path');
const [first, ...rest] = process.argv.slice(2);
if (first === 'one') (async () => {
  const [folder, file] = rest, from = performance.now();
  const mod = require(resolve(folder, 'rizin.js'));
  if (!mod.calledRun) await new Promise((done) => { mod.onRuntimeInitialized = done; });
  const id = mod._rzweb_create_session(), begun = performance.now();
  mod.FS.writeFile('/a', readFileSync(file));
  mod.ccall('rzweb_open_file', 'number', ['number', 'string', 'number', 'number'], [id, '/a', 0, 1]);
  const opened = performance.now();
  mod.ccall('rzweb_cmd_checked', 'number', ['number', 'string', 'number'], [id, 'aaa', 0]);
  console.log(JSON.stringify([begun - from, opened - begun, performance.now() - opened, mod.HEAPU8.length / 2 ** 20, process.memoryUsage().rss / 2 ** 20]));
})(); else {
  const median = (list) => list.sort((a, b) => a - b)[list.length >> 1];
  for (const file of rest) {
    const all = [[], []];
    for (let k = 0; k < 40; k++) for (const at of k % 2 ? [0, 1] : [1, 0])
      if (k >= 0) all[at].push(JSON.parse(execFileSync(process.execPath, [__filename, 'one', first.split(':')[at], file])));
    const rows = all.map((runs) => runs[0].map((_, at) => median(runs.map((run) => run[at]))));
    ['start ms', 'open ms', 'aaa ms', 'heap mib', 'rss mib'].forEach((name, at) => console.log(
      `${file.split('/').pop()} ${name}: without ${rows[0][at].toFixed(1)}, with ${rows[1][at].toFixed(1)}, ${((rows[1][at] / rows[0][at] - 1) * 100).toFixed(1)} %`));
  }
}
