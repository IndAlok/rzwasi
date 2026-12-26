// izz-time.cjs <older package> <package> [rounds] [command] [program…] : a command on programs of this machine, both packages in turn, best and middle milliseconds
const { execFileSync } = require('node:child_process'), fs = require('node:fs'), path = require('node:path');
if (process.argv[2] === 'one') one(...process.argv.slice(3)); else all(...process.argv.slice(2));
async function one(dir, file, command) {
  const mod = require(path.resolve(dir, 'rizin.js'));
  if (!mod.calledRun) await new Promise((done) => { mod.onRuntimeInitialized = done; });
  const call = (name, result, ...args) => mod.ccall('rzweb_' + name, result, args.map((arg) => typeof arg), args);
  mod.FS.mkdirTree('/w'); mod.FS.writeFile('/w/f', fs.readFileSync(file));
  const id = mod._rzweb_create_session(), started = performance.now();
  if (!call('open_file', 'number', id, '/w/f', 0, 0)) throw Error(call('get_last_error', 'string', id));
  const times = [performance.now() - started]; let rows;
  for (let i = 0; i < 7; i++) {
    const start = performance.now(), at = call('cmd_checked', 'number', id, command, 1 << 26) >>> 0;
    times.push(performance.now() - start);
    rows = Buffer.from(mod.HEAPU8.slice(at, at + mod._rzweb_get_output_size(id))).toString().trim().slice(-20);
  }
  console.log(JSON.stringify({ times, rows })); process.exit(0);
}
function all(old, now, rounds = '6', command = 'izz~?', ...files) {
  if (!files.length) files = ['/usr/bin/git', '/usr/bin/python3', '/usr/bin/openssl', '/usr/bin/bash', '/usr/lib/x86_64-linux-gnu/libcrypto.so.3', '/usr/bin/cmake', '/usr/lib/x86_64-linux-gnu/libstdc++.so.6'];
  const middle = (list) => list.sort((a, b) => a - b)[list.length >> 1];
  for (const file of files.filter((name) => fs.existsSync(name))) {
    const found = [[], []], open = [[], []], rows = [];
    for (let round = 0; round < +rounds; round++) for (const which of round % 2 ? [1, 0] : [0, 1]) {
      const said = JSON.parse(execFileSync(process.execPath, [__filename, 'one', [old, now][which], fs.realpathSync(file), command], { maxBuffer: 1 << 28, stdio: ['ignore', 'pipe', 'ignore'] }).toString().split('\n').filter((line) => line.startsWith('{')).pop());
      open[which].push(said.times[0]); found[which].push(...said.times.slice(2)); rows[which] = said.rows;
    }
    const line = (name, [a, b]) => `${name} best ${Math.min(...a).toFixed(1)} ${Math.min(...b).toFixed(1)} ${(100 * Math.min(...b) / Math.min(...a) - 100).toFixed(1)}% middle ${middle(a).toFixed(1)} ${middle(b).toFixed(1)} ${(100 * middle(b) / middle(a) - 100).toFixed(1)}%`;
    console.log(path.basename(file), fs.statSync(file).size, line(command, found), '|', line('open', open), '| rows', rows.join(' '));
  }
}
