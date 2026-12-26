// gsfuzz.cjs <package> <go program> <count> <seed> : goresym on damaged copies. every call has to end with an answer or a reason, and the next one works.
const fs = require('fs'), path = require('path');
const [dir, file, count, seed] = [path.resolve(process.argv[2]), process.argv[3], +process.argv[4], +process.argv[5]];
const whole = fs.readFileSync(file);
let s = seed; const rnd = n => { s = (Math.imul(s, 1103515245) + 12345) >>> 0; return Math.floor(s / 4294967296 * n); };
const Module = { noInitialRun: true, print: () => {}, printErr: t => { last = t; }, wasmBinary: fs.readFileSync(dir + '/rizin.wasm'), locateFile: f => dir + '/' + f };
let last = '';
Module.onRuntimeInitialized = () => {
  const M = Module, manifest = JSON.parse(fs.readFileSync(dir + '/manifest.json'));
  if (!M.readLater) M.readLater = undefined;
  const id = M._rzweb_create_session(), run = c => [M.ccall('rzweb_cmd', 'string', ['number', 'string'], [id, c]), M._rzweb_get_command_status(id), M.ccall('rzweb_get_last_error', 'string', ['number'], [id])];
  // the tables of go lie behind this mark in most programs.
  const marks = []; for (const m of [[0xfb, 0xff, 0xff, 0xff, 0, 0], [0xfa, 0xff, 0xff, 0xff, 0, 0], [0xf0, 0xff, 0xff, 0xff, 0, 0], [0xf1, 0xff, 0xff, 0xff, 0, 0]]) { let at = -1; while ((at = whole.indexOf(Buffer.from(m), at + 1)) >= 0) marks.push(at); }
  const kinds = {}; let slow = 0;
  for (let i = 0; i < count; i++) {
    let data = Buffer.from(whole);
    const how = rnd(4);
    if (how === 0) data = data.subarray(0, rnd(data.length));
    else for (let k = 1 + rnd(8); k--;) {
      const at = how === 1 && marks.length ? marks[rnd(marks.length)] + rnd(200) : how === 2 ? rnd(1024) : rnd(data.length);
      data[at] = [0, 0xff, 0x7f, 0x80, rnd(256)][rnd(5)];
    }
    M.FS.writeFile('/g', data);
    if (process.env.EACH) fs.writeFileSync(process.env.OUT + '/now', data);
    const start = performance.now();
    if (!M.ccall('rzweb_open_file', 'number', ['number', 'string'], [id, '/g'])) { kinds['not opened'] = (kinds['not opened'] ?? 0) + 1; continue; }
    last = '';
    const [text, status, error] = run('goresymj'), took = performance.now() - start;
    if (took > slow) slow = took;
    const key = status ? 'refused: ' + (error || last || 'NOTHING SAID').replace(/0x[0-9a-f]+|\d+/g, 'N').slice(0, 110) : text.length > 100 ? 'answer' : 'short: ' + text.slice(0, 60);
    if (!kinds[key]) fs.writeFileSync(`${process.env.OUT ?? '.'}/case-${Object.keys(kinds).length}`, data);
    if (process.env.EACH) fs.writeSync(1, i + ' how ' + how + ' ' + Math.round(took) + ' ms ' + key.slice(0, 90) + '\n');
    kinds[key] = (kinds[key] ?? 0) + 1;
  }
  M.FS.writeFile('/g', whole); M.ccall('rzweb_open_file', 'number', ['number', 'string'], [id, '/g']);
  console.log(kinds, 'slowest', Math.round(slow), 'ms, whole file at the end:', run('goresymj')[0].length);
  process.exit(0);
};
process.on('uncaughtException', e => { console.log('threw', String(e.stack || e).slice(0, 1500)); process.exit(1); });
new Function('Module', 'require', '__dirname', '__filename', fs.readFileSync(dir + '/rizin.js', 'utf8'))(Module, require, dir, dir + '/rizin.js');
