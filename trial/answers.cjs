// answers.cjs <package> <file or -> <commands file> <out> : the answer of each command, one after the other, as text and status
const fs = require('fs'), path = require('path');
const [dir, file, list, out] = [path.resolve(process.argv[2]), process.argv[3], process.argv[4], process.argv[5]];
const said = [], Module = { noInitialRun: true, print: () => {}, printErr: t => said.push(t), wasmBinary: fs.readFileSync(dir + '/rizin.wasm'), locateFile: f => dir + '/' + f };
Module.onRuntimeInitialized = () => {
  const M = Module, id = M._rzweb_create_session(), run = c => M.ccall('rzweb_cmd', 'string', ['number', 'string'], [id, c]);
  if (file !== '-') { M.FS.writeFile('/h', fs.readFileSync(file)); if (!M.ccall('rzweb_open_file', 'number', ['number', 'string'], [id, '/h'])) throw new Error('not opened'); }
  let text = '';
  for (const c of fs.readFileSync(list, 'utf8').trim().split('\n')) {
    const start = performance.now(); text += run(c);
    if (process.env.TIMES) console.log(c.slice(0, 40), Math.round(performance.now() - start), 'ms', Math.round(M.HEAPU8.length / 1048576), 'MB heap');
  }
  fs.writeFileSync(out, text); fs.writeFileSync(out + '.err', said.join('\n') + '\n'); process.exit(0);
};
process.on('uncaughtException', e => { console.log('threw', String(e.stack || e).slice(0, 1500)); process.exit(1); });
new Function('Module', 'require', '__dirname', '__filename', fs.readFileSync(dir + '/rizin.js', 'utf8'))(Module, require, dir, dir + '/rizin.js');
