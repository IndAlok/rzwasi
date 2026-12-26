// L.cjs <package> [name=file …] -- <command>… : prints output, status and last error of each command
const fs = require('fs'), path = require('path');
const dir = path.resolve(process.argv[2]), cut = process.argv.indexOf('--');
const files = process.argv.slice(3, cut), commands = process.argv.slice(cut + 1);
const Module = { noInitialRun: true, print: (s) => console.log('out', s), printErr: (s) => console.log('err', s), wasmBinary: fs.readFileSync(dir + '/rizin.wasm'), locateFile: (f) => dir + '/' + f };
Module.onRuntimeInitialized = () => {
  const M = Module;
  for (const file of files) { const [name, from] = file.split('='); M.FS.writeFile(name, fs.readFileSync(from)); }
  const id = M._rzweb_create_session();
  for (const c of commands) {
    const start = performance.now();
    try {
      if (c.startsWith('open ')) { console.log('> ' + c, M.ccall('rzweb_open_file', 'number', ['number', 'string'], [id, c.slice(5)])); continue; }
      const text = M.ccall('rzweb_cmd', 'string', ['number', 'string'], [id, c]);
      console.log(`> ${c}\n${text}`, '| status', M._rzweb_get_command_status(id), M.ccall('rzweb_get_last_error', 'string', ['number'], [id]), Math.round(performance.now() - start) + ' ms');
    } catch (e) { console.log(`> ${c}\nthrew`, String(e.stack || e).slice(0, 1500)); }
  }
  process.exit(0);
};
process.on('uncaughtException', (e) => { console.log('threw', String(e.stack || e).slice(0, 1500)); process.exit(1); });
new Function('Module', 'require', '__dirname', '__filename', fs.readFileSync(dir + '/rizin.js', 'utf8'))(Module, require, dir, dir + '/rizin.js');
