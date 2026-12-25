// large.cjs <package> <file> <commands.json> <out.json> : a file read in pieces, x86 64 raw at 0
const fs = require('node:fs'), { join, resolve } = require('node:path'); const [, , directory, file, plan, out] = process.argv;
const glue = resolve(directory, 'rizin.js'), quiet = () => {}; let deadline = 0;
(async () => { const mod = { print: quiet, printErr: quiet, locateFile: (n) => join(directory, n), breakRequested: () => (deadline && Date.now() > deadline ? 1 : 0) }; const ready = new Promise((r) => { mod.onRuntimeInitialized = r; });
  new Function('Module', 'require', '__dirname', '__filename', fs.readFileSync(glue, 'utf8'))(mod, require, resolve(directory), glue); await ready;
  const id = mod._rzweb_create_session(), c = (n, r, a) => mod.cwrap('rzweb_' + n, r, a), fd = fs.openSync(file), size = fs.statSync(file).size; mod.FS.writeFile('/large', ''); const { node } = mod.FS.lookupPath('/large'); node.usedBytes = size;
  node.stream_ops = { ...node.stream_ops, read: (_, heap, to, count, at) => fs.readSync(fd, heap, to, Math.max(0, Math.min(count, size - at)), at), mmap() { throw new mod.FS.ErrnoError(43); } };
  console.log('open', c('open_raw64', 'number', ['number', 'string', 'string', 'number', 'number', 'string', 'number'])(id, '/large', 'x86', 64, 0, '0', 1)); const cmd = c('cmd_checked', 'number', ['number', 'string', 'number']), rows = [];
  for (const x of JSON.parse(fs.readFileSync(plan))[0].commands) { const t = Date.now(); deadline = t + 120000; try { const p = cmd(id, x, 1 << 28) >>> 0, n = mod._rzweb_get_output_size(id) >>> 0; rows.push([mod._rzweb_get_command_status(id), c('get_last_error', 'string', ['number'])(id), Buffer.from(mod.HEAPU8.slice(p, p + n)).toString('latin1'), Date.now() - t]); } catch (e) { rows.push(['ends', String(e).slice(0, 200), '', 0]); break; } }
  fs.writeFileSync(out, JSON.stringify([rows])); process.exit(0); })();
