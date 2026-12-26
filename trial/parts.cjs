// the parts of a start: reading and compiling, instantiating, constructors, the session. several packages in turn.
const { execFileSync } = require('node:child_process');
const { resolve } = require('node:path');
const [first, ...rest] = process.argv.slice(2);
if (first === 'one') (async () => {
  const at = [performance.now()], step = () => at.push(performance.now());
  const plain = WebAssembly.instantiate;
  WebAssembly.instantiate = async (bytes, info) => {
    if (bytes instanceof WebAssembly.Module) return plain(bytes, info);
    step();
    const module = await WebAssembly.compile(bytes); step();
    const instance = await plain(module, info); step();
    return { module, instance };
  };
  const mod = require(resolve(rest[0], 'rizin.js'));
  if (!mod.calledRun) await new Promise((done) => { mod.onRuntimeInitialized = done; });
  step();
  const id = mod._rzweb_create_session(); step();
  mod.ccall('rzweb_cmd_checked', 'number', ['number', 'string', 'number'], [id, '?V', 0]); step();
  console.log(JSON.stringify([...at.slice(1).map((t, k) => t - at[k]), at.at(-2) - at[0]]));
})(); else {
  const runs = Number(first), median = (list) => list.sort((a, b) => a - b)[list.length >> 1];
  const all = rest.map(() => []);
  for (let k = 0; k < runs; k++) for (let i = 0; i < rest.length; i++) { const at = (i + k) % rest.length; all[at].push(JSON.parse(execFileSync(process.execPath, [__filename, 'one', rest[at]], { stdio: ['ignore', 'pipe', 'ignore'] }))); }
  console.log('read compile instantiate run session first-command | start');
  rest.forEach((one, i) => console.log(all[i][0].map((_, at) => median(all[i].map((run) => run[at])).toFixed(1)).join(' '), one));
}
