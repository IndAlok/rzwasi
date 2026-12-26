// one engine per worker thread: <count> analyses in turns and side by side.
const { Worker, isMainThread, workerData, parentPort } = require('node:worker_threads');
const { resolve } = require('node:path'), { readFileSync } = require('node:fs');
if (!isMainThread) {
  (async () => {
    const t0 = performance.now();
    const mod = require(resolve(process.env.RZWEB_WASM_DIR, 'rizin.js'));
    if (!mod.calledRun) await new Promise((done) => { mod.onRuntimeInitialized = done; });
    const call = (name, result, ...args) => mod.ccall('rzweb_' + name, result, args.map((a) => typeof a), args);
    mod.FS.writeFile('/p', readFileSync(workerData.file));
    const id = mod._rzweb_create_session();
    if (!call('open_file', 'number', id, '/p', 0, 0)) throw Error(call('get_last_error', 'string', id));
    parentPort.postMessage({ start: performance.now() - t0 });
    parentPort.once('message', () => {
      const t = performance.now();
      call('cmd_checked', 'number', id, 'aaa', 1 << 26);
      parentPort.postMessage({ took: performance.now() - t, heap: mod.HEAPU8.length });
      setTimeout(() => process.exit(0), 50);
    });
  })();
} else (async () => {
  const file = process.argv[2], median = (l) => l.sort((a, b) => a - b)[l.length >> 1];
  const make = () => { const w = new Worker(__filename, { workerData: { file } }); w.on('error', (e) => { console.error(e); process.exit(1); }); return new Promise((ok) => w.once('message', (m) => ok({ w, ...m }))); };
  const go = (w) => new Promise((ok) => { w.once('message', ok); w.postMessage(1); });
  for (const count of [1, 2, 4]) {
    const turns = [], side = [], each = []; let rss, heap;
    for (let run = 0; run < 7; run++) {
      const a = []; for (let i = 0; i < count; i++) a.push(await make());
      let t = performance.now(); for (const { w } of a) await go(w); turns.push(performance.now() - t);
      const b = []; for (let i = 0; i < count; i++) b.push(await make());
      t = performance.now(); const said = await Promise.all(b.map(({ w }) => go(w))); side.push(performance.now() - t);
      each.push(...said.map((s) => s.took)); heap = said[0].heap; rss = process.memoryUsage().rss;
      await new Promise((ok) => setTimeout(ok, 300));
    }
    console.log(JSON.stringify({ workers: count, turns: median(turns), side: median(side), each: median(each), heapMiB: heap >> 20, rssMiB: rss >> 20 }));
  }
})();
