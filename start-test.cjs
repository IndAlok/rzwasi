// start.cjs <folder with rizin.js/.wasm> : where the start of the engine goes
const fs=require('fs'),path=require('path'),crypto=require('crypto');const dir=path.resolve(process.argv[2]);const now=()=>performance.now();const T={};let t=now();
const lap=n=>{T[n]=Math.round(now()-t);t=now()};
(async()=>{const js=fs.readFileSync(dir+'/rizin.js'),wasm=fs.readFileSync(dir+'/rizin.wasm');lap('read');
crypto.createHash('sha256').update(js).digest();crypto.createHash('sha256').update(wasm).digest();lap('sha256');
const m=await WebAssembly.compile(wasm);lap('compile');
const Module={noInitialRun:true,print(){},printErr(){},instantiateWasm(i,ok){const s=now();WebAssembly.instantiate(m,i).then(x=>{T['  instantiate']=Math.round(now()-s);ok(x,m)});return {}},locateFile:f=>dir+'/'+f};
global.require=require;global.__dirname=dir;global.__filename=dir+'/rizin.js';
const text=js.toString();lap('text');
const fn=new Function('Module','require','__dirname','__filename',text);lap('parse');
const ready=new Promise(r=>Module.onRuntimeInitialized=r);fn(Module,require,dir,dir+'/rizin.js');lap('run glue');await ready;lap('ready');
const id=Module._rzweb_create_session();lap('session');console.log(path.basename(dir),JSON.stringify(T),'total',Math.round(performance.now()));process.exit(0)})();
