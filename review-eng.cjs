// small engine wrapper for scripts: const E=require('./eng.cjs'); const e=await E.boot([pkg]); e.open(file); e.run(cmd) -> {s,e,o}
const path=require('path'),fs=require('fs');
exports.PKG='';
exports.boot=async(pkg)=>{pkg=pkg||process.env.PKG||exports.PKG;const js=path.resolve(pkg,'rizin.js');delete require.cache[js];const mod=require(js);
 if(!mod.calledRun)await new Promise(r=>{mod.onRuntimeInitialized=r;});
 const c=(n,r,a)=>mod.cwrap('rzweb_'+n,r,a);const S={mod,id:mod._rzweb_create_session()};
 const cmd=c('cmd_checked','number',['number','string','number']);
 S.err=()=>c('get_last_error','string',['number'])(S.id);
 S.run=x=>{const p=cmd(S.id,x,1<<26)>>>0;const n=mod._rzweb_get_output_size(S.id);return {s:mod._rzweb_get_command_status(S.id),e:S.err(),o:Buffer.from(mod.HEAPU8.subarray(p,p+n)).toString()}};
 S.put=(name,data)=>mod.FS.writeFile(name,data);S.get=(name,o)=>mod.FS.readFile(name,o);
 S.open=(file,analysis=1)=>{const f='/'+path.basename(file);mod.FS.writeFile(f,fs.readFileSync(file));S.f=f;const r=c('open_file','number',['number','string','number','number'])(S.id,f,0,analysis);S.run('e scr.color=0');return r;};
 S.raw=(file,arch,bits,base,big)=>{const f='/'+path.basename(file);mod.FS.writeFile(f,fs.readFileSync(file));S.f=f;const r=c('open_raw64','number',['number','string','string','number','number','string','number'])(S.id,f,arch,bits,big?1:0,base,1);S.run('e scr.color=0');return r;};
 S.save=()=>{const r=c('save_project','number',['number','string','number'])(S.id,'/p.rzdb',0);return {r,e:r===1?'':S.err(),t:Buffer.from(mod.FS.readFile('/p.rzdb'))};};
 S.apply=(text,file)=>{mod.FS.writeFile('/q.rzdb',text);const o=file?S.open(file):c('open_file','number',['number','string','number','number'])(S.id,S.f,0,1);const r=c('apply_project','number',['number','string'])(S.id,'/q.rzdb');const e=S.err();S.run('e scr.color=0');return {o,r,e};};
 S.fresh=()=>{mod._rzweb_close_session(S.id);S.id=mod._rzweb_create_session();};
 return S;};
