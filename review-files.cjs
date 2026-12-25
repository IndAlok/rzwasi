// review-files.cjs <package> <file> <size or 0> <line>... : the file (zeros behind it up to size) opened first in a session, lists as json
const E=require('./review-eng.cjs'),fs=require('fs');const [,,pkg,file,size,...lines]=process.argv;
(async()=>{const h=fs.readFileSync(file),sz=+size||h.length,e=await E.boot(pkg);const {FS}=e.mod;FS.writeFile('/x','');const {node}=FS.lookupPath('/x');node.usedBytes=sz;let rd=0;node.node_ops={...node.node_ops,setattr(){}};
node.stream_ops={...node.stream_ops,read(_,m,to,c,at){const a=Math.max(0,Math.min(c,node.usedBytes-at));rd+=a;m.fill(0,to,to+a);if(at<h.length&&a>0)h.copy(m,to,at,Math.min(h.length,at+a));return a;},write(){throw new FS.ErrnoError(63);},mmap(){throw new FS.ErrnoError(43);}};
e.run('e bin.strings='+(sz<1e8));const t=Date.now();const out=['open '+e.mod.cwrap('rzweb_open_file','number',['number','string','number','number'])(e.id,'/x',0,1)+' '+e.err()];
for(const l of lines){const r=e.run(l);out.push(l+' | '+r.s+' '+r.e.trim()+' | '+r.o.trim());}
process.stdout.write('\nRESULT'+JSON.stringify({out,ms:Date.now()-t,heap:e.mod.HEAPU8.length/2**20|0,read:rd/2**20|0})+'\n',()=>process.exit(0));})().catch(x=>{process.stdout.write('\nRESULT'+JSON.stringify({out:['ENDS '+String(x).slice(0,200)]})+'\n',()=>process.exit(3));});
