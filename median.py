import os,statistics as st,subprocess,tempfile
native,F=os.environ['RZWEB_NATIVE'],os.environ['RZWEB_FIXTURES']
new,old=os.environ['RZWEB_WASM_DIR'],os.environ['RZWEB_OLDER_WASM_DIR']
d=tempfile.mkdtemp(); open(d+'/a.c','w').write('#include <stdio.h>\n#include <stdlib.h>\nint main(int c,char**v){printf("%s %d\\n",v[0],c);return atoi(v[0]);}\n')
subprocess.run(['gcc','-O2','-static','-s',d+'/a.c','-o',d+'/static'],check=True)
def one(cmd):
    p=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT); out=p.stdout.read(); _,status,use=os.wait4(p.pid,0)
    assert status==0,(cmd,status,out[-300:]); return use.ru_utime+use.ru_stime,use.ru_maxrss/1024,out
import time
def timed(cmd):
    t=time.monotonic(); r=one(cmd); return time.monotonic()-t,r[1],r[2]
for f in ('tiny','elf32','pe64.exe','pe32.exe','arm64.exe','linked.macho',d+'/static'):
    path=f if '/' in f else f'{F}/{f}'
    if not os.path.exists(path): print('MISSING',path); continue
    v={}
    def cmd(kind,on):
        a=['-N','-qq','-e','scr.color=0','-e','scr.interactive=false','-e','flirt.sigdb.load.system='+on,'-c','aaa;afl;fs flirt;fl']
        return [native]+a+[path] if kind=='native' else ['node','run-tool.cjs',{'old':old,'new':new}[kind],'rizin',path,'--']+a+['/input/0']
    keys=[('native','true'),('old','false'),('old','true'),('new','false'),('new','true')]
    for i in range(7):
        for k in keys: v.setdefault(k,[]).append(timed(cmd(*k)))
    print('MEDIAN',os.path.basename(f),*['%s-%s %.2f s %d MB'%(*k,st.median(x[0] for x in v[k]),st.median(x[1] for x in v[k])) for k in keys],'same names',v['old','true'][0][2]==v['new','true'][0][2],v['new','true'][0][2].count(b'flirt.'),flush=True)
