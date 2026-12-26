import os,statistics as st,subprocess,time
native,pkg,F=os.environ['RZWEB_NATIVE'],os.environ['RZWEB_WASM_DIR'],os.environ['RZWEB_FIXTURES']
def one(cmd):
    start=time.monotonic(); p=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL); out=p.stdout.read(); _,status,use=os.wait4(p.pid,0)
    assert status==0,(cmd,status); return time.monotonic()-start,use.ru_maxrss/1024,out.decode().strip()
for f in ('tiny','pe64.exe'):
  for on in ('false','true'):
    a=['-N','-qq','-e','scr.color=0','-e','scr.interactive=false','-e','flirt.sigdb.load.system='+on,'-c','aaa;fs flirt;fl~?']
    r={'native':[],'package':[]}
    for i in range(5):
        r['native'].append(one([native]+a+[f'{F}/{f}'])); r['package'].append(one(['node','run-tool.cjs',pkg,'rizin',f'{F}/{f}','--']+a+['/input/0']))
    for k,v in r.items(): print('MEDIAN',f,on,k,'%.2f s %d MB'%(st.median(x[0] for x in v),st.median(x[1] for x in v)),'names',v[0][2],['%.2f'%x[0] for x in v],flush=True)
