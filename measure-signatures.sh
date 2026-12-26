# time and memory of aaa with and without the signatures, native and package, and the names that differ
cd "$(mktemp -d)"; printf '#include <stdio.h>\n#include <stdlib.h>\nint main(int c,char**v){printf("%%s %%d\\n",v[0],c);return atoi(v[0]);}\n' > a.c
gcc -O2 -static a.c -o static; strip static; cp "$RZWEB_FIXTURES"/pe64.exe "$RZWEB_FIXTURES"/pe32.exe "$RZWEB_FIXTURES"/tiny .
for f in static pe64.exe pe32.exe tiny; do for on in true false; do
 a="-N -qq -e scr.color=0 -e scr.interactive=false -e flirt.sigdb.load.system=$on"
 /usr/bin/time -f "$f $on native %es %MKB" $RZWEB_NATIVE $a -c 'aaa;afl;fs flirt;fl;Flj' $f > n-$f-$on 2> e; tail -1 e
 /usr/bin/time -f "$f $on package %es %MKB" node $OLDPWD/run-tool.cjs $RZWEB_WASM_DIR rizin $f -- $a -c 'aaa;afl;fs flirt;fl;Flj' /input/0 > w-$f-$on 2> e; tail -1 e
 cmp n-$f-$on w-$f-$on && echo same $(grep -c flirt n-$f-$on); done; done
