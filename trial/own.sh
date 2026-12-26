# way 3: the ordinary engine with a loader of its own, jsdec as a module of its own
. "$(dirname "$0")/common.sh"
built --jsdec
cd "$B"
line=$(ninja -t commands binrz/rizin/rizin.js | tail -1)
compile=$(ninja -t commands binrz/rizin/rizin.js.p/rzweb_session_api.c.o | tail -1)
sysroot=$(dirname "$(which emcc)")/cache/sysroot
echo "$line" > "$OUT/link.txt"; echo "$compile" > "$OUT/compile.txt"
flags=$(python3 -c 'import shlex,sys; print(shlex.join(a for a in shlex.split(sys.argv[1]) if a.startswith(("-I","-D")) and "JSDEC" not in a))' "$compile")
# the session functions without jsdec
eval "${compile//-DRZWEB_ENABLE_JSDEC/} " && mkdir -p o && cp binrz/rizin/rizin.js.p/rzweb_session_api.c.o o/session.o
eval "$compile"
headers=$(for h in assert ctype wctype wchar math fenv stdio stdlib string strings time errno inttypes libgen search unistd sys/stat sys/mman sys/time dirent fcntl locale langinfo getopt fnmatch glob regex malloc iconv uchar; do echo "$sysroot/include/$h.h"; done)
python3 "$here/api.py" o/api-rz.c $(find librz subprojects/rzar -name 'lib*.a' | grep -E 'librz|rzar') -- "$S/librz/include" librz/include < /dev/null
python3 "$here/api.py" o/api-libc.c "$sysroot"/lib/wasm32-emscripten/{libc.a,libdlmalloc.a} -- $headers < "$here/leave.txt"
# one table of both
python3 - <<'P'
import re
declare, names, places = [], [], []
for part in ('rz', 'libc'):
    text = open(f'o/api-{part}.c').read()
    declare += re.findall(r'^extern .*;$', text, re.M)
    names += re.findall(r'^"(.*)\\n"', text, re.M)
    places += re.search(r'addresses\[\] = \{(.*)\};', text).group(1).split(', ')
for more in ('strftime', 'abort', 'exit', 'gettimeofday'):
    if more not in names:
        declare.append(f'extern void {more}(void);'); names.append(more); places.append(f'(void *){more}')
double = {n for n in names if names.count(n) > 1}
keep = [i for i, n in enumerate(names) if names.index(n) == i]
print('names', len(keep), 'in both', sorted(double))
seen = set()
with open('o/api.c', 'w') as out:
    out.write('\n'.join(d for d in declare if not (d in seen or seen.add(d))) + '\n')
    out.write('const void *const rzweb_plugin_addresses[] = {' + ', '.join(places[i] for i in keep) + '};\n')
    out.write('const char rzweb_plugin_names[] =\n' + '\n'.join(f'"{names[i]}\\n"' for i in keep) + ';\n')
P
emcc -O2 -w -fno-builtin -c o/api.c -o o/api.o
emcc -O2 -c "$here/rzweb_plugins.c" -o o/plugins.o
mkdir -p base own
export EMCC_DEBUG=0
echo "== link as it is"; time eval "${line/ -o binrz\/rizin\/rizin.js/ -o base/rizin.js}"
own=${line/ -o binrz\/rizin\/rizin.js/ -o own/rizin.js}
own=${own/binrz\/rizin\/rizin.js.p\/rzweb_session_api.c.o/o/session.o o/api.o o/plugins.o -sALLOW_TABLE_GROWTH=1 -Wl,--export=__stack_pointer --js-library="$here/plugins.js"}
own=$(sed 's/ [^ ]*libjsdec\.a//' <<< "$own")
echo "$own" > "$OUT/own.txt"
echo "== link with the loader"; time eval "$own"
cp own/rizin.* base/rizin.* -t . 2>/dev/null || true
imports base/rizin.wasm > o/base.txt; imports own/rizin.wasm > o/own.txt; echo "new imports:"; diff o/base.txt o/own.txt || true
cmp base/rizin.wasm "$root/dist-trial/rizin.wasm" && echo "the kit is right"
plug="-O2 -fPIC -sSIDE_MODULE=1 -sWASM_BIGINT=1 -sEMULATE_FUNCTION_POINTER_CASTS=1"
echo "== example"; eval "emcc $plug $flags -URZ_PLUGIN_INCORE '$here/hello.c' -o own/hello.so"
echo "== jsdec"
J=$root/.jsdec-src
for src in cutils libbf libregexp libunicode quickjs; do emcc -O2 -fPIC -D_GNU_SOURCE=1 -fvisibility=hidden -w -I"$J/subprojects/libquickjs" -c "$J/subprojects/libquickjs/$src.c" -o "o/qjs_$src.o"; done
for src in jsdec jsdec-plugin; do eval "emcc -O2 -fPIC -w -I'$J' -I'$J/c' -I'$J/include' -I'$J/subprojects/libquickjs' -I'$J/.gen' $flags -c '$J/c/$src.c' -o o/js_$src.o"; done
emcc $plug o/qjs_*.o o/js_*.o -o own/jsdec.so
ls -la own base; imports own/hello.so | tr '\n' ' '; echo; imports own/jsdec.so | tr '\n' ' '; echo
mkdir -p "$OUT/own" && cp own/* o/api.c "$OUT/own/"
echo "== run"
sample=$SAMPLES/tmp/real/ls.bin
node "$here/L.cjs" own /hello.so=own/hello.so /jsdec.so=own/jsdec.so /ls=$sample -- 'L /hello.so' 'hello' 'L /nothing.so' 'L /ls.so' 'L /jsdec.so' 'open /ls' 'aa' 'Lc~jsdec' 'pdd @ entry0' 'pdd @ main~{}' > "$OUT/L.txt" 2>&1 || true
head -c 6000 "$OUT/L.txt"
node "$here/L.cjs" base /ls=$sample -- 'open /ls' 'aa' 'Lc~jsdec' 'pdd @ entry0' > "$OUT/L-base.txt" 2>&1 || true
head -c 2500 "$OUT/L-base.txt"
echo "== times"
cp "$here/time.cjs" "$OUT/"
mkdir -p stock && cp "$RZWEB_WASM_DIR"/rizin.{js,wasm} stock/
node "$here/time.cjs" $sample $RUNS stock=stock own=own base=base stock2=stock
node "$here/time.cjs" "$SAMPLES/perf/limits/files/bash.elf" 5 stock=stock own=own base=base
