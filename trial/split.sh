# way 1: jsdec in the engine, its functions cut into a second file by wasm-split. way 2 follows on the same machine.
. "$(dirname "$0")/common.sh"
built --jsdec
cd "$B"
line=$(ninja -t commands binrz/rizin/rizin.js | tail -1)
mkdir -p base cut split
time eval "${line/ -o binrz\/rizin\/rizin.js/ -o base/rizin.js}"
echo "== link for the cut"; time eval "${line/ -o binrz\/rizin\/rizin.js/ -o cut/rizin.js} -sSPLIT_MODULE --profiling-funcs"
ls -la cut
"$(dirname "$(which emcc)")/../bin/llvm-nm" --defined-only libjsdec.a 2>/dev/null | awk '$2 ~ /^[tTW]$/ {print $3}' | sort -u > names.txt; wc -l names.txt
bin=$(dirname "$(which emcc)")/../bin
cp cut/rizin.js split/
time "$bin/wasm-split" --enable-mutable-globals --enable-bulk-memory --enable-sign-ext --export-prefix=% cut/rizin.wasm.orig --split-funcs=@names.txt -o1 split/rizin.wasm -o2 split/rizin.deferred.wasm 2>&1 | tail -5
"$bin/wasm-opt" --strip-debug split/rizin.wasm -o split/rizin.wasm; "$bin/wasm-opt" --strip-debug split/rizin.deferred.wasm -o split/rizin.deferred.wasm || true
ls -la base split; "$bin/llvm-size" libjsdec.a 2>/dev/null | awk '{t+=$1;d+=$2} END {print "text",t,"data",d}'
mkdir -p stock && cp "$RZWEB_WASM_DIR"/rizin.{js,wasm} stock/
sample=$SAMPLES/tmp/real/ls.bin
node "$here/L.cjs" split /ls=$sample -- 'open /ls' 'aa' 'pdd @ entry0' 2>&1 | head -c 3000 || true
node "$here/time.cjs" $sample $RUNS stock=stock split=split base=base stock2=stock || true
node "$here/time.cjs" "$SAMPLES/perf/limits/files/bash.elf" 5 stock=stock split=split base=base || true
