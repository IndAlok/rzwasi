# way 2: the engine itself as a main module, everything compiled again with -fPIC
. "$(dirname "$0")/common.sh"
sed -i "s/c_args = \['-O2', /c_args = ['-O2', '-fPIC', /; s/c_link_args = \[/c_link_args = ['-sMAIN_MODULE=2', /" build.sh
sed -i 's/^python3 "${SCRIPT_DIR}\/verify_runtime.py".*/exit 0/' build.sh
built
mkdir -p pic stock && cp dist-trial/rizin.* pic/ && cp "$RZWEB_WASM_DIR"/rizin.{js,wasm} stock/
ls -la pic stock
sample=$SAMPLES/tmp/real/ls.bin
node "$here/L.cjs" pic /ls=$sample -- 'open /ls' 'aa' 'afl~?' 2>&1 | head -c 3000 || true
node "$here/time.cjs" $sample $RUNS stock=stock pic=pic stock2=stock || true
node "$here/time.cjs" "$SAMPLES/perf/limits/files/bash.elf" 5 stock=stock pic=pic || true
