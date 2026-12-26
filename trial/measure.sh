# measure.sh : wasm exceptions ($RZWEB_WASM_DIR) against javascript exceptions ($RZWEB_OLDER_WASM_DIR), and native.
here=$(dirname "$(realpath "$0")"); bash "$here/grown.sh" "$OUT/g"; f=$OUT/g/grown.so; bash_=$SAMPLES/perf/limits/files/bash.elf
ls -la "$RZWEB_WASM_DIR"/rizin.* "$RZWEB_OLDER_WASM_DIR"/rizin.*
for round in 1 2; do for d in "$RZWEB_WASM_DIR" "$RZWEB_OLDER_WASM_DIR"; do for s in "$f" "$bash_"; do
  echo "== $round $d $(basename $s)"; names=; [ $s = "$f" ] && names=grown; timeout 900 node "$here/time.cjs" "$d" "$s" 3 $names 2> "$OUT/err.$round"; tail -3 "$OUT/err.$round" | cut -c1-300; done; done; done
v=$(cat VERSION); for n in 10 30 100 300 1000 2500 5000; do /usr/bin/time -f "native grown_$n %e s %M kb" "$NATIVE/full/bin/rzweb-native-session" $v "$f" aa "pdg @ sym.grown_$n" > /dev/null 2> "$OUT/n"; tail -1 "$OUT/n"; done
/usr/bin/time -f "native aa %e s" "$NATIVE/full/bin/rzweb-native-session" $v "$f" aa > /dev/null
rm -rf "$OUT/g"
