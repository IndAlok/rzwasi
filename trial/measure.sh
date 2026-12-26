# measure.sh : time, silence and memory of pdg by the size of a function, package and native.
here=$(dirname "$(realpath "$0")"); bash "$here/grown.sh" "$OUT/g"; f=$OUT/g/grown.so; bash_=$SAMPLES/perf/limits/files/bash.elf
ls -la "$RZWEB_WASM_DIR"/rizin.* "$RZWEB_WASM_DIR"/data 2>/dev/null | sort -k5 -n | tail -8
for round in 1 2; do for s in "$f" "$bash_"; do
  echo "== $round $(basename $s)"; names=; [ $s = "$f" ] && names=grown; timeout 900 node "$here/time.cjs" "$RZWEB_WASM_DIR" "$s" 3 $names 2> "$OUT/err.$round"; tail -3 "$OUT/err.$round" | cut -c1-300; done; done
v=$(cat VERSION); for n in 10 100 1000 5000; do /usr/bin/time -f "native grown_$n %e s %M kb" "$NATIVE/full/bin/rzweb-native-session" $v "$f" aa "pdg @ sym.grown_$n" > /dev/null 2> "$OUT/n"; tail -1 "$OUT/n"; done
rm -rf "$OUT/g"
