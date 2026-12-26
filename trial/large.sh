# the package with files of plugins against the same package without them: example, `L`, start, session, aaa, memory.
set -euo pipefail
here=$(dirname "$(realpath "$0")"); D=$RZWEB_WASM_DIR; O=$RZWEB_OLDER_WASM_DIR
ls -la "$D" "$O" | grep -E 'rizin\.|total'; python3 -c '
import json,sys
for d in sys.argv[1:]:
  m=json.load(open(d+"/manifest.json")); print(d,{k:v for k,v in m["later"].items() if k.startswith("plugins")},len(m["later"]))' "$D" "$O"
sample=$SAMPLES/tmp/real/ls.bin
node "$here/L.cjs" "$D" /ls=$sample -- 'L /nothing.so' 'open /ls' 'aa' 'Lc~jsdec' 'pdd @ entry0' 'pdd @ entry0' 2>&1 | head -c 3000 || true
node "$here/time.cjs" $sample 40 without="$O" with="$D" without2="$O"
node "$here/time.cjs" "$SAMPLES/perf/limits/files/bash.elf" 7 without="$O" with="$D"
# a plugin of one's own in c++, compiled with the kit of the package.
K=$(mktemp -d); python3 -m zipfile -e "$D/plugin-kit.zip" "$K"; ls -la "$D/plugin-kit.zip"; cp "$here/hi.cpp" "$K"
(cd "$K" && em++ @options @options-cxx hi.cpp -o hi.so && ls -la hi.so && node "$here/L.cjs" "$D" /ls=$sample /hi.so=hi.so -- 'open /ls' 'L /hi.so' 'letters hello' 'letters' 'Lc~letters' 2>&1 | head -c 3000)
