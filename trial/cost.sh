# what ghidra costs a person who does not use it: the package with it against the trunk without it.
set -euo pipefail
here=$(dirname "$(realpath "$0")"); D=$RZWEB_WASM_DIR; O=$RZWEB_OLDER_WASM_DIR
ls -l "$D" "$O" | grep -E 'rizin\.'; sample=$SAMPLES/tmp/real/ls.bin
node "$here/costs.cjs" $sample 40 without="$O" with="$D" without2="$O"
node "$here/costs.cjs" "$SAMPLES/perf/limits/files/bash.elf" 20 without="$O" with="$D"
