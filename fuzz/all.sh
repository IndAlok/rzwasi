#!/bin/bash
# fuzz/all.sh <seconds> <reader>… : builds, makes the first inputs from RZWEB_FIXTURES and RZWEB_CONTAINERS and runs these readers. everything lands in $OUT.
# for a machine of github: commands run without a network.
set -euo pipefail
cd "$(dirname "$0")/.."
seconds=$1; shift
bash fuzz/prepare.sh
bash fuzz/build.sh fuzzed > "$OUT/build.log" 2>&1 || { tail -60 "$OUT/build.log"; exit 1; }
export ASAN_OPTIONS=detect_leaks=0
python3 fuzz/seeds.py "$RZWEB_FIXTURES" "$RZWEB_CONTAINERS" seeds fuzzed/bin/rizin
sudo unshare -n sudo -u "$USER" "PATH=$PATH" bash fuzz/run.sh fuzzed seeds "$OUT" "$seconds" "$@"
# the fuzzer with its libraries, to look at a fault on another machine.
mkdir -p "$OUT/bin"
ldd fuzzed/bin/fuzz | grep -o '/[^ ]*' | xargs -I{} cp -L {} "$OUT/bin/"
cp fuzzed/bin/fuzz "$OUT/bin/"
