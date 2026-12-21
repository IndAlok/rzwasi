#!/bin/bash
# fuzz/all.sh <seconds> [<reader>…] : builds, makes the first inputs from RZWEB_FIXTURES and RZWEB_CONTAINERS, runs the known inputs and then these readers, with COVER=1 also what they reach. KEPT is a folder of inputs that earlier runs kept. BITS=32 builds with sizes of 32 bits. everything lands in $OUT.
# for a machine of github: commands run without a network.
set -euo pipefail
cd "$(dirname "$0")/.."
seconds=$1; shift
bash fuzz/prepare.sh
bash fuzz/build.sh fuzzed > "$OUT/build.log" 2>&1 || { tail -60 "$OUT/build.log"; exit 1; }
export ASAN_OPTIONS=detect_leaks=0
python3 fuzz/seeds.py "$RZWEB_FIXTURES" "$RZWEB_CONTAINERS" seeds fuzzed/full/bin/rizin
alone() { sudo unshare -n sudo -u "$USER" "PATH=$PATH" bash "$@"; }
known=0; alone fuzz/found.sh fuzzed seeds "$OUT/found.log" | tee "$OUT/found.txt" || known=1
for reader in "$@"; do
    if [ -n "${KEPT:-}" ] && [ -d "$KEPT/$reader" ]; then mkdir -p "$OUT/$reader"; cp -r "$KEPT/$reader" "$OUT/$reader/corpus"; fi
done
if [ $# -gt 0 ]; then alone fuzz/run.sh fuzzed seeds "$OUT" "$seconds" "$@"; fi
if [ -n "${COVER:-}" ]; then bash fuzz/coverage.sh seeds "$OUT" "$@" | tee "$OUT/coverage.txt"; fi
# the fuzzer with its libraries, to look at a fault on another machine.
mkdir -p "$OUT/bin"
ldd fuzzed/bin/fuzz | grep -o '/[^ ]*' | xargs -I{} cp -L {} "$OUT/bin/"
cp fuzzed/bin/fuzz "$OUT/bin/"
if [ -n "${KEPT:-}" ]; then
    rm -rf "$KEPT"
    for reader in "$@"; do mkdir -p "$KEPT"; cp -r "$OUT/$reader/corpus" "$KEPT/$reader"; done
fi
exit $known
